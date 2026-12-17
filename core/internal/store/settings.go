package store

import (
	"context"
	"errors"
	"time"

	"fmt"
	"github.com/jackc/pgx/v5"
	"net"
	"strings"
)

type TenantSettings struct {
	GlobalAllowlist []string `json:"global_allowlist"`
	TrustedProxies  []string `json:"trusted_proxies"`
	GeoIPDatabase   string   `json:"geoip_database"`
	GeoIPUpdatedAt  *string  `json:"geoip_updated_at"`
	GeoIPSHA256     string   `json:"geoip_sha256"`

	// WAFFailOpenMS is how long inspection may take before a request is
	// served without waiting for the verdict. 0 keeps whatever the
	// attachment ships with. See migration 0070.
	WAFFailOpenMS int `json:"waf_fail_open_ms"`

	// WAFFailMode is what happens when that time runs out: "closed"
	// refuses the request, "open" serves it. See migration 0077.
	WAFFailMode string `json:"waf_fail_mode"`

	// Three settings that used to live only in the environment. A nil
	// pointer means nothing has been saved here, and the value from the
	// environment still stands. See migration 0078.
	StatusPageEnabled *bool   `json:"status_page_enabled"`
	StatusPageTitle   *string `json:"status_page_title"`
	ACMEEnabled       *bool   `json:"acme_enabled"`
	ACMEEmail         *string `json:"acme_email"`
	ACMEDirectory     *string `json:"acme_directory"`

	// Where to copy events for somebody else's SIEM. See migration 0080.
	SIEMEnabled  *bool   `json:"siem_enabled"`
	SIEMHost     *string `json:"siem_host"`
	SIEMPort     *int    `json:"siem_port"`
	SIEMProtocol *string `json:"siem_protocol"`
	SIEMAudit    *bool   `json:"siem_audit"`
	SIEMFile     *string `json:"siem_file"`
}

func (s *Store) Settings(ctx context.Context, tenant int64) (*TenantSettings, error) {
	var t TenantSettings
	err := s.Pool.QueryRow(ctx, `
		SELECT global_allowlist, trusted_proxies, geoip_database,
		       to_char(geoip_updated_at,'YYYY-MM-DD HH24:MI:SS'), geoip_sha256,
		       waf_fail_open_ms, coalesce(waf_fail_mode,'closed'),
		       status_page_enabled, status_page_title,
		       acme_enabled, acme_email, acme_directory,
		       siem_enabled, siem_host, siem_port, siem_protocol, siem_audit,
		       siem_file
		FROM tenant_setting WHERE tenant_id=$1`, tenant).
		Scan(&t.GlobalAllowlist, &t.TrustedProxies, &t.GeoIPDatabase, &t.GeoIPUpdatedAt, &t.GeoIPSHA256,
			&t.WAFFailOpenMS, &t.WAFFailMode,
			&t.StatusPageEnabled, &t.StatusPageTitle,
			&t.ACMEEnabled, &t.ACMEEmail, &t.ACMEDirectory,
			&t.SIEMEnabled, &t.SIEMHost, &t.SIEMPort, &t.SIEMProtocol, &t.SIEMAudit,
			&t.SIEMFile)
	if err != nil {
		// A tenant created before this table exists still needs to work.
		if _, e := s.Pool.Exec(ctx,
			`INSERT INTO tenant_setting (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING`, tenant); e == nil {
			return &TenantSettings{WAFFailOpenMS: 500}, nil
		}
		return nil, err
	}
	return &t, nil
}

// Validate checks a settings object and normalises what it can, the
// way AccessListIn.Validate does for its own kind.
//
// Pulled out of SaveSettings so it can be exercised without a
// database. That is not tidiness: the rule that forwarding must name
// a destination had demanded a network ADDRESS since the file
// transport was added, which made the only transport Wazuh 5.0
// accepts unreachable from the panel -- and no test could reach the
// decision, because every valid case ran on into the pool.
//
// It returns the normalised copy; the caller writes that, not its own.
func (in TenantSettings) Validate() (TenantSettings, error) {
	allow, err := normaliseCIDRs(in.GlobalAllowlist, "global allowlist")
	if err != nil {
		return in, err
	}
	trusted, err := normaliseCIDRs(in.TrustedProxies, "trusted proxies")
	if err != nil {
		return in, err
	}
	for _, t := range trusted {
		// Trusting everyone means believing any client's claim about its own
		// address, which turns every address rule, country rule and ban into
		// a suggestion.
		if t == "0.0.0.0/0" || t == "::/0" {
			return in, errors.New(
				"trusted proxies cannot include the whole internet: any client could then " +
					"claim any address, and every address rule, country rule and ban would become a suggestion")
		}
	}
	// Validated here rather than left to the CHECK constraint, so the
	// screen gets a sentence instead of a database error.
	if in.WAFFailOpenMS != 0 && (in.WAFFailOpenMS < 50 || in.WAFFailOpenMS > 10000) {
		return in, fmt.Errorf(
			"the inspection window must be between 50 and 10000 ms, or 0 to keep the "+
				"attachment's own default; got %d", in.WAFFailOpenMS)
	}
	// An unset mode means a caller that predates the column, not a
	// request to change it: keep refusing rather than quietly start
	// serving what could not be inspected.
	mode := in.WAFFailMode
	if mode == "" {
		mode = "closed"
	}
	if mode != "open" && mode != "closed" {
		return in, fmt.Errorf(
			`the failure mode must be "closed" (refuse what could not be inspected) `+
				`or "open" (serve it); got %q`, in.WAFFailMode)
	}
	// A certificate authority will reject a malformed address, and it
	// will do it at issuance time, which is a long way from the form
	// where the mistake was made.
	if in.ACMEEmail != nil && *in.ACMEEmail != "" {
		e := strings.TrimSpace(*in.ACMEEmail)
		if !strings.Contains(e, "@") || strings.ContainsAny(e, " \t\r\n") ||
			strings.HasPrefix(e, "@") || strings.HasSuffix(e, "@") {
			return in, fmt.Errorf("%q does not look like an email address; the "+
				"certificate authority registers an account against it", e)
		}
		in.ACMEEmail = &e
	}

	if in.SIEMProtocol != nil && *in.SIEMProtocol != "" &&
		*in.SIEMProtocol != "udp" && *in.SIEMProtocol != "tcp" {
		return in, fmt.Errorf(`the SIEM transport must be "udp" or "tcp"; got %q`, *in.SIEMProtocol)
	}
	if in.SIEMPort != nil && *in.SIEMPort != 0 && (*in.SIEMPort < 1 || *in.SIEMPort > 65535) {
		return in, fmt.Errorf("a port is between 1 and 65535; got %d", *in.SIEMPort)
	}
	// A FILE counts as somewhere to forward to. This used to demand a
	// collector address, so an operator following our own integration
	// guide -- switch forwarding on, name the event file, press Test --
	// was refused and told to supply a network collector that does not
	// exist on a 5.0 manager. Either destination, or both.
	if in.SIEMEnabled != nil && *in.SIEMEnabled {
		noHost := in.SIEMHost == nil || strings.TrimSpace(*in.SIEMHost) == ""
		noFile := in.SIEMFile == nil || strings.TrimSpace(*in.SIEMFile) == ""
		if noHost && noFile {
			return in, errors.New(
				"forwarding needs somewhere to go: name an event file for an agent to read, " +
					"a collector address to send to, or both")
		}
	}
	if in.SIEMHost != nil {
		h := strings.TrimSpace(*in.SIEMHost)
		in.SIEMHost = &h
	}
	// The normalised forms go back into the object, so a caller writes
	// what was checked rather than what it was handed.
	in.GlobalAllowlist, in.TrustedProxies, in.WAFFailMode = allow, trusted, mode
	return in, nil
}

// SaveSettings validates before it writes. These two lists are the ones that
// quietly undo every other control if they are wrong.
func (s *Store) SaveSettings(ctx context.Context, tenant int64, in TenantSettings) error {
	in, err := in.Validate()
	if err != nil {
		return err
	}

	_, err = s.Pool.Exec(ctx, `
		INSERT INTO tenant_setting (tenant_id, global_allowlist, trusted_proxies,
		                            waf_fail_open_ms, waf_fail_mode,
		                            status_page_enabled, status_page_title,
		                            acme_enabled, acme_email, acme_directory,
		                            siem_enabled, siem_host, siem_port,
		                            siem_protocol, siem_audit, siem_file, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,now())
		ON CONFLICT (tenant_id) DO UPDATE SET
		  global_allowlist=EXCLUDED.global_allowlist,
		  trusted_proxies=EXCLUDED.trusted_proxies,
		  waf_fail_open_ms=EXCLUDED.waf_fail_open_ms,
		  waf_fail_mode=EXCLUDED.waf_fail_mode,
		  -- coalesce, not assignment. These are nullable pointers: a
		  -- field the caller did not mention arrives as NULL, and
		  -- assigning it CLEARED a setting nobody had touched. Saving
		  -- the WAF fail mode switched off SIEM forwarding, with
		  -- nothing on screen and nothing in the log to say so.
		  -- Absent now means "leave it alone", which is what every
		  -- caller sending a partial object already meant.
		  status_page_enabled=coalesce(EXCLUDED.status_page_enabled, tenant_setting.status_page_enabled),
		  status_page_title=coalesce(EXCLUDED.status_page_title, tenant_setting.status_page_title),
		  acme_enabled=coalesce(EXCLUDED.acme_enabled, tenant_setting.acme_enabled),
		  acme_email=coalesce(EXCLUDED.acme_email, tenant_setting.acme_email),
		  acme_directory=coalesce(EXCLUDED.acme_directory, tenant_setting.acme_directory),
		  siem_enabled=coalesce(EXCLUDED.siem_enabled, tenant_setting.siem_enabled),
		  siem_host=coalesce(EXCLUDED.siem_host, tenant_setting.siem_host),
		  siem_port=coalesce(EXCLUDED.siem_port, tenant_setting.siem_port),
		  siem_protocol=coalesce(EXCLUDED.siem_protocol, tenant_setting.siem_protocol),
		  siem_audit=coalesce(EXCLUDED.siem_audit, tenant_setting.siem_audit),
		  siem_file=coalesce(EXCLUDED.siem_file, tenant_setting.siem_file),
		  updated_at=now()`,
		tenant, in.GlobalAllowlist, in.TrustedProxies, in.WAFFailOpenMS, in.WAFFailMode,
		in.StatusPageEnabled, in.StatusPageTitle,
		in.ACMEEnabled, in.ACMEEmail, in.ACMEDirectory,
		in.SIEMEnabled, in.SIEMHost, in.SIEMPort, in.SIEMProtocol, in.SIEMAudit,
		in.SIEMFile)
	return err
}

func (s *Store) SaveGeoIP(ctx context.Context, tenant int64, path, sum string) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO tenant_setting (tenant_id, geoip_database, geoip_sha256, geoip_updated_at, updated_at)
		VALUES ($1,$2,$3,now(),now())
		ON CONFLICT (tenant_id) DO UPDATE SET
		  geoip_database=EXCLUDED.geoip_database, geoip_sha256=EXCLUDED.geoip_sha256,
		  geoip_updated_at=now(), updated_at=now()`, tenant, path, sum)
	return err
}

// normaliseCIDRs accepts a bare address or a CIDR and returns CIDRs. A bare
// address silently treated as a /24 is how people accidentally allow a
// neighbourhood, so a single address becomes an explicit /32 or /128.
func normaliseCIDRs(in []string, what string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(v); err == nil {
			out = append(out, v)
			continue
		}
		ip := net.ParseIP(v)
		if ip == nil {
			return nil, fmt.Errorf("%s: %q is not an address or a range", what, raw)
		}
		if ip.To4() != nil {
			out = append(out, ip.String()+"/32")
		} else {
			out = append(out, ip.String()+"/128")
		}
	}
	return out, nil
}

// ------------------------------------------------------------ country rules

var isoCountry = func() map[string]bool {
	// Two-letter ISO 3166-1 alpha-2, which is what the GeoIP database returns.
	// Validated against a list rather than a regex so a typo like "UK" (the
	// code is GB) is caught at save time instead of silently matching nothing.
	codes := `AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO
JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR
MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO
RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV
TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW`
	m := map[string]bool{}
	for _, c := range strings.Fields(codes) {
		m[c] = true
	}
	return m
}()

func ValidateCountries(mode string, codes []string) ([]string, error) {
	switch mode {
	case "", "off":
		return nil, nil
	case "block", "allow":
	default:
		return nil, fmt.Errorf("country mode must be off, block or allow, not %q", mode)
	}
	out := make([]string, 0, len(codes))
	seen := map[string]bool{}
	for _, c := range codes {
		u := strings.ToUpper(strings.TrimSpace(c))
		if u == "" || seen[u] {
			continue
		}
		if !isoCountry[u] {
			hint := ""
			if u == "UK" {
				hint = " (the code for the United Kingdom is GB)"
			}
			return nil, fmt.Errorf("%q is not an ISO country code%s", c, hint)
		}
		seen[u] = true
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("country mode %q needs at least one country", mode)
	}
	return out, nil
}

// ------------------------------------------------------------------ geoip

type GeoIPInfo struct {
	Filename   string  `json:"filename"`
	SHA256     string  `json:"sha256"`
	SizeBytes  int64   `json:"size_bytes"`
	UploadedAt string  `json:"uploaded_at"`
	BuildEpoch *int64  `json:"build_epoch"`
	BuildDate  *string `json:"build_date"`
	// Origin is where this file came from: "maxmind", "crowdsec" or
	// "upload". Distinct from the source configured for the next
	// fetch, which can differ and did.
	Origin string `json:"origin"`
}

// PutGeoIP stores the database and records where it came from.
//
// The origin is a column rather than a phrase inside the filename,
// because the screen has to distinguish the file in use from the
// source configured for the next fetch — and those can legitimately
// differ for months.
func (s *Store) PutGeoIP(ctx context.Context, tenant int64, filename string,
	body []byte, sum string, buildEpoch *int64) error {
	return s.PutGeoIPFrom(ctx, tenant, filename, body, sum, buildEpoch, "upload")
}

func (s *Store) PutGeoIPFrom(ctx context.Context, tenant int64, filename string,
	body []byte, sum string, buildEpoch *int64, origin string) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO geoip_database (tenant_id, filename, body, sha256, size_bytes, build_epoch, uploaded_at, origin)
		VALUES ($1,$2,$3,$4,$5,$6,now(),$7)
		ON CONFLICT (tenant_id) DO UPDATE SET
		  filename=EXCLUDED.filename, body=EXCLUDED.body, sha256=EXCLUDED.sha256,
		  size_bytes=EXCLUDED.size_bytes, build_epoch=EXCLUDED.build_epoch,
		  uploaded_at=now(), origin=EXCLUDED.origin`,
		tenant, filename, body, sum, int64(len(body)), buildEpoch, origin)
	return err
}

func (s *Store) GeoIPInfo(ctx context.Context, tenant int64) (*GeoIPInfo, error) {
	var g GeoIPInfo
	err := s.Pool.QueryRow(ctx, `
		SELECT filename, sha256, size_bytes,
		       to_char(uploaded_at,'YYYY-MM-DD HH24:MI:SS'), build_epoch,
		       CASE WHEN build_epoch IS NULL THEN NULL
		            ELSE to_char(to_timestamp(build_epoch),'YYYY-MM-DD') END,
		       coalesce(origin,'')
		FROM geoip_database WHERE tenant_id=$1`, tenant).
		Scan(&g.Filename, &g.SHA256, &g.SizeBytes, &g.UploadedAt, &g.BuildEpoch,
			&g.BuildDate, &g.Origin)
	if err != nil {
		return nil, ErrNotFound
	}
	return &g, nil
}

func (s *Store) GeoIPBody(ctx context.Context, tenant int64) ([]byte, string, error) {
	var body []byte
	var sum string
	err := s.Pool.QueryRow(ctx,
		`SELECT body, sha256 FROM geoip_database WHERE tenant_id=$1`, tenant).Scan(&body, &sum)
	if err != nil {
		return nil, "", ErrNotFound
	}
	return body, sum, nil
}

func (s *Store) DeleteGeoIP(ctx context.Context, tenant int64) error {
	if _, err := s.Pool.Exec(ctx, `DELETE FROM geoip_database WHERE tenant_id=$1`, tenant); err != nil {
		return err
	}
	// Clearing the path is what actually stops country rules rendering; the
	// blob going away is not enough on its own.
	_, err := s.Pool.Exec(ctx, `
		UPDATE tenant_setting SET geoip_database='', geoip_sha256='', geoip_updated_at=NULL
		WHERE tenant_id=$1`, tenant)
	return err
}

// GeoIPFreshFrom reports whether the stored database came from this
// feed and was fetched within the given window.
//
// Asked in SQL because the age is a fact the database already holds,
// while the Go-side value is a formatted string rather than a time.
//
// The error is returned rather than folded into the bool. Swallowing
// it made a broken query indistinguishable from "not fresh", so the
// guard silently did nothing and every adoption downloaded again --
// which is the whole thing this exists to avoid.
func (s *Store) GeoIPFreshFrom(ctx context.Context, tenant int64, provider string, within time.Duration) (bool, error) {
	var ok bool
	// The interval is built in Go. Passing seconds as a parameter to
	// make_interval left the driver to infer a type for it, and the
	// inference failed rather than defaulting.
	err := s.Pool.QueryRow(ctx, `
		SELECT coalesce(origin,'') = $2
		   AND uploaded_at > now() - $3::interval
		  FROM geoip_database WHERE tenant_id = $1`,
		tenant, provider, fmt.Sprintf("%d seconds", int64(within.Seconds()))).Scan(&ok)
	if err == ErrNotFound || errors.Is(err, pgx.ErrNoRows) {
		return false, nil // nothing stored yet: not an error, just not fresh
	}
	return ok, err
}
