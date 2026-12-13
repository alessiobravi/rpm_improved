package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/nginxconf"
	"github.com/jackc/pgx/v5"

	"github.com/alessiobravi/rpm_improved/core/internal/presets"
)

// ---------------------------------------------------------------- inputs

type BackendIn struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Weight int    `json:"weight"`
	Backup bool   `json:"backup"`
	Down   bool   `json:"down"`
}

type HostIn struct {
	Domains         []string    `json:"domains"`
	Scheme          string      `json:"scheme"`
	ListenPort      int         `json:"listen_port"`
	Backends        []BackendIn `json:"backends"`
	BalanceMethod   string      `json:"balance_method"`
	StickyCookie    string      `json:"sticky_cookie"`
	ConnectTimeoutS *int        `json:"connect_timeout_s"`
	Keepalive       *int        `json:"keepalive"`
	MaxFails        *int        `json:"max_fails"`
	FailTimeoutS    *int        `json:"fail_timeout_s"`

	CertificateID *int64 `json:"certificate_id"`
	AccessListID  *int64 `json:"access_list_id"`
	CacheID       *int64 `json:"cache_profile_id"`
	// Locations route specific paths to their own pools. Nil means
	// "unchanged" is NOT available here: PUT replaces a host, so an
	// absent list removes the routes, which is what replacing means.
	Locations    []LocationIn `json:"locations"`
	WAFProfileID *int64       `json:"waf_profile_id"`
	// AllowUnprotected confirms that detaching the WAF profile is meant.
	// Without it an update that omits waf_profile_id is refused rather
	// than quietly leaving the site answering attacks with 200.
	AllowUnprotected bool `json:"allow_unprotected"`

	SSLForced         *bool   `json:"ssl_forced"`
	HTTP2             *bool   `json:"http2_support"`
	HSTS              *bool   `json:"hsts_enabled"`
	HSTSSubdomains    *bool   `json:"hsts_subdomains"`
	Websockets        *bool   `json:"websockets"`
	BlockExploits     *bool   `json:"block_exploits"`
	ClientMaxBodySize *string `json:"client_max_body_size"`
	AdvancedConfig    *string `json:"advanced_config"`
	Enabled           *bool   `json:"enabled"`

	// NodeIDs names the proxies this host lives on. Empty on create means
	// every enabled node; empty on update leaves placements untouched, because
	// a form that does not show placements must not silently clear them.
	NodeIDs []int64 `json:"node_ids"`

	CountryMode *string  `json:"country_mode"`
	Countries   []string `json:"countries"`
	Maintenance *bool    `json:"maintenance"`
	// AttackAlertPerMin raises an alert when the site is hit harder
	// than this in a minute. 0 is off, which is the default.
	AttackAlertPerMin *int `json:"attack_alert_per_min"`
	// CrowdSecEnabled turns reputation checking off for this site
	// alone. Nil leaves it as it was.
	CrowdSecEnabled *bool `json:"crowdsec_enabled"`
	// CSAppSecEnabled asks CrowdSec to inspect requests for this
	// site. Refused alongside an active open-appsec profile: one
	// engine per request, decided here rather than by whichever
	// directive nginx reaches first.
	CSAppSecEnabled       *bool    `json:"cs_appsec_enabled"`
	CSSkipPaths           []string `json:"cs_skip_paths"`
	MaintenanceMessage    *string  `json:"maintenance_message"`
	WAFPresets            []string `json:"waf_presets"`
	MinConfidenceOverride *string  `json:"min_confidence_override"`

	// StatusPublic lists this host on the public status page. Default
	// false: switching the page on should not disclose the whole estate.
	StatusPublic *bool `json:"status_public"`

	// Traffic is nil when the caller says nothing about shaping, which
	// leaves whatever is stored alone. An explicit object with enabled
	// false switches it off.
	Traffic *TrafficIn `json:"traffic"`

	ClientCAID      *int64  `json:"client_ca_id"`
	ClientCertMode  *string `json:"client_cert_mode"`
	ClientCertDepth *int    `json:"client_cert_depth"`
}

// Validate catches what the database constraints cannot phrase helpfully. A
// form that returns "violates check constraint" has failed the person using it.
func (in *HostIn) Validate() error {
	var clean []string
	for _, d := range in.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if strings.ContainsAny(d, " /\\:") {
			return fmt.Errorf("%q is not a domain name", d)
		}
		clean = append(clean, d)
	}
	if len(clean) == 0 {
		return errors.New("at least one domain is required")
	}
	in.Domains = clean

	// The custom snippet is checked HERE, on every write path, not only
	// behind the validate button. A snippet that closes the block it sits
	// in creates a server of its own -- any port, answering before the
	// WAF, the access list and TLS -- and the save path used to accept it
	// without looking.
	// One engine per request. The doc comment on CSAppSecEnabled has
	// claimed this was "decided here" since the field was added, and
	// nothing decided it: a host could carry an open-appsec profile
	// AND ask CrowdSec to inspect, and which one judged a request came
	// down to the order nginx reached the directives. Two engines
	// scoring the same request also double the latency and give an
	// operator two places to look for one verdict.
	//
	// Refused with the choice spelled out, because the operator asking
	// for this cannot see from the form that the other one exists.
	if deref(in.CSAppSecEnabled, false) && in.WAFProfileID != nil {
		return errors.New(
			"this site is already inspected by a WAF profile, and a request is " +
				"inspected by one engine; set the profile to \"Not inspected\" first " +
				"if you want CrowdSec to inspect instead")
	}

	// A skip path is a prefix the reputation check does not run on. It
	// has to look like a path, or it silently matches nothing and the
	// operator believes an exclusion is in place.
	var paths []string
	for _, q := range in.CSSkipPaths {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if !strings.HasPrefix(q, "/") {
			return fmt.Errorf("a path to skip must start with a slash; %q does not", q)
		}
		if strings.ContainsAny(q, " \t\"'\\{}") {
			return fmt.Errorf("%q cannot be a path prefix", q)
		}
		paths = append(paths, q)
	}
	in.CSSkipPaths = paths

	// mTLS needs a CA, and a CA without a mode does nothing. Half of
	// either is a control somebody believes is on.
	mode := derefStr(in.ClientCertMode, "off")
	if mode != "off" && mode != "optional" && mode != "on" {
		return fmt.Errorf("client certificate mode must be off, optional or on, not %q", mode)
	}
	if mode != "off" && in.ClientCAID == nil {
		return errors.New(
			"requiring a client certificate needs an authority to verify it against; " +
				"choose one, or set the mode to off")
	}
	// There is no client certificate in a plaintext connection, so this
	// would render nothing and the operator would believe the host was
	// protected. Refuse rather than silently ignore -- a security
	// control that quietly does nothing is worse than one that is off,
	// because somebody is relying on it.
	if mode != "off" && in.CertificateID == nil {
		return errors.New(
			"a client certificate can only be required on a host that terminates TLS, and " +
				"this one has no certificate. Attach one first; over plain http there is " +
				"no client certificate to ask for")
	}
	if d := derefInt(in.ClientCertDepth, 1); d < 1 || d > 10 {
		return fmt.Errorf("a verification depth of %d makes no sense; 1 means signed directly by your CA", d)
	}

	if err := nginxconf.CheckSnippet(derefStr(in.AdvancedConfig, "")); err != nil {
		return fmt.Errorf("custom configuration: %w", err)
	}

	if len(in.Backends) == 0 {
		return errors.New("at least one backend is required")
	}
	for i := range in.Backends {
		b := &in.Backends[i]
		b.Host = strings.TrimSpace(b.Host)
		if b.Host == "" {
			return errors.New("a backend needs a host")
		}
		if b.Port < 1 || b.Port > 65535 {
			return fmt.Errorf("backend %s has port %d, which is out of range", b.Host, b.Port)
		}
		if b.Weight <= 0 {
			b.Weight = 1
		}
	}
	// Weighting only means something when there is something to weigh against,
	// and ip_hash with one backend is a hash that always lands in one place.
	if in.BalanceMethod == "" {
		in.BalanceMethod = "round_robin"
	}
	switch in.BalanceMethod {
	case "round_robin", "least_conn", "ip_hash", "sticky":
	case "hash":
		// "hash" was accepted here and rendered NOTHING -- the template
		// only ever emitted least_conn or ip_hash, so a host set to hash
		// silently got round robin. It needs a key to hash on, which is
		// what sticky provides.
		return errors.New(
			`"hash" needs something to hash on. Use "sticky" for session ` +
				`affinity, or "ip_hash" to key on the client address`)
	default:
		return fmt.Errorf("unknown balance method %q", in.BalanceMethod)
	}
	in.StickyCookie = strings.TrimSpace(in.StickyCookie)
	if in.BalanceMethod != "sticky" && in.StickyCookie != "" {
		return errors.New(
			"a sticky cookie only applies to the sticky balance method; the setting would " +
				"be stored and ignored")
	}
	if in.StickyCookie != "" {
		// It becomes a variable name ($cookie_NAME) and a Set-Cookie
		// value, so it has to be a cookie name and nothing else.
		for _, r := range in.StickyCookie {
			if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') &&
				!(r >= '0' && r <= '9') && r != '_' && r != '-' {
				return fmt.Errorf(
					"%q is not a cookie name; use letters, digits, underscore and hyphen",
					in.StickyCookie)
			}
		}
	}
	// Affinity with one backend is affinity to the only option. Not an
	// error -- a pool often starts at one -- but worth not pretending.

	if in.Scheme == "" {
		in.Scheme = "http"
	}
	if in.Scheme != "http" && in.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https, not %q", in.Scheme)
	}
	if in.ListenPort == 0 {
		in.ListenPort = 80
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return fmt.Errorf("listen port %d is out of range", in.ListenPort)
	}
	if in.CountryMode != nil && *in.CountryMode != "" && *in.CountryMode != "off" {
		clean, err := ValidateCountries(*in.CountryMode, in.Countries)
		if err != nil {
			return err
		}
		in.Countries = clean
	} else {
		// An empty slice, never nil: nil marshals to SQL NULL and the column
		// is NOT NULL, so turning a country rule off would fail with a
		// constraint error instead of simply turning it off.
		in.Countries = []string{}
	}
	// An unknown preset is refused rather than dropped: silently ignoring one
	// leaves somebody believing an exemption is in place when nothing was
	// applied.
	if err := presets.Validate(in.WAFPresets); err != nil {
		return err
	}
	if in.WAFPresets == nil {
		in.WAFPresets = []string{}
	}
	if c := in.MinConfidenceOverride; c != nil {
		if *c == "" {
			in.MinConfidenceOverride = nil // "use the profile"
		} else if !validConfidence[*c] {
			return fmt.Errorf("minimum confidence must be medium, high or critical, not %q", *c)
		}
	}
	// Forcing TLS without a certificate produces a host that cannot answer.
	if in.SSLForced != nil && *in.SSLForced && in.CertificateID == nil {
		return errors.New("force SSL needs a certificate")
	}
	if in.HSTS != nil && *in.HSTS && in.CertificateID == nil {
		return errors.New("HSTS only applies over TLS, so it needs a certificate")
	}
	// Routed paths, each validated, and no two claiming the same match.
	// nginx takes the first duplicate location and ignores the rest, so
	// the others look configured and never serve a request -- the same
	// failure the host-level conflict detector exists to catch.
	seen := map[string]bool{}
	for i := range in.Locations {
		if err := in.Locations[i].Validate(); err != nil {
			return err
		}
		k := in.Locations[i].MatchType + " " + in.Locations[i].Path
		if seen[k] {
			return fmt.Errorf("two routes both claim %s", k)
		}
		seen[k] = true
	}

	return nil
}

// ------------------------------------------------------------ proxy hosts

// CreateHost writes the host and its upstream together. The two are one idea
// to the person using the panel, so a half-written pair must never survive.
func (s *Store) CreateHost(ctx context.Context, tenant int64, in HostIn) (int64, error) {
	if err := in.Validate(); err != nil {
		return 0, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	upID, err := upsertUpstream(ctx, tx, tenant, 0, in)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRow(ctx, `
		INSERT INTO proxy_host (tenant_id, domains, upstream_id, cache_profile_id, scheme,
		                        listen_port, websockets, block_exploits, client_max_body_size,
		                        advanced_config, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
		tenant, in.Domains, upID, in.CacheID, in.Scheme, in.ListenPort,
		deref(in.Websockets, true), deref(in.BlockExploits, false),
		derefStr(in.ClientMaxBodySize, "1m"), derefStr(in.AdvancedConfig, ""),
		deref(in.Enabled, true)).Scan(&id)
	if err != nil {
		return 0, friendly(err)
	}
	if err := s.replaceLocations(ctx, tx, id, in.Locations); err != nil {
		return 0, err
	}
	if err := writeHostParity(ctx, tx, id, in); err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

func (s *Store) UpdateHost(ctx context.Context, tenant, id int64, in HostIn) error {
	if err := in.Validate(); err != nil {
		return err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var upID int64
	if err := tx.QueryRow(ctx,
		`SELECT upstream_id FROM proxy_host WHERE id=$1 AND tenant_id=$2`, id, tenant).Scan(&upID); err != nil {
		return ErrNotFound
	}
	if _, err := upsertUpstream(ctx, tx, tenant, upID, in); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		UPDATE proxy_host SET domains=$3, cache_profile_id=$4, scheme=$5, listen_port=$6,
		       websockets=$7, block_exploits=$8, client_max_body_size=$9,
		       advanced_config=$10, enabled=$11, updated_at=now()
		WHERE id=$1 AND tenant_id=$2`,
		id, tenant, in.Domains, in.CacheID, in.Scheme, in.ListenPort,
		deref(in.Websockets, true), deref(in.BlockExploits, false),
		derefStr(in.ClientMaxBodySize, "1m"), derefStr(in.AdvancedConfig, ""),
		deref(in.Enabled, true))
	if err != nil {
		return friendly(err)
	}
	if err := s.replaceLocations(ctx, tx, id, in.Locations); err != nil {
		return err
	}
	if err := writeHostParity(ctx, tx, id, in); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) DeleteHost(ctx context.Context, tenant, id int64) error {
	ct, err := s.Pool.Exec(ctx, `DELETE FROM proxy_host WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func upsertUpstream(ctx context.Context, tx pgx.Tx, tenant, id int64, in HostIn) (int64, error) {
	name := "auto:" + in.Domains[0]
	if id == 0 {
		err := tx.QueryRow(ctx, `
			INSERT INTO upstream (tenant_id, name, balance_method, keepalive, max_fails,
			                      fail_timeout_s, sticky_cookie, connect_timeout_s)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (tenant_id, name) DO UPDATE SET
			    balance_method=EXCLUDED.balance_method,
			    sticky_cookie=EXCLUDED.sticky_cookie
			RETURNING id`,
			tenant, name, in.BalanceMethod, derefInt(in.Keepalive, 32),
			derefInt(in.MaxFails, 3), derefInt(in.FailTimeoutS, 10), in.StickyCookie,
			derefInt(in.ConnectTimeoutS, 3)).Scan(&id)
		if err != nil {
			return 0, friendly(err)
		}
	} else {
		if _, err := tx.Exec(ctx, `
			UPDATE upstream SET balance_method=$2, keepalive=$3, max_fails=$4, fail_timeout_s=$5,
		       sticky_cookie=$6, connect_timeout_s=$7
			WHERE id=$1`, id, in.BalanceMethod, derefInt(in.Keepalive, 32),
			derefInt(in.MaxFails, 3), derefInt(in.FailTimeoutS, 10),
			in.StickyCookie, derefInt(in.ConnectTimeoutS, 3)); err != nil {
			return 0, friendly(err)
		}
	}
	// Replace wholesale: the form sends the complete set, and diffing rows the
	// person cannot see would be guesswork.
	if _, err := tx.Exec(ctx, `DELETE FROM upstream_server WHERE upstream_id=$1`, id); err != nil {
		return 0, err
	}
	for _, b := range in.Backends {
		if _, err := tx.Exec(ctx, `
			INSERT INTO upstream_server (upstream_id, host, port, weight, backup, down)
			VALUES ($1,$2,$3,$4,$5,$6)`, id, b.Host, b.Port, b.Weight, b.Backup, b.Down); err != nil {
			return 0, friendly(err)
		}
	}
	return id, nil
}

// TrafficIn is the shaping a caller wants. Validated rather than trusted:
// every one of these becomes an nginx directive, and a negative or absurd
// value is either a typo or an attempt to see what happens.
type TrafficIn struct {
	Enabled           bool `json:"enabled"`
	MaxConnections    int  `json:"max_connections"`
	ConnectionsPerIP  int  `json:"connections_per_ip"`
	RateKBps          int  `json:"rate_kbps"`
	BurstKB           int  `json:"burst_kb"`
	RequestsPerSecond int  `json:"requests_per_second"`
	RequestBurst      int  `json:"request_burst"`
	RequestNoDelay    bool `json:"request_nodelay"`
}

func (t TrafficIn) validate() error {
	for _, c := range []struct {
		name string
		v    int
		max  int
	}{
		{"max_connections", t.MaxConnections, 1000000},
		{"connections_per_ip", t.ConnectionsPerIP, 100000},
		{"rate_kbps", t.RateKBps, 10000000},
		{"burst_kb", t.BurstKB, 10000000},
		{"requests_per_second", t.RequestsPerSecond, 1000000},
		{"request_burst", t.RequestBurst, 1000000},
	} {
		if c.v < 0 {
			return fmt.Errorf("%s cannot be negative; use 0 for no limit", c.name)
		}
		if c.v > c.max {
			return fmt.Errorf("%s of %d is beyond anything a proxy can mean; use 0 for no limit", c.name, c.v)
		}
	}
	// A per-IP limit above the host limit cannot bind, so it is almost
	// certainly the two fields filled in the wrong order.
	if t.MaxConnections > 0 && t.ConnectionsPerIP > t.MaxConnections {
		return fmt.Errorf(
			"connections_per_ip (%d) is higher than max_connections (%d), so it can never apply; "+
				"the per-client limit should be the smaller of the two",
			t.ConnectionsPerIP, t.MaxConnections)
	}
	return nil
}

func writeTraffic(ctx context.Context, tx pgx.Tx, id int64, in *TrafficIn) error {
	if in == nil {
		return nil
	}
	if err := in.validate(); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO host_traffic (proxy_host_id, enabled, max_connections,
		    connections_per_ip, rate_kbps, burst_kb,
		    requests_per_second, request_burst, request_nodelay)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (proxy_host_id) DO UPDATE SET
		    enabled=$2, max_connections=$3, connections_per_ip=$4,
		    rate_kbps=$5, burst_kb=$6, requests_per_second=$7,
		    request_burst=$8, request_nodelay=$9`,
		id, in.Enabled, in.MaxConnections, in.ConnectionsPerIP,
		in.RateKBps, in.BurstKB, in.RequestsPerSecond, in.RequestBurst, in.RequestNoDelay)
	return friendly(err)
}

func writeHostParity(ctx context.Context, tx pgx.Tx, id int64, in HostIn) error {
	_, err := tx.Exec(ctx, `
		UPDATE proxy_host SET certificate_id=$2, access_list_id=$3, ssl_forced=$4,
		       http2_support=$5, hsts_enabled=$6, hsts_subdomains=$7, waf_profile_id=$8,
		       country_mode=$9, countries=$10, maintenance=$11, maintenance_message=$12,
		       waf_presets=$13, min_confidence_override=$14, status_public=$15,
		       client_ca_id=$16, client_cert_mode=$17, client_cert_depth=$18,
		       attack_alert_per_min=$19, crowdsec_enabled=coalesce($20, crowdsec_enabled),
		       cs_appsec_enabled=coalesce($21, cs_appsec_enabled),
		       cs_skip_paths=coalesce($22, cs_skip_paths)
		WHERE id=$1`,
		id, in.CertificateID, in.AccessListID,
		deref(in.SSLForced, false), deref(in.HTTP2, true),
		deref(in.HSTS, false), deref(in.HSTSSubdomains, false), in.WAFProfileID,
		derefStr(in.CountryMode, "off"), in.Countries,
		deref(in.Maintenance, false), derefStr(in.MaintenanceMessage, ""), in.WAFPresets,
		in.MinConfidenceOverride, deref(in.StatusPublic, false),
		in.ClientCAID, derefStr(in.ClientCertMode, "off"), derefInt(in.ClientCertDepth, 1),
		clampRate(in.AttackAlertPerMin), in.CrowdSecEnabled, in.CSAppSecEnabled, in.CSSkipPaths)
	if err != nil {
		return friendly(err)
	}
	if err := writeTraffic(ctx, tx, id, in.Traffic); err != nil {
		return err
	}
	// ONE way to be uninspected.
	//
	// A host's mode came from COALESCE(profile.mode, per-host policy.mode),
	// so detaching the profile fell back to a per-host row the editor
	// cannot see and nobody remembers setting. A site switched to "Not
	// inspected" kept inspecting in whatever mode that row held, and the
	// panel reported it as uninspected: the operator was told protection
	// was off while it was on, which is the same lie as the reverse and
	// just as useless for deciding anything.
	//
	// No profile now means no inspection, here, where the choice is made.
	// The per-host row stays for the quick waf_mode control to write, but
	// it can no longer outlive the decision that replaced it.
	// One upsert, because the two statements that used to do this
	// disagreed when the row did not exist yet.
	//
	// The UPDATE matched nothing for a host that had never had a policy
	// row, and the INSERT below then created one from the column
	// default -- which is 'detect'. So saving a host that had only ever
	// been configured through a profile ATTACHED a detect policy to it,
	// and detaching the profile left exactly that: no profile, mode
	// detect, a site still inspected while the panel read "Not
	// inspected" and the diagram drew the stage amber.
	//
	// That is why the same edit worked on one host and not another: the
	// hosts that worked already had a row for the UPDATE to find.
	//
	// A host's mode is COALESCE(profile.mode, policy.mode). With a
	// profile attached the profile wins and this row is never read;
	// without one, this row IS the mode. inactive is right either way,
	// and as a single statement there is no ordering left to get wrong.
	if _, err := tx.Exec(ctx, `
		INSERT INTO waf_policy (proxy_host_id, mode) VALUES ($1,'inactive')
		ON CONFLICT (proxy_host_id) DO UPDATE SET mode='inactive'`, id); err != nil {
		return friendly(err)
	}
	// The row is created by the upsert above; nothing left to do here.
	return nil
}

// ------------------------------------------------------------- helpers

var ErrNotFound = errors.New("not found")

func deref(p *bool, d bool) bool {
	if p == nil {
		return d
	}
	return *p
}
func derefInt(p *int, d int) int {
	if p == nil {
		return d
	}
	return *p
}
func derefStr(p *string, d string) string {
	if p == nil {
		return d
	}
	return *p
}

// friendly turns a constraint violation into something a person can act on.
// "violates check constraint proxy_host_scheme_check" tells them nothing.
func friendly(err error) error {
	if err == nil {
		return nil
	}
	m := err.Error()
	switch {
	case strings.Contains(m, "duplicate key") && strings.Contains(m, "upstream"):
		return errors.New("a host with that first domain already exists")
	case strings.Contains(m, "duplicate key"):
		return errors.New("that name is already in use")
	case strings.Contains(m, "violates foreign key"):
		return errors.New("something this refers to no longer exists; reload and try again")
	case strings.Contains(m, "not-null constraint"):
		// Reaching here is a bug on our side, not a bad request. Say so
		// rather than implying the caller sent something wrong.
		return errors.New("internal: a required field was left unset; please report this")
	}
	return err
}

// clampRate keeps the attack-rate threshold inside what the slider
// offers. The column has a check constraint too; this turns a value
// from a hand-written API call into something sensible rather than a
// failed transaction.
func clampRate(v *int) int {
	if v == nil || *v <= 0 {
		return 0
	}
	if *v > 250 {
		return 250
	}
	return *v
}
