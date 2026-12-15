package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
)

// GeoIPSource is where the database is fetched from, with the licence
// key withheld — it is the operator's MaxMind credential and never
// leaves the server, exactly as a DNS provider's token does not.
type GeoIPSource struct {
	Edition     string  `json:"edition"`
	AccountID   string  `json:"account_id"`
	HasKey      bool    `json:"has_key"`
	AutoRefresh bool    `json:"auto_refresh"`
	EveryHours  int     `json:"every_hours"`
	LastTryAt   *string `json:"last_try_at,omitempty"`
	LastOKAt    *string `json:"last_ok_at,omitempty"`
	LastError   string  `json:"last_error,omitempty"`
}

func (s *Store) GeoIPSourceGet(ctx context.Context, tenant int64) (*GeoIPSource, error) {
	var g GeoIPSource
	var key string
	err := s.Pool.QueryRow(ctx, `
		SELECT edition, account_id, licence_key, auto_refresh, every_hours,
		       to_char(last_try_at,'YYYY-MM-DD HH24:MI:SS'),
		       to_char(last_ok_at,'YYYY-MM-DD HH24:MI:SS'),
		       last_error
		FROM geoip_source WHERE tenant_id=$1`, tenant).
		Scan(&g.Edition, &g.AccountID, &key, &g.AutoRefresh, &g.EveryHours,
			&g.LastTryAt, &g.LastOKAt, &g.LastError)
	if err != nil {
		// Never configured is a normal state, not a failure.
		return &GeoIPSource{Edition: "GeoLite2-Country", EveryHours: 168}, nil
	}
	g.HasKey = key != ""
	return &g, nil
}

// GeoIPSourceSave keeps the existing key when the caller sends none, so
// that changing the schedule does not wipe the credential.
func (s *Store) GeoIPSourceSave(ctx context.Context, tenant int64,
	edition, account, key string, auto bool, every int) error {
	if every < 24 || every > 720 {
		every = 168
	}
	if edition != "GeoLite2-City" {
		edition = "GeoLite2-Country"
	}
	// Sealed before it goes in. The empty string must stay empty, or
	// the CASE above that preserves an existing key when none is given
	// would start overwriting it with a ciphertext of "".
	sealedKey, serr := secrets.Seal(strings.TrimSpace(key))
	if serr != nil {
		return serr
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO geoip_source (tenant_id, edition, account_id, licence_key, auto_refresh, every_hours)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (tenant_id) DO UPDATE SET
		  edition=EXCLUDED.edition, account_id=EXCLUDED.account_id,
		  licence_key=CASE WHEN EXCLUDED.licence_key = '' THEN geoip_source.licence_key
		                   ELSE EXCLUDED.licence_key END,
		  auto_refresh=EXCLUDED.auto_refresh, every_hours=EXCLUDED.every_hours`,
		tenant, edition, strings.TrimSpace(account), sealedKey, auto, every)
	return err
}

// GeoIPCredential is for the downloader only.
func (s *Store) GeoIPCredential(ctx context.Context, tenant int64) (edition, account, key string, err error) {
	err = s.Pool.QueryRow(ctx,
		`SELECT edition, account_id, licence_key FROM geoip_source WHERE tenant_id=$1`, tenant).
		Scan(&edition, &account, &key)
	// An unreadable key is NOT an absent one. Returning "" here let the
	// downloader authenticate with nothing: the database stops updating
	// while every country rule keeps enforcing, on data that quietly
	// ages. Enforcement continuing is exactly what hides it.
	if err == nil {
		key, err = secrets.Open(key)
	}
	return
}

func (s *Store) GeoIPRefreshResult(ctx context.Context, tenant int64, ok bool, msg string) {
	if ok {
		_, _ = s.Pool.Exec(ctx, `
			UPDATE geoip_source SET last_try_at=now(), last_ok_at=now(), last_error=''
			WHERE tenant_id=$1`, tenant)
		return
	}
	_, _ = s.Pool.Exec(ctx, `
		UPDATE geoip_source SET last_try_at=now(), last_error=$2 WHERE tenant_id=$1`, tenant, msg)
}

// GeoIPDueForRefresh lists tenants whose database is older than their
// chosen interval and who have asked for it to be kept current.
//
// A licence key is required only by the feed that needs one. The test
// used to be unconditional, so an installation on DB-IP or on the copy
// CrowdSec keeps -- neither of which has a key, or wants one -- was
// never due, and automatic refresh silently did nothing. The operator
// switched it on, saw no error, and the database quietly aged.
//
// That matters more now that the keyless feed is the default.
func (s *Store) GeoIPDueForRefresh(ctx context.Context) ([]int64, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT tenant_id FROM geoip_source
		WHERE auto_refresh
		  AND (provider <> 'maxmind' OR licence_key <> '')
		  AND (last_try_at IS NULL OR last_try_at < now() - make_interval(hours => every_hours))`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SaveGeoIPValidated is the write path a scheduled refresh uses. It is
// deliberately the same validation the upload endpoint runs: a
// scheduled job that could store a corrupt database would take the
// fleet down at the next reload, unattended, which is worse than never
// refreshing at all.
func (s *Store) SaveGeoIPValidated(ctx context.Context, tenant int64, name string, body []byte) error {
	return s.SaveGeoIPFrom(ctx, tenant, name, body, "upload")
}

func (s *Store) SaveGeoIPFrom(ctx context.Context, tenant int64, name string, body []byte, origin string) error {
	meta, err := geoip.Parse(body)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	var epoch *int64
	if meta.BuildEpoch > 0 {
		e := meta.BuildEpoch
		epoch = &e
	}
	hexSum := hex.EncodeToString(sum[:])
	if err := s.PutGeoIPFrom(ctx, tenant, name, body, hexSum, epoch, origin); err != nil {
		return err
	}
	// And switch it on. Storing the bytes is not enough: the renderer
	// gates on tenant_setting.geoip_database, so a refresh that only
	// wrote the body left the database loaded and unused — downloaded,
	// validated, and silently ignored at every apply. The upload path
	// always did both; this one did not.
	return s.SaveGeoIP(ctx, tenant, "/var/lib/rpm/geoip/country.mmdb", hexSum)
}

// GeoIPProvider says where the country database should come from:
// DB-IP's free edition, the operator's own MaxMind account, or the copy
// CrowdSec already maintains on this host.
//
// The fallback is DB-IP, which is what a fresh installation gets. The
// alternative was MaxMind, and it meant country rules and the attack
// map did nothing until somebody had completed a stranger's signup
// form -- a security feature switched off by default in all but name.
//
// Installations that already chose a provider keep it: migration 0082
// writes the existing choice explicitly, so this fallback only ever
// answers for a tenant that has never expressed one.
func (s *Store) GeoIPProvider(ctx context.Context, tenant int64) (string, error) {
	var p string
	if err := s.Pool.QueryRow(ctx,
		`SELECT provider FROM geoip_source WHERE tenant_id=$1`, tenant).Scan(&p); err != nil {
		return "dbip", nil
	}
	if p == "" {
		return "dbip", nil
	}
	return p, nil
}

func (s *Store) GeoIPSetProvider(ctx context.Context, tenant int64, provider string) error {
	switch provider {
	case "maxmind", "crowdsec", "dbip":
	default:
		return fmt.Errorf("provider must be dbip, maxmind or crowdsec")
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO geoip_source (tenant_id, provider) VALUES ($1,$2)
		ON CONFLICT (tenant_id) DO UPDATE SET provider = EXCLUDED.provider`,
		tenant, provider)
	return err
}
