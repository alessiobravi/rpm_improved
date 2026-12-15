package store

import (
	"context"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/whois"
)

// WhoisCached returns a stored answer if one was taken within max, and
// nil when there is nothing recent enough to use.
func (s *Store) WhoisCached(ctx context.Context, ip string, max time.Duration) (*whois.Result, time.Time, error) {
	var r whois.Result
	var at time.Time
	err := s.Pool.QueryRow(ctx, `
		SELECT ip, server, netname, netrange, org, asn, country, abuse, raw, fetched_at
		  FROM whois_cache
		 WHERE ip = $1 AND fetched_at > now() - $2::interval`,
		ip, max.String()).
		Scan(&r.IP, &r.Server, &r.NetName, &r.NetRange, &r.Org, &r.ASN,
			&r.Country, &r.Abuse, &r.Raw, &at)
	if err != nil {
		return nil, time.Time{}, err
	}
	return &r, at, nil
}

// WhoisStore keeps an answer for next time.
func (s *Store) WhoisStore(ctx context.Context, r *whois.Result) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO whois_cache (ip, server, netname, netrange, org, asn, country, abuse, raw, fetched_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now())
		ON CONFLICT (ip) DO UPDATE SET
		  server=EXCLUDED.server, netname=EXCLUDED.netname, netrange=EXCLUDED.netrange,
		  org=EXCLUDED.org, asn=EXCLUDED.asn, country=EXCLUDED.country,
		  abuse=EXCLUDED.abuse, raw=EXCLUDED.raw, fetched_at=now()`,
		r.IP, r.Server, r.NetName, r.NetRange, r.Org, r.ASN, r.Country, r.Abuse, r.Raw)
	return err
}

// AddressActivity is what this installation already knows about an
// address, which is often more use than the registry record.
type AddressActivity struct {
	Events     int     `json:"events"`
	Blocked    int     `json:"blocked"`
	FirstSeen  *string `json:"first_seen"`
	LastSeen   *string `json:"last_seen"`
	TopAttack  string  `json:"top_attack"`
	HostsCount int     `json:"hosts"`
}

// AddressSeen counts what this address has actually done here.
func (s *Store) AddressSeen(ctx context.Context, tenant int64, ip string) (*AddressActivity, error) {
	var a AddressActivity
	err := s.Pool.QueryRow(ctx, `
		SELECT count(*)::int,
		       count(*) FILTER (WHERE action = 'Prevent')::int,
		       to_char(min(at),'YYYY-MM-DD HH24:MI:SS'),
		       to_char(max(at),'YYYY-MM-DD HH24:MI:SS'),
		       coalesce((SELECT attack_type FROM waf_event
		                  WHERE tenant_id=$1 AND source_ip=$2 AND attack_type <> ''
		                  GROUP BY attack_type ORDER BY count(*) DESC LIMIT 1), ''),
		       count(DISTINCT host)::int
		  FROM waf_event WHERE tenant_id=$1 AND source_ip=$2`,
		tenant, ip).
		Scan(&a.Events, &a.Blocked, &a.FirstSeen, &a.LastSeen, &a.TopAttack, &a.HostsCount)
	if err != nil {
		return nil, err
	}
	return &a, nil
}
