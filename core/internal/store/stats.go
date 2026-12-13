package store

import "context"

// SiteStat is one row of the per-site table.
type SiteStat struct {
	HostID    int64    `json:"host_id"`
	Domain    string   `json:"domain"`
	Enabled   bool     `json:"enabled"`
	CertName  string   `json:"cert_name,omitempty"`
	CertAge   *int     `json:"cert_age_days,omitempty"`
	CertLeft  *int     `json:"cert_days_left,omitempty"`
	BackendOK *bool    `json:"backend_ok,omitempty"`
	BackendMS *int64   `json:"backend_ms,omitempty"`
	Hits      int64    `json:"cache_hits"`
	Misses    int64    `json:"cache_misses"`
	HitRatio  *float64 `json:"cache_hit_ratio,omitempty"`
	P95       int64    `json:"p95_ms_approx"`
	Requests  int64    `json:"requests_24h"`
	Attacks   int64    `json:"attacks_24h"`
}

// CertStat is one certificate, with how old it is and who uses it.
type CertStat struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	Provider string `json:"provider"`
	AgeDays  *int   `json:"age_days,omitempty"`
	DaysLeft *int   `json:"days_left,omitempty"`
	Hosts    int    `json:"hosts"`
	State    string `json:"state"`
}

// BackendStat is one address, which may serve several sites.
type BackendStat struct {
	Address string `json:"address"`
	Sites   int    `json:"sites"`
	Up      int    `json:"up"`
	Down    int    `json:"down"`
	AvgMS   *int64 `json:"avg_ms,omitempty"`
	WorstMS *int64 `json:"worst_ms,omitempty"`
}

// CacheStat is one profile and what it is achieving.
type CacheStat struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Hosts    int      `json:"hosts"`
	Hits     int64    `json:"hits"`
	Misses   int64    `json:"misses"`
	HitRatio *float64 `json:"hit_ratio,omitempty"`
}

// SiteStats is the per-site table: certificate age, backend latency,
// cache behaviour and attacks, in one query each rather than one per
// row, because the page shows every site at once.
func (s *Store) SiteStats(ctx context.Context, tenant int64) ([]SiteStat, error) {
	rows, err := s.Pool.Query(ctx, `
		WITH perf AS (
		  SELECT proxy_host_id,
		         sum(hits) AS hits, sum(misses) AS misses,
		         sum(b10+b25+b50+b100+b250+b500+b1000+b2500+b5000+bover) AS reqs,
		         sum(b1000+b2500+b5000+bover) AS slow
		  FROM host_perf_hourly
		  WHERE tenant_id=$1 AND hour > now() - interval '24 hours'
		  GROUP BY proxy_host_id
		), atk AS (
		  SELECT proxy_host_id, count(*) AS n FROM waf_event
		  WHERE tenant_id=$1 AND at > now() - interval '24 hours'
		  GROUP BY proxy_host_id
		)
		SELECT ph.id, coalesce(ph.domains[1],'(default)'), ph.enabled,
		       coalesce(c.nice_name,''),
		       CASE WHEN c.not_before IS NULL THEN NULL
		            ELSE extract(day from now() - c.not_before)::int END,
		       CASE WHEN c.expires_on IS NULL THEN NULL
		            ELSE extract(day from c.expires_on::timestamptz - now())::int END,
		       hc.backend_ok, hc.backend_ms,
		       coalesce(p.hits,0), coalesce(p.misses,0), coalesce(p.reqs,0),
		       coalesce(a.n,0)
		FROM proxy_host ph
		LEFT JOIN certificate c ON c.id = ph.certificate_id
		LEFT JOIN host_health hc ON hc.proxy_host_id = ph.id
		LEFT JOIN perf p ON p.proxy_host_id = ph.id
		LEFT JOIN atk  a ON a.proxy_host_id = ph.id
		WHERE ph.tenant_id=$1
		ORDER BY coalesce(ph.domains[1],'')`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteStat{}
	for rows.Next() {
		var v SiteStat
		if err := rows.Scan(&v.HostID, &v.Domain, &v.Enabled, &v.CertName,
			&v.CertAge, &v.CertLeft, &v.BackendOK, &v.BackendMS,
			&v.Hits, &v.Misses, &v.Requests, &v.Attacks); err != nil {
			return nil, err
		}
		if n := v.Hits + v.Misses; n > 0 {
			r := float64(v.Hits) / float64(n)
			v.HitRatio = &r
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CertStats groups by certificate rather than by site.
func (s *Store) CertStats(ctx context.Context, tenant int64) ([]CertStat, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT c.id, c.nice_name, coalesce(c.issuer,''), c.provider,
		       CASE WHEN c.not_before IS NULL THEN NULL
		            ELSE extract(day from now() - c.not_before)::int END,
		       CASE WHEN c.expires_on IS NULL THEN NULL
		            ELSE extract(day from c.expires_on::timestamptz - now())::int END,
		       (SELECT count(*) FROM proxy_host p WHERE p.certificate_id = c.id),
		       c.state
		FROM certificate c WHERE c.tenant_id=$1
		ORDER BY 6 NULLS LAST`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CertStat{}
	for rows.Next() {
		var v CertStat
		if err := rows.Scan(&v.ID, &v.Name, &v.Issuer, &v.Provider,
			&v.AgeDays, &v.DaysLeft, &v.Hosts, &v.State); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// BackendStats groups by address.
//
// One machine often serves several sites, and when it goes down it
// takes all of them with it — which a per-site view never shows.
func (s *Store) BackendStats(ctx context.Context, tenant int64) ([]BackendStat, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT b.host || ':' || b.port AS addr,
		       count(DISTINCT ph.id),
		       count(*) FILTER (WHERE bh.ok IS TRUE),
		       count(*) FILTER (WHERE bh.ok IS FALSE),
		       avg(bh.ms)::bigint, max(bh.ms)
		FROM upstream_server b
		JOIN upstream u ON u.id = b.upstream_id
		JOIN proxy_host ph ON ph.upstream_id = u.id AND ph.tenant_id = $1
		LEFT JOIN backend_health bh ON bh.upstream_server_id = b.id
		GROUP BY addr ORDER BY addr`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackendStat{}
	for rows.Next() {
		var v BackendStat
		if err := rows.Scan(&v.Address, &v.Sites, &v.Up, &v.Down, &v.AvgMS, &v.WorstMS); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// CacheStats is per profile: who uses it and what it is achieving.
func (s *Store) CacheStats(ctx context.Context, tenant int64) ([]CacheStat, error) {
	rows, err := s.Pool.Query(ctx, `
		WITH perf AS (
		  SELECT ph.cache_profile_id AS cid,
		         sum(h.hits) AS hits, sum(h.misses) AS misses
		  FROM host_perf_hourly h
		  JOIN proxy_host ph ON ph.id = h.proxy_host_id
		  WHERE h.tenant_id=$1 AND h.hour > now() - interval '24 hours'
		  GROUP BY ph.cache_profile_id
		)
		SELECT cp.id, cp.name,
		       (SELECT count(*) FROM proxy_host p WHERE p.cache_profile_id = cp.id),
		       coalesce(pf.hits,0), coalesce(pf.misses,0)
		FROM cache_profile cp
		LEFT JOIN perf pf ON pf.cid = cp.id
		WHERE cp.tenant_id=$1 ORDER BY cp.name`, tenant)
	if err != nil {
		return []CacheStat{}, nil
	}
	defer rows.Close()
	out := []CacheStat{}
	for rows.Next() {
		var v CacheStat
		if err := rows.Scan(&v.ID, &v.Name, &v.Hosts, &v.Hits, &v.Misses); err != nil {
			return out, nil
		}
		if n := v.Hits + v.Misses; n > 0 {
			r := float64(v.Hits) / float64(n)
			v.HitRatio = &r
		}
		out = append(out, v)
	}
	return out, nil
}
