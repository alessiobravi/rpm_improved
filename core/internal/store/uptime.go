package store

import (
	"context"
	"time"
)

// RecordHealthSample folds one probe result into the daily counters and
// opens or closes an outage window.
//
// Called on every health pass, so it must be cheap and must not fail the
// pass: a health check that errors because its bookkeeping failed is worse
// than one with a gap in its history.
func (s *Store) RecordHealthSample(ctx context.Context, tenant, hostID int64, ok bool, ms int64, detail string) error {
	fail := 0
	if !ok {
		fail = 1
	}
	if _, err := s.Pool.Exec(ctx, `
		INSERT INTO host_uptime_daily (tenant_id, day, proxy_host_id, samples, failures, total_ms)
		VALUES ($1, current_date, $2, 1, $3, $4)
		ON CONFLICT (tenant_id, day, proxy_host_id) DO UPDATE SET
			samples  = host_uptime_daily.samples  + 1,
			failures = host_uptime_daily.failures + EXCLUDED.failures,
			total_ms = host_uptime_daily.total_ms + EXCLUDED.total_ms`,
		tenant, hostID, fail, ms); err != nil {
		return err
	}

	var openID int64
	err := s.Pool.QueryRow(ctx,
		`SELECT id FROM host_outage WHERE proxy_host_id=$1 AND ended_at IS NULL LIMIT 1`,
		hostID).Scan(&openID)
	hasOpen := err == nil

	switch {
	case !ok && !hasOpen:
		// ON CONFLICT, not a bare insert. Checking and then inserting races
		// against another health pass: two overlapping passes both see no
		// open window and both insert, which happens exactly when passes
		// are running slow -- that is, when things are going wrong. The
		// partial unique index is what actually holds the invariant; this
		// clause is how we decline to fight it.
		_, err = s.Pool.Exec(ctx, `
			INSERT INTO host_outage (tenant_id, proxy_host_id, detail)
			VALUES ($1,$2,$3)
			ON CONFLICT (proxy_host_id) WHERE ended_at IS NULL DO NOTHING`,
			tenant, hostID, detail)
		return err
	case ok && hasOpen:
		_, err = s.Pool.Exec(ctx,
			`UPDATE host_outage SET ended_at=now() WHERE id=$1`, openID)
		return err
	case !ok && hasOpen:
		// Still down. The detail may have changed -- a connection refused
		// becoming a timeout is worth keeping -- but the window does not
		// restart, or one outage would read as dozens.
		if detail != "" {
			_, err = s.Pool.Exec(ctx,
				`UPDATE host_outage SET detail=$2 WHERE id=$1 AND detail <> $2`, openID, detail)
		}
		return err
	}
	return nil
}

type UptimeDay struct {
	Day      string `json:"day"`
	Samples  int    `json:"samples"`
	Failures int    `json:"failures"`
	// Null when nothing was sampled. A day with no probes is not a day with
	// 100% uptime, and showing it as one would quietly invent availability.
	Percent *float64 `json:"percent"`
	AvgMS   *int64   `json:"avg_ms"`
}

type Outage struct {
	HostID  int64  `json:"host_id"`
	Domain  string `json:"domain"`
	Started string `json:"started_at"`
	Ended   string `json:"ended_at,omitempty"`
	Minutes int64  `json:"minutes"`
	Ongoing bool   `json:"ongoing"`
	Detail  string `json:"detail"`
}

func (s *Store) Uptime(ctx context.Context, tenant int64, hostID *int64, days int) ([]UptimeDay, error) {
	if days <= 0 || days > 365 {
		days = 30
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT to_char(d.day,'YYYY-MM-DD'),
		       COALESCE(sum(u.samples),0), COALESCE(sum(u.failures),0),
		       COALESCE(sum(u.total_ms),0)
		FROM generate_series(current_date - ($3::int - 1), current_date, '1 day') AS d(day)
		LEFT JOIN host_uptime_daily u ON u.day=d.day AND u.tenant_id=$1
		     AND ($2::bigint IS NULL OR u.proxy_host_id=$2)
		GROUP BY d.day ORDER BY d.day`, tenant, hostID, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UptimeDay{}
	for rows.Next() {
		var u UptimeDay
		var totalMS int64
		if err := rows.Scan(&u.Day, &u.Samples, &u.Failures, &totalMS); err != nil {
			return nil, err
		}
		if u.Samples > 0 {
			p := float64(u.Samples-u.Failures) * 100 / float64(u.Samples)
			u.Percent = &p
			a := totalMS / int64(u.Samples)
			u.AvgMS = &a
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) Outages(ctx context.Context, tenant int64, days, limit int) ([]Outage, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if days <= 0 {
		days = 30
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT o.proxy_host_id, COALESCE(h.domains[1],'(deleted)'),
		       o.started_at, o.ended_at, o.detail
		FROM host_outage o
		LEFT JOIN proxy_host h ON h.id = o.proxy_host_id
		WHERE o.tenant_id=$1 AND o.started_at > now() - ($2::int || ' days')::interval
		ORDER BY o.started_at DESC LIMIT $3`, tenant, days, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Outage{}
	for rows.Next() {
		var o Outage
		var started time.Time
		var ended *time.Time
		if err := rows.Scan(&o.HostID, &o.Domain, &started, &ended, &o.Detail); err != nil {
			return nil, err
		}
		o.Started = started.UTC().Format(time.RFC3339)
		end := time.Now()
		if ended != nil {
			o.Ended = ended.UTC().Format(time.RFC3339)
			end = *ended
		} else {
			o.Ongoing = true
		}
		o.Minutes = int64(end.Sub(started).Minutes())
		out = append(out, o)
	}
	return out, rows.Err()
}

// StatusPage is what an unauthenticated visitor may see: host names that
// were explicitly marked public, and nothing else. No backends, no node
// names, no detail -- "degraded" rather than "connection refused to
// 10.0.0.4:8080", which would be a gift to anyone mapping the estate.
type StatusEntry struct {
	Name    string   `json:"name"`
	State   string   `json:"state"`
	Percent *float64 `json:"percent_30d"`
}

func (s *Store) StatusPage(ctx context.Context, tenant int64) ([]StatusEntry, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT h.domains[1],
		       CASE WHEN o.id IS NOT NULL THEN 'down'
		            WHEN hh.backend_ok IS FALSE THEN 'down'
		            WHEN hh.backend_ok IS TRUE  THEN 'up'
		            ELSE 'unknown' END,
		       (SELECT CASE WHEN sum(u.samples) > 0
		                    THEN sum(u.samples - u.failures) * 100.0 / sum(u.samples)
		               END
		        FROM host_uptime_daily u
		        WHERE u.proxy_host_id = h.id AND u.day > current_date - 30)
		FROM proxy_host h
		LEFT JOIN host_health hh ON hh.proxy_host_id = h.id
		LEFT JOIN host_outage o  ON o.proxy_host_id = h.id AND o.ended_at IS NULL
		WHERE h.tenant_id=$1 AND h.status_public AND h.enabled
		ORDER BY h.domains[1]`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StatusEntry{}
	for rows.Next() {
		var e StatusEntry
		if err := rows.Scan(&e.Name, &e.State, &e.Percent); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
