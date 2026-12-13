package store

import "context"

// RecordRequestCounts turns a node's absolute counters into daily deltas.
//
// A counter that went BACKWARDS means nginx restarted. The delta is then the
// new value rather than a negative, which loses whatever was served between
// the last poll and the restart. That undercount is deliberate: inventing
// the missing traffic would be worse than admitting a gap, and the
// alternative -- a large negative -- would corrupt every rate on the page.
func (s *Store) RecordRequestCounts(ctx context.Context, tenant, nodeID int64, counts map[string]int64) error {
	for host, now := range counts {
		if host == "__total__" || host == "" || host == "-" {
			continue
		}
		var prev int64
		var known bool
		err := s.Pool.QueryRow(ctx,
			`SELECT counter FROM request_cursor WHERE node_id=$1 AND host_name=$2`,
			nodeID, host).Scan(&prev)
		known = err == nil

		delta := now
		if known {
			if now >= prev {
				delta = now - prev
			}
			// else: a restart. delta stays `now`, see above.
		} else {
			// First sight of this host on this node. Counting the whole
			// value would attribute all of history to today, so record the
			// cursor and count nothing yet.
			delta = 0
		}

		if _, err := s.Pool.Exec(ctx, `
			INSERT INTO request_cursor (node_id, host_name, counter, seen_at)
			VALUES ($1,$2,$3,now())
			ON CONFLICT (node_id, host_name) DO UPDATE SET counter=$3, seen_at=now()`,
			nodeID, host, now); err != nil {
			return err
		}
		if delta <= 0 {
			continue
		}
		var hostID *int64
		var id int64
		if err := s.Pool.QueryRow(ctx,
			`SELECT id FROM proxy_host WHERE tenant_id=$1 AND $2 = ANY(domains) LIMIT 1`,
			tenant, host).Scan(&id); err == nil {
			hostID = &id
		}
		if _, err := s.Pool.Exec(ctx, `
			INSERT INTO request_daily (tenant_id, day, proxy_host_id, requests)
			VALUES ($1, current_date, $2, $3)
			ON CONFLICT (tenant_id, day, proxy_host_id)
			DO UPDATE SET requests = request_daily.requests + EXCLUDED.requests`,
			tenant, hostID, delta); err != nil {
			return err
		}
	}
	return nil
}

type DayRate struct {
	Day      string `json:"day"`
	Blocked  int64  `json:"blocked"`
	Detected int64  `json:"detected"`
	Requests int64  `json:"requests"`
	// Per thousand requests. Null when there were too few requests to mean
	// anything -- a rate computed from nine requests is noise wearing a
	// decimal point.
	Per1000 *float64 `json:"per_1000"`
}

const rateFloor = 100

func (s *Store) WAFDailyRates(ctx context.Context, tenant int64, hostID *int64, days int) ([]DayRate, error) {
	if days <= 0 || days > 365 {
		days = 30
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT to_char(d.day,'YYYY-MM-DD'),
		       COALESCE(sum(w.blocked),0), COALESCE(sum(w.detected),0),
		       COALESCE(sum(rq.requests),0)
		FROM generate_series(current_date - ($3::int - 1), current_date, '1 day') AS d(day)
		LEFT JOIN waf_daily w ON w.day=d.day AND w.tenant_id=$1
		     AND ($2::bigint IS NULL OR w.proxy_host_id=$2)
		LEFT JOIN request_daily rq ON rq.day=d.day AND rq.tenant_id=$1
		     AND ($2::bigint IS NULL OR rq.proxy_host_id=$2)
		GROUP BY d.day ORDER BY d.day`, tenant, hostID, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DayRate{}
	for rows.Next() {
		var r DayRate
		if err := rows.Scan(&r.Day, &r.Blocked, &r.Detected, &r.Requests); err != nil {
			return nil, err
		}
		if r.Requests >= rateFloor {
			v := float64(r.Blocked+r.Detected) * 1000 / float64(r.Requests)
			r.Per1000 = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UsageRow is one host on one day: what it served, what was stopped, and
// whether it was up.
type UsageRow struct {
	Day      string
	HostID   int64
	Host     string
	Requests int64
	Blocked  int64
	Detected int64
	Checks   int
	Failures int
}

// UsageRows joins the three daily tables by host and day.
//
// A FULL JOIN across all three, not a chain of LEFT JOINs from one of them:
// a host can have requests on a day with no attacks, attacks on a day whose
// requests were not counted, or uptime samples while doing neither. Anchor
// on any single table and those rows vanish from the invoice.
func (s *Store) UsageRows(ctx context.Context, tenant int64, days int) ([]UsageRow, error) {
	rows, err := s.Pool.Query(ctx, `
		WITH d AS (
			SELECT day, proxy_host_id FROM request_daily
			WHERE tenant_id=$1 AND day > current_date - $2::int
			UNION
			SELECT day, proxy_host_id FROM waf_daily
			WHERE tenant_id=$1 AND day > current_date - $2::int
			UNION
			SELECT day, proxy_host_id FROM host_uptime_daily
			WHERE tenant_id=$1 AND day > current_date - $2::int
		)
		SELECT to_char(d.day,'YYYY-MM-DD'),
		       COALESCE(d.proxy_host_id, 0),
		       COALESCE(h.domains[1], '(unmatched)'),
		       COALESCE(rq.requests,0), COALESCE(wf.blocked,0), COALESCE(wf.detected,0),
		       COALESCE(up.samples,0), COALESCE(up.failures,0)
		FROM d
		LEFT JOIN proxy_host h ON h.id = d.proxy_host_id
		LEFT JOIN request_daily     rq ON rq.tenant_id=$1 AND rq.day=d.day
		     AND rq.proxy_host_id IS NOT DISTINCT FROM d.proxy_host_id
		LEFT JOIN waf_daily         wf ON wf.tenant_id=$1 AND wf.day=d.day
		     AND wf.proxy_host_id IS NOT DISTINCT FROM d.proxy_host_id
		LEFT JOIN host_uptime_daily up ON up.tenant_id=$1 AND up.day=d.day
		     AND up.proxy_host_id IS NOT DISTINCT FROM d.proxy_host_id
		ORDER BY d.day DESC, 2`, tenant, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UsageRow{}
	for rows.Next() {
		var u UsageRow
		if err := rows.Scan(&u.Day, &u.HostID, &u.Host, &u.Requests, &u.Blocked,
			&u.Detected, &u.Checks, &u.Failures); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DomainConflict is two enabled hosts claiming the same name.
//
// nginx serves the FIRST matching server block and silently ignores the
// rest, so the second host looks configured, reports healthy, and never
// serves a request. Nothing in nginx's own output says so -- it is a
// warning at config test time at most, and we do not surface those per
// host. Worth detecting here because the symptom ("my changes do nothing")
// gives no hint of the cause.
type DomainConflict struct {
	Domain  string  `json:"domain"`
	HostIDs []int64 `json:"host_ids"`
}

func (s *Store) DomainConflicts(ctx context.Context, tenant int64) ([]DomainConflict, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT d.domain, array_agg(h.id ORDER BY h.id)
		FROM proxy_host h, unnest(h.domains) AS d(domain)
		WHERE h.tenant_id=$1 AND h.enabled
		GROUP BY d.domain HAVING count(*) > 1
		ORDER BY d.domain`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DomainConflict{}
	for rows.Next() {
		var c DomainConflict
		if err := rows.Scan(&c.Domain, &c.HostIDs); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
