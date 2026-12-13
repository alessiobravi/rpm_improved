package store

import "context"

// HostAttackRate is one site that is over its threshold right now.
type HostAttackRate struct {
	HostID    int64
	Domain    string
	PerMinute int
	Threshold int
}

// AttackRatesOver returns the sites currently exceeding their own
// threshold.
//
// Counted over the last full minute rather than a longer window
// averaged down: the point is to catch a burst while it is happening,
// and a five-minute average hides a thirty-second flood entirely.
//
// Sites with a threshold of 0 are excluded in SQL rather than
// filtered afterwards, so a fleet where nobody set one costs a single
// cheap query.
func (s *Store) AttackRatesOver(ctx context.Context, tenant int64) ([]HostAttackRate, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT h.id, coalesce(h.domains[1],''), count(e.id), h.attack_alert_per_min
		  FROM proxy_host h
		  JOIN waf_event e
		    ON e.proxy_host_id = h.id
		   AND e.at > now() - interval '1 minute'
		   AND NOT e.internal
		 WHERE h.tenant_id = $1
		   AND h.attack_alert_per_min > 0
		   AND h.enabled
		 GROUP BY h.id, h.domains, h.attack_alert_per_min
		HAVING count(e.id) >= h.attack_alert_per_min`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostAttackRate{}
	for rows.Next() {
		var r HostAttackRate
		if err := rows.Scan(&r.HostID, &r.Domain, &r.PerMinute, &r.Threshold); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
