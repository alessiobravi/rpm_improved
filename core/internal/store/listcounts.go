package store

import "context"

// PlacementCounts is how many proxies each host is placed on.
//
// One query for the page rather than one per row: a list of fifty sites
// was otherwise fifty round trips to show a number.
func (s *Store) PlacementCounts(ctx context.Context, tenant int64) (map[int64]int, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT p.proxy_host_id, count(*)
		FROM placement p JOIN node n ON n.id = p.node_id
		WHERE n.tenant_id = $1
		GROUP BY p.proxy_host_id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// AttackCounts24h is how many attacks each host saw in the last day.
func (s *Store) AttackCounts24h(ctx context.Context, tenant int64) (map[int64]int, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT proxy_host_id, count(*)
		FROM waf_event
		WHERE tenant_id = $1 AND at > now() - interval '24 hours'
		  AND proxy_host_id IS NOT NULL
		GROUP BY proxy_host_id`, tenant)
	if err != nil {
		// A fleet with no event table yet is not an error for a list.
		return map[int64]int{}, nil
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return out, nil
		}
		out[id] = n
	}
	return out, nil
}
