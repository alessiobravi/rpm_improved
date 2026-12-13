package store

import "context"

// AttackSource is one address and what it did.
//
// Grouped by address rather than returned per event so the map does
// one country lookup per scanner, not one per request it sent.
type AttackSource struct {
	IP       string
	Blocked  int
	Detected int
	// Country as the event recorded it, when it did. Empty means ask
	// the GeoIP database, which is what real traffic always does.
	Country string
}

func (s *Store) AttackSources(ctx context.Context, tenant int64, hostID *int64, hours int) ([]AttackSource, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT source_ip,
		       count(*) FILTER (WHERE action = 'Prevent'),
		       count(*) FILTER (WHERE action <> 'Prevent'),
		       coalesce(max(source_country), '')
		FROM waf_event
		WHERE tenant_id=$1 AND NOT internal
		  AND at > now() - make_interval(hours => $3)
		  AND ($2::bigint IS NULL OR proxy_host_id = $2)
		  AND source_ip <> ''
		GROUP BY source_ip`, tenant, hostID, hours)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackSource{}
	for rows.Next() {
		var a AttackSource
		if err := rows.Scan(&a.IP, &a.Blocked, &a.Detected, &a.Country); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
