package store

import (
	"context"
	"time"
)

// AttackRow is one recorded attack, enough to list it on screen.
type AttackRow struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	Host       string    `json:"host"`
	SourceIP   string    `json:"source_ip"`
	Action     string    `json:"action"`
	AttackType string    `json:"attack_type"`
	Severity   string    `json:"severity"`
	URI        string    `json:"uri"`
	// Country as the event recorded it, when it did. Empty means the
	// caller should resolve the address, which is what real traffic
	// always needs.
	SourceCountry string `json:"source_country,omitempty"`
}

// RecentAttacks returns the window's attacks, newest first.
//
// There is no country filter here on purpose: geography is resolved
// when it is displayed, not when an event is stored, so the caller
// places these and keeps what it wants. An event that recorded its
// own country carries it, and a caller should prefer that over
// resolving the address -- otherwise the map and this disagree. The limit is the guard — a
// busy fleet can record a lot in a day.
func (s *Store) RecentAttacks(ctx context.Context, tenant int64, hostID *int64, hours, limit int) ([]AttackRow, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT e.id, e.at,
		       coalesce(h.domains[1], e.host, ''),
		       e.source_ip, coalesce(e.action,''),
		       coalesce(e.attack_type,''), coalesce(e.severity,''),
		       coalesce(e.uri,''), coalesce(e.source_country,'')
		FROM waf_event e
		LEFT JOIN proxy_host h ON h.id = e.proxy_host_id
		WHERE e.tenant_id=$1 AND NOT e.internal
		  AND e.at > now() - make_interval(hours => $2)
		  AND ($3::bigint IS NULL OR e.proxy_host_id = $3)
		ORDER BY e.at DESC
		LIMIT $4`, tenant, hours, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackRow{}
	for rows.Next() {
		var a AttackRow
		if err := rows.Scan(&a.ID, &a.At, &a.Host, &a.SourceIP,
			&a.Action, &a.AttackType, &a.Severity, &a.URI,
			&a.SourceCountry); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
