package store

import "context"

// Muting a source stops the edge acting on its decisions. The
// decisions stay in CrowdSec — this is not an unban, and turning the
// source back on restores them without re-reporting anything.
func (s *Store) CrowdSecMutedOrigins(ctx context.Context, tenant int64) ([]string, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT origin FROM crowdsec_muted_origin WHERE tenant_id=$1`, tenant)
	if err != nil {
		return nil, nil
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			return out, nil
		}
		out = append(out, o)
	}
	return out, nil
}

func (s *Store) CrowdSecSetOrigin(ctx context.Context, tenant int64, origin string, enabled bool) error {
	if enabled {
		_, err := s.Pool.Exec(ctx,
			`DELETE FROM crowdsec_muted_origin WHERE tenant_id=$1 AND origin=$2`, tenant, origin)
		return err
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO crowdsec_muted_origin (tenant_id, origin) VALUES ($1,$2)
		ON CONFLICT DO NOTHING`, tenant, origin)
	return err
}
