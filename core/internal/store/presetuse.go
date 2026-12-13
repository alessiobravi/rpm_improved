package store

import "context"

// PresetUse says which sites have a given preset switched on.
//
// Presets were a set of tick boxes buried in one host's form, so there
// was no way to ask the question that actually matters: which sites am
// I exempting, and from what? This answers it from the other side.
type PresetUse struct {
	Key   string `json:"key"`
	Hosts []struct {
		ID     int64  `json:"id"`
		Domain string `json:"domain"`
	} `json:"hosts"`
}

func (s *Store) PresetUsage(ctx context.Context, tenant int64) (map[string][]map[string]any, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT p.id, coalesce(p.domains[1],''), unnest(p.waf_presets)
		FROM proxy_host p
		WHERE p.tenant_id=$1 AND p.waf_presets IS NOT NULL
		  AND array_length(p.waf_presets,1) > 0
		ORDER BY 2`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]map[string]any{}
	for rows.Next() {
		var id int64
		var dom, key string
		if err := rows.Scan(&id, &dom, &key); err != nil {
			return nil, err
		}
		out[key] = append(out[key], map[string]any{"id": id, "domain": dom})
	}
	return out, rows.Err()
}

// PresetSet switches one preset on or off for one site, leaving the
// others alone. The whole-array write that the host form does would
// otherwise drop any preset the form did not know about.
func (s *Store) PresetSet(ctx context.Context, tenant, hostID int64, key string, on bool) error {
	q := `UPDATE proxy_host SET waf_presets =
	        array_remove(coalesce(waf_presets,'{}'), $3)
	      WHERE tenant_id=$1 AND id=$2`
	if on {
		q = `UPDATE proxy_host SET waf_presets =
		       array_append(array_remove(coalesce(waf_presets,'{}'), $3), $3)
		     WHERE tenant_id=$1 AND id=$2`
	}
	tag, err := s.Pool.Exec(ctx, q, tenant, hostID, key)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
