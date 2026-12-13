package store

import "context"

// LatestNodeMetrics is the most recent sample for every node, in one
// query.
//
// One round trip rather than one per node: a dashboard that opens
// with a query per proxy gets slower exactly as the fleet it is
// describing gets bigger, which is the wrong way round.
func (s *Store) LatestNodeMetrics(ctx context.Context, tenant int64) (map[int64]MetricPoint, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT ON (m.node_id)
		       m.node_id,
		       to_char(m.at,'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
		       m.load1, m.cpu_percent, m.mem_used_mb, m.mem_total_mb,
		       m.disk_used_mb, m.disk_free_mb
		  FROM node_metric_sample m
		  JOIN node n ON n.id = m.node_id AND n.tenant_id = $1
		 ORDER BY m.node_id, m.at DESC`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]MetricPoint{}
	for rows.Next() {
		var id int64
		var p MetricPoint
		if err := rows.Scan(&id, &p.At, &p.Load1, &p.CPUPercent,
			&p.MemUsedMB, &p.MemTotalMB, &p.DiskUsedMB, &p.DiskFreeMB); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}
