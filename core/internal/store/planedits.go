package store

import (
	"context"
	"time"
)

// PlanEdit is one change somebody made that an apply would carry out.
type PlanEdit struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Object string    `json:"object"`
	Name   string    `json:"name"`
}

// EditsSinceApply lists what has been changed since the live revision.
//
// The plan says which sites differ; this says what was actually done
// to them and by whom. "Three sites changed" is not an answer to
// "what am I about to apply" when two people have been editing.
//
// Actions that cannot change what renders are left out — reading a
// screen, refreshing a blocklist, answering an unblock request — so
// the list is what the apply will carry, not an activity feed.
func (s *Store) EditsSinceApply(ctx context.Context, tenant int64, limit int) ([]PlanEdit, error) {
	rows, err := s.Pool.Query(ctx, `
		WITH live AS (
			SELECT coalesce(max(created_at), to_timestamp(0)) AS at
			  FROM config_revision
			 WHERE tenant_id = $1 AND state = 'live'
		)
		SELECT a.created_at, a.actor, a.action, a.object_type,
		       coalesce(
		         (SELECT h.domains[1] FROM proxy_host h
		           WHERE a.object_type = 'proxy_host' AND a.object_id ~ '^[0-9]+$'
		           AND h.id = a.object_id::bigint),
		         (SELECT c.nice_name FROM certificate c
		           WHERE a.object_type = 'certificate' AND a.object_id ~ '^[0-9]+$'
		           AND c.id = a.object_id::bigint),
		         (SELECT w.name FROM waf_profile w
		           WHERE a.object_type = 'waf_profile' AND a.object_id ~ '^[0-9]+$'
		           AND w.id = a.object_id::bigint),
		         (SELECT n.name FROM node n
		           WHERE a.object_type = 'node' AND a.object_id ~ '^[0-9]+$'
		           AND n.id = a.object_id::bigint),
		         '')
		  FROM audit_log a, live
		 WHERE a.tenant_id = $1
		   AND a.created_at > live.at
		   AND a.action NOT LIKE '%.view'
		   AND a.action NOT IN ('config.apply', 'config.plan', 'crowdsec.ban',
		                        'crowdsec.unban', 'unblock.decide', 'blocklist.refresh',
		                        'geoip.refresh', 'fleet.location')
		 ORDER BY a.created_at DESC
		 LIMIT $2`, tenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PlanEdit{}
	for rows.Next() {
		var e PlanEdit
		if err := rows.Scan(&e.At, &e.Actor, &e.Action, &e.Object, &e.Name); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
