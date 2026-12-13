package store

import (
	"context"
	"time"
)

// RevisionDetail is what one revision was, beyond its digest.
type RevisionDetail struct {
	ID      int64      `json:"id"`
	Actor   string     `json:"actor"`
	Action  string     `json:"action"`
	Edits   []PlanEdit `json:"edits"`
	Archive bool       `json:"archive"`
}

// RevisionDetailGet answers "who did this, and what was in it".
//
// Who comes from the audit entry the apply wrote. What is the set of
// edits recorded between the previous revision and this one — the
// changes this revision carried.
//
// The rendered bundle itself is NOT kept per revision: only its
// digest is, so a revision can be identified and compared but not
// reconstructed. Saying so is better than showing a blank panel that
// looks like a loading failure.
func (s *Store) RevisionDetailGet(ctx context.Context, tenant, id int64) (*RevisionDetail, error) {
	d := &RevisionDetail{ID: id, Edits: []PlanEdit{}}
	d.Actor = ""

	_ = s.Pool.QueryRow(ctx, `
		SELECT actor, action FROM audit_log
		 WHERE tenant_id = $1 AND object_id = $2::text
		   AND action IN ('apply', 'apply.trial', 'apply.rollback')
		 ORDER BY id ASC LIMIT 1`, tenant, id).Scan(&d.Actor, &d.Action)

	// The window this revision covers: after the one before it, up to
	// and including its own creation.
	var from, to time.Time
	if err := s.Pool.QueryRow(ctx, `
		SELECT coalesce((SELECT max(created_at) FROM config_revision
		                  WHERE tenant_id = $1 AND id < $2), to_timestamp(0)),
		       (SELECT created_at FROM config_revision WHERE tenant_id = $1 AND id = $2)`,
		tenant, id).Scan(&from, &to); err != nil {
		return d, nil
	}

	rows, err := s.Pool.Query(ctx, `
		SELECT a.created_at, a.actor, a.action, a.object_type,
		       coalesce(
		         (SELECT h.domains[1] FROM proxy_host h
		           WHERE a.object_type = 'proxy_host' AND h.id = a.object_id),
		         (SELECT c.nice_name FROM certificate c
		           WHERE a.object_type = 'certificate' AND c.id = a.object_id),
		         (SELECT w.name FROM waf_profile w
		           WHERE a.object_type = 'waf_profile' AND w.id = a.object_id),
		         '')
		  FROM audit_log a
		 WHERE a.tenant_id = $1 AND a.created_at > $2 AND a.created_at <= $3
		   AND a.action NOT LIKE '%.view'
		   AND a.action NOT LIKE 'apply%'
		 ORDER BY a.created_at ASC
		 LIMIT 200`, tenant, from, to)
	if err != nil {
		return d, nil
	}
	defer rows.Close()
	for rows.Next() {
		var e PlanEdit
		if err := rows.Scan(&e.At, &e.Actor, &e.Action, &e.Object, &e.Name); err != nil {
			break
		}
		d.Edits = append(d.Edits, e)
	}
	return d, nil
}
