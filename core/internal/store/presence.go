package store

import (
	"context"
	"strings"
)

// Presence is one other person, and what they are doing.
type Presence struct {
	UserID      int64  `json:"user_id"`
	Name        string `json:"name"`
	Email       string `json:"email"`
	Route       string `json:"route"`
	ObjectKind  string `json:"object_kind,omitempty"`
	ObjectID    string `json:"object_id,omitempty"`
	ObjectLabel string `json:"object_label,omitempty"`
	Editing     bool   `json:"editing"`
	SecondsAgo  int    `json:"seconds_ago"`
}

// PresenceBeat records where somebody is.
//
// Upsert on the user, not the session: the same person in two tabs is
// one person, and showing them twice would make it look as though
// somebody else was in the way.
func (s *Store) PresenceBeat(ctx context.Context, tenant, user int64,
	route, kind, id, label string, editing bool) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO user_presence
		  (user_id, tenant_id, route, object_kind, object_id, object_label, editing, last_seen_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7, now())
		ON CONFLICT (user_id) DO UPDATE SET
		  tenant_id=$2, route=$3, object_kind=$4, object_id=$5,
		  object_label=$6, editing=$7, last_seen_at=now()`,
		user, tenant, strings.TrimSpace(route), strings.TrimSpace(kind),
		strings.TrimSpace(id), strings.TrimSpace(label), editing)
	return err
}

// PresenceOthers is everyone except you who has been seen recently.
//
// Ninety seconds: long enough that a slow page or a brief disconnect
// does not make somebody vanish mid-edit, short enough that a closed
// laptop stops claiming a host within a couple of heartbeats.
func (s *Store) PresenceOthers(ctx context.Context, tenant, me int64) ([]Presence, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT p.user_id, u.name, u.email, p.route, p.object_kind, p.object_id,
		       p.object_label, p.editing,
		       EXTRACT(EPOCH FROM (now() - p.last_seen_at))::int
		FROM user_presence p
		JOIN app_user u ON u.id = p.user_id
		WHERE p.tenant_id = $1 AND p.user_id <> $2
		  AND p.last_seen_at > now() - interval '90 seconds'
		ORDER BY p.last_seen_at DESC`, tenant, me)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Presence{}
	for rows.Next() {
		var p Presence
		if err := rows.Scan(&p.UserID, &p.Name, &p.Email, &p.Route, &p.ObjectKind,
			&p.ObjectID, &p.ObjectLabel, &p.Editing, &p.SecondsAgo); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PresenceClear is used on sign-out, so leaving looks like leaving.
func (s *Store) PresenceClear(ctx context.Context, user int64) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM user_presence WHERE user_id=$1`, user)
	return err
}
