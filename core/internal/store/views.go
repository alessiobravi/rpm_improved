package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

type SavedView struct {
	ID     int64           `json:"id"`
	Screen string          `json:"screen"`
	Name   string          `json:"name"`
	Query  json.RawMessage `json:"query"`
}

func (s *Store) SavedViews(ctx context.Context, tenant, userID int64, screen string) ([]SavedView, error) {
	q := `SELECT id, screen, name, query FROM saved_view
	      WHERE tenant_id=$1 AND user_id=$2`
	args := []any{tenant, userID}
	if screen != "" {
		q += ` AND screen=$3`
		args = append(args, screen)
	}
	q += ` ORDER BY screen, lower(name)`
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SavedView{}
	for rows.Next() {
		var v SavedView
		if err := rows.Scan(&v.ID, &v.Screen, &v.Name, &v.Query); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) SaveView(ctx context.Context, tenant, userID int64, screen, name string, query json.RawMessage) (int64, error) {
	screen, name = strings.TrimSpace(screen), strings.TrimSpace(name)
	if screen == "" || name == "" {
		return 0, errors.New("a view needs a screen and a name")
	}
	if len(name) > 60 {
		return 0, errors.New("that name is too long to read in a list; keep it under 60 characters")
	}
	// Bounded, because this is stored verbatim and replayed into a screen.
	if len(query) > 8<<10 {
		return 0, errors.New("that filter is too large to save")
	}
	if len(query) == 0 {
		query = json.RawMessage(`{}`)
	}
	var id int64
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO saved_view (tenant_id, user_id, screen, name, query)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (user_id, screen, lower(name))
		DO UPDATE SET query = EXCLUDED.query
		RETURNING id`, tenant, userID, screen, name, query).Scan(&id)
	return id, friendly(err)
}

func (s *Store) DeleteView(ctx context.Context, userID, id int64) error {
	ct, err := s.Pool.Exec(ctx,
		`DELETE FROM saved_view WHERE id=$1 AND user_id=$2`, id, userID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
