package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Membership is one person's place in one tenant.
type Membership struct {
	TenantID   int64    `json:"tenant_id"`
	TenantName string   `json:"tenant_name,omitempty"`
	TenantSlug string   `json:"tenant_slug,omitempty"`
	Roles      []string `json:"roles"`
	Home       bool     `json:"home,omitempty"`
}

var ErrNotAMember = errors.New("that person is not in this tenant")

// UserTenants lists where somebody belongs, and as what.
func (s *Store) UserTenants(ctx context.Context, userID int64) ([]Membership, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT m.tenant_id, t.name, t.slug, m.roles,
		       (u.tenant_id = m.tenant_id) AS home
		  FROM user_tenant m
		  JOIN tenant t ON t.id = m.tenant_id
		  JOIN app_user u ON u.id = m.user_id
		 WHERE m.user_id = $1
		 ORDER BY home DESC, t.name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Membership{}
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.TenantID, &m.TenantName, &m.TenantSlug, &m.Roles, &m.Home); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// RolesIn is what somebody may do in one tenant.
//
// The second return says whether they are a member at all, which is a
// different question from having no roles: a non-member must be refused
// the tenant entirely, while a member with an empty role list is simply
// a reader.
func (s *Store) RolesIn(ctx context.Context, userID, tenantID int64) ([]string, bool, error) {
	var roles []string
	err := s.Pool.QueryRow(ctx,
		`SELECT roles FROM user_tenant WHERE user_id = $1 AND tenant_id = $2`,
		userID, tenantID).Scan(&roles)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return roles, true, nil
}

// SetUserTenants replaces somebody's memberships.
//
// Refuses to leave an account with none: a person in no tenant can sign
// in and see nothing, with no screen explaining why, which reads as a
// broken account rather than a revoked one. Removing the last membership
// is a decision to disable or delete the account, and those say so.
func (s *Store) SetUserTenants(ctx context.Context, userID int64, ms []Membership) error {
	if len(ms) == 0 {
		return errors.New(
			"a person must belong to at least one tenant; to take their access away, " +
				"lock the account or remove it")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM user_tenant WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, m := range ms {
		roles := m.Roles
		if len(roles) == 0 {
			roles = []string{"viewer"}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_tenant (user_id, tenant_id, roles) VALUES ($1, $2, $3)
			ON CONFLICT (user_id, tenant_id) DO UPDATE SET roles = EXCLUDED.roles`,
			userID, m.TenantID, roles); err != nil {
			return fmt.Errorf("adding them to tenant %d: %w", m.TenantID, err)
		}
	}
	// The tenant they land in has to be one they are still in.
	if _, err := tx.Exec(ctx, `
		UPDATE app_user SET tenant_id = $2
		 WHERE id = $1 AND tenant_id NOT IN (SELECT tenant_id FROM user_tenant WHERE user_id = $1)`,
		userID, ms[0].TenantID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AddToTenant puts somebody in one more tenant without touching the rest.
func (s *Store) AddToTenant(ctx context.Context, userID, tenantID int64, roles []string) error {
	if len(roles) == 0 {
		roles = []string{"viewer"}
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO user_tenant (user_id, tenant_id, roles) VALUES ($1, $2, $3)
		ON CONFLICT (user_id, tenant_id) DO UPDATE SET roles = EXCLUDED.roles`,
		userID, tenantID, roles)
	return err
}

// RemoveFromTenant takes somebody out of one, refusing to leave them in none.
func (s *Store) RemoveFromTenant(ctx context.Context, userID, tenantID int64) error {
	var n int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM user_tenant WHERE user_id = $1`, userID).Scan(&n); err != nil {
		return err
	}
	if n <= 1 {
		return errors.New(
			"this is their only tenant; removing it would leave an account that can sign " +
				"in and see nothing. Lock the account or remove it instead")
	}
	_, err := s.Pool.Exec(ctx,
		`DELETE FROM user_tenant WHERE user_id = $1 AND tenant_id = $2`, userID, tenantID)
	return err
}

// WithRoles returns a copy carrying the roles that apply in the tenant
// being acted in.
//
// A copy, not a mutation: the value in the request context is shared,
// and writing to it would make one request's tenant choice leak into
// whatever else holds a pointer to the same user.
func (u *User) WithRoles(roles []string) *User {
	if u == nil {
		return nil
	}
	c := *u
	c.Roles = roles
	return &c
}
