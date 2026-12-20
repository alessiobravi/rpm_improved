package store

import (
	"context"
	"errors"
)

// Users lists every account in an organisation. Password material is never
// selected here, so nothing sensitive reaches a terminal or a shell history.
//
// roles and platform_admin were not selected, so every account came back
// with roles null. That was invisible while this fed only `rpm-core user
// list`, which prints what it is given; the moment a screen showed the
// list it reported every person as having no role -- owners included --
// and a role picker defaulting to the weakest one. Changing somebody's
// role from a screen that cannot say what their role is would be a
// demotion dressed as a correction.
func (s *Store) Users(ctx context.Context, tenant int64) ([]User, error) {
	// Listed by MEMBERSHIP, not by the home column.
	//
	// app_user.tenant_id is only where somebody lands at sign-in. Listing
	// by it meant a person given a second tenant did their work there and
	// never appeared in its user list: the owner of that tenant could not
	// see who had access, which is the one question the screen exists to
	// answer.
	//
	// The role shown is the role HERE, from the membership, not the one
	// they hold in whichever tenant they happen to call home.
	rows, err := s.Pool.Query(ctx,
		`SELECT u.id, u.email, u.name, u.totp_enrolled, u.is_disabled,
		        m.roles, u.platform_admin, u.last_login_at::text,
		        (u.tenant_id = m.tenant_id) AS home,
		        (SELECT count(*) FROM user_tenant x WHERE x.user_id = u.id) AS tenant_count
		   FROM user_tenant m
		   JOIN app_user u ON u.id = m.user_id
		  WHERE m.tenant_id = $1
		  ORDER BY u.id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.TOTPEnrolled, &u.Disabled,
			&u.Roles, &u.PlatformAdmin, &u.LastLoginAt, &u.HomeHere, &u.TenantCount); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UserIDByEmail(ctx context.Context, tenant int64, email string) (int64, error) {
	var id int64
	if err := s.Pool.QueryRow(ctx,
		`SELECT id FROM app_user WHERE lower(email)=lower($1) AND tenant_id=$2`,
		email, tenant).Scan(&id); err != nil {
		return 0, ErrNoUser
	}
	return id, nil
}

// RequirePasswordChange marks the account so the next sign-in must set a new
// password, and drops every existing session: a reset that leaves old sessions
// alive has not actually taken the account back.
func (s *Store) RequirePasswordChange(ctx context.Context, tenant, userID int64) error {
	// Tenant-checked. Resetting an account is one of the strongest things
	// an admin can do, and an id from a URL is just a number.
	ct, err := s.Pool.Exec(ctx,
		`UPDATE app_user SET must_change_pw=true, failed_logins=0, locked_until=NULL
		 WHERE id=$1 AND tenant_id=$2`, userID, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	_, err = s.Pool.Exec(ctx, `DELETE FROM user_session WHERE user_id=$1`, userID)
	return err
}

// ResetMFA clears both factors together. Clearing only one leaves the account
// in a state where the person still cannot get in.
func (s *Store) ResetMFA(ctx context.Context, tenant, userID int64) error {
	ct, err := s.Pool.Exec(ctx,
		`UPDATE app_user SET totp_secret=NULL, totp_enrolled=false
		 WHERE id=$1 AND tenant_id=$2`, userID, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := s.Pool.Exec(ctx, `DELETE FROM webauthn_credential WHERE user_id=$1`, userID); err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `DELETE FROM user_session WHERE user_id=$1`, userID)
	return err
}

// FirstTenant is what the command line falls back to when no tenant is named.
func (s *Store) FirstTenant(ctx context.Context) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `SELECT id FROM tenant ORDER BY id LIMIT 1`).Scan(&id)
	return id, err
}

// SetRoles refuses to remove the last owner. An installation with nobody who
// can manage people needs shell access to recover, which is a bad place to
// put someone by way of a dropdown.
func (s *Store) SetRoles(ctx context.Context, tenant, userID int64, roles []string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// RowsAffected, not just err. The tenant filter means a request for
	// somebody else's user matches nothing -- and without this check that
	// returned "ok", which is a lie to an attacker probing ids and, far
	// worse, a lie to an admin who mistyped one of their own.
	ct, err := tx.Exec(ctx,
		`UPDATE app_user SET roles=$3 WHERE id=$1 AND tenant_id=$2`, userID, tenant, roles)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	var owners int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM app_user
		WHERE tenant_id=$1 AND NOT is_disabled AND 'owner' = ANY(roles)`, tenant).Scan(&owners); err != nil {
		return err
	}
	if owners == 0 {
		return errors.New("that would leave nobody able to manage people; make someone else an owner first")
	}
	return tx.Commit(ctx)
}

// UserEmail returns an account's address, or "" if there is none to
// find. Used to name a deletion in the audit log before the row goes.
func (s *Store) UserEmail(ctx context.Context, tenant, userID int64) string {
	var email string
	if err := s.Pool.QueryRow(ctx,
		`SELECT email FROM app_user WHERE id=$1 AND tenant_id=$2`,
		userID, tenant).Scan(&email); err != nil {
		return ""
	}
	return email
}

// DeleteUser removes an account for good.
//
// Disabling was the only option here, which is right for someone who
// has left and whose actions still need a name against them -- but it
// is not a way to comply with a deletion request, and an operator who
// wants an account gone should not have to reach for psql.
//
// What goes with it is already decided by the schema: sessions,
// passkeys, saved views and presence cascade, and an API token they
// created keeps working with its creator set to null, because a token
// is the tenant's and revoking it is a separate decision.
//
// What stays is the audit log. It records an actor as text, not as a
// reference, so deleting the account does not rewrite the history of
// what it did -- which is the point of having one.
func (s *Store) DeleteUser(ctx context.Context, tenant, userID int64) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	ct, err := tx.Exec(ctx,
		`DELETE FROM app_user WHERE id=$1 AND tenant_id=$2`, userID, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	// The same guard disabling has, for the same reason: an
	// installation with no owner cannot be administered again.
	var owners int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM app_user
		WHERE tenant_id=$1 AND NOT is_disabled AND 'owner' = ANY(roles)`, tenant).Scan(&owners); err != nil {
		return err
	}
	if owners == 0 {
		return errors.New("that would remove the last owner; make someone else an owner first")
	}
	return tx.Commit(ctx)
}

func (s *Store) SetUserEnabled(ctx context.Context, tenant, userID int64, enabled bool) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	ct, err := tx.Exec(ctx,
		`UPDATE app_user SET is_disabled=$3 WHERE id=$1 AND tenant_id=$2`,
		userID, tenant, !enabled)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	var owners int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM app_user
		WHERE tenant_id=$1 AND NOT is_disabled AND 'owner' = ANY(roles)`, tenant).Scan(&owners); err != nil {
		return err
	}
	if owners == 0 {
		return errors.New("that would disable the last owner; make someone else an owner first")
	}
	if !enabled {
		// Sessions die with the account. Leaving them alive means a disabled
		// account keeps working until its cookie expires.
		if _, err := tx.Exec(ctx, `DELETE FROM user_session WHERE user_id=$1`, userID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// CreateFederatedUser makes an account for someone an identity provider
// has just vouched for.
//
// The password hash is deliberately empty and unusable. A federated
// account with a generated local password is an account with a second,
// weaker way in that nobody is watching -- the whole point of federating
// is that there is one place to disable someone.
func (s *Store) CreateFederatedUser(ctx context.Context, tenant int64, email, name string, roles []string) error {
	if len(roles) == 0 {
		roles = []string{"viewer"}
	}
	// must_change_pw is false and the hash is empty: there is no local
	// password to change, and prompting for one would ask the person to
	// set a credential this account is specifically not supposed to have.
	// With the membership, in one statement: the user list is built from
	// user_tenant, so an account without one is invisible on the screen
	// meant to show it. DO NOTHING on both, because this runs on every
	// OIDC sign-in and the second one onwards is expected to collide.
	_, err := s.Pool.Exec(ctx, `
		WITH u AS (
			INSERT INTO app_user (tenant_id, email, name, password_hash, roles, must_change_pw)
			VALUES ($1, lower($2), $3, '', $4, false)
			ON CONFLICT (tenant_id, email) DO NOTHING
			RETURNING id
		)
		INSERT INTO user_tenant (user_id, tenant_id, roles)
		SELECT id, $1, $4 FROM u
		ON CONFLICT DO NOTHING`, tenant, email, name, roles)
	return friendly(err)
}

func (s *Store) SetUserRoles(ctx context.Context, tenant, id int64, roles []string) error {
	if len(roles) == 0 {
		return nil
	}
	// Tenant-checked even though the id came from a sign-in: an id is a
	// number, and "it could only have come from the right place" is how
	// cross-tenant writes happen.
	_, err := s.Pool.Exec(ctx,
		`UPDATE app_user SET roles=$3 WHERE id=$1 AND tenant_id=$2`, id, tenant, roles)
	return err
}

// TenantForEmail finds which organisation an address belongs to.
//
// For the CLI, which is the break-glass path and has no session to take a
// tenant from. Safe because an address now identifies exactly one person
// across the whole system.
func (s *Store) TenantForEmail(ctx context.Context, email string) (int64, error) {
	var t int64
	if err := s.Pool.QueryRow(ctx,
		`SELECT tenant_id FROM app_user WHERE lower(email)=lower($1)`, email).Scan(&t); err != nil {
		return 0, ErrNoUser
	}
	return t, nil
}

// AllUsers crosses every organisation, deliberately.
//
// Only for the CLI, which already requires shell access on the host and
// exists precisely for when nobody can sign in. Named so that it cannot be
// reached for by accident from a request handler, where it would be a
// cross-tenant disclosure.
func (s *Store) AllUsers(ctx context.Context) ([]User, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT u.id, u.email, u.name, u.totp_enrolled, u.is_disabled, t.slug
		FROM app_user u JOIN tenant t ON t.id = u.tenant_id
		ORDER BY t.slug, u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var slug string
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.TOTPEnrolled, &u.Disabled, &slug); err != nil {
			return nil, err
		}
		u.Organisation = slug
		out = append(out, u)
	}
	return out, rows.Err()
}
