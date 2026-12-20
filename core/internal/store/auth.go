package store

import (
	"context"
	"errors"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
)

type User struct {
	ID           int64    `json:"id"`
	TenantID     int64    `json:"-"`
	Name         string   `json:"name"`
	Email        string   `json:"email"`
	Roles        []string `json:"roles"`
	Disabled     bool     `json:"disabled"`
	TOTPEnrolled bool     `json:"totp_enrolled"`
	MustChangePW bool     `json:"must_change_password"`
	PasswordHash string   `json:"-"`
	TOTPSecret   string   `json:"-"`
	PasskeyCount int      `json:"passkey_count"`
	LastLoginAt  *string  `json:"last_login_at,omitempty"`
	// Organisation is filled only by the CLI's cross-tenant listing; the
	// API never sets it, because a user there is always in one place.
	Organisation string `json:"organisation,omitempty"`
	// PlatformAdmin administers EVERY organisation. Distinct from owner,
	// who owns one.
	PlatformAdmin bool `json:"platform_admin,omitempty"`
	// HomeHere is whether the tenant being listed is the one this person
	// lands in at sign-in; TenantCount is how many they belong to. Both
	// are per-listing facts rather than properties of the account, so
	// they are only set by Users().
	HomeHere    bool `json:"home_here,omitempty"`
	TenantCount int  `json:"tenant_count,omitempty"`
}

var ErrNoUser = errors.New("no such user")

const userCols = `u.id, u.tenant_id, u.name, u.email, u.roles, u.is_disabled,
	u.totp_enrolled, u.must_change_pw, u.password_hash, u.totp_secret,
	(SELECT count(*) FROM webauthn_credential c WHERE c.user_id = u.id),
	to_char(u.last_login_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), u.platform_admin`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.TenantID, &u.Name, &u.Email, &u.Roles, &u.Disabled,
		&u.TOTPEnrolled, &u.MustChangePW, &u.PasswordHash, &u.TOTPSecret,
		&u.PasskeyCount, &u.LastLoginAt, &u.PlatformAdmin)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoUser
	}
	// The seed is encrypted at rest; everything above this line expects
	// it as the user typed it into their authenticator.
	// This one already failed CLOSED -- VerifyTOTP("", code) is false, so
	// nobody got in without a code. But the person trying was told "that
	// code is not valid" and went hunting through their authenticator
	// app, while the cause was a key the server could not read. Say which.
	if err == nil {
		sec, oerr := secrets.Open(u.TOTPSecret)
		if oerr != nil {
			return nil, fmt.Errorf("reading the stored two-factor seed for %s: %w", u.Email, oerr)
		}
		u.TOTPSecret = sec
	}
	return &u, err
}

func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.Pool.QueryRow(ctx,
		`SELECT `+userCols+` FROM app_user u WHERE lower(u.email)=lower($1)`, email))
}

func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM app_user u WHERE u.id=$1`, id))
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	return n, s.Pool.QueryRow(ctx, `SELECT count(*) FROM app_user`).Scan(&n)
}

// CreateUser is used by the first-run bootstrap and by the admin screens.
func (s *Store) CreateUser(ctx context.Context, tenantID int64, name, email, password string, roles []string) (*User, error) {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	// The account and its membership in one statement.
	//
	// They were two facts and only one was written: the user list is
	// built from user_tenant, so an account created without a membership
	// was made successfully, reported successfully, given a password --
	// and never appeared on the screen that is supposed to show it. One
	// statement, so there is no window in which half of it is true.
	var id int64
	if err := s.Pool.QueryRow(ctx, `
		WITH u AS (
			INSERT INTO app_user(tenant_id, name, email, password_hash, roles)
			VALUES ($1,$2,lower($3),$4,$5) RETURNING id
		), m AS (
			INSERT INTO user_tenant (user_id, tenant_id, roles)
			SELECT id, $1, $5 FROM u
		)
		SELECT id FROM u`,
		tenantID, name, email, hash, roles).Scan(&id); err != nil {
		return nil, err
	}
	// The account that sets an installation up administers it.
	//
	// A migration granted this to the oldest account, which works when a
	// version with users is upgraded and does nothing at all on a fresh
	// install: migrations run before anybody has registered, so the
	// UPDATE matched no rows, and nothing here ever set the flag
	// afterwards. The result was an installation with no platform owner,
	// where nobody could create a second organisation -- and the only
	// symptom was that the button appeared to do nothing.
	//
	// Written as a condition rather than a check-then-set so two
	// registrations racing on an empty installation cannot both win.
	if _, err := s.Pool.Exec(ctx, `
		UPDATE app_user SET platform_admin = true
		WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM app_user WHERE id <> $1)`,
		id); err != nil {
		return nil, fmt.Errorf("created the account but could not make it the platform owner: %w", err)
	}
	return s.UserByID(ctx, id)
}

func (s *Store) SetPassword(ctx context.Context, userID int64, password string) error {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx,
		`UPDATE app_user SET password_hash=$2, must_change_pw=false WHERE id=$1`, userID, hash)
	return err
}

func (s *Store) SetTOTPSecret(ctx context.Context, userID int64, secret string, enrolled bool) error {
	sealedSecret, serr := secrets.Seal(secret)
	if serr != nil {
		return serr
	}
	_, err := s.Pool.Exec(ctx,
		`UPDATE app_user SET totp_secret=$2, totp_enrolled=$3 WHERE id=$1`, userID, sealedSecret, enrolled)
	return err
}

// ------------------------------------------------------------------ sessions

type Session struct {
	ID      int64
	UserID  int64
	MFADone bool
}

func (s *Store) CreateSession(ctx context.Context, userID int64, hash []byte, ttl time.Duration, ip, ua string, mfaDone bool) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO user_session(user_id, token_hash, expires_at, ip, user_agent, mfa_done)
		VALUES ($1,$2,now()+$3::interval,$4,$5,$6)`,
		userID, hash, ttl.String(), ip, ua, mfaDone)
	return err
}

// SessionByToken enforces both the absolute expiry and the idle timeout in SQL,
// so a stale session cannot be revived by a slow clock in the application.
func (s *Store) SessionByToken(ctx context.Context, hash []byte, idle time.Duration) (*Session, *User, error) {
	var sess Session
	err := s.Pool.QueryRow(ctx, `
		SELECT id, user_id, mfa_done FROM user_session
		WHERE token_hash=$1 AND expires_at > now() AND last_seen_at > now() - $2::interval`,
		hash, idle.String()).Scan(&sess.ID, &sess.UserID, &sess.MFADone)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNoUser
	}
	if err != nil {
		return nil, nil, err
	}
	u, err := s.UserByID(ctx, sess.UserID)
	if err != nil {
		return nil, nil, err
	}
	if u.Disabled {
		return nil, nil, ErrNoUser
	}
	_, _ = s.Pool.Exec(ctx, `UPDATE user_session SET last_seen_at=now() WHERE id=$1`, sess.ID)
	return &sess, u, nil
}

func (s *Store) MarkSessionMFADone(ctx context.Context, id int64) error {
	_, err := s.Pool.Exec(ctx, `UPDATE user_session SET mfa_done=true WHERE id=$1`, id)
	return err
}

func (s *Store) DeleteSession(ctx context.Context, hash []byte) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM user_session WHERE token_hash=$1`, hash)
	return err
}

// DeleteUserSessions is what a password change must call. Changing a password
// while old sessions keep working is theatre.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM user_session WHERE user_id=$1`, userID)
	return err
}

// ------------------------------------------------------------- login attempts

func (s *Store) RecordLogin(ctx context.Context, email, ip string, ok bool, reason string) {
	_, _ = s.Pool.Exec(ctx,
		`INSERT INTO login_attempt(email, ip, ok, reason) VALUES (lower($1),$2,$3,$4)`,
		email, ip, ok, reason)
}

// RecentFailures counts failures for an address OR an account, so both a spray
// across many names and a focused attack on one are throttled.
func (s *Store) RecentFailures(ctx context.Context, email, ip string, window time.Duration) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM login_attempt
		WHERE NOT ok AND created_at > now() - $3::interval
		  AND (lower(email)=lower($1) OR ip=$2)`, email, ip, window.String()).Scan(&n)
	return n, err
}

func (s *Store) NoteLoginSuccess(ctx context.Context, userID int64, ip string) {
	_, _ = s.Pool.Exec(ctx,
		`UPDATE app_user SET last_login_at=now(), last_login_ip=$2, failed_logins=0 WHERE id=$1`,
		userID, ip)
}

// TenantBySlug resolves an organisation handle.
func (s *Store) TenantBySlug(ctx context.Context, slug string) (int64, error) {
	var id int64
	if err := s.Pool.QueryRow(ctx,
		`SELECT id FROM tenant WHERE slug = lower($1)`, slug).Scan(&id); err != nil {
		return 0, ErrNotFound
	}
	return id, nil
}

type TenantView struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Slug  string `json:"slug"`
	Users int    `json:"users"`
	Hosts int    `json:"hosts"`
}

func (s *Store) Tenants(ctx context.Context) ([]TenantView, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT t.id, t.name, COALESCE(t.slug,''),
		       (SELECT count(*) FROM app_user u WHERE u.tenant_id = t.id),
		       (SELECT count(*) FROM proxy_host h WHERE h.tenant_id = t.id)
		FROM tenant t ORDER BY t.slug`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantView{}
	for rows.Next() {
		var t TenantView
		if err := rows.Scan(&t.ID, &t.Name, &t.Slug, &t.Users, &t.Hosts); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) CreateTenant(ctx context.Context, name, slug string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx,
		`INSERT INTO tenant (name, slug) VALUES ($1,$2) RETURNING id`, name, slug).Scan(&id)
	return id, friendly(err)
}
