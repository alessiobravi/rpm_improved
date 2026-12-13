package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Profile is what a person may change about themselves.
//
// Not their roles, and not whether they are disabled: those belong to
// whoever administers the installation, and a person editing their own
// authority is how a privilege check becomes decorative.
type Profile struct {
	Name         string   `json:"name"`
	Email        string   `json:"email"`
	Phone        string   `json:"phone"`
	Roles        []string `json:"roles"`
	TOTPEnrolled bool     `json:"totp_enrolled"`
	Passkeys     int      `json:"passkeys"`
	LastLoginAt  *string  `json:"last_login_at,omitempty"`
	LastLoginIP  string   `json:"last_login_ip,omitempty"`
	ShowTips     bool     `json:"show_tips"`
	// Where this person has dragged the floating windows.
	WindowPrefs json.RawMessage `json:"window_prefs,omitempty"`
}

func (s *Store) ProfileGet(ctx context.Context, userID int64) (*Profile, error) {
	var p Profile
	err := s.Pool.QueryRow(ctx, `
		SELECT u.name, u.email, u.phone, u.roles, u.totp_enrolled,
		       (SELECT count(*) FROM webauthn_credential w WHERE w.user_id = u.id),
		       to_char(u.last_login_at,'YYYY-MM-DD HH24:MI:SS'),
		       coalesce(u.last_login_ip::text,''), u.show_tips, u.window_prefs
		FROM app_user u WHERE u.id=$1`, userID).
		Scan(&p.Name, &p.Email, &p.Phone, &p.Roles, &p.TOTPEnrolled,
			&p.Passkeys, &p.LastLoginAt, &p.LastLoginIP, &p.ShowTips, &p.WindowPrefs)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ProfileSave changes only what a person owns.
func (s *Store) ProfileSave(ctx context.Context, userID int64, name, email, phone string) error {
	name, email, phone = strings.TrimSpace(name), strings.TrimSpace(strings.ToLower(email)), strings.TrimSpace(phone)
	if name == "" {
		return fmt.Errorf("a name is needed — it is what the audit log shows")
	}
	if !strings.Contains(email, "@") || len(email) < 5 {
		return fmt.Errorf("%q is not an email address", email)
	}
	tag, err := s.Pool.Exec(ctx,
		`UPDATE app_user SET name=$2, email=$3, phone=$4 WHERE id=$1`,
		userID, name, email, phone)
	if err != nil {
		// A duplicate address is the common case and deserves saying.
		if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "unique") {
			return fmt.Errorf("another account already uses %s", email)
		}
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ShowTipsSave stores whether this person wants the explanations.
//
// Separate from ProfileSave because it is not identity: it needs no
// name and no address, and making someone fill those in to hide a
// hint would be absurd.
func (s *Store) ShowTipsSave(ctx context.Context, userID int64, on bool) error {
	_, err := s.Pool.Exec(ctx, `UPDATE app_user SET show_tips=$2 WHERE id=$1`, userID, on)
	return err
}

// WindowPrefs is where this person has dragged the floating windows,
// as { "<window>": [x, y] }. Empty is the normal state and means
// "wherever each one opens by default".
func (s *Store) WindowPrefs(ctx context.Context, userID int64) (json.RawMessage, error) {
	var raw []byte
	if err := s.Pool.QueryRow(ctx,
		`SELECT window_prefs FROM app_user WHERE id=$1`, userID).Scan(&raw); err != nil {
		return json.RawMessage("{}"), nil
	}
	return json.RawMessage(raw), nil
}

// WindowPrefsSave replaces them, or clears the lot when given an
// empty object, so "put it back" leaves nothing behind.
func (s *Store) WindowPrefsSave(ctx context.Context, userID int64, v json.RawMessage) error {
	if len(v) == 0 || string(v) == "null" {
		v = json.RawMessage("{}")
	}
	_, err := s.Pool.Exec(ctx,
		`UPDATE app_user SET window_prefs=$2 WHERE id=$1`, userID, []byte(v))
	return err
}
