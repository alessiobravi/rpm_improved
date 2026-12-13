package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
)

type Passkey struct {
	ID         int64   `json:"id"`
	Name       string  `json:"name"`
	CreatedAt  string  `json:"created_at"`
	LastUsedAt *string `json:"last_used_at,omitempty"`
}

func (s *Store) Passkeys(ctx context.Context, userID int64) ([]Passkey, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name,
		       to_char(created_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
		       to_char(last_used_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM webauthn_credential WHERE user_id=$1 ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		var p Passkey
		if err := rows.Scan(&p.ID, &p.Name, &p.CreatedAt, &p.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) Credentials(ctx context.Context, userID int64) ([]webauthn.Credential, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT credential_id, public_key, attestation, aaguid, sign_count, clone_warning
		 FROM webauthn_credential WHERE user_id=$1`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []webauthn.Credential
	for rows.Next() {
		var c webauthn.Credential
		var aaguid []byte
		var count int64
		if err := rows.Scan(&c.ID, &c.PublicKey, &c.AttestationType, &aaguid, &count, &c.Authenticator.CloneWarning); err != nil {
			return nil, err
		}
		c.Authenticator.AAGUID = aaguid
		c.Authenticator.SignCount = uint32(count)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) AddCredential(ctx context.Context, userID int64, name string, c *webauthn.Credential) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO webauthn_credential
		  (user_id, credential_id, public_key, attestation, aaguid, sign_count, name)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		userID, c.ID, c.PublicKey, c.AttestationType,
		c.Authenticator.AAGUID, int64(c.Authenticator.SignCount), name)
	return err
}

// UpdateSignCount is the replay defence. An authenticator's counter must never
// go backwards; if it does, the credential is flagged rather than silently
// accepted, because that is what a cloned authenticator looks like.
func (s *Store) UpdateSignCount(ctx context.Context, credID []byte, count uint32, cloneWarning bool) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE webauthn_credential
		SET sign_count=$2, clone_warning=clone_warning OR $3, last_used_at=now()
		WHERE credential_id=$1`, credID, int64(count), cloneWarning)
	return err
}

func (s *Store) DeleteCredential(ctx context.Context, userID, id int64) error {
	ct, err := s.Pool.Exec(ctx, `DELETE FROM webauthn_credential WHERE id=$2 AND user_id=$1`, userID, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return errors.New("no such passkey")
	}
	return nil
}

func (s *Store) UserByCredential(ctx context.Context, credID []byte) (*User, error) {
	var uid int64
	err := s.Pool.QueryRow(ctx,
		`SELECT user_id FROM webauthn_credential WHERE credential_id=$1`, credID).Scan(&uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoUser
	}
	if err != nil {
		return nil, err
	}
	return s.UserByID(ctx, uid)
}

// --------------------------------------------------------- ceremony sessions

func (s *Store) PutWebAuthnSession(ctx context.Context, key string, userID *int64, data any, ttl time.Duration) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `
		INSERT INTO webauthn_session(key, user_id, data, expires_at)
		VALUES ($1,$2,$3,now()+$4::interval)
		ON CONFLICT (key) DO UPDATE SET user_id=EXCLUDED.user_id, data=EXCLUDED.data,
		                                expires_at=EXCLUDED.expires_at`,
		key, userID, raw, ttl.String())
	return err
}

// TakeWebAuthnSession reads and deletes in one statement: a challenge is
// single-use, and leaving it readable after a failed attempt invites replay.
func (s *Store) TakeWebAuthnSession(ctx context.Context, key string, out any) (*int64, error) {
	var raw []byte
	var uid *int64
	err := s.Pool.QueryRow(ctx, `
		DELETE FROM webauthn_session WHERE key=$1 AND expires_at > now()
		RETURNING user_id, data`, key).Scan(&uid, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("challenge expired or already used")
	}
	if err != nil {
		return nil, err
	}
	return uid, json.Unmarshal(raw, out)
}
