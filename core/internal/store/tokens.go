package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

type APIToken struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Scopes     []string `json:"scopes"`
	CreatedAt  string   `json:"created_at"`
	ExpiresAt  *string  `json:"expires_at"`
	LastUsedAt *string  `json:"last_used_at"`
	LastUsedIP *string  `json:"last_used_ip"`
	Revoked    bool     `json:"revoked"`
}

// ValidScopes are what a token may be given.
//
// "ban" is deliberately narrow and deliberately NOT implied by "write":
// a SIEM that can block an address should not also be able to edit a
// host, read a certificate, or apply a configuration. It is the only
// scope handed to something outside this installation, so it is the
// one that has to be small.
var ValidScopes = []string{"read", "write", "apply", "ban"}

// NewAPIToken returns the secret exactly once. Nothing stores it in readable
// form, so a lost token is replaced rather than recovered.
func (s *Store) NewAPIToken(ctx context.Context, tenant int64, name string, scopes []string,
	createdBy *int64, ttl time.Duration) (string, *APIToken, error) {

	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil, errors.New("a token needs a name, so it can be revoked without guessing")
	}
	if len(scopes) == 0 {
		scopes = []string{"read"}
	}
	for _, sc := range scopes {
		ok := false
		for _, v := range ValidScopes {
			if sc == v {
				ok = true
			}
		}
		if !ok {
			return "", nil, fmt.Errorf("unknown scope %q; valid scopes are read, write, apply", sc)
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	// The prefix makes a token identifiable in a log without being usable.
	secret := "rpm_" + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(secret))

	var expires *time.Time
	if ttl > 0 {
		t := time.Now().Add(ttl)
		expires = &t
	}
	var t APIToken
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO api_token (tenant_id, name, token_hash, prefix, scopes, created_by, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		RETURNING id, name, prefix, scopes,
		          to_char(created_at,'YYYY-MM-DD HH24:MI:SS'),
		          to_char(expires_at,'YYYY-MM-DD HH24:MI:SS'), revoked`,
		tenant, name, sum[:], secret[:12], scopes, createdBy, expires).
		Scan(&t.ID, &t.Name, &t.Prefix, &t.Scopes, &t.CreatedAt, &t.ExpiresAt, &t.Revoked)
	if err != nil {
		return "", nil, friendly(err)
	}
	return secret, &t, nil
}

// TokenAuth resolves a presented secret. A revoked or expired token is not
// distinguished from an unknown one in the error: that difference tells an
// attacker whether they guessed a real name.
func (s *Store) TokenAuth(ctx context.Context, presented, ip string) (*APIToken, int64, error) {
	if !strings.HasPrefix(presented, "rpm_") {
		return nil, 0, errors.New("invalid token")
	}
	sum := sha256.Sum256([]byte(presented))
	var t APIToken
	var tenant int64
	var hash []byte
	err := s.Pool.QueryRow(ctx, `
		SELECT id, tenant_id, name, prefix, scopes, token_hash, revoked,
		       (expires_at IS NOT NULL AND expires_at < now()) AS expired
		FROM api_token WHERE token_hash=$1`, sum[:]).
		Scan(&t.ID, &tenant, &t.Name, &t.Prefix, &t.Scopes, &hash, &t.Revoked, new(bool))
	if err != nil {
		return nil, 0, errors.New("invalid token")
	}
	// Constant time even though the lookup was by hash: the comparison costs
	// nothing and keeps the habit in place.
	if subtle.ConstantTimeCompare(hash, sum[:]) != 1 || t.Revoked {
		return nil, 0, errors.New("invalid token")
	}
	var expired bool
	if err := s.Pool.QueryRow(ctx,
		`SELECT expires_at IS NOT NULL AND expires_at < now() FROM api_token WHERE id=$1`,
		t.ID).Scan(&expired); err == nil && expired {
		return nil, 0, errors.New("invalid token")
	}
	_, _ = s.Pool.Exec(ctx,
		`UPDATE api_token SET last_used_at=now(), last_used_ip=$2 WHERE id=$1`, t.ID, ip)
	return &t, tenant, nil
}

func (t *APIToken) Can(scope string) bool {
	for _, s := range t.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

func (s *Store) APITokens(ctx context.Context, tenant int64) ([]APIToken, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, prefix, scopes,
		       to_char(created_at,'YYYY-MM-DD HH24:MI:SS'),
		       to_char(expires_at,'YYYY-MM-DD HH24:MI:SS'),
		       to_char(last_used_at,'YYYY-MM-DD HH24:MI:SS'), last_used_ip, revoked
		FROM api_token WHERE tenant_id=$1 ORDER BY created_at DESC`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &t.Scopes, &t.CreatedAt,
			&t.ExpiresAt, &t.LastUsedAt, &t.LastUsedIP, &t.Revoked); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) RevokeAPIToken(ctx context.Context, tenant int64, name string) error {
	ct, err := s.Pool.Exec(ctx,
		`UPDATE api_token SET revoked=true WHERE tenant_id=$1 AND name=$2`, tenant, name)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
