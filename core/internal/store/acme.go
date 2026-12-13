package store

import (
	"context"
	"errors"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"time"

	"github.com/jackc/pgx/v5"
)

// PutChallenge publishes a token. Short-lived on purpose: an order that stalls
// must not leave a path answerable indefinitely.
func (s *Store) PutChallenge(ctx context.Context, token, keyauth, domain string, ttl time.Duration) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO acme_challenge (token, keyauth, domain, expires_at)
		VALUES ($1,$2,$3, now() + $4::interval)
		ON CONFLICT (token) DO UPDATE SET keyauth=EXCLUDED.keyauth, expires_at=EXCLUDED.expires_at`,
		token, keyauth, domain, ttl.String())
	return err
}

func (s *Store) DeleteChallenge(ctx context.Context, token string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM acme_challenge WHERE token=$1`, token)
	return err
}

// Challenge resolves a token. Expired tokens are not returned: an answer after
// the order has gone is at best noise and at worst a stale path left open.
func (s *Store) Challenge(ctx context.Context, token string) (string, error) {
	var keyauth string
	err := s.Pool.QueryRow(ctx,
		`SELECT keyauth FROM acme_challenge WHERE token=$1 AND expires_at > now()`,
		token).Scan(&keyauth)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return keyauth, err
}

func (s *Store) PurgeChallenges(ctx context.Context) {
	_, _ = s.Pool.Exec(ctx, `DELETE FROM acme_challenge WHERE expires_at < now()`)
}

// ---------------------------------------------------------------- account

// ACMEAccountKey returns the tenant's account key for a directory, creating it
// on first use. The key is the identity the CA knows you by, so it is reused
// rather than regenerated: a new key each time loses the ability to revoke
// what the old one issued.
func (s *Store) ACMEAccountKey(ctx context.Context, tenant int64, directory, email string,
	generate func() (string, error)) (string, error) {

	var keyPEM string
	err := s.Pool.QueryRow(ctx, `
		SELECT key_pem FROM acme_account
		WHERE tenant_id=$1 AND directory=$2 AND email=$3`, tenant, directory, email).Scan(&keyPEM)
	if err == nil {
		return secrets.Open(keyPEM)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	fresh, err := generate()
	if err != nil {
		return "", err
	}
	sealedFresh, serr := secrets.Seal(fresh)
	if serr != nil {
		return "", serr
	}
	// ON CONFLICT: two issuances starting together must not create two
	// accounts, and the loser should use the winner's key rather than fail.
	err = s.Pool.QueryRow(ctx, `
		INSERT INTO acme_account (tenant_id, directory, email, key_pem)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id, directory, email) DO UPDATE SET email=EXCLUDED.email
		RETURNING key_pem`, tenant, directory, email, sealedFresh).Scan(&keyPEM)
	if err != nil {
		return "", err
	}
	return secrets.Open(keyPEM)
}

// ---------------------------------------------------------------- attempts

func (s *Store) StartAttempt(ctx context.Context, certID int64, staging bool) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx,
		`INSERT INTO acme_attempt (certificate_id, staging) VALUES ($1,$2) RETURNING id`,
		certID, staging).Scan(&id)
	return id, err
}

func (s *Store) FinishAttempt(ctx context.Context, id int64, ok bool, errMsg, transcript string) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE acme_attempt SET finished_at=now(), ok=$2, error=$3, transcript=$4 WHERE id=$1`,
		id, ok, errMsg, transcript)
	return err
}

type Attempt struct {
	ID         int64   `json:"id"`
	StartedAt  string  `json:"started_at"`
	FinishedAt *string `json:"finished_at"`
	OK         bool    `json:"ok"`
	Staging    bool    `json:"staging"`
	Error      string  `json:"error"`
	Transcript string  `json:"transcript"`
}

func (s *Store) Attempts(ctx context.Context, certID int64, limit int) ([]Attempt, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, to_char(started_at,'YYYY-MM-DD HH24:MI:SS'),
		       to_char(finished_at,'YYYY-MM-DD HH24:MI:SS'), ok, staging, error, transcript
		FROM acme_attempt WHERE certificate_id=$1 ORDER BY started_at DESC LIMIT $2`, certID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Attempt{}
	for rows.Next() {
		var a Attempt
		if err := rows.Scan(&a.ID, &a.StartedAt, &a.FinishedAt, &a.OK,
			&a.Staging, &a.Error, &a.Transcript); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// --------------------------------------------------------------- material

// CreateACMECertificate reserves the row before issuance starts, so a failed
// attempt still leaves something to attach the transcript to. A certificate
// that failed to issue and left no trace is the hardest kind to debug.
func (s *Store) CreateACMECertificate(ctx context.Context, tenant int64, name string, domains []string, email string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO certificate (tenant_id, nice_name, provider, domain_names, le_email, state)
		VALUES ($1,$2,'letsencrypt',$3,$4,'requested') RETURNING id`,
		tenant, name, domains, email).Scan(&id)
	return id, friendly(err)
}

func (s *Store) StoreIssued(ctx context.Context, id int64, certPEM, chainPEM, keyPEM,
	issuer, serial string, notBefore, notAfter, renewAfter time.Time) error {
	sealedKey, serr := secrets.Seal(keyPEM)
	if serr != nil {
		return serr
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE certificate SET cert_pem=$2, chain_pem=$3, key_ref=$4, issuer=$5, serial=$6,
		       not_before=$7, expires_on=$8, renew_after=$9, state='issued',
		       last_error='', attempts=0, updated_at=now()
		WHERE id=$1`, id, certPEM, chainPEM, sealedKey, issuer, serial, notBefore, notAfter, renewAfter)
	return err
}

func (s *Store) MarkCertFailed(ctx context.Context, id int64, msg string) error {
	// Back off on repeated failure. Hammering a CA that is rate limiting is
	// how a temporary problem becomes a week-long one.
	_, err := s.Pool.Exec(ctx, `
		UPDATE certificate
		SET last_error=$2, attempts=attempts+1, updated_at=now(),
		    state = CASE WHEN cert_pem='' THEN 'failed' ELSE state END,
		    renew_after = now() + (least(attempts+1, 6) * interval '2 hours')
		WHERE id=$1`, id, msg)
	return err
}

// DueForRenewal returns what should be attempted now. Certificates already
// failing repeatedly are included only once their backoff has passed.
func (s *Store) DueForRenewal(ctx context.Context) ([]int64, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id FROM certificate
		WHERE provider='letsencrypt' AND auto_renew
		  AND (renew_after IS NULL OR renew_after <= now())
		  AND state <> 'revoked'
		ORDER BY expires_on NULLS FIRST LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

type CertRequest struct {
	ID      int64
	Tenant  int64
	Name    string
	Domains []string
	Email   string
}

func (s *Store) CertRequest(ctx context.Context, id int64) (*CertRequest, error) {
	var c CertRequest
	err := s.Pool.QueryRow(ctx,
		`SELECT id, tenant_id, nice_name, domain_names, le_email FROM certificate WHERE id=$1`,
		id).Scan(&c.ID, &c.Tenant, &c.Name, &c.Domains, &c.Email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

// MarkRehearsed records a successful staging run.
//
// A dry run deliberately stores no material, and the row used to stay at
// "requested" forever as a result -- so a rehearsal that WORKED looked
// exactly like a request that hung. The distinction matters: one means
// "go ahead for real", the other means "something is wrong".
func (s *Store) MarkRehearsed(ctx context.Context, id int64) error {
	ct, err := s.Pool.Exec(ctx, `
		UPDATE certificate
		SET state='rehearsed', last_error='', updated_at=now()
		WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
