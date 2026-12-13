package store

import (
	"context"
	"fmt"
	"time"
)

// Trial is an apply that reverts itself unless confirmed.
type Trial struct {
	RevisionID int64  `json:"revision_id"`
	PreviousID *int64 `json:"previous_id,omitempty"`
	ExpiresAt  string `json:"expires_at"`
	SecondsAt  int    `json:"seconds_left"`
}

func (s *Store) TrialArm(ctx context.Context, tenant, rev int64, prev *int64, seconds int) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO apply_trial (tenant_id, revision_id, previous_id, expires_at, created_at)
		VALUES ($1,$2,$3, now() + make_interval(secs => $4), now())
		ON CONFLICT (tenant_id) DO UPDATE SET
		  revision_id=$2, previous_id=$3,
		  expires_at = now() + make_interval(secs => $4), created_at=now()`,
		tenant, rev, prev, seconds)
	return err
}

func (s *Store) TrialGet(ctx context.Context, tenant int64) (*Trial, error) {
	var t Trial
	err := s.Pool.QueryRow(ctx, `
		SELECT revision_id, previous_id,
		       to_char(expires_at,'YYYY-MM-DD HH24:MI:SS'),
		       GREATEST(0, EXTRACT(EPOCH FROM (expires_at - now()))::int)
		FROM apply_trial WHERE tenant_id=$1`, tenant).
		Scan(&t.RevisionID, &t.PreviousID, &t.ExpiresAt, &t.SecondsAt)
	if err != nil {
		return nil, nil
	}
	return &t, nil
}

func (s *Store) TrialClear(ctx context.Context, tenant int64) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM apply_trial WHERE tenant_id=$1`, tenant)
	return err
}

// TrialsDue returns every trial whose time is up, across tenants.
func (s *Store) TrialsDue(ctx context.Context) (map[int64]Trial, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT tenant_id, revision_id, previous_id FROM apply_trial
		WHERE expires_at <= now()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Trial{}
	for rows.Next() {
		var tid int64
		var t Trial
		if err := rows.Scan(&tid, &t.RevisionID, &t.PreviousID); err != nil {
			return nil, err
		}
		out[tid] = t
	}
	return out, rows.Err()
}

// LastLiveBefore is what a trial would roll back to.
func (s *Store) LastLiveBefore(ctx context.Context, tenant, rev int64) (*int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `
		SELECT id FROM config_revision
		WHERE tenant_id=$1 AND id < $2 AND state IN ('live', 'superseded')
		ORDER BY id DESC LIMIT 1`, tenant, rev).Scan(&id)
	if err != nil {
		return nil, nil
	}
	return &id, nil
}

var _ = time.Second

// TrialSettings is how long a trial runs here, and whether one is
// offered at all.
type TrialSettings struct {
	Enabled bool `json:"trial_enabled"`
	Seconds int  `json:"trial_seconds"`
}

func (s *Store) TrialSettingsGet(ctx context.Context, tenant int64) TrialSettings {
	t := TrialSettings{Enabled: true, Seconds: 300}
	_ = s.Pool.QueryRow(ctx,
		`SELECT trial_enabled, trial_seconds FROM tenant_setting WHERE tenant_id=$1`,
		tenant).Scan(&t.Enabled, &t.Seconds)
	return t
}

func (s *Store) TrialSettingsSave(ctx context.Context, tenant int64, in TrialSettings) error {
	if in.Seconds < 15 || in.Seconds > 3600 {
		return fmt.Errorf("a trial runs for 15 to 3600 seconds, not %d", in.Seconds)
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO tenant_setting (tenant_id, trial_enabled, trial_seconds)
		VALUES ($1,$2,$3)
		ON CONFLICT (tenant_id) DO UPDATE
		  SET trial_enabled=$2, trial_seconds=$3`, tenant, in.Enabled, in.Seconds)
	return err
}
