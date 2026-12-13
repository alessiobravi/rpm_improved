package store

import (
	"context"
	"errors"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"net/url"
	"strconv"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/notify"
)

type TargetView struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Target      string   `json:"target"`
	HasSecret   bool     `json:"has_secret"`
	Enabled     bool     `json:"enabled"`
	Events      []string `json:"events"`
	LastOKAt    *string  `json:"last_ok_at"`
	LastError   string   `json:"last_error"`
	LastErrorAt *string  `json:"last_error_at"`
}

func (s *Store) NotificationTargets(ctx context.Context, tenant int64) ([]notify.Target, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, kind, target, secret, events
		FROM notification_target WHERE tenant_id=$1 AND enabled`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []notify.Target{}
	for rows.Next() {
		var t notify.Target
		if err := rows.Scan(&t.ID, &t.Name, &t.Kind, &t.Target, &t.Secret, &t.Events); err != nil {
			return nil, err
		}
		// The worst one to lose quietly: this is the secret alerts are
		// delivered with. An empty one means they go unauthenticated or
		// not at all -- so the mechanism that would report every other
		// fault here is itself the one that fails without saying so.
		sec, oerr := secrets.Open(t.Secret)
		if oerr != nil {
			return nil, fmt.Errorf("reading the stored secret for notification target %q: %w", t.Name, oerr)
		}
		t.Secret = sec
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListTargets is for the panel. The secret is never returned -- only whether
// one is set -- because a secret that reaches a browser is a secret that
// leaks, even to its owner.
func (s *Store) ListTargets(ctx context.Context, tenant int64) ([]TargetView, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, kind, target, secret <> '', enabled, events,
		       to_char(last_ok_at,'YYYY-MM-DD HH24:MI:SS'), last_error,
		       to_char(last_error_at,'YYYY-MM-DD HH24:MI:SS')
		FROM notification_target WHERE tenant_id=$1 ORDER BY name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TargetView{}
	for rows.Next() {
		var t TargetView
		if err := rows.Scan(&t.ID, &t.Name, &t.Kind, &t.Target, &t.HasSecret,
			&t.Enabled, &t.Events, &t.LastOKAt, &t.LastError, &t.LastErrorAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

type TargetIn struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Target  string   `json:"target"`
	Secret  string   `json:"secret"`
	Enabled bool     `json:"enabled"`
	Events  []string `json:"events"`
}

func (s *Store) SaveTarget(ctx context.Context, tenant, id int64, in TargetIn) (int64, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Target = strings.TrimSpace(in.Target)
	if in.Name == "" || in.Target == "" {
		return 0, errors.New("a name and a destination are required")
	}
	// Whether a token is already stored, so an edit that leaves the
	// field blank keeps it rather than being refused.
	hasSecret := false
	if id > 0 {
		_ = s.Pool.QueryRow(ctx,
			`SELECT secret <> '' FROM notification_target WHERE tenant_id=$1 AND id=$2`,
			tenant, id).Scan(&hasSecret)
	}

	switch in.Kind {
	case "webhook":
		u, err := url.Parse(in.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return 0, errors.New("a webhook target must be an http or https URL")
		}
		if u.Scheme == "http" {
			// Not refused -- an internal relay on a private network is a
			// legitimate case -- but the alert body names hosts and
			// addresses, so it is worth saying out loud.
			// The caller surfaces this as a warning, not an error.
			_ = u
		}
	case "email":
		if !strings.Contains(in.Target, "@") {
			return 0, errors.New("that is not an email address")
		}
	case "telegram":
		// The chat id, which is a number and may be negative for a group.
		// Rejecting anything else here saves a delivery failure later
		// that reads as "chat not found" and explains nothing.
		if _, err := strconv.ParseInt(in.Target, 10, 64); err != nil {
			return 0, errors.New(
				"a Telegram target is a numeric chat id, not a name — " +
					"a group's is negative")
		}
		// The bot token lives in the secret, so a target with neither a
		// new token nor a stored one can never deliver.
		if in.Secret == "" && !hasSecret {
			return 0, errors.New("a Telegram destination needs a bot token")
		}
	default:
		return 0, errors.New("kind must be webhook, email or telegram")
	}
	if in.Events == nil {
		in.Events = []string{}
	}
	// Sealed, and "" stays "" so the CASE below that preserves an
	// unchanged secret keeps working.
	sealedSecret, serr := secrets.Seal(in.Secret)
	if serr != nil {
		return 0, serr
	}
	if id == 0 {
		err := s.Pool.QueryRow(ctx, `
			INSERT INTO notification_target (tenant_id, name, kind, target, secret, enabled, events)
			VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			tenant, in.Name, in.Kind, in.Target, sealedSecret, in.Enabled, in.Events).Scan(&id)
		return id, friendly(err)
	}
	// An empty secret on update means "leave it alone": the form never
	// receives the current one, so it cannot send it back.
	ct, err := s.Pool.Exec(ctx, `
		UPDATE notification_target SET name=$3, kind=$4, target=$5,
		  secret = CASE WHEN $6 = '' THEN secret ELSE $6 END,
		  enabled=$7, events=$8
		WHERE id=$1 AND tenant_id=$2`,
		id, tenant, in.Name, in.Kind, in.Target, sealedSecret, in.Enabled, in.Events)
	if err != nil {
		return 0, friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return 0, ErrNotFound
	}
	return id, nil
}

func (s *Store) DeleteTarget(ctx context.Context, tenant, id int64) error {
	ct, err := s.Pool.Exec(ctx,
		`DELETE FROM notification_target WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) TargetByID(ctx context.Context, tenant, id int64) (*notify.Target, error) {
	var t notify.Target
	err := s.Pool.QueryRow(ctx, `
		SELECT id, name, kind, target, secret, events
		FROM notification_target WHERE id=$1 AND tenant_id=$2`, id, tenant).
		Scan(&t.ID, &t.Name, &t.Kind, &t.Target, &t.Secret, &t.Events)
	if err != nil {
		return nil, ErrNotFound
	}
	sec, oerr := secrets.Open(t.Secret)
	if oerr != nil {
		return nil, fmt.Errorf("reading the stored secret for notification target %q: %w", t.Name, oerr)
	}
	t.Secret = sec
	return &t, nil
}

func (s *Store) RecordNotifyResult(ctx context.Context, id int64, err error) error {
	if err == nil {
		_, e := s.Pool.Exec(ctx,
			`UPDATE notification_target SET last_ok_at=now(), last_error='' WHERE id=$1`, id)
		return e
	}
	_, e := s.Pool.Exec(ctx,
		`UPDATE notification_target SET last_error=$2, last_error_at=now() WHERE id=$1`,
		id, err.Error())
	return e
}

// MarkNotified records that an alert has been sent, returning false if it
// already had been. One row per thing-and-threshold, so an alert fires once
// rather than on every tick.
func (s *Store) MarkNotified(ctx context.Context, tenant int64, key string) (bool, error) {
	ct, err := s.Pool.Exec(ctx, `
		INSERT INTO notification_sent (tenant_id, dedupe_key) VALUES ($1,$2)
		ON CONFLICT (tenant_id, dedupe_key) DO NOTHING`, tenant, key)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// PruneNotificationHistory forgets old marks so a condition that recurs
// months later alerts again rather than being suppressed forever.
func (s *Store) PruneNotificationHistory(ctx context.Context) {
	_, _ = s.Pool.Exec(ctx,
		`DELETE FROM notification_sent WHERE sent_at < now() - interval '90 days'`)
}
