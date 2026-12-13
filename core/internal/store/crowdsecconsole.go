package store

import (
	"context"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
)

// CSConsole is the CrowdSec console enrolment and the collections the
// operator has chosen, as the panel sees them.
type CSConsole struct {
	HasKey      bool       `json:"has_key"`
	EnrollName  string     `json:"enroll_name"`
	Collections []string   `json:"collections"`
	EnrolledAt  *time.Time `json:"enrolled_at,omitempty"`
	AppliedAt   *time.Time `json:"applied_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

func (s *Store) CSConsoleGet(ctx context.Context, tenant int64) (*CSConsole, error) {
	var c CSConsole
	var key string
	err := s.Pool.QueryRow(ctx, `
		SELECT enroll_key, enroll_name, collections, enrolled_at, applied_at, last_error
		FROM crowdsec_console WHERE tenant_id=$1`, tenant).
		Scan(&key, &c.EnrollName, &c.Collections, &c.EnrolledAt, &c.AppliedAt, &c.LastError)
	if err != nil {
		// Never configured is an ordinary state. The defaults match the
		// collections the image installed before this was settable, so
		// an upgrade changes nothing until somebody chooses otherwise.
		return &CSConsole{
			EnrollName: "rpm-improved",
			Collections: []string{
				"crowdsecurity/nginx",
				"crowdsecurity/base-http-scenarios",
			},
		}, nil
	}
	c.HasKey = key != ""
	return &c, nil
}

// CSConsoleSave keeps the stored key when the caller sends none, so
// that changing the collections does not wipe the enrolment.
func (s *Store) CSConsoleSave(ctx context.Context, tenant int64,
	key, name string, collections []string) error {

	name = strings.TrimSpace(name)
	if name == "" {
		name = "rpm-improved"
	}
	if collections == nil {
		collections = []string{}
	}
	sealed, err := secrets.Seal(strings.TrimSpace(key))
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `
		INSERT INTO crowdsec_console (tenant_id, enroll_key, enroll_name, collections)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id) DO UPDATE SET
		  enroll_key = CASE WHEN EXCLUDED.enroll_key = '' THEN crowdsec_console.enroll_key
		                    ELSE EXCLUDED.enroll_key END,
		  enroll_name = EXCLUDED.enroll_name,
		  collections = EXCLUDED.collections`,
		tenant, sealed, name, collections)
	return err
}

// CSConsoleKey returns the enrolment key in the clear, for the one
// caller that writes the desired state out to the container.
func (s *Store) CSConsoleKey(ctx context.Context, tenant int64) (string, error) {
	var key string
	if err := s.Pool.QueryRow(ctx,
		`SELECT enroll_key FROM crowdsec_console WHERE tenant_id=$1`, tenant).
		Scan(&key); err != nil {
		return "", nil
	}
	return secrets.Open(key)
}

// CSConsoleForget clears the enrolment, leaving the collections alone.
func (s *Store) CSConsoleForget(ctx context.Context, tenant int64) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE crowdsec_console
		SET enroll_key='', enrolled_at=NULL, last_error=''
		WHERE tenant_id=$1`, tenant)
	return err
}
