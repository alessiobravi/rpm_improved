package store

import (
	"context"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"strings"
)

// SMTPSettings is the mail relay, as the panel shows it.
//
// The password is never part of this: a secret that reaches a browser
// is a secret that leaks, even to its owner. HasPassword says whether
// one is set, which is the only thing a form needs to know.
type SMTPSettings struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	HasPassword bool   `json:"has_password"`
	From        string `json:"from_addr"`
	Security    string `json:"security"`
	SkipVerify  bool   `json:"skip_verify"`
	HELO        string `json:"helo"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

func (s *Store) SMTPGet(ctx context.Context, tenant int64) (*SMTPSettings, error) {
	var o SMTPSettings
	var pw string
	err := s.Pool.QueryRow(ctx, `
		SELECT host, port, username, password, from_addr, security,
		       skip_verify, helo, to_char(updated_at,'YYYY-MM-DD HH24:MI')
		FROM smtp_settings WHERE tenant_id=$1`, tenant).
		Scan(&o.Host, &o.Port, &o.Username, &pw, &o.From, &o.Security,
			&o.SkipVerify, &o.HELO, &o.UpdatedAt)
	if err != nil {
		// Nothing stored yet is not a failure; it is the starting state.
		return &SMTPSettings{Port: 587, Security: "starttls"}, nil
	}
	o.HasPassword = pw != ""
	return &o, nil
}

// SMTPPassword reads the stored password, for the sender only. It is
// never put on an API response.
func (s *Store) SMTPPassword(ctx context.Context, tenant int64) (string, error) {
	var pw string
	if err := s.Pool.QueryRow(ctx,
		`SELECT password FROM smtp_settings WHERE tenant_id=$1`, tenant).Scan(&pw); err != nil {
		return "", nil
	}
	return secrets.Open(pw)
}

// SMTPSave stores the relay. An empty password leaves the stored one
// alone, so saving the form without retyping it does not wipe it.
func (s *Store) SMTPSave(ctx context.Context, tenant int64, in SMTPSettings, password string, clearPassword bool) error {
	in.Host = strings.TrimSpace(in.Host)
	in.From = strings.TrimSpace(in.From)
	if in.Host != "" && in.From == "" {
		return fmt.Errorf("a relay needs an address to send from, or every message is refused")
	}
	if in.From != "" && !strings.Contains(in.From, "@") {
		return fmt.Errorf("%q is not an email address", in.From)
	}
	if in.Port < 1 || in.Port > 65535 {
		return fmt.Errorf("port %d is not a port", in.Port)
	}
	switch in.Security {
	case "starttls", "implicit", "none":
	default:
		return fmt.Errorf("security must be starttls, implicit or none")
	}
	// A password with no username reaches no server, and a username
	// with no password fails the AUTH it just offered.
	if in.Username != "" && password == "" && !clearPassword {
		var has bool
		_ = s.Pool.QueryRow(ctx,
			`SELECT password <> '' FROM smtp_settings WHERE tenant_id=$1`,
			tenant).Scan(&has)
		if !has {
			return fmt.Errorf("a username was given with no password")
		}
	}

	// An empty password leaves the stored one alone, so saving the form
	// without retyping it does not silently wipe it.
	keep := true
	if clearPassword || password != "" {
		keep = false
	}

	sealedPW, serr := secrets.Seal(password)
	if serr != nil {
		return serr
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO smtp_settings
		  (tenant_id, host, port, username, password, from_addr, security,
		   skip_verify, helo, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now())
		ON CONFLICT (tenant_id) DO UPDATE SET
		  host=$2, port=$3, username=$4,
		  password = CASE WHEN $10 THEN smtp_settings.password ELSE $5 END,
		  from_addr=$6, security=$7, skip_verify=$8, helo=$9, updated_at=now()`,
		tenant, in.Host, in.Port, in.Username, sealedPW, in.From, in.Security,
		in.SkipVerify, in.HELO, keep)
	return err
}
