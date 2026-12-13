package store

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ClientCA is a certificate authority whose certificates this fleet will
// accept from clients.
type ClientCA struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Subject     string  `json:"subject"`
	NotAfter    *string `json:"not_after,omitempty"`
	Fingerprint string  `json:"fingerprint"`
	HasCRL      bool    `json:"has_crl"`
	HostCount   int     `json:"host_count"`
	// DaysLeft is negative once the CA has expired. Surfaced because a CA
	// expiring takes every host using it down at the same moment, and
	// nobody watches a file they uploaded two years ago.
	DaysLeft *int `json:"days_left,omitempty"`
}

func (s *Store) ClientCAs(ctx context.Context, tenant int64) ([]ClientCA, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT c.id, c.name, c.subject, c.not_after, c.fingerprint, c.crl_pem <> '',
		       (SELECT count(*) FROM proxy_host h WHERE h.client_ca_id = c.id)
		FROM client_ca c WHERE c.tenant_id=$1 ORDER BY lower(c.name)`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClientCA{}
	for rows.Next() {
		var c ClientCA
		var na *time.Time
		if err := rows.Scan(&c.ID, &c.Name, &c.Subject, &na, &c.Fingerprint,
			&c.HasCRL, &c.HostCount); err != nil {
			return nil, err
		}
		if na != nil {
			s := na.UTC().Format(time.RFC3339)
			c.NotAfter = &s
			d := int(time.Until(*na).Hours() / 24)
			c.DaysLeft = &d
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type ClientCAIn struct {
	Name    string `json:"name"`
	CertPEM string `json:"cert_pem"`
	CRLPEM  string `json:"crl_pem"`
}

// SaveClientCA parses before storing.
//
// A CA that does not parse, or that is not a CA at all, would be accepted
// by the database and rejected by nginx at the next apply -- failing it
// for every host, with an error naming a generated file. Everything
// checkable is checked here.
func (s *Store) SaveClientCA(ctx context.Context, tenant, id int64, in ClientCAIn) (int64, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return 0, errors.New("give this authority a name you will recognise later")
	}
	block, _ := pem.Decode([]byte(in.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return 0, errors.New("that is not a PEM certificate")
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, fmt.Errorf("that certificate does not parse: %w", err)
	}
	if !crt.IsCA {
		return 0, errors.New(
			"that certificate is not a certificate authority, so nothing can be signed by " +
				"it. Upload the issuing CA, not a server or client certificate")
	}
	if time.Now().After(crt.NotAfter) {
		return 0, fmt.Errorf(
			"that authority expired on %s. nginx would load it and then reject every client",
			crt.NotAfter.Format("2 January 2006"))
	}
	if in.CRLPEM != "" {
		if b, _ := pem.Decode([]byte(in.CRLPEM)); b == nil {
			return 0, errors.New("the revocation list is not PEM")
		}
	}
	sum := sha256.Sum256(crt.Raw)
	fp := hex.EncodeToString(sum[:])

	if id == 0 {
		err = s.Pool.QueryRow(ctx, `
			INSERT INTO client_ca (tenant_id, name, cert_pem, subject, not_after, fingerprint, crl_pem)
			VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			tenant, in.Name, in.CertPEM, crt.Subject.String(), crt.NotAfter, fp, in.CRLPEM).Scan(&id)
		return id, friendly(err)
	}
	ct, err := s.Pool.Exec(ctx, `
		UPDATE client_ca SET name=$3, cert_pem=$4, subject=$5, not_after=$6, fingerprint=$7, crl_pem=$8
		WHERE id=$1 AND tenant_id=$2`,
		id, tenant, in.Name, in.CertPEM, crt.Subject.String(), crt.NotAfter, fp, in.CRLPEM)
	if err != nil {
		return 0, friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return 0, ErrNotFound
	}
	return id, nil
}

func (s *Store) DeleteClientCA(ctx context.Context, tenant, id int64) error {
	var used int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM proxy_host WHERE client_ca_id=$1`, id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return fmt.Errorf(
			"%d host(s) require a client certificate from this authority; they would stop "+
				"accepting anyone. Change them first", used)
	}
	ct, err := s.Pool.Exec(ctx, `DELETE FROM client_ca WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
