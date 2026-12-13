package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Enrolment by token.
//
// The frontend generates its own key, sends only a certificate signing
// request, and proves it was invited with a token it was given out of
// band. Nothing secret travels back through the browser, and a token
// that leaks is useless after one use or fifteen minutes.

type EnrolmentToken struct {
	Token     string    `json:"token"`
	NodeName  string    `json:"node_name"`
	AgentURL  string    `json:"agent_url"`
	ExpiresAt time.Time `json:"expires_at"`
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// NewEnrolmentToken mints one. The name and address are bound into it
// so a token cannot be redirected at a different machine than the one
// the operator was adding.
func (s *Store) NewEnrolmentToken(ctx context.Context, tenant int64, name, agentURL string, ttl time.Duration) (*EnrolmentToken, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	exp := time.Now().Add(ttl)
	if _, err := s.Pool.Exec(ctx, `
		INSERT INTO enrolment_token (tenant_id, token_sha, node_name, agent_url, expires_at)
		VALUES ($1,$2,$3,$4,$5)`,
		tenant, hashToken(tok), name, agentURL, exp); err != nil {
		return nil, friendly(err)
	}
	return &EnrolmentToken{Token: tok, NodeName: name, AgentURL: agentURL, ExpiresAt: exp}, nil
}

var ErrEnrolment = errors.New("that enrolment token is not usable")

// RedeemEnrolment signs a CSR for the machine the token was issued
// for. The token is spent whether or not the signature succeeds: a
// token that can be retried is a token worth guessing at.
func (s *Store) RedeemEnrolment(ctx context.Context, token string, csrPEM string) (*FleetCredentials, string, error) {
	var tenant int64
	var name, agentURL string
	var used *time.Time
	var exp time.Time
	err := s.Pool.QueryRow(ctx, `
		SELECT tenant_id, node_name, agent_url, used_at, expires_at
		FROM enrolment_token WHERE token_sha=$1`, hashToken(token)).
		Scan(&tenant, &name, &agentURL, &used, &exp)
	if err != nil {
		return nil, "", ErrEnrolment
	}
	if used != nil {
		return nil, "", fmt.Errorf("%w: it has already been used", ErrEnrolment)
	}
	if time.Now().After(exp) {
		return nil, "", fmt.Errorf("%w: it expired at %s", ErrEnrolment, exp.UTC().Format(time.RFC3339))
	}
	if _, err := s.Pool.Exec(ctx,
		`UPDATE enrolment_token SET used_at=now() WHERE token_sha=$1`, hashToken(token)); err != nil {
		return nil, "", err
	}

	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil {
		return nil, "", errors.New("the certificate request is not PEM")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("the certificate request is unreadable: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("the certificate request is not signed by its own key: %w", err)
	}

	caCert, caKey, _, _, err := s.FleetCA(ctx, tenant)
	if err != nil {
		return nil, "", err
	}
	// The names come from the token, not from the request. A machine
	// asking to be called something else is the one case this has to
	// refuse without arguing about it.
	hosts := []string{"localhost", "127.0.0.1"}
	if u, uerr := url.Parse(strings.TrimSpace(agentURL)); uerr == nil && u.Hostname() != "" {
		hosts = append(hosts, u.Hostname())
	}
	cert, err := signCSR(caCert, caKey, csr, name, hosts)
	if err != nil {
		return nil, "", err
	}
	return &FleetCredentials{CAPEM: caCert, CertPEM: cert}, name, nil
}

func signCSR(caCertPEM, caKeyPEM string, csr *x509.CertificateRequest, cn string, hosts []string) (string, error) {
	cblk, _ := pem.Decode([]byte(caCertPEM))
	kblk, _ := pem.Decode([]byte(caKeyPEM))
	if cblk == nil || kblk == nil {
		return "", errors.New("the stored authority is not PEM")
	}
	caCert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return "", err
	}
	caKey, err := x509.ParseECPrivateKey(kblk.Bytes)
	if err != nil {
		return "", err
	}
	sn, err := serial()
	if err != nil {
		return "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	return pemBlock("CERTIFICATE", der), nil
}
