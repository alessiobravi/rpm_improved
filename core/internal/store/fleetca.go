package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
)

// The authority that lets a proxy and this control plane recognise each
// other.
//
// ADR-005 asks for mTLS on that link and nothing issued the material
// for it, so entrypoint.sh fell back to -insecure and the fleet
// transport was unauthenticated in practice. One authority per tenant,
// created the first time a frontend is enrolled.

type FleetCredentials struct {
	CAPEM   string `json:"ca_pem"`
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

func pemBlock(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func newKey() (*ecdsa.PrivateKey, string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, "", err
	}
	return k, pemBlock("EC PRIVATE KEY", der), nil
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// FleetCA returns this tenant's authority, creating it on first use.
// The control plane's own client certificate is issued at the same
// moment so the pair can never disagree about which CA is current.
func (s *Store) FleetCA(ctx context.Context, tenant int64) (caCert, caKey, cliCert, cliKey string, err error) {
	err = s.Pool.QueryRow(ctx,
		`SELECT cert_pem, key_pem, client_cert, client_key FROM fleet_ca WHERE tenant_id=$1`,
		tenant).Scan(&caCert, &caKey, &cliCert, &cliKey)
	if err == nil {
		if caKey, err = secrets.Open(caKey); err != nil {
			return "", "", "", "", err
		}
		if cliKey != "" {
			if cliKey, err = secrets.Open(cliKey); err != nil {
				return "", "", "", "", err
			}
		}
		return caCert, caKey, cliCert, cliKey, nil
	}

	// Create it. Ten years: this signs machines in one fleet, and an
	// authority that expires in the middle of an incident helps nobody.
	key, keyPEM, err := newKey()
	if err != nil {
		return "", "", "", "", err
	}
	sn, err := serial()
	if err != nil {
		return "", "", "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "RPM Improved fleet CA"},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", "", "", err
	}
	certPEM := pemBlock("CERTIFICATE", der)

	cCert, cKey, err := issueFrom(certPEM, keyPEM, "rpm-core", nil, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return "", "", "", "", err
	}
	sealedCA, err := secrets.Seal(keyPEM)
	if err != nil {
		return "", "", "", "", err
	}
	sealedCli, err := secrets.Seal(cKey)
	if err != nil {
		return "", "", "", "", err
	}
	if _, err = s.Pool.Exec(ctx, `
		INSERT INTO fleet_ca (tenant_id, cert_pem, key_pem, client_cert, client_key)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id) DO NOTHING`,
		tenant, certPEM, sealedCA, cCert, sealedCli); err != nil {
		return "", "", "", "", err
	}
	return certPEM, keyPEM, cCert, cKey, nil
}

// issueFrom signs a leaf certificate with the authority given.
func issueFrom(caCertPEM, caKeyPEM, cn string, hosts []string, usage x509.ExtKeyUsage) (string, string, error) {
	blk, _ := pem.Decode([]byte(caCertPEM))
	if blk == nil {
		return "", "", fmt.Errorf("the stored CA certificate is not PEM")
	}
	caCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", "", err
	}
	kblk, _ := pem.Decode([]byte(caKeyPEM))
	if kblk == nil {
		return "", "", fmt.Errorf("the stored CA key is not PEM")
	}
	caKey, err := x509.ParseECPrivateKey(kblk.Bytes)
	if err != nil {
		return "", "", err
	}
	key, keyPEM, err := newKey()
	if err != nil {
		return "", "", err
	}
	sn, err := serial()
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		// Two years. Long enough not to be a chore, short enough that a
		// certificate for a machine nobody can find eventually stops
		// being usable.
		NotAfter:    time.Now().AddDate(2, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return "", "", err
	}
	return pemBlock("CERTIFICATE", der), keyPEM, nil
}

// IssueAgentCredentials mints what one proxy needs to be trusted. The
// agent URL supplies the names the certificate must carry: a
// certificate whose subject does not match the address the control
// plane dials is a connection that fails for a reason nobody enjoys
// diagnosing.
func (s *Store) IssueAgentCredentials(ctx context.Context, tenant int64, name, agentURL string) (*FleetCredentials, error) {
	caCert, caKey, _, _, err := s.FleetCA(ctx, tenant)
	if err != nil {
		return nil, err
	}
	hosts := []string{"localhost", "127.0.0.1"}
	if u, uerr := url.Parse(strings.TrimSpace(agentURL)); uerr == nil && u.Host != "" {
		h := u.Hostname()
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	cert, key, err := issueFrom(caCert, caKey, name, hosts, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	return &FleetCredentials{CAPEM: caCert, CertPEM: cert, KeyPEM: key}, nil
}
