// Package enrol fetches this node's certificate using a token.
//
// The key is generated here and never leaves: only a certificate
// signing request goes to the control plane, and only a signed
// certificate comes back. A token seen by somebody else buys them one
// signature, for a name and address the operator already chose, for
// fifteen minutes.
package enrol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type result struct {
	CAPEM    string `json:"ca_pem"`
	CertPEM  string `json:"cert_pem"`
	NodeName string `json:"node_name"`
	Error    string `json:"error"`
}

// Run writes ca.crt, tls.crt and tls.key into dir. Each file is written
// to a temporary name and renamed, because a half-written set is worse
// than none: the agent would start, fail its handshake, and look like a
// network fault.
func Run(ctx context.Context, coreURL, token, dir string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "rpm-proxy"}}, key)
	if err != nil {
		return err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	body, _ := json.Marshal(map[string]string{"token": token, "csr": string(csrPEM)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		coreURL+"/api/v1/enrol", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the control plane at %s: %w", coreURL, err)
	}
	defer resp.Body.Close()

	var out result
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		if out.Error != "" {
			return fmt.Errorf("the control plane refused the token: %s", out.Error)
		}
		return fmt.Errorf("the control plane refused the token (HTTP %d)", resp.StatusCode)
	}
	if out.CAPEM == "" || out.CertPEM == "" {
		return fmt.Errorf("the control plane returned nothing usable")
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		body []byte
		mode os.FileMode
	}{
		{"ca.crt", []byte(out.CAPEM), 0o644},
		{"tls.crt", []byte(out.CertPEM), 0o644},
		{"tls.key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600},
	} {
		tmp := filepath.Join(dir, f.name+".new")
		if err := os.WriteFile(tmp, f.body, f.mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(dir, f.name)); err != nil {
			return err
		}
	}
	return nil
}
