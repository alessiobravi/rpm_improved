package store

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"strings"
	"time"
)

// RenameCertificate changes only the label.
//
// Almost nothing about a certificate is editable: the CA signed the
// material and the domains are inside the signature. The name is ours,
// it is what every screen shows, and "my-cert-2" three renewals later
// is a real annoyance — so that one field can change.
func (s *Store) RenameCertificate(ctx context.Context, tenant, id int64, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("a certificate needs a name")
	}
	if len(name) > 200 {
		return fmt.Errorf("that name is too long")
	}
	tag, err := s.Pool.Exec(ctx,
		`UPDATE certificate SET nice_name=$3 WHERE tenant_id=$1 AND id=$2`, tenant, id, name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ReplaceCertificateMaterial swaps the key and chain of an UPLOADED
// certificate, keeping its id.
//
// Keeping the id is the whole point: every host already attached to it
// picks the new material up at the next apply, with nothing to
// re-attach. Refused for an ACME certificate, which has its own renewal
// path and would be overwritten by it at the next run.
func (s *Store) ReplaceCertificateMaterial(ctx context.Context, tenant, id int64, chain, key string) error {
	var provider string
	if err := s.Pool.QueryRow(ctx,
		`SELECT provider FROM certificate WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&provider); err != nil {
		return ErrNotFound
	}
	if provider == "letsencrypt" {
		return fmt.Errorf("this certificate is issued by Let's Encrypt; use Renew instead, " +
			"or the next renewal would overwrite whatever is uploaded here")
	}
	// Same validation the upload path runs: a chain that is not PEM, a
	// key that belongs to a different certificate, or one that has
	// already expired must be refused here exactly as it is there.
	blk, _ := pem.Decode([]byte(chain))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return errors.New("the certificate is not valid PEM")
	}
	leaf, perr := x509.ParseCertificate(blk.Bytes)
	if perr != nil {
		return fmt.Errorf("the certificate could not be read: %w", perr)
	}
	kb, _ := pem.Decode([]byte(key))
	if kb == nil {
		return errors.New("the private key is not valid PEM")
	}
	pk, kerr := parseAnyKey(kb.Bytes)
	if kerr != nil {
		return fmt.Errorf("the private key could not be read: %w", kerr)
	}
	if !keyMatches(leaf, pk) {
		return errors.New("this private key does not belong to this certificate")
	}
	if time.Now().After(leaf.NotAfter) {
		return fmt.Errorf("this certificate expired on %s", leaf.NotAfter.Format("2 January 2006"))
	}
	sealed, serr := secrets.Seal(key)
	if serr != nil {
		return serr
	}
	_, uerr := s.Pool.Exec(ctx, `
		UPDATE certificate
		SET chain_pem=$3, key_ref=$4, expires_on=$5, issuer=$6, not_before=$7, state='issued'
		WHERE tenant_id=$1 AND id=$2`,
		tenant, id, chain, sealed, leaf.NotAfter.Format("2006-01-02"), leaf.Issuer.CommonName, leaf.NotBefore)
	return uerr
}
