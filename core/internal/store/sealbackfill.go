package store

import (
	"context"
	"fmt"

	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
)

// sealed is every column that holds a secret in its own right, with
// the table it lives in. Password hashes are deliberately absent:
// they are already one-way, and encrypting a hash protects nothing
// while making it impossible to verify a login without the key.
var sealed = []struct{ table, col, pk string }{
	{"certificate", "key_ref", "id"},         // TLS private keys
	{"acme_account", "key_pem", "tenant_id"}, // the ACME account key
	{"app_user", "totp_secret", "id"},        // two-factor seeds
	{"geoip_source", "licence_key", "tenant_id"},
	{"notification_target", "secret", "id"},
	{"smtp_settings", "password", "tenant_id"},
}

// SealExisting encrypts any rows still holding a secret in plaintext.
//
// Run at start, after the migrations. It is safe to run on every
// start and on a database that is already converted: a value that is
// already sealed is skipped, and with no key configured it does
// nothing at all.
//
// It is deliberately not a migration. A migration that half-applies
// leaves a table where some rows need a key and some do not, with no
// record of which -- and the one thing worse than an unencrypted
// private key is one nobody can read back.
func (s *Store) SealExisting(ctx context.Context) (int, error) {
	if !secrets.Enabled() {
		return 0, nil
	}
	total := 0
	for _, c := range sealed {
		rows, err := s.Pool.Query(ctx, fmt.Sprintf(
			`SELECT %s, %s FROM %s WHERE %s <> ''`, c.pk, c.col, c.table, c.col))
		if err != nil {
			// A table that is not there yet is not a failure: this
			// runs on installations of every age.
			continue
		}
		type row struct {
			id  int64
			val string
		}
		var todo []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.val); err != nil {
				rows.Close()
				return total, err
			}
			if !secrets.IsSealed(r.val) {
				todo = append(todo, r)
			}
		}
		rows.Close()

		for _, r := range todo {
			enc, err := secrets.Seal(r.val)
			if err != nil {
				return total, err
			}
			if _, err := s.Pool.Exec(ctx, fmt.Sprintf(
				`UPDATE %s SET %s=$2 WHERE %s=$1`, c.table, c.col, c.pk),
				r.id, enc); err != nil {
				return total, err
			}
			total++
		}
	}
	return total, nil
}
