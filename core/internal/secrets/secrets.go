// Package secrets encrypts the values this product stores that are
// secrets in their own right: TLS private keys, the ACME account key,
// two-factor seeds, the relay password, a webhook secret, a licence
// key.
//
// What this protects against, and what it does not, is worth being
// exact about. The key lives in the environment, beside the compose
// file. So this protects a database dump, a backup archive, a
// replica, and a disk or volume that leaves the building -- all of
// which routinely travel further than the host does. It does not
// protect against somebody who already has the running host, because
// they can read the environment of the process. Anyone who needs that
// boundary wants the key in a KMS or an HSM, and this is the seam
// where that would go.
//
// Values are stored as text with a marker, so an encrypted and a
// plaintext value can sit in the same column while an existing
// installation is being converted. Open passes anything unmarked
// straight through, which is what makes the upgrade invisible.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// The marker is deliberately not valid base64 on its own and not a
// prefix any PEM, licence key or TOTP seed can start with.
const marker = "rpmenc.v1."

var (
	aead    cipher.AEAD
	enabled bool
)

// ErrNoKey is returned by Open when a value is encrypted and no key
// has been configured -- a wrong or missing key must be loud, never a
// silent empty string in place of somebody's private key.
var ErrNoKey = errors.New(
	"this value is encrypted and DATA_ENCRYPTION_KEY is not set or does not match")

// Init prepares encryption from a base64 32-byte key. An empty key
// leaves encryption off: Seal then stores plaintext, and Open still
// reads anything already encrypted if a key arrives later.
func Init(b64 string) error {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		enabled = false
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return fmt.Errorf("DATA_ENCRYPTION_KEY is not valid base64: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf(
			"DATA_ENCRYPTION_KEY must decode to 32 bytes, got %d; generate one with `openssl rand -base64 32`",
			len(raw))
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	aead, enabled = g, true
	return nil
}

// Enabled reports whether values will be encrypted on write.
func Enabled() bool { return enabled }

// Seal encrypts a value for storage. An empty value stays empty: a
// column that holds nothing should still read as nothing, not as a
// ciphertext of "".
func Seal(plain string) (string, error) {
	if plain == "" || !enabled {
		return plain, nil
	}
	if IsSealed(plain) {
		return plain, nil // already done; sealing twice is a bug, not a feature
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nonce, nonce, []byte(plain), nil)
	return marker + base64.StdEncoding.EncodeToString(ct), nil
}

// Open decrypts a stored value, and returns anything unmarked
// unchanged -- which is how a database written before encryption was
// turned on keeps working.
func Open(stored string) (string, error) {
	if !IsSealed(stored) {
		return stored, nil
	}
	if !enabled {
		return "", ErrNoKey
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, marker))
	if err != nil {
		return "", fmt.Errorf("stored value is damaged: %w", err)
	}
	if len(raw) < aead.NonceSize() {
		return "", errors.New("stored value is too short to be valid")
	}
	out, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], nil)
	if err != nil {
		return "", ErrNoKey
	}
	return string(out), nil
}

// IsSealed reports whether a stored value is encrypted.
func IsSealed(v string) bool { return strings.HasPrefix(v, marker) }

// MustOpen is deliberately absent.
//
// It used to exist and returned "" when a value could not be opened,
// without a word. Six callers used it and five forgot that an empty
// string then meant either "not configured" or "we could not read
// this", which are opposite facts. The consequences ranged from a
// GeoIP database that stopped updating while country rules kept
// enforcing on ageing data, to alert secrets that silently emptied --
// the one fault that hides all the others -- to ten HTTPS sites
// rendered as plain HTTP by a single CLI apply.
//
// Open returns an error. Every caller handles it, and the compiler
// is what makes sure of that rather than anybody remembering.
