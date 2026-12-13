package auth

import (
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Identity is what the WebAuthn library needs to know about a user. The handle
// is the numeric id, never the email: a credential must survive an address
// change, and the handle is visible to the authenticator.
type Identity struct {
	ID          int64
	Email       string
	DisplayName string
	Creds       []webauthn.Credential
}

func (u *Identity) WebAuthnID() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(u.ID))
	return b
}
func (u *Identity) WebAuthnName() string                       { return u.Email }
func (u *Identity) WebAuthnDisplayName() string                { return u.DisplayName }
func (u *Identity) WebAuthnCredentials() []webauthn.Credential { return u.Creds }

// NewWebAuthn builds the relying party. The RP ID must be the registration-
// scoped domain, and the origin must match exactly what the browser sends --
// get either wrong and every ceremony fails with an opaque error, so both are
// explicit configuration rather than guesses from the request.
func NewWebAuthn(rpID, origin, displayName string) (*webauthn.WebAuthn, error) {
	if rpID == "" || origin == "" {
		return nil, fmt.Errorf("webauthn needs an RP ID and an origin")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("origin %q is not a URL", origin)
	}
	host := u.Hostname()
	if host != rpID && !strings.HasSuffix(host, "."+rpID) {
		return nil, fmt.Errorf("origin host %q is not within RP ID %q", host, rpID)
	}
	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: displayName,
		RPOrigins:     []string{strings.TrimRight(origin, "/")},
	})
}
