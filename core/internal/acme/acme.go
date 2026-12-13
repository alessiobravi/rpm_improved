// Package acme issues and renews certificates over ACME.
//
// HTTP-01 only for now. The challenge is answered by the control plane rather
// than by whichever proxy happens to hold the site: proxies forward
// /.well-known/acme-challenge/ here, so any node can answer for any domain.
// That is what makes issuance work while a site is being moved between
// proxies, or served from several at once.
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	dnsprov "github.com/alessiobravi/rpm_improved/core/internal/acme/dns"
	"golang.org/x/crypto/acme"
)

// LetsEncrypt is the production directory; Staging has far looser rate limits
// and issues untrusted certificates. Rehearse against Staging: the production
// limit is per registered domain per week, and burning it is a seven-day
// outage you cannot talk your way out of.
const (
	LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"
	Staging     = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Store is what the issuer needs from the database.
type Store interface {
	PutChallenge(ctx context.Context, token, keyauth, domain string, ttl time.Duration) error
	DeleteChallenge(ctx context.Context, token string) error
}

type Issuer struct {
	Directory  string
	Email      string
	AccountKey crypto.Signer
	Store      Store
	// Log receives the transcript. Every attempt is kept, because "why did
	// this not renew?" is asked after the certificate has already expired.
	Log func(format string, args ...any)
	// DNS, when set, switches the whole order to DNS-01. Nil means
	// HTTP-01, which is the right default: it needs no credentials and
	// cannot be misconfigured into changing someone's DNS.
	DNS dnsprov.Provider
	// KeyType is ecdsa (the default), rsa2048 or rsa4096. ECDSA unless
	// something old needs otherwise: smaller, faster, and accepted
	// everywhere current.
	KeyType string
	// PropagationTimeout bounds the wait for the TXT record to become
	// visible. Zero means five minutes.
	PropagationTimeout time.Duration
}

type Result struct {
	CertPEM   string
	ChainPEM  string
	KeyPEM    string
	Expires   time.Time
	NotBefore time.Time
	Issuer    string
	Serial    string
}

func NewAccountKey() (string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b})), nil
}

func ParseAccountKey(pemStr string) (crypto.Signer, error) {
	blk, _ := pem.Decode([]byte(pemStr))
	if blk == nil {
		return nil, fmt.Errorf("account key is not valid PEM")
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("account key is not usable for signing")
	}
	return signer, nil
}

func (i *Issuer) logf(f string, a ...any) {
	if i.Log != nil {
		i.Log(f, a...)
	}
}

// Issue runs a full order. Deliberately sequential and chatty: this is the
// operation people debug at two in the morning, and a terse failure is worth
// far less than the extra lines.
func (i *Issuer) Issue(ctx context.Context, domains []string) (*Result, error) {
	if len(domains) == 0 {
		return nil, fmt.Errorf("no domains")
	}
	wildcard := false
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			wildcard = true
		}
	}
	if wildcard && i.DNS == nil {
		return nil, fmt.Errorf(
			"this order contains a wildcard, which can only be proved with DNS-01: " +
				"configure a DNS provider for this tenant first. HTTP-01 cannot prove a " +
				"wildcard because there is no single host for the CA to fetch a token from")
	}
	c := &acme.Client{Key: i.AccountKey, DirectoryURL: i.Directory}

	i.logf("registering with %s", i.Directory)
	acct := &acme.Account{}
	if i.Email != "" {
		acct.Contact = []string{"mailto:" + i.Email}
	}
	if _, err := c.Register(ctx, acct, acme.AcceptTOS); err != nil {
		// "Already registered" is the normal case on every run after the first
		// and is not an error. Anything else must stop here: continuing to an
		// order without an account produces "No Key ID in JWS header", which
		// says nothing about the real cause.
		low := strings.ToLower(err.Error())
		if !strings.Contains(low, "already") {
			if strings.Contains(low, "invalidcontact") || strings.Contains(low, "contact") {
				return nil, fmt.Errorf("the CA rejected the contact address %q: %w. "+
					"It must be a real, publicly routable address -- .test, .local and .internal are refused",
					i.Email, err)
			}
			return nil, fmt.Errorf("could not register an account with the CA: %w", err)
		}
		i.logf("account already registered")
	}
	i.logf("account ready")

	ids := make([]acme.AuthzID, 0, len(domains))
	for _, d := range domains {
		ids = append(ids, acme.AuthzID{Type: "dns", Value: d})
	}
	i.logf("creating order for %v", domains)
	order, err := c.AuthorizeOrder(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("the CA refused the order: %w", err)
	}

	for _, authzURL := range order.AuthzURLs {
		authz, err := c.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, err
		}
		if authz.Status == acme.StatusValid {
			i.logf("%s: already authorised", authz.Identifier.Value)
			continue
		}
		// DNS-01 whenever a provider is configured. Not only for
		// wildcards: it is also the only thing that works when port 80 is
		// not reachable from the internet, and mixing challenge types
		// across one order makes failures harder to reason about.
		want := "http-01"
		if i.DNS != nil {
			want = "dns-01"
		}
		var chal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == want {
				chal = ch
				break
			}
		}
		if chal == nil {
			return nil, fmt.Errorf("%s: the CA offered no %s challenge", authz.Identifier.Value, want)
		}

		if want == "dns-01" {
			if err := i.solveDNS01(ctx, c, authz, chal, authzURL); err != nil {
				return nil, err
			}
			continue
		}
		keyauth, err := c.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return nil, err
		}
		// Published before the CA is told to look. The other order fails
		// roughly one time in ten and is maddening to diagnose.
		if err := i.Store.PutChallenge(ctx, chal.Token, keyauth,
			authz.Identifier.Value, 30*time.Minute); err != nil {
			return nil, err
		}
		i.logf("%s: published challenge at /.well-known/acme-challenge/%s",
			authz.Identifier.Value, chal.Token)

		if _, err := c.Accept(ctx, chal); err != nil {
			_ = i.Store.DeleteChallenge(ctx, chal.Token)
			return nil, fmt.Errorf("%s: the CA would not accept the challenge: %w",
				authz.Identifier.Value, err)
		}
		if _, err := c.WaitAuthorization(ctx, authzURL); err != nil {
			_ = i.Store.DeleteChallenge(ctx, chal.Token)
			return nil, fmt.Errorf("%s: validation failed -- the CA could not fetch the token. "+
				"Check this domain resolves to a proxy in this fleet and port 80 is reachable from the internet: %w",
				authz.Identifier.Value, err)
		}
		_ = i.Store.DeleteChallenge(ctx, chal.Token)
		i.logf("%s: authorised", authz.Identifier.Value)
	}

	// A fresh key per issuance. Reusing one across renewals means a key
	// compromise is not bounded by the certificate's lifetime.
	certKey, err := newCertKey(i.KeyType)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}, certKey)
	if err != nil {
		return nil, err
	}
	i.logf("requesting the certificate")
	der, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("finalise: %w", err)
	}
	if len(der) == 0 {
		return nil, fmt.Errorf("the CA returned an empty chain")
	}

	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, err
	}
	var certPEM, chainPEM strings.Builder
	_ = pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der[0]})
	for _, d := range der[1:] {
		_ = pem.Encode(&chainPEM, &pem.Block{Type: "CERTIFICATE", Bytes: d})
	}
	// PKCS#8, not MarshalECPrivateKey: that one takes an *ecdsa.PrivateKey
	// and nothing else, so the moment an RSA key type was offered it
	// would fail at the last step of a successful issuance. PKCS#8
	// carries either, and nginx reads both.
	kb, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})

	i.logf("issued, valid until %s", leaf.NotAfter.Format(time.RFC3339))
	return &Result{
		CertPEM: certPEM.String(), ChainPEM: chainPEM.String(), KeyPEM: string(keyPEM),
		Expires: leaf.NotAfter, NotBefore: leaf.NotBefore,
		Issuer: leaf.Issuer.CommonName, Serial: leaf.SerialNumber.String(),
	}, nil
}

// RenewAfter picks when to try next: two thirds through the lifetime, which
// leaves a third of it to notice and fix a failure. Renewing at the last
// moment turns one bad night into an outage.
func RenewAfter(notBefore, notAfter time.Time) time.Time {
	life := notAfter.Sub(notBefore)
	if life <= 0 {
		return time.Now()
	}
	return notBefore.Add(life * 2 / 3)
}

// solveDNS01 publishes the TXT record, waits for it to be visible on every
// authoritative nameserver, and only then tells the CA to look.
//
// The cleanup is deferred rather than done at each exit, because there are
// four ways out of this function and three of them used to leave a record
// behind in the first draft. A stale _acme-challenge record is not
// dangerous, but they accumulate and eventually someone has to explain
// them.
func (i *Issuer) solveDNS01(ctx context.Context, c *acme.Client,
	authz *acme.Authorization, chal *acme.Challenge, authzURL string) error {

	domain := authz.Identifier.Value
	if authz.Wildcard {
		domain = "*." + domain
	}
	value, err := c.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return err
	}
	fqdn := dnsprov.ChallengeFQDN(domain)

	i.logf("%s: publishing TXT at %s via %s", domain, fqdn, i.DNS.Name())
	if err := i.DNS.Present(ctx, fqdn, value); err != nil {
		return fmt.Errorf("%s: could not publish the DNS record: %w", domain, err)
	}
	defer func() {
		// Best effort, and on its own context: the request context may
		// already be cancelled by the failure we are cleaning up after,
		// and cleanup that only runs on success is not cleanup.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err := i.DNS.CleanUp(cctx, fqdn, value); err != nil {
			i.logf("%s: could not remove the challenge record %s: %v "+
				"(harmless, but it will stay there)", domain, fqdn, err)
		}
	}()

	wait := i.PropagationTimeout
	if wait <= 0 {
		wait = 5 * time.Minute
	}
	if err := dnsprov.WaitForPropagation(ctx, fqdn, value, wait, i.logf); err != nil {
		return fmt.Errorf("%s: %w", domain, err)
	}

	if _, err := c.Accept(ctx, chal); err != nil {
		return fmt.Errorf("%s: the CA would not accept the challenge: %w", domain, err)
	}
	if _, err := c.WaitAuthorization(ctx, authzURL); err != nil {
		return fmt.Errorf("%s: validation failed. The record was live on every nameserver "+
			"we could see, so check that those servers are the ones the public internet "+
			"reaches for this zone: %w", domain, err)
	}
	i.logf("%s: authorised", domain)
	return nil
}

// newCertKey makes the private key for one issuance.
//
// RSA is offered because some clients and some middleboxes still do not
// speak ECDSA, and discovering that after cutover is a bad afternoon.
// 4096 is slower on every handshake forever, so it is a choice rather
// than a default.
func newCertKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "rsa2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "", "ecdsa":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return nil, fmt.Errorf("unknown key type %q; use ecdsa, rsa2048 or rsa4096", kind)
}
