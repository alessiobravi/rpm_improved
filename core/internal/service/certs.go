package service

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/acme"
	dnsprov "github.com/alessiobravi/rpm_improved/core/internal/acme/dns"
)

// CertService issues and renews. Kept apart from Service because issuance is
// slow, network-bound and must never block a request path.
type CertService struct {
	Svc       *Service
	Directory string
	Email     string
	// inflight stops two renewals of the same certificate running at once,
	// which would burn two orders against the CA's rate limit for one result.
	inflight sync.Map
}

func (c *CertService) issuer(ctx context.Context, tenant int64, staging bool, dnsProviderID int64,
	log func(string, ...any)) (*acme.Issuer, error) {

	dir := c.Directory
	if staging {
		dir = acme.Staging
	}
	// The contact comes from the panel when somebody has saved one there,
	// and from the environment otherwise. It used to come only from the
	// environment, which meant the one place to set it was a file on the
	// host and the panel could neither show it nor change it.
	email := c.Email
	if set, serr := c.Svc.Store.Settings(ctx, tenant); serr == nil {
		if set.ACMEEmail != nil && *set.ACMEEmail != "" {
			email = *set.ACMEEmail
		}
		// Not while staging is forced: that argument is the caller
		// deliberately asking for the test authority.
		if !staging && set.ACMEDirectory != nil && *set.ACMEDirectory != "" {
			dir = *set.ACMEDirectory
		}
	}

	keyPEM, err := c.Svc.Store.ACMEAccountKey(ctx, tenant, dir, email, acme.NewAccountKey)
	if err != nil {
		return nil, err
	}
	signer, err := acme.ParseAccountKey(keyPEM)
	if err != nil {
		return nil, err
	}
	iss := &acme.Issuer{
		Directory: dir, Email: email, AccountKey: signer,
		Store: c.Svc.Store, Log: log,
	}
	// A DNS provider switches the whole order to DNS-01. Built here rather
	// than at the call site so a broken credential fails before the order
	// is created: a half-finished order counts against the CA's rate
	// limit, and Let's Encrypt's is five failures per account per hostname
	// per hour.
	if dnsProviderID > 0 {
		kind, settings, err := c.Svc.Store.DNSProviderSettings(ctx, tenant, dnsProviderID)
		if err != nil {
			return nil, fmt.Errorf("the DNS provider for this certificate could not be read: %w", err)
		}
		p, err := dnsprov.New(kind, settings)
		if err != nil {
			return nil, fmt.Errorf("the DNS provider is not usable: %w", err)
		}
		iss.DNS = p
		log("proving with DNS-01 via %s", p.Name())
	}
	return iss, nil
}

// Request creates the certificate row and issues in the background. Issuance
// takes tens of seconds at best and can take minutes; holding an HTTP request
// open for it means a proxy timeout mid-order, which leaves the CA believing
// one thing and this database another.
func (c *CertService) Request(ctx context.Context, tenant int64, name string,
	domains []string, staging bool) (int64, error) {

	for i, d := range domains {
		domains[i] = strings.ToLower(strings.TrimSpace(d))
	}
	if name == "" && len(domains) > 0 {
		name = domains[0]
	}
	id, err := c.Svc.Store.CreateACMECertificate(ctx, tenant, name, domains, c.Email)
	if err != nil {
		return 0, err
	}
	go c.run(context.WithoutCancel(ctx), tenant, id, domains, staging)
	return id, nil
}

// Renew re-issues an existing certificate, keeping its id so every host
// pointing at it picks up the new material without being touched.
func (c *CertService) Renew(ctx context.Context, id int64, staging bool) error {
	req, err := c.Svc.Store.CertRequest(ctx, id)
	if err != nil {
		return err
	}
	go c.run(context.WithoutCancel(ctx), req.Tenant, id, req.Domains, staging)
	return nil
}

func (c *CertService) run(ctx context.Context, tenant, id int64, domains []string, staging bool) {
	if _, busy := c.inflight.LoadOrStore(id, true); busy {
		return
	}
	defer c.inflight.Delete(id)

	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	attempt, _ := c.Svc.Store.StartAttempt(ctx, id, staging)
	var log strings.Builder
	logf := func(f string, a ...any) {
		fmt.Fprintf(&log, "%s  %s\n", time.Now().UTC().Format("15:04:05"), fmt.Sprintf(f, a...))
	}
	if staging {
		logf("STAGING: this certificate will not be trusted by browsers. Use it to rehearse, not to serve.")
	}

	dnsProviderID, _ := c.Svc.Store.CertDNSProvider(ctx, tenant, id)
	keyType, _ := c.Svc.Store.CertKeyType(ctx, tenant, id)
	iss, err := c.issuer(ctx, tenant, staging, dnsProviderID, logf)
	if iss != nil {
		iss.KeyType = keyType
	}
	if err != nil {
		logf("could not prepare the account: %v", err)
		_ = c.Svc.Store.FinishAttempt(ctx, attempt, false, err.Error(), log.String())
		_ = c.Svc.Store.MarkCertFailed(ctx, id, err.Error())
		return
	}
	res, err := iss.Issue(ctx, domains)
	if err != nil {
		logf("FAILED: %v", err)
		_ = c.Svc.Store.FinishAttempt(ctx, attempt, false, err.Error(), log.String())
		_ = c.Svc.Store.MarkCertFailed(ctx, id, err.Error())
		return
	}
	// A staging certificate is never stored as material: it would be served to
	// real visitors and fail validation on every one of them.
	if staging {
		logf("dry run succeeded; nothing was stored. Run it again without staging to issue for real.")
		// BEFORE FinishAttempt, not after. The first version recorded the
		// state afterwards and logged any failure with logf -- but the
		// transcript had already been written, so when the UPDATE was
		// refused by a constraint the message went nowhere and the row
		// silently stayed at "requested". An error that lands after the
		// record is closed is an error nobody will ever read.
		if err := c.Svc.Store.MarkRehearsed(ctx, id); err != nil {
			logf("the dry run worked, but recording that failed: %v", err)
		}
		_ = c.Svc.Store.FinishAttempt(ctx, attempt, true, "", log.String())
		return
	}
	// Ask the CA when it would like this replaced (RFC 9773), and take
	// whichever is earlier -- ours or theirs. A hint can pull a renewal
	// forward, which is what it is for; it cannot push one later and
	// spend the margin that exists so a failed renewal can be noticed.
	var window *acme.RenewalWindow
	if leaf, perr := parseLeaf(res.CertPEM); perr == nil {
		w, werr := acme.FetchRenewalWindow(ctx, nil, dirFor(c.Directory, staging), leaf)
		if werr != nil {
			logf("no renewal hint from the CA: %v", werr)
		} else {
			window = w
			if w.ExplanationURL != "" {
				logf("the CA explains this window at %s", w.ExplanationURL)
			}
		}
	}
	renew, why := acme.RenewAfterARI(res.NotBefore, res.Expires, window, res.Serial)
	logf("renewal scheduled: %s", why)
	if err := c.Svc.Store.StoreIssued(ctx, id, res.CertPEM, res.ChainPEM, res.KeyPEM,
		res.Issuer, res.Serial, res.NotBefore, res.Expires, renew); err != nil {
		logf("issued, but storing it failed: %v", err)
		_ = c.Svc.Store.FinishAttempt(ctx, attempt, false, err.Error(), log.String())
		return
	}
	logf("stored. Next renewal attempt after %s.", renew.UTC().Format(time.RFC3339))
	logf("NOT YET LIVE: apply to roll this out to the proxies serving these domains.")
	_ = c.Svc.Store.FinishAttempt(ctx, attempt, true, "", log.String())
}

// RenewLoop is the scheduler. It wakes often enough to be timely and does
// little when there is nothing due, which is almost always.
// A ticker does not fire until a whole interval has passed, so a
// process restarted more often than its own interval never runs this
// at all. An installation that reboots nightly would never renew a
// certificate, and nobody would see an error, because nothing ran.
// The work asks the database what is due, so running it once at
// startup costs a query when there is nothing to do.
func (c *CertService) RenewLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	c.renewDue(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.renewDue(ctx)
		}
	}
}

func (c *CertService) renewDue(ctx context.Context) {
	c.Svc.Store.PurgeChallenges(ctx)
	due, err := c.Svc.Store.DueForRenewal(ctx)
	if err != nil {
		return
	}
	for _, id := range due {
		req, err := c.Svc.Store.CertRequest(ctx, id)
		if err != nil {
			continue
		}
		c.run(ctx, req.Tenant, id, req.Domains, false)
	}
}

// TestDNSProvider publishes a throwaway record, confirms it is visible on
// every authoritative nameserver, and removes it.
//
// The value is random and the name is the real _acme-challenge name. Using
// the real name is deliberate: a provider whose credentials are scoped to
// the wrong zone passes a test against some other name and fails the one
// that matters.
func (s *Service) TestDNSProvider(ctx context.Context, tenant, id int64, domain string) ([]string, error) {
	var log []string
	logf := func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) }

	kind, settings, err := s.Store.DNSProviderSettings(ctx, tenant, id)
	if err != nil {
		return log, err
	}
	p, err := dnsprov.New(kind, settings)
	if err != nil {
		return log, err
	}
	fqdn := dnsprov.ChallengeFQDN(domain)
	value := fmt.Sprintf("rpm-test-%d", time.Now().UnixNano())

	logf("publishing a test record at %s via %s", fqdn, p.Name())
	if err := p.Present(ctx, fqdn, value); err != nil {
		return log, err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err := p.CleanUp(cctx, fqdn, value); err != nil {
			logf("could not remove the test record: %v (it will stay there)", err)
		} else {
			logf("test record removed")
		}
	}()

	if err := dnsprov.WaitForPropagation(ctx, fqdn, value, 2*time.Minute, logf); err != nil {
		return log, err
	}
	logf("this provider can publish records for %s", domain)
	return log, nil
}

// dirFor is the directory this issuance actually used, so the renewal
// hint is asked of the same CA that signed the certificate.
func dirFor(configured string, staging bool) string {
	if staging {
		return acme.Staging
	}
	if configured != "" {
		return configured
	}
	return acme.LetsEncrypt
}

// parseLeaf pulls the end-entity certificate out of a PEM chain.
func parseLeaf(pemStr string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(pemStr))
	if blk == nil {
		return nil, errors.New("no PEM block in the issued certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}
