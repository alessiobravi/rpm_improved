package service

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/health"
	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

// logf is deliberately present. A background loop that swallows its errors
// reports "never checked" forever and gives nobody a thread to pull.
func (s *Service) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log.Warn(fmt.Sprintf(format, args...))
	}
}

// HealthLoop checks backends and DNS on a timer.
//
// On a timer rather than on page load: checking a few hundred backends makes
// a few hundred outbound requests, and doing that whenever someone opens a
// screen turns the panel into a load generator aimed at the customer's own
// infrastructure.
func (s *Service) HealthLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	s.checkAll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.checkAll(ctx)
		}
	}
}

// techClient does not follow redirects and does not verify certificates.
//
// Not following them is deliberate: a redirect to the canonical public name
// would send this request back through the proxy and detect the proxy
// rather than the backend. Not verifying is equally deliberate -- an origin
// behind a proxy very often has a self-signed certificate, and refusing to
// look at it would mean detection silently never works for exactly the
// setup this product creates.
var techClient = &http.Client{
	Timeout: 8 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		MaxIdleConnsPerHost: 1,
	},
}

func (s *Service) checkAll(ctx context.Context) {
	// Said rather than swallowed. Returning here stops health checking
	// for the whole installation, and the only symptom is a thinner
	// history -- which reads as a quiet period rather than a broken
	// checker, so nobody goes looking.
	tid, err := s.tenantID(ctx)
	if err != nil {
		s.logf("health: no tenant, so nothing was checked: %v", err)
		return
	}
	hosts, err := s.Store.LoadHosts(ctx, tid)
	if err != nil {
		s.logf("health: could not load hosts, so nothing was checked: %v", err)
		return
	}
	expected, _ := s.Store.PublicAddresses(ctx, tid)

	// Bounded concurrency. Unbounded would open one connection per host at
	// once, which looks like a scan from the far end and can trip the very
	// protections we tell people to install.
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, h := range hosts {
		if !h.Enabled {
			continue
		}
		wg.Add(1)
		go func(h model.ProxyHost) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			// EVERY backend, not Servers[0]. The first version probed
			// one and called the host healthy, so a pool of three could
			// have two dead with nothing on the screen to say so --
			// nginx failing requests into them until max_fails tripped,
			// then forgetting after fail_timeout and trying again.
			var firstOK *health.BackendResult
			for _, b := range h.Upstream.Servers {
				if b.Down {
					continue // taken out deliberately; not a fault
				}
				r := health.CheckBackend(ctx, h.Scheme, b.Host, b.Port)
				if err := s.Store.SaveBackendHealth2(ctx, b.ID, r.OK, r.Status, r.MS, r.Detail); err != nil {
					s.logf("health: storing backend %d for host %d failed: %v", b.ID, h.ID, err)
				}
				// The host-level result is the first NON-BACKUP backend
				// that answers, or the last failure if none do: a host
				// whose primary is down but whose backup is serving is
				// not healthy, and is not an outage either.
				if firstOK == nil || (!firstOK.OK && r.OK) {
					rr := r
					firstOK = &rr
				}
			}
			if firstOK != nil {
				if err := s.Store.SaveBackendHealth(ctx, h.ID, *firstOK); err != nil {
					s.logf("health: storing the backend result for host %d failed: %v", h.ID, err)
				}
				// A backend this process cannot even resolve is one it is
				// in no position to judge. The checker runs in the control
				// plane, which is not on the edge network where a proxied
				// backend usually lives, so "I cannot see it" is a fact
				// about where this code stands and not about the site.
				//
				// Recording it as down produced an outage that stayed open
				// for eighteen hours while the site served 200 throughout,
				// and that number reaches the public status page.
				if !firstOK.OK && health.Unreachable(firstOK.Detail) {
					s.logf("health: %s cannot be checked from the control plane (%s); "+
						"not recording it as down", h.Domains[0], firstOK.Detail)
					return
				}
				// The same result, folded into history. Logged rather than
				// returned: a health pass that fails because its
				// bookkeeping failed is worse than a gap in the history.
				if err := s.Store.RecordHealthSample(ctx, tid, h.ID,
					firstOK.OK, firstOK.MS, firstOK.Detail); err != nil {
					s.logf("health: recording the uptime sample for host %d failed: %v", h.ID, err)
				}
			}
			// What the backend appears to be running. One page, through
			// the backend directly rather than through the proxy, so a WAF
			// block does not read as "the site is a 403 page".
			if len(h.Upstream.Servers) > 0 {
				b := h.Upstream.Servers[0]
				url := fmt.Sprintf("%s://%s:%d/", h.Scheme, b.Host, b.Port)
				if t, err := health.DetectTech(ctx, techClient, url); err == nil {
					if err := s.Store.SaveTech(ctx, h.ID, t.Server, t.PoweredBy,
						t.Title, t.Detected, t.Notable); err != nil {
						s.logf("health: storing technology for host %d failed: %v", h.ID, err)
					}
				}
			}
			if len(h.Domains) > 0 {
				d := health.CheckDNS(ctx, net.DefaultResolver, h.Domains[0], expected)
				// Discarding this error is how the first version hid a bug
				// for an hour: every DNS result silently failed to store and
				// the screen simply said "never checked".
				if err := s.Store.SaveDNSHealth(ctx, h.ID, d); err != nil {
					s.logf("health: storing the DNS result for host %d failed: %v", h.ID, err)
				}
			}
		}(h)
	}
	wg.Wait()
}
