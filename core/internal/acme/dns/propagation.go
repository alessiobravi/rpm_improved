package dns

import (
	"context"
	"fmt"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// WaitForPropagation blocks until every authoritative nameserver for the
// zone returns the expected TXT record.
//
// This is not optional politeness. Telling the CA to validate before the
// record is visible is THE most common DNS-01 failure: the provider's API
// returns success the moment the record is accepted, not when it is
// served, and the gap is seconds on Cloudflare and minutes elsewhere. The
// CA then sees NXDOMAIN, marks the authorization invalid, and the order
// cannot be retried -- a new one is needed. The error it produces mentions
// only "incorrect TXT record", which sends people looking for a typo that
// is not there.
//
// Every authoritative server is checked, not one. Anycast and multi-master
// setups answer from whichever node is nearest, and the CA queries from
// somewhere else entirely; a record that is live on one node and not
// another passes this check and then fails validation.
func WaitForPropagation(ctx context.Context, fqdn, value string, timeout time.Duration, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	deadline := time.Now().Add(timeout)

	servers, err := authoritativeServers(ctx, fqdn)
	if err != nil || len(servers) == 0 {
		// Could not find the authoritative servers. Falling back to a
		// fixed wait is better than failing: the operator's DNS may be
		// split-horizon, or the zone may be delegated somewhere this
		// container cannot see. Say so rather than appearing to check.
		logf("could not identify the authoritative nameservers for %s (%v); "+
			"waiting %s blind instead of verifying", fqdn, err, blindWait)
		select {
		case <-time.After(blindWait):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	logf("waiting for %s to appear on %d nameserver(s): %s",
		fqdn, len(servers), strings.Join(servers, ", "))

	var lastMissing []string
	for time.Now().Before(deadline) {
		missing := lastMissing[:0]
		for _, ns := range servers {
			ok, err := hasTXT(ctx, ns, fqdn, value)
			if err != nil || !ok {
				missing = append(missing, ns)
			}
		}
		if len(missing) == 0 {
			logf("%s is live on every nameserver", fqdn)
			return nil
		}
		lastMissing = missing
		select {
		case <-time.After(3 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return fmt.Errorf(
		"the record %s did not appear on %s within %s. "+
			"The provider accepted the change, so this is propagation rather than credentials: "+
			"check the zone's TTL and whether those servers are really authoritative",
		fqdn, strings.Join(lastMissing, ", "), timeout)
}

// blindWait is used only when the authoritative servers cannot be found.
// Long enough for most providers, short enough not to look like a hang.
const blindWait = 45 * time.Second

// authoritativeServers walks up from the record name to find the zone's NS
// records, then resolves each to an address.
//
// Walking up matters: _acme-challenge.sub.example.com has no NS records of
// its own, and asking for them returns an empty answer rather than an
// error, so a naive lookup silently finds nothing.
func authoritativeServers(ctx context.Context, fqdn string) ([]string, error) {
	labels := mdns.SplitDomainName(strings.TrimPrefix(fqdn, "_acme-challenge."))
	if len(labels) == 0 {
		return nil, fmt.Errorf("%q is not a usable name", fqdn)
	}
	c := &mdns.Client{Timeout: 5 * time.Second}
	resolver := systemResolver()

	for i := 0; i < len(labels)-1; i++ {
		zone := mdns.Fqdn(strings.Join(labels[i:], "."))
		m := new(mdns.Msg)
		m.SetQuestion(zone, mdns.TypeNS)
		reply, _, err := c.ExchangeContext(ctx, m, resolver)
		if err != nil || reply == nil {
			continue
		}
		var out []string
		for _, rr := range reply.Answer {
			ns, ok := rr.(*mdns.NS)
			if !ok {
				continue
			}
			if addr := resolveHost(ctx, c, resolver, ns.Ns); addr != "" {
				out = append(out, addr)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, fmt.Errorf("no NS records found for any parent of %s", fqdn)
}

func resolveHost(ctx context.Context, c *mdns.Client, resolver, host string) string {
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(host), mdns.TypeA)
	reply, _, err := c.ExchangeContext(ctx, m, resolver)
	if err != nil || reply == nil {
		return ""
	}
	for _, rr := range reply.Answer {
		if a, ok := rr.(*mdns.A); ok {
			return a.A.String() + ":53"
		}
	}
	return ""
}

// hasTXT asks one server directly, never the system resolver, so a cached
// NXDOMAIN cannot make a live record look missing.
func hasTXT(ctx context.Context, server, fqdn, value string) (bool, error) {
	c := &mdns.Client{Timeout: 5 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(fqdn), mdns.TypeTXT)
	reply, _, err := c.ExchangeContext(ctx, m, server)
	if err != nil {
		return false, err
	}
	for _, rr := range reply.Answer {
		txt, ok := rr.(*mdns.TXT)
		if !ok {
			continue
		}
		// A TXT record can be split into several strings; the CA joins
		// them, so we must too.
		if strings.Join(txt.Txt, "") == value {
			return true, nil
		}
	}
	return false, nil
}

// systemResolver reads the container's resolver, falling back to a public
// one. The fallback matters in a container with no usable resolv.conf,
// where the alternative is every issuance failing with a confusing
// "no NS records" message.
func systemResolver() string {
	if cfg, err := mdns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
		port := cfg.Port
		if port == "" {
			port = "53"
		}
		return cfg.Servers[0] + ":" + port
	}
	return "1.1.1.1:53"
}
