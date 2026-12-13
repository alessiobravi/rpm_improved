package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func init() {
	register(Spec{
		ID:    "rfc2136",
		Label: "Dynamic DNS update (RFC 2136)",
		Blurb: "The standard update protocol, supported by BIND, Knot and PowerDNS. " +
			"Use this when you run your own authoritative DNS, and you keep the credentials.",
		Fields: []Field{
			{Key: "nameserver", Label: "Nameserver", Required: true,
				Hint: "host:port of the authoritative server that accepts updates, e.g. ns1.example.com:53."},
			{Key: "zone", Label: "Zone", Required: true,
				Hint: "The zone to update, e.g. example.com. Updates are sent for this zone, " +
					"so a key scoped to it cannot touch anything else."},
			{Key: "tsig_key", Label: "TSIG key name", Required: false,
				Hint: "Leave the three TSIG fields empty only on a trusted private network: " +
					"without a key, anyone who can reach the server can change your DNS."},
			{Key: "tsig_secret", Label: "TSIG secret", Secret: true, Required: false,
				Hint: "The base64 secret from your key file."},
			{Key: "tsig_algorithm", Label: "TSIG algorithm", Required: false,
				Hint: "Defaults to hmac-sha256. hmac-md5 still appears in old key files and should be replaced."},
		},
	}, newRFC2136)
}

type rfc2136 struct {
	ns, zone        string
	keyName, secret string
	algorithm       string
}

func newRFC2136(s map[string]string) (Provider, error) {
	v, err := require(s, "nameserver", "zone")
	if err != nil {
		return nil, err
	}
	p := &rfc2136{
		ns:        v["nameserver"],
		zone:      dns.Fqdn(v["zone"]),
		keyName:   strings.TrimSpace(s["tsig_key"]),
		secret:    strings.TrimSpace(s["tsig_secret"]),
		algorithm: strings.TrimSpace(s["tsig_algorithm"]),
	}
	if _, _, err := net.SplitHostPort(p.ns); err != nil {
		// A bare hostname is the commonest mistake and the resulting error
		// from the DNS library says "missing port in address", which does
		// not tell anyone what to type.
		p.ns = net.JoinHostPort(p.ns, "53")
	}
	// Half-configured TSIG is worse than none: it fails at update time
	// with a REFUSED that looks like a permissions problem.
	if (p.keyName == "") != (p.secret == "") {
		return nil, fmt.Errorf(
			"TSIG needs both a key name and a secret; one is set and the other is not")
	}
	if p.algorithm == "" {
		p.algorithm = dns.HmacSHA256
	} else if !strings.HasSuffix(p.algorithm, ".") {
		p.algorithm = dns.Fqdn(p.algorithm)
	}
	if p.keyName != "" {
		p.keyName = dns.Fqdn(p.keyName)
	}
	return p, nil
}

func (r *rfc2136) Name() string { return "RFC 2136" }

func (r *rfc2136) Present(ctx context.Context, fqdn, value string) error {
	return r.update(ctx, fqdn, value, true)
}

func (r *rfc2136) CleanUp(ctx context.Context, fqdn, value string) error {
	return r.update(ctx, fqdn, value, false)
}

func (r *rfc2136) update(ctx context.Context, fqdn, value string, add bool) error {
	rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN TXT %q", dns.Fqdn(fqdn), value))
	if err != nil {
		return err
	}
	m := new(dns.Msg)
	m.SetUpdate(r.zone)
	if add {
		m.Insert([]dns.RR{rr})
	} else {
		m.Remove([]dns.RR{rr})
	}

	c := &dns.Client{Timeout: 15 * time.Second}
	if r.keyName != "" {
		m.SetTsig(r.keyName, r.algorithm, 300, time.Now().Unix())
		c.TsigSecret = map[string]string{r.keyName: r.secret}
	}

	// TCP. An update carrying a TXT record plus a TSIG signature exceeds
	// 512 bytes more often than not, and a truncated UDP update fails in a
	// way that looks intermittent.
	c.Net = "tcp"

	reply, _, err := c.ExchangeContext(ctx, m, r.ns)
	if err != nil {
		return fmt.Errorf("update to %s failed: %w", r.ns, err)
	}
	if reply.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("%s refused the update: %s%s",
			r.ns, dns.RcodeToString[reply.Rcode], rcodeHint(reply.Rcode, r.keyName != ""))
	}
	return nil
}

// rcodeHint turns the two rcodes people actually hit into something
// actionable. The rest speak for themselves.
func rcodeHint(code int, signed bool) string {
	switch code {
	case dns.RcodeRefused:
		if !signed {
			return " -- the server is refusing unsigned updates; configure a TSIG key"
		}
		return " -- check the server's update-policy or allow-update covers this key and this name"
	case dns.RcodeNotAuth:
		return " -- that server is not authoritative for the zone you configured"
	}
	return ""
}
