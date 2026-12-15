// Package health answers two questions the panel cannot answer from its own
// database: is this site's backend actually responding, and does the domain
// actually point at the proxies serving it.
//
// Both are checks against the world rather than against intent, which is the
// same discipline as reading the WAF mode off the node. A panel that only
// ever reports what it was told will cheerfully show a healthy site that has
// been down for a week.
package health

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

type BackendResult struct {
	OK      bool   `json:"ok"`
	Status  int    `json:"status"`
	MS      int64  `json:"ms"`
	Detail  string `json:"detail"`
	Checked string `json:"checked_at"`
}

// CheckBackend asks the backend directly, bypassing the proxy. Going through
// the proxy would conflate three different failures -- the backend being
// down, the proxy being misconfigured, and the WAF blocking us -- and the
// whole point is to tell them apart.
func CheckBackend(ctx context.Context, scheme, host string, port int) BackendResult {
	start := time.Now()
	res := BackendResult{Checked: start.UTC().Format(time.RFC3339)}

	cl := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			// Backends commonly serve a self-signed or internal certificate.
			// This checks reachability, not trust: verifying here would
			// report healthy backends as broken for a reason that has
			// nothing to do with whether they work.
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // a redirect is an answer
		},
	}
	url := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, fmt.Sprint(port)))
	req, err := http.NewRequestWithContext(ctx, "HEAD", url, nil)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "rpm-improved/health")
	resp, err := cl.Do(req)
	if err != nil {
		res.MS = time.Since(start).Milliseconds()
		res.Detail = plainError(err)
		return res
	}
	defer resp.Body.Close()
	res.MS = time.Since(start).Milliseconds()
	res.Status = resp.StatusCode
	// Any answer means it is up. A 404 or a 500 is the application's
	// business; this check is about whether anything is listening.
	res.OK = true
	if resp.StatusCode >= 500 {
		res.Detail = "responding, but with " + resp.Status
	}
	return res
}

// plainError turns Go's network errors into something an operator can act
// on. "dial tcp 10.0.0.1:8080: connect: connection refused" is accurate and
// says less than "nothing is listening on that port".
func plainError(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "nothing is listening on that port"
	case strings.Contains(s, "no such host"):
		return "that hostname does not resolve"
	case strings.Contains(s, "i/o timeout"), errors.Is(err, context.DeadlineExceeded):
		return "no answer within six seconds"
	case strings.Contains(s, "network is unreachable"):
		return "no route to that address"
	case strings.Contains(s, "certificate"):
		return "TLS failed: " + s
	}
	return s
}

type DNSResult struct {
	// ok | partial | elsewhere | missing | unknown
	State    string   `json:"state"`
	Resolved []string `json:"resolved"`
	Expected []string `json:"expected"`
	Detail   string   `json:"detail"`
	Checked  string   `json:"checked_at"`
}

// CheckDNS compares where a domain points with where its proxies are.
//
// "partial" is a state of its own, not a rounding of ok or elsewhere: with
// round-robin DNS, some records pointing at the fleet and some elsewhere is
// exactly how a half-finished migration looks, and it is the case most worth
// catching.
func CheckDNS(ctx context.Context, resolver *net.Resolver, domain string, expected []string) DNSResult {
	// Resolved starts as an empty slice, never nil. A nil slice marshals to
	// SQL NULL, and these columns are NOT NULL -- the same mistake that
	// stopped country rules being cleared. Second occurrence; worth fixing
	// at the source rather than at each call site.
	res := DNSResult{
		Checked:  time.Now().UTC().Format(time.RFC3339),
		Expected: expected, Resolved: []string{},
	}
	if res.Expected == nil {
		res.Expected = []string{}
	}
	if domain == "" || domain == "_" || strings.HasPrefix(domain, "*") {
		res.State = "unknown"
		res.Detail = "not a resolvable name"
		return res
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	addrs, err := resolver.LookupHost(cctx, domain)
	if err != nil {
		res.State = "missing"
		res.Detail = plainError(err)
		return res
	}
	sort.Strings(addrs)
	res.Resolved = addrs
	if len(expected) == 0 {
		res.State = "unknown"
		res.Detail = "the proxies' public addresses are not configured, so there is nothing to compare against"
		return res
	}

	want := map[string]bool{}
	for _, e := range expected {
		want[e] = true
	}
	hits := 0
	for _, a := range addrs {
		if want[a] {
			hits++
		}
	}
	switch {
	case hits == 0:
		res.State = "elsewhere"
		res.Detail = "this name points somewhere that is not in this fleet"
	case hits == len(addrs) && hits == len(expected):
		res.State = "ok"
	case hits == len(addrs):
		res.State = "partial"
		res.Detail = fmt.Sprintf("%d of %d proxies are in DNS; the rest take no traffic", hits, len(expected))
	default:
		res.State = "partial"
		res.Detail = fmt.Sprintf("%d of %d records point at this fleet; the others point elsewhere", hits, len(addrs))
	}
	return res
}

// Unreachable reports whether a failure says more about where this code
// stands than about the backend.
//
// The checker runs in the control plane, which is on the control and
// management networks and not on the edge network where a proxied
// backend usually lives. A name it cannot resolve, or an address it has
// no route to, is one it was never in a position to judge -- the proxy
// reaches it perfectly and serves the site.
//
// Deliberately narrow. A refused connection and a timeout are NOT here:
// those mean something answered for the address and declined, or
// nothing answered in time, and both are real conditions a visitor
// would meet too.
func Unreachable(detail string) bool {
	switch detail {
	case "that hostname does not resolve", "no route to that address":
		return true
	}
	return false
}
