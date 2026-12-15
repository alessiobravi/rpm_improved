// Package whois asks the registries who an address belongs to.
//
// This is the question an operator has the moment an attack appears:
// the panel can say an address is in Colombia and has been blocked
// eleven times, and none of that says whether it is a hosting company
// to report to, a residential ISP, or a customer's own office.
//
// It speaks the actual protocol on port 43 rather than calling one of
// the JSON lookup services, for three reasons. There is no account and
// no key. There is no third party deciding what the answer may say.
// And a service that sees every address an operator investigates
// learns their incident history, which is not a thing to hand over as
// a side effect of a convenience.
package whois

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Result is what the registries said, with the parts worth showing
// pulled out and the whole text kept.
type Result struct {
	IP       string `json:"ip"`
	Server   string `json:"server"`
	NetName  string `json:"netname,omitempty"`
	NetRange string `json:"netrange,omitempty"`
	Org      string `json:"org,omitempty"`
	ASN      string `json:"asn,omitempty"`
	Country  string `json:"country,omitempty"`
	Abuse    string `json:"abuse,omitempty"`
	Raw      string `json:"raw"`
}

// ErrNotPublic is returned for addresses no registry can answer for.
var ErrNotPublic = errors.New("that address is private, loopback or link-local, so no registry has a record of it")

const (
	ianaServer   = "whois.iana.org:43"
	dialTimeout  = 8 * time.Second
	readTimeout  = 12 * time.Second
	maxResponse  = 256 << 10 // a WHOIS record is kilobytes; this is slack
	maxReferrals = 2         // IANA -> RIR, and one more if the RIR delegates
)

// Lookup finds who an address is registered to.
//
// IANA is asked first and names the registry that holds the range,
// which is then asked in turn. Querying a fixed RIR instead would be
// wrong for most of the internet, and guessing from the address is a
// table that goes out of date.
func Lookup(ctx context.Context, ip string) (*Result, error) {
	addr := net.ParseIP(strings.TrimSpace(ip))
	if addr == nil {
		return nil, fmt.Errorf("%q is not an IP address", ip)
	}
	// Nothing to ask about, and asking would tell a third party how
	// this installation numbers its own network.
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		return nil, ErrNotPublic
	}
	q := addr.String()

	server := ianaServer
	var last string
	for i := 0; i <= maxReferrals; i++ {
		body, err := ask(ctx, server, q)
		if err != nil {
			if i == 0 {
				return nil, err
			}
			break // a referral that will not answer; keep what we have
		}
		last = body
		next := referral(body)
		if next == "" || i == maxReferrals {
			break
		}
		server = next
	}
	if strings.TrimSpace(last) == "" {
		return nil, errors.New("the registry returned nothing")
	}
	r := parse(last)
	r.IP, r.Server, r.Raw = q, strings.TrimSuffix(server, ":43"), last
	return r, nil
}

func ask(ctx context.Context, server, query string) (string, error) {
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return "", fmt.Errorf("could not reach %s: %w", server, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(readTimeout))
	// The protocol is one line, CRLF, then the server talks until it
	// closes. Nothing is interpolated into a shell anywhere: the query
	// is an address that has already been through net.ParseIP.
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, maxResponse))
	if err != nil && len(b) == 0 {
		return "", err
	}
	return string(b), nil
}

// referral finds the server IANA (or an RIR) says actually holds this
// range. Both spellings appear in the wild.
func referral(body string) string {
	for _, line := range strings.Split(body, "\n") {
		l := strings.TrimSpace(line)
		low := strings.ToLower(l)
		for _, k := range []string{"refer:", "whois:", "referralserver:"} {
			if strings.HasPrefix(low, k) {
				v := strings.TrimSpace(l[len(k):])
				v = strings.TrimPrefix(v, "whois://")
				v = strings.TrimPrefix(v, "rwhois://")
				if v = strings.TrimSpace(v); v != "" && !strings.Contains(v, " ") {
					if !strings.Contains(v, ":") {
						v += ":43"
					}
					return v
				}
			}
		}
	}
	return ""
}

// parse pulls out the handful of fields people actually read.
//
// Every registry spells them differently and none of it is a format,
// so this takes the first value for each of several known spellings
// and leaves the rest to the raw text, which is always shown.
func parse(body string) *Result {
	r := &Result{}
	set := func(dst *string, v string) {
		if *dst == "" && strings.TrimSpace(v) != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), 256<<10)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "%") || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:i]))
		val := line[i+1:]
		switch key {
		case "netname":
			set(&r.NetName, val)
		case "netrange", "inetnum", "inet6num":
			set(&r.NetRange, val)
		case "org-name", "orgname", "organization", "owner", "descr":
			set(&r.Org, val)
		case "origin", "originas", "aut-num", "asn", "originatingas":
			set(&r.ASN, val)
		case "country":
			set(&r.Country, val)
		case "orgabuseemail", "abuse-mailbox", "e-mail":
			set(&r.Abuse, val)
		}
	}
	return r
}
