package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

// Stage is one thing a request passes through on its way to a backend.
type Stage struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Detail string `json:"detail"`
	// active  — in the path and doing something
	// passive — in the path but not configured to refuse anything
	// absent  — not in the path at all, shown greyed so its absence is visible
	// warn / crit — in the path and a reason to look
	State string `json:"state"`
	// Refuses says what this stage can turn a request into, when it can.
	Refuses string `json:"refuses,omitempty"`
	// Learning says the engine is still building a model of this
	// site's traffic. It is not visible anywhere else on the page,
	// and it expires: a site left learning forever is a site nobody
	// came back to.
	Learning bool   `json:"learning,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Flow is the ordered path for one host, plus where it ends.
type Flow struct {
	Host string `json:"host"`
	// The proxies that answer for this name. Every one of them runs
	// the whole path below, so a request arrives at one of these and
	// then travels the stages — which is why the diagram showed the
	// path but never said whose path it was.
	Frontends []Target `json:"frontends"`
	Stages    []Stage  `json:"stages"`
	Backends  []Target `json:"backends"`
	Routes    []Route  `json:"routes"`
}

type Target struct {
	Label  string `json:"label"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

type Route struct {
	Path     string   `json:"path"`
	Match    string   `json:"match"`
	Backends []Target `json:"backends"`
}

// HostFlow describes how a request actually reaches this site.
//
// The order is not decorative: it is the order the rendered
// configuration applies, which is the thing nobody can work out from a
// settings screen. Reputation really is checked before the WAF, the WAF
// before the cache, and a country rule before either — and a stage that
// is switched off is drawn greyed rather than omitted, because "there
// is no access list on this site" is the useful fact.
func (s *Service) HostFlow(ctx context.Context, tenant, hostID int64) (*Flow, error) {
	hosts, err := s.Hosts(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var h *model.ProxyHost
	for i := range hosts {
		if hosts[i].ID == hostID {
			h = &hosts[i]
			break
		}
	}
	if h == nil {
		return nil, fmt.Errorf("no such host")
	}

	// Which proxies serve it, and whether each is actually serving.
	var fronts []Target
	if pls, err := s.Store.PlacementsForHost(ctx, hostID); err == nil {
		for _, pl := range pls {
			t := Target{Label: pl.NodeName, State: "active", Detail: pl.Role}
			switch {
			case pl.Role == "draining":
				t.State, t.Detail = "passive", "draining — still serving what it has"
			case pl.Drift:
				t.State = "down"
				t.Detail = "has not caught up with the current configuration"
			case !pl.InDNS:
				t.State, t.Detail = "passive", pl.Role+" — not marked as in DNS"
			}
			fronts = append(fronts, t)
		}
	}
	name := "the default site"
	if len(h.Domains) > 0 {
		name = h.Domains[0]
	}
	f := &Flow{Host: name, Frontends: fronts,
		Stages: []Stage{}, Backends: []Target{}, Routes: []Route{}}
	add := func(st Stage) { f.Stages = append(f.Stages, st) }

	add(Stage{ID: "internet", Label: "The internet", State: "active",
		Detail: fmt.Sprintf("a request for %s", name)})

	// TLS, and the redirect that precedes it.
	switch {
	case h.Certificate != nil && h.SSLForced:
		add(Stage{ID: "tls", Label: "TLS", State: "active",
			Detail:  "plain http is redirected to https first",
			Refuses: "301 to https"})
	case h.Certificate != nil:
		add(Stage{ID: "tls", Label: "TLS", State: "passive",
			Detail: "https is served; plain http is also accepted",
			Note:   "force SSL is off, so a visitor can still arrive unencrypted"})
	default:
		add(Stage{ID: "tls", Label: "TLS", State: "absent",
			Detail: "no certificate — this site is plain http"})
	}

	if h.ClientCert != nil && h.ClientCert.Mode != "" && h.ClientCert.Mode != "off" {
		add(Stage{ID: "mtls", Label: "Client certificate", State: "active",
			Detail:  fmt.Sprintf("%s, against %s", h.ClientCert.Mode, h.ClientCert.CAName),
			Refuses: "400 without a valid certificate"})
	} else {
		add(Stage{ID: "mtls", Label: "Client certificate", State: "absent",
			Detail: "not required"})
	}

	// Reputation is first inside the location, deliberately: a banned
	// address should not reach the WAF, the cache or the backend.
	if s.CrowdSec.Enabled && h.CrowdSecEnabled {
		add(Stage{ID: "crowdsec", Label: "IP Reputation", State: "active",
			Detail:  "CrowdSec decisions, checked before anything else",
			Refuses: "403", Note: "a banned address never reaches the WAF or the backend"})
	} else {
		detail := "CrowdSec is not enabled for the fleet"
		if s.CrowdSec.Enabled {
			detail = "turned off for this site"
		}
		add(Stage{ID: "crowdsec", Label: "IP Reputation", State: "absent", Detail: detail})
	}

	if h.CountryMode != "" && h.CountryMode != "off" {
		add(Stage{ID: "geo", Label: "Country rule", State: "active",
			Detail:  fmt.Sprintf("%s %s", h.CountryMode, strings.Join(h.Countries, ", ")),
			Refuses: "403"})
	} else {
		add(Stage{ID: "geo", Label: "Country rule", State: "absent", Detail: "not considered"})
	}

	if h.Maintenance {
		add(Stage{ID: "maint", Label: "Maintenance", State: "warn",
			Detail:  "everyone except the global allowlist gets the holding page",
			Refuses: "503"})
	} else {
		add(Stage{ID: "maint", Label: "Maintenance", State: "absent", Detail: "off"})
	}

	if h.AccessList != nil {
		add(Stage{ID: "access", Label: "Access list", State: "active",
			Detail: h.AccessList.Name, Refuses: "401 or 403"})
	} else {
		add(Stage{ID: "access", Label: "Access list", State: "absent", Detail: "open to everyone"})
	}

	if h.Traffic != nil {
		bits := []string{}
		if h.Traffic.RequestsPerSecond > 0 {
			bits = append(bits, fmt.Sprintf("%d req/s", h.Traffic.RequestsPerSecond))
		}
		if h.Traffic.ConnectionsPerIP > 0 {
			bits = append(bits, fmt.Sprintf("%d connections an address", h.Traffic.ConnectionsPerIP))
		}
		if h.Traffic.RateKBps > 0 {
			bits = append(bits, fmt.Sprintf("%d KB/s each", h.Traffic.RateKBps))
		}
		add(Stage{ID: "shaping", Label: "Traffic limits", State: "active",
			Detail: strings.Join(bits, " · "), Refuses: "429"})
	} else {
		add(Stage{ID: "shaping", Label: "Traffic limits", State: "absent", Detail: "unlimited"})
	}

	switch {
	case strings.HasPrefix(h.WAF.Mode, "prevent"):
		add(Stage{ID: "waf", Label: "WAF", State: "active",
			Detail:   fmt.Sprintf("open-appsec, %s, confidence %s", h.WAF.Mode, h.WAF.MinConfidence),
			Refuses:  "403",
			Learning: strings.HasSuffix(h.WAF.Mode, "-learn")})
	case strings.HasPrefix(h.WAF.Mode, "detect"):
		add(Stage{ID: "waf", Label: "WAF", State: "warn",
			Detail:   fmt.Sprintf("open-appsec, %s", h.WAF.Mode),
			Learning: strings.HasSuffix(h.WAF.Mode, "-learn"),
			Note:     "attacks are recorded and passed through to the backend"})
	case h.CSAppSecEnabled:
		// The other engine. A request is inspected by one of them, never
		// two, so a site that chose CrowdSec has no open-appsec profile BY
		// DESIGN -- and this drew it as "nothing is inspected", in the one
		// picture an operator opens to ask exactly that question. The stage
		// is about whether the request is examined, not about which product
		// examines it.
		// Two bands, and they do NOT behave alike. The inband rules --
		// virtual patching and the generic set -- refuse the request
		// being inspected, here, with a 403. The core rule set is
		// out-of-band: it reads the body, scores it, and lets that
		// request through. The ban a score earns is issued afterwards
		// by a scenario and enforced at IP Reputation, on the NEXT
		// request from that address.
		//
		// Saying only "refuses 403" promised that anything found is
		// stopped on the spot, which is true of one band and not the
		// other -- and the other is the one that reads the body, which
		// is the whole reason to turn this on.
		add(Stage{ID: "waf", Label: "WAF", State: "active",
			Detail:  "CrowdSec AppSec — path, query, headers and the body",
			Refuses: "403",
			Note: "A known pattern is refused here. The core rule set reads the " +
				"body and scores it instead, so that request reaches the backend " +
				"and the ban it earns is enforced at IP Reputation, on the next one."})
	default:
		detail := "no profile — nothing is inspected"
		if h.WAF.Mode == "inactive" {
			detail = "profile inspects nothing — the site is unprotected"
		}
		add(Stage{ID: "waf", Label: "WAF", State: "crit", Detail: detail})
	}

	if h.Cache != nil {
		add(Stage{ID: "cache", Label: "Cache", State: "active",
			Detail: fmt.Sprintf("%s — a hit is answered here", h.Cache.Name),
			Note:   "a cached hit is still inspected; the WAF runs before this"})
	} else {
		add(Stage{ID: "cache", Label: "Cache", State: "absent", Detail: "every request goes to a backend"})
	}

	method := h.Upstream.BalanceMethod
	if method == "" {
		method = "round_robin"
	}
	add(Stage{ID: "pool", Label: "Backend router", State: "active",
		Detail: fmt.Sprintf("%s across %d", strings.ReplaceAll(method, "_", " "), len(h.Upstream.Servers)),
		Note:   "retries the next backend on a connection error or a 502, 503 or 504"})

	for _, b := range h.Upstream.Servers {
		t := Target{Label: fmt.Sprintf("%s:%d", b.Host, b.Port), State: "active"}
		switch {
		case b.Down:
			t.State, t.Detail = "absent", "taken out of rotation"
		case b.Backup:
			t.State, t.Detail = "passive", "backup — only when every primary is down"
		default:
			t.Detail = fmt.Sprintf("weight %d", b.Weight)
		}
		f.Backends = append(f.Backends, t)
	}

	for _, l := range h.Locations {
		r := Route{Path: l.Path, Match: l.MatchType, Backends: []Target{}}
		for _, b := range l.Upstream.Servers {
			r.Backends = append(r.Backends, Target{
				Label: fmt.Sprintf("%s:%d", b.Host, b.Port), State: "active",
				Detail: fmt.Sprintf("weight %d", b.Weight)})
		}
		f.Routes = append(f.Routes, r)
	}
	return f, nil
}
