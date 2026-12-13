// Package dns solves ACME DNS-01 challenges.
//
// DNS-01 exists for one reason that HTTP-01 cannot cover: wildcards. A
// wildcard certificate can only be proved by publishing a TXT record,
// because there is no single host to fetch a token from.
//
// It is also the only option when port 80 is not reachable from the
// internet -- behind a corporate firewall, on an internal name, or where
// the proxy is not the thing the public DNS points at.
package dns

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Provider publishes and removes one TXT record.
//
// Present and CleanUp take the FULL record name including the
// _acme-challenge prefix and a trailing dot, because that is what every
// DNS API ultimately wants and converting in one place is better than in
// each provider.
//
// CleanUp must tolerate the record already being gone: an issuance that
// fails partway leaves records behind, and the next attempt should not
// fail because tidying up failed.
type Provider interface {
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
	// Name is what appears in logs and in the interface.
	Name() string
}

// Factory builds a provider from its stored settings.
//
// Settings are a flat map so a new provider needs no schema change. The
// cost is that a typo in a key is silent, so every factory validates the
// keys it needs and says which one is missing by name.
type Factory func(settings map[string]string) (Provider, error)

var (
	mu        sync.RWMutex
	factories = map[string]Factory{}
	// specs describes each provider for the interface, so the form can be
	// built without the front end knowing about providers at all.
	specs = map[string]Spec{}
)

// Spec is what the interface needs to render a credential form.
type Spec struct {
	ID     string  `json:"id"`
	Label  string  `json:"label"`
	Blurb  string  `json:"blurb"`
	Fields []Field `json:"fields"`
}

type Field struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Hint     string `json:"hint"`
	Secret   bool   `json:"secret"`
	Required bool   `json:"required"`
}

func register(spec Spec, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	factories[spec.ID] = f
	specs[spec.ID] = spec
}

// New builds a provider by id.
func New(id string, settings map[string]string) (Provider, error) {
	mu.RLock()
	f, ok := factories[id]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no DNS provider called %q; available: %s",
			id, strings.Join(Available(), ", "))
	}
	return f(settings)
}

// Available lists the provider ids, sorted so the interface is stable.
func Available() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(factories))
	for id := range factories {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Specs lists every provider's form, sorted by label.
func Specs() []Spec {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Spec, 0, len(specs))
	for _, s := range specs {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// require pulls the named keys out of settings and reports the first that
// is missing BY NAME. "missing credentials" sends someone to the source;
// "cloudflare needs api_token" does not.
func require(settings map[string]string, keys ...string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		v := strings.TrimSpace(settings[k])
		if v == "" {
			return nil, fmt.Errorf("this provider needs %q, which is not set", k)
		}
		out[k] = v
	}
	return out, nil
}

// ChallengeFQDN is the record name for a domain.
//
// The leading "*." of a wildcard is stripped: the challenge for *.foo.com
// is published at _acme-challenge.foo.com, exactly the same place as for
// foo.com itself. Getting this wrong is the single most common DNS-01
// mistake, and it fails with a message about the apex that mentions no
// wildcard at all.
func ChallengeFQDN(domain string) string {
	d := strings.TrimPrefix(domain, "*.")
	d = strings.TrimSuffix(d, ".")
	return "_acme-challenge." + d + "."
}
