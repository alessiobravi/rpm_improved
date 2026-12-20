package api

import (
	"testing"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func ptrI(v int64) *int64   { return &v }
func ptrB(v bool) *bool     { return &v }
func ptrS(v string) *string { return &v }

// A host body asks for a capability only when it switches one ON.
//
// The failure this guards against is the opposite of the obvious one.
// Gating on the field being PRESENT would refuse every save the panel
// makes, because the panel sends the whole host every time: a tenant
// without the cache grant could not edit a site at all, and the message
// would talk about caching while they were changing a backend.
func TestABodyAsksOnlyForWhatItSwitchesOn(t *testing.T) {
	for _, c := range []struct {
		name string
		in   store.HostIn
		want []string
	}{
		{"a plain host asks for nothing",
			store.HostIn{Domains: []string{"a.test"}}, nil},
		{"fields present but off ask for nothing",
			store.HostIn{
				WAFProfileID:    ptrI(0),
				CacheID:         ptrI(0),
				AccessListID:    ptrI(0),
				ClientCAID:      ptrI(0),
				CountryMode:     ptrS("off"),
				ClientCertMode:  ptrS("off"),
				CrowdSecEnabled: ptrB(false),
				CSAppSecEnabled: ptrB(false),
			}, nil},
		{"a WAF profile asks for the WAF",
			store.HostIn{WAFProfileID: ptrI(3)}, []string{"waf"}},
		{"presets alone ask for the WAF",
			store.HostIn{WAFPresets: []string{"sqli"}}, []string{"waf"}},
		{"shaping asks for the shaper",
			store.HostIn{Traffic: &store.TrafficIn{}}, []string{"shaper"}},
		{"crowdsec asks for reputation",
			store.HostIn{CrowdSecEnabled: ptrB(true)}, []string{"reputation"}},
		{"a country list asks for geoip",
			store.HostIn{CountryMode: ptrS("block"), Countries: []string{"CN"}}, []string{"geoip"}},
		{"a cache profile asks for cache",
			store.HostIn{CacheID: ptrI(2)}, []string{"cache"}},
		{"an access list asks for access",
			store.HostIn{AccessListID: ptrI(4)}, []string{"access"}},
		{"a client CA asks for mtls",
			store.HostIn{ClientCAID: ptrI(1)}, []string{"mtls"}},
		{"several at once ask for each",
			store.HostIn{WAFProfileID: ptrI(3), CacheID: ptrI(1), ClientCertMode: ptrS("require")},
			[]string{"waf", "cache", "mtls"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := capabilitiesAskedFor(c.in)
			if len(got) != len(c.want) {
				t.Fatalf("asked for %v, wanted %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("asked for %v, wanted %v", got, c.want)
				}
			}
		})
	}
}

// Every capability a body can ask for must be one the installation
// actually has, or the grant can never be satisfied and the tenant is
// refused something nobody can give them.
func TestEveryAskedCapabilityIsReal(t *testing.T) {
	bodies := []store.HostIn{
		{WAFProfileID: ptrI(1)}, {Traffic: &store.TrafficIn{}},
		{CrowdSecEnabled: ptrB(true)}, {CountryMode: ptrS("allow")},
		{CacheID: ptrI(1)}, {AccessListID: ptrI(1)}, {ClientCAID: ptrI(1)},
	}
	for _, b := range bodies {
		for _, c := range capabilitiesAskedFor(b) {
			if !auth.KnownCapability(c) {
				t.Errorf("a host body can ask for %q, which this installation does not have", c)
			}
		}
	}
}

// The registry has to be usable by the screen that renders it: a key
// with no name or no description is a blank row in the drawer.
func TestEveryCapabilityIsDescribed(t *testing.T) {
	if len(auth.Capabilities) == 0 {
		t.Fatal("no capabilities at all")
	}
	seen := map[string]bool{}
	for _, c := range auth.Capabilities {
		if c.Key == "" || c.Name == "" || c.What == "" {
			t.Errorf("capability %+v is missing a key, a name or a description", c)
		}
		if seen[c.Key] {
			t.Errorf("capability %q is listed twice", c.Key)
		}
		seen[c.Key] = true
	}
}

// Granting is platform business. A tenant owner reaching these paths
// with a token or a session must be refused before the handler runs.
func TestGrantingIsPlatformOnly(t *testing.T) {
	for _, p := range []string{
		"/api/v1/tenants/2/capabilities",
		"/api/v1/tenants/2/engines",
		"/api/v1/tenants",
	} {
		if err := refusePlatformChange("PUT", p, false, false); err == nil {
			t.Errorf("an organisation owner was allowed to PUT %s", p)
		}
		if err := refusePlatformChange("PUT", p, true, false); err != nil {
			t.Errorf("a platform owner was refused PUT %s: %v", p, err)
		}
		if err := refusePlatformChange("GET", p, false, false); err != nil {
			t.Errorf("reading %s was refused: %v", p, err)
		}
	}
}
