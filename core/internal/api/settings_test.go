package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// TestPartialSaveKeepsTheRest is the regression guard for a save that
// cleared every setting the caller did not mention.
//
// Settings are written as one whole object, so a caller that wanted to
// change one of them sent all fifteen -- fourteen of them empty -- and
// the save believed it. The storage layer coalesces the nullable
// columns, but that cannot defend the four that are plain values: a
// missing JSON key and a deliberate zero arrive as the same int, the
// same empty string, the same nil slice. Two of the four are the
// global allowlist and the trusted proxies, and clearing those
// silently turns every address rule, country rule and ban into a
// suggestion.
//
// The fix is to decode onto the stored row rather than a zero value,
// because encoding/json assigns only the keys a document contains.
//
// What this test is, and is not. It pins the overlay property the fix
// rests on -- which keys a partial document touches and which it
// leaves -- so a change to the struct, to a json tag, or to decode()
// that broke it would be caught here. It does NOT exercise the
// handler, which is where the defect actually was, and it would still
// pass if putSettings went back to decoding into a zero value. The
// guard for that is the "saving one setting does not clear the
// others" step in the firstrun CI job, against a real stack with a
// real database; this one just fails faster and says why.
func TestPartialSaveKeepsTheRest(t *testing.T) {
	stored := func() *store.TenantSettings {
		on, title := true, "Status"
		port := 1514
		return &store.TenantSettings{
			GlobalAllowlist:   []string{"203.0.113.0/24"},
			TrustedProxies:    []string{"192.0.2.1/32"},
			WAFFailOpenMS:     750,
			WAFFailMode:       "open",
			StatusPageEnabled: &on,
			StatusPageTitle:   &title,
			SIEMEnabled:       &on,
			SIEMPort:          &port,
		}
	}

	// Each case sends one setting, the way an API caller reasonably
	// would, and must leave the others exactly as they were.
	for _, body := range []string{
		`{"waf_fail_mode":"closed"}`,
		`{"siem_audit":true}`,
		`{"global_allowlist":["198.51.100.0/24"]}`,
	} {
		in := stored()
		r := httptest.NewRequest("PUT", "/api/v1/settings", strings.NewReader(body))
		if err := decode(r, in); err != nil {
			t.Fatalf("%s: decode: %v", body, err)
		}

		if !strings.Contains(body, "global_allowlist") {
			if len(in.GlobalAllowlist) != 1 || in.GlobalAllowlist[0] != "203.0.113.0/24" {
				t.Errorf("%s cleared the global allowlist: %v", body, in.GlobalAllowlist)
			}
		}
		if len(in.TrustedProxies) != 1 || in.TrustedProxies[0] != "192.0.2.1/32" {
			t.Errorf("%s cleared the trusted proxies: %v", body, in.TrustedProxies)
		}
		if in.WAFFailOpenMS != 750 {
			t.Errorf("%s reset the inspection window to %d", body, in.WAFFailOpenMS)
		}
		if !strings.Contains(body, "waf_fail_mode") && in.WAFFailMode != "open" {
			t.Errorf("%s reset the failure mode to %q", body, in.WAFFailMode)
		}
		if in.SIEMEnabled == nil || !*in.SIEMEnabled {
			t.Errorf("%s switched forwarding off", body)
		}
		if in.SIEMPort == nil || *in.SIEMPort != 1514 {
			t.Errorf("%s cleared the collector port", body)
		}
		if in.StatusPageTitle == nil || *in.StatusPageTitle != "Status" {
			t.Errorf("%s cleared the status page title", body)
		}
	}

	// The other half of the contract: a value the caller DID send has
	// to be applied, including an empty one. "Leave it alone" and
	// "empty it" are different requests and an explicit [] is the
	// only way to say the second.
	in := stored()
	r := httptest.NewRequest("PUT", "/api/v1/settings",
		strings.NewReader(`{"global_allowlist":[],"waf_fail_mode":"closed"}`))
	if err := decode(r, in); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(in.GlobalAllowlist) != 0 {
		t.Errorf("an explicit empty allowlist was ignored: %v", in.GlobalAllowlist)
	}
	if in.WAFFailMode != "closed" {
		t.Errorf("an explicit failure mode was ignored: %q", in.WAFFailMode)
	}
}
