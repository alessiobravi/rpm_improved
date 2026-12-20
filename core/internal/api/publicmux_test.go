package api

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Only the auth ceremony and the things that must work for somebody who
// cannot sign in belong on the public mux.
//
// This exists because entitlementRoutes was registered on it by mistake,
// two lines below aboutRoutes, and nothing failed. Every endpoint
// answered -- that is what made it look right. /entitlements served a
// tenant's capability and engine grants to anybody who asked, and the
// platform owner was refused their own screen, because a handler on that
// mux never gets a user in its context.
//
// A test of the gate could not catch it. The gate was correct; the
// request never reached it. So this test asks the only question that
// would have: which groups are on the open mux, and why is each one
// allowed to be?
func TestOnlyTheAuthCeremonyIsPublic(t *testing.T) {
	src, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatalf("reading api.go: %v", err)
	}

	// Each of these is public deliberately, and the reason is the point:
	// adding a group here should require writing down why anybody
	// unauthenticated may reach it.
	why := map[string]string{
		"aboutRoutes":         "the product's name and version, shown on the sign-in screen",
		"authRoutes":          "signing in; there is no session yet by definition",
		"challengeRoutes":     "the second factor, which happens mid-ceremony",
		"passkeyRoutes":       "passkey assertion, likewise mid-ceremony",
		"statusPageRoutes":    "exists to be readable when nobody can sign in",
		"oidcRoutes":          "the identity provider's redirect lands here",
		"unblockPublicRoutes": "a blocked visitor cannot sign in to ask to be unblocked",
	}

	body := string(src)
	start := strings.Index(body, "mux := http.NewServeMux()")
	end := strings.Index(body, "protected := http.NewServeMux()")
	if start < 0 || end < 0 || end < start {
		t.Fatal("could not find the two muxes in api.go; this test needs rewriting")
	}

	found := regexp.MustCompile(`a\.(\w+)\(mux\)`).FindAllStringSubmatch(body[start:end], -1)
	var unexplained []string
	for _, m := range found {
		if _, ok := why[m[1]]; !ok {
			unexplained = append(unexplained, m[1])
		}
	}
	if len(unexplained) > 0 {
		sort.Strings(unexplained)
		t.Errorf("these route groups are on the PUBLIC mux with no reason recorded: %s\n"+
			"Either move them to the protected mux, or add them to this test with "+
			"the reason anybody unauthenticated may reach them.",
			strings.Join(unexplained, ", "))
	}

	// And the other direction: a group named here must still be on that
	// mux, so the list cannot rot into a record of things that moved.
	for name := range why {
		if !strings.Contains(body[start:end], "a."+name+"(mux)") {
			t.Errorf("%s is listed as deliberately public but is no longer on the public mux; "+
				"remove it from this test", name)
		}
	}
}

// The grant endpoints specifically must be behind authentication, named
// rather than counted, because that is the hole this found.
func TestGrantEndpointsAreNotPublic(t *testing.T) {
	src, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatalf("reading api.go: %v", err)
	}
	body := string(src)
	end := strings.Index(body, "protected := http.NewServeMux()")
	if end < 0 {
		t.Fatal("could not find the protected mux")
	}
	if strings.Contains(body[:end], "a.entitlementRoutes(mux)") {
		t.Error("entitlementRoutes is on the public mux: /entitlements would serve a " +
			"tenant's grants to anybody, and the platform owner would be refused its " +
			"own screen because no user reaches the handler's context there")
	}
	if !strings.Contains(body[end:], "a.entitlementRoutes(protected)") {
		t.Error("entitlementRoutes is not registered on the protected mux at all")
	}
}
