package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every route that changes something must say which permission it needs.
//
// A read-only user could change a site's WAF mode and drive the apply
// pipeline. Proven on a running server, not inferred: signed in as a
// viewer, PATCH /hosts/1 {"waf_mode":"inactive"} answered 200 and the
// row in waf_policy changed to inactive -- protection off, on a product
// whose job is protection.
//
// It happened because authentication and authorization are separate
// here: /api/v1/ is wrapped in requireAuth, which establishes WHO is
// asking, and each handler is left to decide whether they MAY. A
// handler that forgets gets a working endpoint with no gate, and a
// working endpoint is indistinguishable from a correct one.
//
// So the rule is checked for all of them at once, here, rather than
// trusted to each handler in turn.
func TestEveryWriteSaysWhatItNeeds(t *testing.T) {
	bodies := map[string]string{}
	routes := map[[2]string]string{}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`func \(a \*API\) (\w+)\(`)
	rt := regexp.MustCompile(`(?:protected|mux)\.HandleFunc\("(\w+) (/api/v1/[^"]*)",\s*a\.(\w+)\)`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, m := range rt.FindAllStringSubmatch(src, -1) {
			routes[[2]string{m[1], m[2]}] = m[3]
		}
		for _, m := range fn.FindAllStringSubmatchIndex(src, -1) {
			name := src[m[2]:m[3]]
			start := strings.Index(src[m[1]:], "{")
			if start < 0 {
				continue
			}
			start += m[1] + 1
			depth, i := 1, start
			for i < len(src) && depth > 0 {
				switch src[i] {
				case '{':
					depth++
				case '}':
					depth--
				}
				i++
			}
			bodies[name] = src[start:i]
		}
	}
	if len(routes) == 0 {
		t.Fatal("no routes found; this test is not looking at the right thing")
	}

	// A gate may sit in a helper the handler passes the writer to: that
	// is what a shared save-handler looks like, and it is a real gate.
	pass := regexp.MustCompile(`a\.(\w+)\(w, r`)
	var gated func(string, map[string]bool, int) bool
	gated = func(name string, seen map[string]bool, depth int) bool {
		if seen[name] || depth > 3 {
			return false
		}
		seen[name] = true
		b := bodies[name]
		if strings.Contains(b, "requirePerm") || strings.Contains(b, "platformOwner") {
			return true
		}
		for _, m := range pass.FindAllStringSubmatch(b, -1) {
			if gated(m[1], seen, depth+1) {
				return true
			}
		}
		return false
	}

	// Reached before anybody is signed in.
	public := map[string]bool{
		"authLogin": true, "authBootstrap": true, "authLogout": true, "authTOTP": true,
		"authState": true, "oidcStart": true, "oidcCallback": true, "oidcStatus": true,
		"pkLoginBegin": true, "pkLoginFinish": true, "redeemEnrolment": true,
		"health": true, "presenceBeat": true,
	}
	// A person acting on their own account rather than the
	// organisation's configuration. Every role may do these, including
	// read-only: a viewer must still be able to change their own
	// password and enrol a second factor.
	self := map[string]bool{
		"changePassword": true, "totpEnrol": true, "totpConfirm": true, "profileSave": true,
		"pkRegBegin": true, "pkRegFinish": true, "pkDelete": true,
		"saveFlowLayout": true, "saveView": true, "deleteView": true,
		"setPlatformOwner": true, // checks platform ownership itself
	}

	var holes []string
	for route, h := range routes {
		method, path := route[0], route[1]
		if method == "GET" || method == "HEAD" || public[h] || self[h] {
			continue
		}
		// Shared machinery is gated in the middleware, for every handler
		// under it at once.
		if isPlatformOnly(path) {
			continue
		}
		if !gated(h, map[string]bool{}, 0) {
			holes = append(holes, method+" "+path+"  ("+h+")")
		}
	}
	if len(holes) > 0 {
		strings.Join(holes, "")
		t.Errorf("%d routes change something without saying which permission it takes.\n"+
			"A read-only user reaches each of these:\n    %s",
			len(holes), strings.Join(holes, "\n    "))
	}
}
