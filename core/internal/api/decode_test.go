package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every handler decodes through decode or decodeOptional, so that a
// field the server does not understand is refused rather than dropped.
//
// Two bugs in one afternoon came from a dropped field, and neither
// looked like a decoding problem. PATCH /hosts/{id} answered 200 and
// "pending_apply": true for a field it had ignored, which made a
// verification of an unrelated fix report success. The account screen
// sent "next" where the server reads "new", so changing a password
// there always failed with "password must be at least 12 characters",
// whatever had been typed -- the server dropped the key, hashed an
// empty string and refused that.
//
// The helper and its comment predate both. Half the handlers were not
// using it. This test is cheaper than remembering.
func TestEveryHandlerDecodesStrictly(t *testing.T) {
	raw := regexp.MustCompile(`json\.NewDecoder\(r\.Body\)`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, rerr := os.ReadFile(f)
		if rerr != nil {
			t.Fatal(rerr)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if !raw.MatchString(line) {
				continue
			}
			// decode itself is the one place that may build a decoder.
			if f == "resources.go" && strings.Contains(line, "d := json.NewDecoder") {
				continue
			}
			t.Errorf("%s:%d decodes the body directly, so an unknown field is "+
				"silently dropped and the caller is told the change was made: %s\n"+
				"\tuse decode(r, &v), or decodeOptional(r, &v) where the body may "+
				"be absent", f, i+1, strings.TrimSpace(line))
		}
	}
}
