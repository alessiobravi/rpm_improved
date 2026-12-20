package store

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Tables a cancel is ALLOWED to lose, each with the reason.
//
// A cancel restores configuration. These hold measurement -- what
// happened, not what was asked for -- and rewinding them would be
// falsifying history rather than restoring it. They are deleted by the
// cascade and not put back, and that is a decision, not an oversight.
//
// The distinction that matters: losing a day of graphs is a gap somebody
// can see. Losing waf_policy was invisible, because the screen that
// should have shown the WAF was switched on showed it switched off and
// looked like a setting.
var mayBeLostOnCancel = map[string]string{
	"waf_daily":         "daily attack counts: measurement, rebuilt as new events arrive",
	"host_perf_hourly":  "hourly performance rollup: measurement",
	"request_daily":     "daily request counts: measurement",
	"host_uptime_daily": "daily uptime rollup: measurement",
	"host_outage":       "when a host was down: measurement",
	"host_health":       "the last probe result: measurement, replaced within one interval",
	"waf_event":         "SET NULL rather than CASCADE -- the event survives, it loses the host link",
}

// Every table that CASCADES from proxy_host is either restored by a
// cancel or listed above with a reason.
//
// This is the test that was missing twice. waf_policy cascaded from
// proxy_host and was not in the restore set, so a cancel deleted the
// hosts, took every WAF policy with them, put the hosts back and left
// the policies gone -- and the screen read "off", which is a valid
// setting, so it looked deliberate. host_traffic was the same omission
// with no profile to fall back on: the limits read 0, which the schema
// defines as "no limit".
//
// Both were found by reading. Neither failed anything.
func TestEveryCascadeIsRestoredOrDeliberatelyLost(t *testing.T) {
	cascading := tablesCascadingFromProxyHost(t)
	if len(cascading) < 5 {
		t.Fatalf("found only %d tables cascading from proxy_host; this test is not reading "+
			"the migrations correctly and would pass regardless", len(cascading))
	}

	restored := map[string]bool{}
	for _, c := range configTables {
		restored[c.Name] = true
	}

	var orphan []string
	for _, tb := range cascading {
		if restored[tb] || mayBeLostOnCancel[tb] != "" {
			continue
		}
		orphan = append(orphan, tb)
	}
	if len(orphan) > 0 {
		sort.Strings(orphan)
		t.Errorf(`these tables are deleted by a cancel and never put back: %s

A cancel deletes proxy_host rows and restores them. Anything that
cascades goes with them. If the table holds configuration, add it to
configTables. If a cancel is allowed to lose it, add it to
mayBeLostOnCancel with the reason -- so the loss is a decision somebody
made, not a table somebody forgot.`, strings.Join(orphan, ", "))
	}
}

// And the reverse: nothing is excused that nobody checked.
func TestNothingIsExcusedWithoutAReason(t *testing.T) {
	for tb, why := range mayBeLostOnCancel {
		if len(strings.TrimSpace(why)) < 15 {
			t.Errorf("%s is excused from being restored with no real reason given (%q)", tb, why)
		}
	}
}

func tablesCascadingFromProxyHost(t *testing.T) []string {
	t.Helper()
	// Beside this package, not via the repository root: anchoring on a
	// directory higher up made this test SKIP when the tree was copied
	// without it, and a skipped test reports the same green as a passing
	// one. The migrations are the thing being read; read them where they
	// are.
	dir := "migrations"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("cannot read %s, so nothing was checked: %v", dir, err)
	}
	create := regexp.MustCompile(`(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_]+)\s*\((.*?)\n\s*\);`)
	// The reference may name the table with or without the column, and
	// the ON DELETE clause may sit on the next line.
	casc := regexp.MustCompile(`(?is)REFERENCES\s+proxy_host\s*(?:\([a-z_]+\))?\s*(?:[^,)]*?)ON\s+DELETE\s+CASCADE`)
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			continue
		}
		for _, m := range create.FindAllStringSubmatch(string(b), -1) {
			if casc.MatchString(m[2]) && !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	sort.Strings(out)
	return out
}

// Every statement that creates an account also creates its membership.
//
// The user list is built from user_tenant. An account written without a
// membership row is created successfully, reported successfully, handed
// a password -- and is absent from the screen that exists to show who
// has access. Nothing fails. The CLI prints the password and the person
// simply is not there.
//
// Two paths had this: the API's CreateUser and the OIDC first-sign-in
// path. Both now write both rows in one statement.
func TestCreatingAnAccountAlsoCreatesItsMembership(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources to read: %v", err)
	}
	insert := regexp.MustCompile(`(?is)INSERT\s+INTO\s+app_user\b`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, rerr := os.ReadFile(f)
		if rerr != nil {
			continue
		}
		src := string(b)
		for _, loc := range insert.FindAllStringIndex(src, -1) {
			// The statement this INSERT belongs to: from here to the
			// closing backtick of the SQL literal.
			end := strings.Index(src[loc[0]:], "`")
			if end < 0 {
				end = len(src) - loc[0]
			}
			stmt := src[loc[0] : loc[0]+end]
			if !strings.Contains(stmt, "user_tenant") {
				line := 1 + strings.Count(src[:loc[0]], "\n")
				t.Errorf("%s:%d creates an account without a membership. It will not "+
					"appear in the user list, and nothing will report that: the insert "+
					"succeeds, the caller is told it worked, and the person is missing "+
					"from the screen meant to show them.", f, line)
			}
		}
	}
}
