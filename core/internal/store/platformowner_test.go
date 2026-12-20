package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// An installation must always have somebody who administers it.
//
// It did not. 0027 granted platform_admin to the oldest account, which
// is correct when a version that already has users is upgraded and does
// nothing whatever on a fresh install: migrations run before anybody has
// registered, so the UPDATE matched no rows, and account creation never
// set the flag afterwards. Every fresh installation has therefore been
// running with no platform owner -- unable to create a second
// organisation, with no error anywhere, the button simply refusing.
//
// Two guarantees hold it, and this test is here because both are easy to
// delete while tidying and impossible to miss the absence of until
// somebody needs the button.
func TestAnInstallationAlwaysHasAPlatformOwner(t *testing.T) {
	src, err := os.ReadFile("auth.go")
	if err != nil {
		t.Fatalf("reading auth.go: %v", err)
	}
	// 1. The first account created becomes the platform owner.
	create := regexp.MustCompile(`(?s)INSERT INTO app_user.*?UPDATE app_user SET platform_admin = true`)
	if !create.Match(src) {
		t.Error("CreateUser no longer makes the first account a platform owner.\n" +
			"A fresh installation then has nobody who can create an organisation or " +
			"change anything shared, and nothing says so: the button just refuses.")
	}
	// Conditional, not check-then-set: two registrations racing on an
	// empty installation must not both become platform owners.
	if !strings.Contains(string(src), "NOT EXISTS (SELECT 1 FROM app_user WHERE id <> $1)") {
		t.Error("the promotion is no longer conditional on being the only account, " +
			"so a later account could be promoted, or two racing ones both could")
	}

	// 2. Installations that already missed it are repaired.
	dir := "migrations"
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading migrations: %v", err)
	}
	repaired := false
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("reading %s: %v", e.Name(), err)
		}
		s := string(b)
		if strings.Contains(s, "SET platform_admin = true") &&
			strings.Contains(s, "NOT EXISTS (SELECT 1 FROM app_user WHERE platform_admin)") {
			repaired = true
		}
	}
	if !repaired {
		t.Error("no migration repairs an installation that has users but no platform owner.\n" +
			"Those installations exist -- every one that was installed fresh -- and " +
			"without this they can never create an organisation or change anything shared.")
	}
}

// The list of people must say what each of them may do.
//
// Users() selected id, email, name, totp_enrolled and is_disabled, and
// nothing else. Every account therefore came back with roles null. That
// was harmless while the only caller was `rpm-core user list`, which
// prints what it is handed, and became misinformation the moment a
// screen showed the list: every person appeared to hold no role, owners
// included, and the role picker beside them defaulted to the weakest
// one. Changing somebody's role on a screen that cannot say what their
// role is would be a demotion dressed as a correction.
//
// Checked as a query rather than against a database, in the style of the
// rest of this package: the mistake was an absent column, and an absent
// column is visible in the SQL.
func TestTheUserListSaysWhatEachPersonMayDo(t *testing.T) {
	src, err := os.ReadFile("users.go")
	if err != nil {
		t.Fatalf("reading users.go: %v", err)
	}
	q := regexp.MustCompile(`(?s)func \(s \*Store\) Users\(.*?\n}`).Find(src)
	if q == nil {
		t.Fatal("Users() is not where this test expects it")
	}
	for _, col := range []string{"roles", "platform_admin"} {
		if !strings.Contains(string(q), col) {
			t.Errorf("Users() does not select %s, so every account in the list "+
				"comes back without it.\nA screen showing that list then states "+
				"something untrue about who may do what.", col)
		}
	}
}
