package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The three tiers, stated as the questions an operator actually asks.
//
// The set used to be owner / admin / operator / viewer, where admin
// could change protection but not people and operator could apply but
// not decide. Four tiers nobody could recite, and in a multi-tenant
// installation the question that matters is narrower: can this person
// change things, and can they add people?
func TestTheThreeTiers(t *testing.T) {
	cases := []struct {
		role string
		perm string
		want bool
		why  string
	}{
		// The organisation's administrator: everything in it.
		{"owner", PermRead, true, "an owner must be able to read"},
		{"owner", PermHostWrite, true, "an owner must be able to change hosts"},
		{"owner", PermPolicyWrite, true, "an owner must be able to change protection"},
		{"owner", PermUserWrite, true, "an owner must be able to add people to its organisation"},

		// Read-write: everything except people.
		{"operator", PermRead, true, "read-write must be able to read"},
		{"operator", PermHostWrite, true, "read-write must be able to change hosts"},
		{"operator", PermHostApply, true, "read-write must be able to apply"},
		{"operator", PermCertWrite, true, "read-write must be able to change certificates"},
		{"operator", PermPolicyWrite, true,
			"read-write must be able to change a WAF mode; a read-write user who cannot is not one"},
		{"operator", PermSettingsWrite, true, "read-write must be able to change its organisation's settings"},
		{"operator", PermUserWrite, false,
			"managing people is what separates an organisation's administrator from its read-write users"},

		// Read-only.
		{"viewer", PermRead, true, "read-only must be able to read"},
		{"viewer", PermHostWrite, false, "read-only must not change hosts"},
		{"viewer", PermPolicyWrite, false, "read-only must not change protection"},
		{"viewer", PermUserWrite, false, "read-only must not manage people"},

		// Retired. A role nobody holds must not quietly grant anything:
		// the migration rewrites these accounts, and a row that escaped
		// it has to fail closed.
		{"admin", PermRead, false, "admin was retired and must grant nothing"},
		{"admin", PermHostWrite, false, "admin was retired and must grant nothing"},
		{"admin", PermUserWrite, false, "admin was retired and must grant nothing"},
		{"", PermRead, false, "an empty role must grant nothing"},
		{"nonsense", PermRead, false, "an unknown role must grant nothing"},
	}
	for _, c := range cases {
		if got := Can([]string{c.role}, c.perm); got != c.want {
			t.Errorf("Can(%q, %q) = %v, want %v: %s", c.role, c.perm, got, c.want, c.why)
		}
	}
}

// Every role offered in the interface must be a role the engine knows,
// and every role the engine knows must be describable to whoever picks
// it. A role chosen from a bare list of words is a role chosen by
// guessing.
func TestOfferedRolesAreRealAndDescribed(t *testing.T) {
	for _, r := range Roles {
		if !KnownRole(r) {
			t.Errorf("the interface offers %q, which grants nothing", r)
		}
		if RoleDescriptions[r] == "" {
			t.Errorf("%q is offered with no description", r)
		}
	}
	for r := range rolePermissions {
		found := false
		for _, o := range Roles {
			if o == r {
				found = true
			}
		}
		if !found {
			t.Errorf("%q exists in the engine but is offered nowhere, so it can only be "+
				"set by editing the database", r)
		}
	}
}

// Nothing anywhere may still assign a retired role.
//
// Retiring "admin" from the engine took three goes to finish. The engine
// forgot it immediately; the role picker went on offering it, and
// `rpm-core user add` -- the only way to make an installation's first
// account -- went on assigning it. Both produced accounts that could
// sign in and do nothing at all, and neither logged a thing, because
// granting no permission is not an error anywhere in this code.
//
// So the check is not "does the engine know it" but "does anything still
// write it", across the whole tree.
func TestNothingAssignsARetiredRole(t *testing.T) {
	root := "../.."
	for _, gone := range Retired {
		lit := `"` + gone + `"`
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			// This file names them on purpose, and so does the engine.
			if strings.HasSuffix(path, "roles_test.go") || strings.HasSuffix(path, "auth/roles.go") {
				return nil
			}
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			for i, line := range strings.Split(string(b), "\n") {
				if !strings.Contains(line, lit) {
					continue
				}
				// A comment explaining the retirement is fine; code is not.
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") {
					continue
				}
				t.Errorf("%s:%d still writes the retired role %s:\n    %s\n"+
					"An account given it can sign in and do nothing, and nothing says so.",
					path, i+1, lit, trimmed)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", root, err)
		}
	}
}
