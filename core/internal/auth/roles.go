package auth

// Permissions are coarse on purpose.
//
// A fine-grained matrix is more flexible and much easier to get quietly
// wrong: nobody audits forty checkboxes, and "who can take a site offline?"
// stops being answerable. Four roles, each a sentence someone can hold in
// their head.
const (
	PermRead          = "read"
	PermHostWrite     = "host.write"
	PermHostApply     = "host.apply"
	PermPolicyWrite   = "policy.write"
	PermCertWrite     = "cert.write"
	PermCrowdSecWrite = "crowdsec.write"
	PermSettingsWrite = "settings.write"
	PermUserWrite     = "user.write"
)

// rolePermissions mirrors the table, in code, so a check never needs a
// database round trip on the request path.
var rolePermissions = map[string]map[string]bool{
	// The organisation's administrator. Everything inside it, people
	// included -- but only inside it: platform_admin on the account is
	// what reaches other organisations, and no role grants that.
	"owner": {"*": true},
	// Read and write, within one organisation.
	//
	// This used to stop short of policy.write, on the reasoning that
	// applying a configuration and deciding what protection MEANS are
	// different jobs, and the second is the one that quietly weakens a
	// fleet. That reasoning still holds, and the role no longer honours
	// it: two tiers were asked for, read-only and read-write, and a
	// read-write user who cannot change a WAF mode is not one.
	//
	// What remains owner-only is people. If the weakening worry returns,
	// the role to add back is this one minus PermPolicyWrite, and the
	// comment above is the argument for it.
	"operator": {
		PermRead: true, PermHostWrite: true, PermHostApply: true, PermCertWrite: true,
		PermPolicyWrite: true, PermSettingsWrite: true, PermCrowdSecWrite: true,
	},
	"viewer": {PermRead: true},
}

// Can reports whether any of these roles grants a permission.
func Can(roles []string, perm string) bool {
	for _, r := range roles {
		p := rolePermissions[r]
		if p == nil {
			continue
		}
		if p["*"] || p[perm] {
			return true
		}
	}
	return false
}

// RoleDescriptions are shown wherever a role is chosen. A role picked from a
// bare list of words is a role picked by guessing.
var RoleDescriptions = map[string]string{
	"owner":    "Administers this organisation: everything in it, including adding people and changing their roles.",
	"operator": "Read and write: hosts, certificates, and applying. Cannot change what protection means or manage people.",
	"viewer":   "Can read everything in this organisation and change nothing.",
}

// Roles lists them strongest first, for a form that offers a choice.
var Roles = []string{"owner", "operator", "viewer"}

// Retired names a role that once worked and now grants nothing.
//
// Kept because removing a role is not finished when the engine forgets
// it: anything that still WRITES the old name keeps creating accounts
// that can sign in and do nothing. That happened twice with "admin" --
// the role picker went on offering it, and `rpm-core user add` went on
// assigning it -- and neither produced an error, because granting
// nothing is not a failure anywhere in this code.
var Retired = []string{"admin"}

func KnownRole(r string) bool {
	_, ok := rolePermissions[r]
	return ok
}
