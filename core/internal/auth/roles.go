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
	"owner": {"*": true},
	"admin": {
		PermRead: true, PermHostWrite: true, PermHostApply: true,
		PermPolicyWrite: true, PermCertWrite: true,
		PermCrowdSecWrite: true, PermSettingsWrite: true,
	},
	// The split that matters. Applying a configuration and deciding what
	// protection means are different jobs, and the second is the one that
	// quietly weakens a fleet.
	"operator": {
		PermRead: true, PermHostWrite: true, PermHostApply: true, PermCertWrite: true,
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
	"owner":    "Everything, including adding people and changing roles.",
	"admin":    "Everything operational: hosts, protection, certificates, bans and settings. Cannot manage people.",
	"operator": "Day-to-day changes: hosts, certificates, and applying. Cannot change what protection means.",
	"viewer":   "Can read everything and change nothing.",
}

func KnownRole(r string) bool {
	_, ok := rolePermissions[r]
	return ok
}
