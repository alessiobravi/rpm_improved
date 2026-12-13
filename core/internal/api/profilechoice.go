package api

import (
	"fmt"
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
)

// mayAttachProfile enforces the customer-selectable flag.
//
// Called on every host write. Without it the flag was decoration: an
// operator -- who deliberately does NOT have policy.write, because
// deciding what protection means is a different job from running hosts --
// could move any host onto any profile, including the loosest one you
// keep for a single awkward legacy site.
//
// A profile that is not changing is never questioned. Someone editing a
// backend should not be refused because of a profile they inherited.
func (a *API) mayAttachProfile(w http.ResponseWriter, r *http.Request, tenant, hostID int64, want *int64) bool {
	if want == nil || *want == 0 {
		return true
	}
	if a.actorCan(r, auth.PermPolicyWrite) {
		return true
	}
	if hostID != 0 {
		if cur, err := a.Svc.Store.HostProfile(r.Context(), tenant, hostID); err == nil && cur == *want {
			return true
		}
	}
	ok, name, err := a.Svc.Store.ProfileSelectable(r.Context(), tenant, *want)
	if err != nil {
		fail(w, http.StatusBadRequest, fmt.Errorf("that protection profile does not exist"))
		return false
	}
	if !ok {
		fail(w, http.StatusForbidden, fmt.Errorf(
			"the %q profile is not one this role may choose. Ask someone who can change "+
				"protection, or have them mark it selectable", name))
		return false
	}
	return true
}

// actorCan answers for a person or a token, whichever made the request.
func (a *API) actorCan(r *http.Request, perm string) bool {
	if u := userOf(r); u != nil {
		return auth.Can(u.Roles, perm)
	}
	if t := tokenOf(r); t != nil {
		// A token's scopes are coarser than roles. "write" is the closest
		// thing it has to policy.write, and a token is issued by someone
		// who already had the authority to grant it.
		return t.Can("write")
	}
	return false
}
