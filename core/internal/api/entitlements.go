package api

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// entitlementRoutes goes on the PROTECTED mux.
//
// It went on the public one first, and the mistake was invisible in the
// obvious way: every endpoint answered, so it looked wired. What it
// actually did was serve /entitlements -- which names a tenant's grants
// and its engine ids -- to anybody who asked, with no session at all,
// and refuse the platform owner their own screen, because no user
// reaches a handler's context on that mux.
//
// The unit test passed throughout. It checked refusePlatformChange in
// isolation, which is the wrong artefact: the question is not whether
// the gate refuses, it is whether the request ever reaches it.
func (a *API) entitlementRoutes(mux *http.ServeMux) {
	// What this installation can do at all. Readable by anyone signed
	// in: a tenant's own screens need the names and descriptions to say
	// what it is they do not have.
	mux.HandleFunc("GET /api/v1/capabilities", a.listCapabilities)
	// What MY tenant may use. The panel disables what is not granted;
	// the server refuses it regardless.
	mux.HandleFunc("GET /api/v1/entitlements", a.myEntitlements)
	// Granting and withdrawing, for a platform owner.
	mux.HandleFunc("GET /api/v1/tenants/{id}/capabilities", a.tenantCapabilities)
	mux.HandleFunc("PUT /api/v1/tenants/{id}/capabilities", a.setTenantCapabilities)
	mux.HandleFunc("GET /api/v1/tenants/{id}/engines", a.tenantEngines)
	mux.HandleFunc("PUT /api/v1/tenants/{id}/engines", a.setTenantEngines)
	// The tenant list and creation, under the name the panel uses.
	mux.HandleFunc("GET /api/v1/tenants", a.listOrgs)
	mux.HandleFunc("POST /api/v1/tenants", a.createOrg)
}

func (a *API) listCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, auth.Capabilities)
}

// myEntitlements is what the signed-in tenant may use.
func (a *API) myEntitlements(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	caps, err := a.Svc.Store.TenantCapabilities(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	nodes, err := a.Svc.Store.TenantNodeIDs(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"capabilities": caps, "engines": nodes})
}

func (a *API) tenantCapabilities(w http.ResponseWriter, r *http.Request) {
	id, ok := a.platformTenant(w, r)
	if !ok {
		return
	}
	caps, err := a.Svc.Store.TenantCapabilities(r.Context(), id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// What each one would take with it, so the decision is informed
	// before it is made rather than refused after.
	using := map[string][]string{}
	for _, c := range auth.CapabilityKeys() {
		sites, err := a.Svc.Store.CapabilityInUse(r.Context(), id, c)
		if err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		if len(sites) > 0 {
			using[c] = sites
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"granted": caps, "in_use": using})
}

func (a *API) setTenantCapabilities(w http.ResponseWriter, r *http.Request) {
	id, ok := a.platformTenant(w, r)
	if !ok {
		return
	}
	var in struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	for _, c := range in.Capabilities {
		if !auth.KnownCapability(c) {
			fail(w, http.StatusBadRequest, fmt.Errorf(
				"there is no capability called %q; this installation has %s",
				c, strings.Join(auth.CapabilityKeys(), ", ")))
			return
		}
	}
	want := map[string]bool{}
	for _, c := range in.Capabilities {
		want[c] = true
	}
	had, err := a.Svc.Store.TenantCapabilities(r.Context(), id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}

	// Withdrawing something a live site uses is refused, and says which
	// sites.
	//
	// The alternative was to withdraw it and let the next apply strip it
	// from the configuration, which would take a WAF off a running site
	// as a side effect of a billing change -- a thing nobody watching
	// either screen would connect to the other.
	var blocked []string
	for _, c := range had {
		if want[c] {
			continue
		}
		sites, err := a.Svc.Store.CapabilityInUse(r.Context(), id, c)
		if err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		if len(sites) > 0 {
			sort.Strings(sites)
			blocked = append(blocked, fmt.Sprintf("%s is in use by %s", c, strings.Join(sites, ", ")))
		}
	}
	if len(blocked) > 0 {
		fail(w, http.StatusConflict, fmt.Errorf(
			"nothing was changed. %s. Turn it off on those sites first, "+
				"then withdraw it here", strings.Join(blocked, "; ")))
		return
	}

	if err := a.Svc.Store.SetTenantCapabilities(r.Context(), id, in.Capabilities); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, id, "tenant.capabilities", "tenant", id, strings.Join(in.Capabilities, ","))
	writeJSON(w, http.StatusOK, map[string]any{"capabilities": in.Capabilities})
}

func (a *API) tenantEngines(w http.ResponseWriter, r *http.Request) {
	id, ok := a.platformTenant(w, r)
	if !ok {
		return
	}
	granted, err := a.Svc.Store.TenantNodeIDs(r.Context(), id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"engines": granted})
}

func (a *API) setTenantEngines(w http.ResponseWriter, r *http.Request) {
	id, ok := a.platformTenant(w, r)
	if !ok {
		return
	}
	var in struct {
		Engines []int64 `json:"engines"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	want := map[int64]bool{}
	for _, n := range in.Engines {
		want[n] = true
	}
	had, err := a.Svc.Store.TenantNodeIDs(r.Context(), id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Same rule as capabilities: taking an engine away from under a
	// running site is refused, not applied and explained afterwards.
	var blocked []string
	for _, n := range had {
		if want[n] {
			continue
		}
		sites, err := a.Svc.Store.NodeInUse(r.Context(), id, n)
		if err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		if len(sites) > 0 {
			sort.Strings(sites)
			blocked = append(blocked, fmt.Sprintf(
				"engine %d still serves %s", n, strings.Join(sites, ", ")))
		}
	}
	if len(blocked) > 0 {
		fail(w, http.StatusConflict, fmt.Errorf(
			"nothing was changed. %s. Move those sites to another engine first",
			strings.Join(blocked, "; ")))
		return
	}
	if err := a.Svc.Store.SetTenantNodes(r.Context(), id, in.Engines); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, id, "tenant.engines", "tenant", id, fmt.Sprint(in.Engines))
	writeJSON(w, http.StatusOK, map[string]any{"engines": in.Engines})
}

// platformTenant reads the tenant from the path, for a platform owner
// only. Granting is not something a tenant does for itself.
func (a *API) platformTenant(w http.ResponseWriter, r *http.Request) (int64, bool) {
	u := userOf(r)
	if u == nil || !u.PlatformAdmin {
		fail(w, http.StatusForbidden, errors.New(
			"only a platform owner decides what a tenant may use"))
		return 0, false
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return 0, false
	}
	return id, true
}

// entitled refuses a change the tenant was never granted.
//
// Checked where the capability is SET rather than where it is rendered:
// a tenant that cannot have the shaper must be told so when it tries to
// shape, not have its configuration quietly rendered without it.
func (a *API) entitled(w http.ResponseWriter, r *http.Request, tid int64, cap string) bool {
	ok, err := a.Svc.Store.HasCapability(r.Context(), tid, cap)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return false
	}
	if !ok {
		name := cap
		for _, c := range auth.Capabilities {
			if c.Key == cap {
				name = c.Name
				break
			}
		}
		fail(w, http.StatusForbidden, fmt.Errorf(
			"%s is not enabled for this tenant. A platform owner grants it", name))
		return false
	}
	return true
}

// capabilitiesAskedFor reads a host body and says which grants it needs.
//
// Only what the body actually switches ON counts. A tenant without the
// cache grant must still be able to save a site -- it simply cannot put
// a cache profile on it -- so a nil or an "off" is not a request for the
// capability, and gating on the field being PRESENT would stop every
// save the panel makes, since it sends the whole host.
func capabilitiesAskedFor(in store.HostIn) []string {
	var need []string
	on := func(p *bool) bool { return p != nil && *p }
	ref := func(p *int64) bool { return p != nil && *p != 0 }
	mode := func(p *string) bool {
		return p != nil && *p != "" && *p != "off"
	}

	if ref(in.WAFProfileID) || len(in.WAFPresets) > 0 || in.MinConfidenceOverride != nil {
		need = append(need, "waf")
	}
	if in.Traffic != nil {
		need = append(need, "shaper")
	}
	if on(in.CrowdSecEnabled) || on(in.CSAppSecEnabled) {
		need = append(need, "reputation")
	}
	if mode(in.CountryMode) || len(in.Countries) > 0 {
		need = append(need, "geoip")
	}
	if ref(in.CacheID) {
		need = append(need, "cache")
	}
	if ref(in.AccessListID) {
		need = append(need, "access")
	}
	if ref(in.ClientCAID) || mode(in.ClientCertMode) {
		need = append(need, "mtls")
	}
	return need
}

// mayConfigure refuses a host body that asks for something the tenant
// was not granted, and refuses placement on an engine it was not given.
func (a *API) mayConfigure(w http.ResponseWriter, r *http.Request, tid int64, in store.HostIn) bool {
	for _, c := range capabilitiesAskedFor(in) {
		if !a.entitled(w, r, tid, c) {
			return false
		}
	}
	if len(in.NodeIDs) > 0 {
		granted, err := a.Svc.Store.TenantNodeIDs(r.Context(), tid)
		if err != nil {
			fail(w, http.StatusInternalServerError, err)
			return false
		}
		has := map[int64]bool{}
		for _, id := range granted {
			has[id] = true
		}
		for _, want := range in.NodeIDs {
			if !has[want] {
				fail(w, http.StatusForbidden, fmt.Errorf(
					"this tenant is not on engine %d. A platform owner grants engines", want))
				return false
			}
		}
	}
	return true
}

// --- who belongs where -------------------------------------------------

func (a *API) membershipRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/users/{id}/tenants", a.userTenants)
	mux.HandleFunc("PUT /api/v1/users/{id}/tenants", a.setUserTenants)
	// Where the signed-in person may act, for the tenant switcher.
	mux.HandleFunc("GET /api/v1/my/tenants", a.myTenants)
}

// myTenants is what the switcher offers: every tenant this person may
// act in, which for a platform owner is all of them.
func (a *API) myTenants(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	if u == nil {
		fail(w, http.StatusUnauthorized, errors.New("not signed in"))
		return
	}
	if u.PlatformAdmin {
		orgs, err := a.Svc.Store.Tenants(r.Context())
		if err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		out := make([]store.Membership, 0, len(orgs))
		for _, o := range orgs {
			out = append(out, store.Membership{
				TenantID: o.ID, TenantName: o.Name, TenantSlug: o.Slug,
				Roles: u.Roles, Home: o.ID == u.TenantID,
			})
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	ms, err := a.Svc.Store.UserTenants(r.Context(), u.ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, ms)
}

func (a *API) userTenants(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermUserWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	ms, err := a.Svc.Store.UserTenants(r.Context(), id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, ms)
}

// setUserTenants replaces where somebody belongs.
//
// Putting a person into a tenant is platform business when it crosses a
// boundary: a tenant owner may set roles inside their own tenant, but
// handing somebody access to a DIFFERENT tenant is not theirs to do, or
// any owner could grant themselves a customer.
func (a *API) setUserTenants(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermUserWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		Tenants []store.Membership `json:"tenants"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	for _, m := range in.Tenants {
		for _, role := range m.Roles {
			if !auth.KnownRole(role) {
				fail(w, http.StatusBadRequest, fmt.Errorf(
					"there is no role called %q; this installation has %s",
					role, strings.Join(auth.Roles, ", ")))
				return
			}
		}
	}

	u := userOf(r)
	if u == nil || !u.PlatformAdmin {
		here, terr := a.tenant(r)
		if terr != nil {
			fail(w, http.StatusInternalServerError, terr)
			return
		}
		had, herr := a.Svc.Store.UserTenants(r.Context(), id)
		if herr != nil {
			fail(w, http.StatusInternalServerError, herr)
			return
		}
		seen := map[int64]bool{}
		for _, m := range had {
			seen[m.TenantID] = true
		}
		for _, m := range in.Tenants {
			if m.TenantID != here && !seen[m.TenantID] {
				fail(w, http.StatusForbidden, errors.New(
					"you can set what somebody may do in your own tenant, but only a "+
						"platform owner can give them another one"))
				return
			}
		}
		// And they cannot drop somebody from a tenant that is not theirs.
		for _, m := range had {
			still := false
			for _, w2 := range in.Tenants {
				if w2.TenantID == m.TenantID {
					still = true
					break
				}
			}
			if !still && m.TenantID != here {
				fail(w, http.StatusForbidden, errors.New(
					"only a platform owner can take somebody out of another tenant"))
				return
			}
		}
	}

	if err := a.Svc.Store.SetUserTenants(r.Context(), id, in.Tenants); err != nil {
		fail(w, status(err), err)
		return
	}
	tid, _ := a.tenant(r)
	names := make([]string, 0, len(in.Tenants))
	for _, m := range in.Tenants {
		names = append(names, fmt.Sprintf("%d:%s", m.TenantID, strings.Join(m.Roles, "/")))
	}
	a.audit(r, tid, "user.tenants", "app_user", id, strings.Join(names, " "))
	writeJSON(w, http.StatusOK, map[string]any{"tenants": in.Tenants})
}
