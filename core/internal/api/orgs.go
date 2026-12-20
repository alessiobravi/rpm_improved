package api

import (
	"errors"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"net/http"
	"regexp"
	"strings"
)

// Organisations.
//
// Every route here requires a PLATFORM owner, not an owner. An owner owns
// one organisation; being able to create another, or list the rest, is a
// different thing entirely and conflating them is how a customer ends up
// able to see the customer list.
func (a *API) orgRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/organisations", a.listOrgs)
	mux.HandleFunc("POST /api/v1/organisations", a.createOrg)
}

func (a *API) platformOwner(w http.ResponseWriter, r *http.Request) bool {
	u := userOf(r)
	if u == nil || !u.PlatformAdmin {
		fail(w, http.StatusForbidden,
			errors.New("only a platform owner can manage organisations"))
		return false
	}
	return true
}

func (a *API) listOrgs(w http.ResponseWriter, r *http.Request) {
	if !a.platformOwner(w, r) {
		return
	}
	orgs, err := a.Svc.Store.Tenants(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, orgs)
}

var slugOK = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)

func (a *API) createOrg(w http.ResponseWriter, r *http.Request) {
	if !a.platformOwner(w, r) {
		return
	}
	var in struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Slug = strings.ToLower(strings.TrimSpace(in.Slug))
	if in.Slug == "" {
		in.Slug = strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).
			ReplaceAllString(strings.ToLower(in.Name), "-"), "-")
	}
	if in.Name == "" {
		fail(w, http.StatusBadRequest, errors.New("an organisation needs a name"))
		return
	}
	if !slugOK.MatchString(in.Slug) {
		fail(w, http.StatusBadRequest, errors.New(
			"the handle must be 3 to 40 characters of lowercase letters, digits and hyphens, "+
				"starting and ending with a letter or digit; it appears in URLs"))
		return
	}
	id, err := a.Svc.Store.CreateTenant(r.Context(), in.Name, in.Slug)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	// Granted everything, then narrowed.
	//
	// The other way round -- a new tenant with nothing -- reads as a
	// fault rather than as a new tenant: its owner signs in, finds every
	// protection control refused, and cannot tell an empty grant from a
	// broken installation.
	if err := a.Svc.Store.GrantEverything(r.Context(), id, auth.CapabilityKeys()); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// And on every engine this installation has, for the same reason: a
	// tenant with no engine cannot place a site anywhere.
	if err := a.Svc.Store.GrantAllNodes(r.Context(), id); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	tid, _ := a.tenant(r)
	a.audit(r, tid, "organisation.create", "tenant", id, in.Name+" ("+in.Slug+")")
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "slug": in.Slug})
}
