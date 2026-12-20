package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
)

func (a *API) userRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/users", a.listUsers)
	mux.HandleFunc("POST /api/v1/users", a.createUser)
	mux.HandleFunc("PUT /api/v1/users/{id}/roles", a.setRoles)
	mux.HandleFunc("DELETE /api/v1/users/{id}", a.deleteUser)
	mux.HandleFunc("POST /api/v1/users/{id}/disable", a.disableUser)
	mux.HandleFunc("POST /api/v1/users/{id}/enable", a.enableUser)
	mux.HandleFunc("GET /api/v1/roles", a.listRoles)
	// Appointing a platform owner is not a role change: a role lives
	// inside an organisation and this reaches across all of them.
	mux.HandleFunc("PUT /api/v1/users/{id}/platform-owner", a.setPlatformOwner)
}

// requirePerm is the one place a permission is checked. A token has no role,
// so its scopes stand in: a write-scoped token acts with operator authority
// and cannot change protection policy.
func (a *API) requirePerm(w http.ResponseWriter, r *http.Request, perm string) bool {
	if u := userOf(r); u != nil {
		if auth.Can(u.Roles, perm) {
			return true
		}
		fail(w, http.StatusForbidden, errors.New(
			"your role does not allow this: "+perm+". Ask an owner to change it"))
		return false
	}
	if t := tokenOf(r); t != nil {
		switch perm {
		case auth.PermRead:
			if t.Can("read") {
				return true
			}
		case auth.PermHostApply:
			if t.Can("apply") {
				return true
			}
		case auth.PermUserWrite, auth.PermPolicyWrite, auth.PermSettingsWrite:
			// Deliberately out of reach of a token. These change what
			// protection means or who can log in; they should be a
			// deliberate act by a person.
			fail(w, http.StatusForbidden, errors.New(
				"an API token cannot do this; it has to be done by a person with the right role"))
			return false
		default:
			if t.Can("write") {
				return true
			}
		}
		fail(w, http.StatusForbidden, errors.New("this token lacks the scope for "+perm))
		return false
	}
	fail(w, http.StatusForbidden, errors.New("not permitted"))
	return false
}

func (a *API) listRoles(w http.ResponseWriter, r *http.Request) {
	type role struct {
		Name string `json:"name"`
		What string `json:"what"`
	}
	// Taken from the engine, not written out again here.
	//
	// This was a literal list, and it still named "admin" after that role
	// was retired -- so the role picker went on offering a role that
	// grants nothing, and assigning it would have looked like a normal
	// save. auth.Roles is ordered from most to least authority, so the
	// list still reads as a ladder, and a role added or removed there
	// cannot leave this behind.
	out := make([]role, 0, len(auth.Roles))
	for _, n := range auth.Roles {
		out = append(out, role{Name: n, What: auth.RoleDescriptions[n]})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) listUsers(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermRead) {
		return
	}
	tid, _ := a.tenant(r)
	us, err := a.Svc.Store.Users(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, us)
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermUserWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var body struct {
		Name     string   `json:"name"`
		Email    string   `json:"email"`
		Roles    []string `json:"roles"`
		Password string   `json:"password"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !strings.Contains(body.Email, "@") {
		fail(w, http.StatusBadRequest, errors.New("that is not an email address"))
		return
	}
	if err := validRoles(body.Roles); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if body.Password == "" {
		fail(w, http.StatusBadRequest, errors.New(
			"a password is required; use `rpm-core user add` to have one generated instead"))
		return
	}
	u, err := a.Svc.Store.CreateUser(r.Context(), tid, body.Name, body.Email, body.Password, body.Roles)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	// Always: a password someone else chose is a password two people know.
	_ = a.Svc.Store.RequirePasswordChange(r.Context(), tid, u.ID)
	a.audit(r, tid, "user.create", "app_user", u.ID, body.Email+" as "+strings.Join(body.Roles, ","))
	writeJSON(w, http.StatusCreated, map[string]any{"id": u.ID})
}

func (a *API) setRoles(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermUserWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var body struct {
		Roles []string `json:"roles"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := validRoles(body.Roles); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	// Refuse to remove the last owner. An installation with nobody who can
	// manage people is one that needs shell access to recover.
	if err := a.Svc.Store.SetRoles(r.Context(), tid, id, body.Roles); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "user.roles", "app_user", id, strings.Join(body.Roles, ","))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) disableUser(w http.ResponseWriter, r *http.Request) { a.setEnabled(w, r, false) }
func (a *API) enableUser(w http.ResponseWriter, r *http.Request)  { a.setEnabled(w, r, true) }

// deleteUser removes an account permanently. Disabling remains the
// right answer for most departures; this is for the ones where it is
// not -- an account created by mistake, or a person who has asked to
// be removed.
func (a *API) deleteUser(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermUserWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if u := userOf(r); u != nil && u.ID == id {
		fail(w, http.StatusBadRequest,
			errors.New("you cannot delete your own account; ask another owner"))
		return
	}
	tid, _ := a.tenant(r)
	// Read the name before it is gone, so the audit entry says who
	// rather than a number nothing resolves any more.
	who := a.Svc.Store.UserEmail(r.Context(), tid, id)
	if err := a.Svc.Store.DeleteUser(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "user.delete", "app_user", id, who)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) setEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	if !a.requirePerm(w, r, auth.PermUserWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if u := userOf(r); u != nil && u.ID == id && !enabled {
		fail(w, http.StatusBadRequest, errors.New("you cannot disable your own account"))
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.SetUserEnabled(r.Context(), tid, id, enabled); err != nil {
		fail(w, status(err), err)
		return
	}
	action := "user.enable"
	if !enabled {
		action = "user.disable"
	}
	a.audit(r, tid, action, "app_user", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func validRoles(roles []string) error {
	if len(roles) == 0 {
		return errors.New("at least one role is required; use viewer for read-only access")
	}
	for _, r := range roles {
		if !auth.KnownRole(r) {
			return errors.New("unknown role " + r + "; valid roles are owner, admin, operator and viewer")
		}
	}
	return nil
}

// setPlatformOwner appoints or stands down a platform owner.
//
// Only a platform owner may do it. An organisation's owner must not:
// its whole purpose is that it reaches one organisation, and a role it
// could grant itself out of would make the boundary decorative.
func (a *API) setPlatformOwner(w http.ResponseWriter, r *http.Request) {
	me := userOf(r)
	if me == nil || !me.PlatformAdmin {
		fail(w, http.StatusForbidden, errors.New(
			"only a platform owner can appoint another"))
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		PlatformOwner *bool `json:"platform_owner"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if in.PlatformOwner == nil {
		fail(w, http.StatusBadRequest, errors.New(
			"say whether this account is to be a platform owner: platform_owner true or false"))
		return
	}
	if serr := a.Svc.Store.SetPlatformAdmin(r.Context(), id, *in.PlatformOwner); serr != nil {
		fail(w, status(serr), serr)
		return
	}
	tid, _ := a.tenant(r)
	what := "stood down"
	if *in.PlatformOwner {
		what = "appointed"
	}
	a.audit(r, tid, "user.platform_owner", "app_user", id, what)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "platform_owner": *in.PlatformOwner})
}
