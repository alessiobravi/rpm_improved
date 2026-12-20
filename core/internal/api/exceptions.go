package api

import (
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/presets"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func (a *API) exceptionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/exceptions", a.listExceptions)
	mux.HandleFunc("GET /api/v1/waf-presets", a.listPresets)
	mux.HandleFunc("POST /api/v1/waf-presets/{key}/hosts/{id}", a.presetSet)
	mux.HandleFunc("POST /api/v1/exceptions", a.createException)
	mux.HandleFunc("PUT /api/v1/exceptions/{id}", a.updateException)
	mux.HandleFunc("DELETE /api/v1/exceptions/{id}", a.deleteException)
}

func (a *API) listExceptions(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	x, err := a.Svc.Store.Exceptions(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, x)
}

func (a *API) createException(w http.ResponseWriter, r *http.Request) { a.saveException(w, r, 0) }

func (a *API) updateException(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.saveException(w, r, id)
}

func (a *API) saveException(w http.ResponseWriter, r *http.Request, id int64) {
	// An exception narrows protection, so it is policy, not day-to-day
	// operation. An operator can apply a configuration; deciding what the
	// WAF stops enforcing is a different job.
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.Exception
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Who added it, recorded on the row. An exception is a hole in the
	// protection; it should be attributable without digging through the audit
	// log.
	actor := "system"
	if u := userOf(r); u != nil {
		actor = u.Email
	} else if t := tokenOf(r); t != nil {
		actor = "token:" + t.Name
	}
	newID, err := a.Svc.Store.SaveException(r.Context(), tid, id, in, actor)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "exception.save", "waf_exception", newID, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteException(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteException(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "exception.delete", "waf_exception", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// listPresets exposes the shipped catalogue, including what each one gives
// up. A preset offered without its trade-off is a checkbox that silently
// weakens protection.
func (a *API) listPresets(w http.ResponseWriter, r *http.Request) {
	type ex struct {
		URL        string `json:"url,omitempty"`
		ParamName  string `json:"param_name,omitempty"`
		Protection string `json:"protection,omitempty"`
		Why        string `json:"why"`
	}
	type out struct {
		Key         string `json:"key"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Tradeoff    string `json:"tradeoff"`
		Exceptions  []ex   `json:"exceptions"`
		// Which sites have it switched on. The question a preset list
		// has to answer is which sites am I exempting, and from what.
		Hosts []map[string]any `json:"hosts"`
	}
	tid, _ := a.tenant(r)
	use, err := a.Svc.Store.PresetUsage(r.Context(), tid)
	if err != nil {
		// Swallowing this reports "no site uses this preset", which is
		// the same shape as the truth and not the truth.
		fail(w, http.StatusInternalServerError, err)
		return
	}
	res := make([]out, 0, len(presets.All))
	for _, p := range presets.All {
		o := out{Key: p.Key, Name: p.Name, Description: p.Description,
			Tradeoff: p.Tradeoff, Hosts: use[p.Key]}
		if o.Hosts == nil {
			o.Hosts = []map[string]any{}
		}
		for _, e := range p.Exceptions {
			o.Exceptions = append(o.Exceptions, ex{
				URL: e.URL, ParamName: e.ParamName, Protection: e.Protection, Why: e.Why})
		}
		res = append(res, o)
	}
	writeJSON(w, http.StatusOK, res)
}

// presetSet switches one preset on or off for one site.
//
// One preset at a time, rather than writing the whole array: the host
// form rewrites every field it knows about, so a whole-array write
// from here would drop anything that form had not loaded.
func (a *API) presetSet(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	key := r.PathValue("key")
	if err := presets.Validate([]string{key}); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.PresetSet(r.Context(), tid, id, key, in.Enabled); serr != nil {
		fail(w, status(serr), serr)
		return
	}
	a.audit(r, tid, "preset.set", "proxy_host", id,
		key+" "+map[bool]string{true: "on", false: "off"}[in.Enabled])
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"note": "apply to push this to the proxies"})
}

func (a *API) profileRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/waf-profiles", a.saveProfileNew)
	mux.HandleFunc("PUT /api/v1/waf-profiles/{id}", a.saveProfileExisting)
	mux.HandleFunc("DELETE /api/v1/waf-profiles/{id}", a.deleteProfile)
	mux.HandleFunc("GET /api/v1/waf-profiles/{id}/impact", a.profileImpact)
}

func (a *API) saveProfileNew(w http.ResponseWriter, r *http.Request) { a.saveProfile(w, r, 0) }

func (a *API) saveProfileExisting(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.saveProfile(w, r, id)
}

func (a *API) saveProfile(w http.ResponseWriter, r *http.Request, id int64) {
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.ProfileIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	newID, err := a.Svc.Store.SaveProfile(r.Context(), tid, id, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "profile.save", "waf_profile", newID, in.Name+" → "+in.Mode)
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteProfile(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteProfile(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "profile.delete", "waf_profile", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// profileImpact is consulted before saving, so a change to a shared profile
// is made knowing how many hosts it moves and whether it weakens them.
func (a *API) profileImpact(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	imp, err := a.Svc.Store.ProfileImpact(r.Context(), tid, id, r.URL.Query().Get("mode"))
	if err != nil {
		fail(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusOK, imp)
}
