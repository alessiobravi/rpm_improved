package api

import (
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func (a *API) settingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/settings", a.getSettings)
	mux.HandleFunc("PUT /api/v1/settings", a.putSettings)
}

func (a *API) getSettings(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	s, err := a.Svc.Store.Settings(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request) {
	// The allowlist and trusted proxies override every other control, so
	// changing them is the most consequential setting in the product.
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.TenantSettings
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := a.Svc.Store.SaveSettings(r.Context(), tid, in); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "settings.save", "tenant", tid, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
