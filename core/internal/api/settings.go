package api

import (
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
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
	// Decoded ON TOP of what is already stored, not into a zero value.
	// Every field here is a whole-object write, so a caller that sent
	// one setting used to send fifteen -- fourteen of them empty --
	// and the save cleared the lot. The storage layer coalesces the
	// nullable ones, but the four that are plain values cannot be
	// defended there: a missing JSON key and a deliberate zero arrive
	// as the same int, the same empty string, the same nil slice. Two
	// of those four are the global allowlist and the trusted proxies,
	// which this function's own comment calls the most consequential
	// settings in the product, and clearing them silently disarms
	// every address rule, country rule and ban at once.
	//
	// encoding/json only assigns the keys a document contains, so
	// starting from the current row is the whole fix, for all fifteen,
	// without a per-field merge to keep in step with the struct.
	in, err := a.Svc.Store.Settings(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := decode(r, in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := a.Svc.Store.SaveSettings(r.Context(), tid, *in); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "settings.save", "tenant", tid, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
