package api

import (
	"encoding/json"
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
)

func (a *API) registerCSConsole(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/crowdsec/console", a.csConsoleGet)
	mux.HandleFunc("PUT /api/v1/crowdsec/console", a.csConsoleSave)
	mux.HandleFunc("DELETE /api/v1/crowdsec/console", a.csConsoleForget)
	mux.HandleFunc("POST /api/v1/crowdsec/console/quick", a.csConsoleQuick)
	mux.HandleFunc("POST /api/v1/crowdsec/restart", a.csRestart)
}

func (a *API) csConsoleGet(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	c, err := a.Svc.Store.CSConsoleGet(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// What the container actually managed, rather than what was asked
	// for. Without the control volume these are empty and the panel
	// says the setting cannot be applied from here.
	st := a.Svc.ReadCrowdSecState()
	writeJSON(w, http.StatusOK, map[string]any{
		"has_key": c.HasKey, "enroll_name": c.EnrollName,
		"collections":  c.Collections,
		"enrolled_at":  st.EnrolledAt,
		"applied_at":   st.AppliedAt,
		"last_error":   st.LastError,
		"enrolled":     st.ConsoleEnrolled == "yes",
		"quick_url":    st.QuickURL,
		"quick_until":  a.Svc.QuickExpiry(),
		"controllable": a.Svc.CrowdSecControllable(),
		"available":    a.Svc.CrowdSecCollections(),
	})
}

func (a *API) csConsoleSave(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	var in struct {
		EnrollKey   string   `json:"enroll_key"`
		EnrollName  string   `json:"enroll_name"`
		Collections []string `json:"collections"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.CSConsoleSave(r.Context(), tid,
		in.EnrollKey, in.EnrollName, in.Collections); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := a.Svc.WriteCrowdSecDesired(r.Context(), tid); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// The key itself is never echoed, and never audited.
	a.audit(r, tid, "crowdsec.console.save", "settings", 0, in.EnrollName)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) csConsoleForget(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.CSConsoleForget(r.Context(), tid); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Forgetting the key here does not un-enrol the machine at
	// CrowdSec's end -- that is done in the console, and saying so is
	// better than implying this undid it.
	_ = a.Svc.WriteCrowdSecDesired(r.Context(), tid)
	a.audit(r, tid, "crowdsec.console.forget", "settings", 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// csConsoleQuick asks the container for a one-time enrolment link, so
// the operator never has to copy a key out of the console at all:
// they open the link, accept there, and CrowdSec is restarted after.
func (a *API) csConsoleQuick(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.RequestQuickEnroll(r.Context(), tid); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.audit(r, tid, "crowdsec.console.quick", "settings", 0, "")
	// The link takes a few seconds to come back; the panel polls.
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// csRestart asks the CrowdSec container to restart itself, which it
// does by ending its own PID 1 and letting the restart policy bring
// it back. Nothing here touches a docker socket.
func (a *API) csRestart(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.RequestRestart(r.Context(), tid); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.audit(r, tid, "crowdsec.restart", "settings", 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
