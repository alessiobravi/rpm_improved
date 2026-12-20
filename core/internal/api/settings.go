package api

import (
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/siem"
)

func (a *API) settingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/settings", a.getSettings)
	mux.HandleFunc("PUT /api/v1/settings", a.putSettings)
	// What the collector agent on this host is doing with the feed.
	//
	// Separate from the settings themselves because it is not a setting:
	// it is a measurement, it changes between two reads of the same
	// screen, and the panel polls it.
	mux.HandleFunc("GET /api/v1/siem/agent", a.siemAgent)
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
	// Refused where it was typed, not discovered at the first event.
	//
	// Test already checked this and Save did not, so a path Test would
	// reject could be stored and look accepted -- and the only later
	// sign was a warning in this process's log when the first event
	// failed to write. The panel said yes; nothing forwarded.
	if in.SIEMFile != nil {
		clean, perr := siem.CleanEventFile(*in.SIEMFile)
		if perr != nil {
			fail(w, http.StatusBadRequest, perr)
			return
		}
		in.SIEMFile = &clean
	}
	if err := a.Svc.Store.SaveSettings(r.Context(), tid, *in); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "settings.save", "tenant", tid, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// siemAgent reports what the local Wazuh agent is doing with the event
// file: connected, reading it, how many events, how many dropped.
//
// Read-only, and it answers "cannot see" rather than failing when the
// agent's run directory is not mounted. A panel that cannot tell the
// difference between "the agent is broken" and "I cannot see the agent"
// would send somebody to fix the wrong thing.
func (a *API) siemAgent(w http.ResponseWriter, r *http.Request) {
	// Readable by anybody who may read the settings screen, which is
	// anybody signed in to this tenant -- the same gate as getSettings
	// directly above. It exposes no address and no credential: whether a
	// local agent is connected, and how many of OUR lines it has read.
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	st, err := a.Svc.Store.Settings(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	feed := ""
	if st.SIEMFile != nil {
		feed = *st.SIEMFile
	}
	status := siem.AgentState(feed)
	writeJSON(w, http.StatusOK, map[string]any{
		"agent": status,
		"stale": status.Stale(),
		"feed":  feed,
	})
}
