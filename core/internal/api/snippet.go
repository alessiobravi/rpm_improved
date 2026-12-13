package api

import (
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
)

func (a *API) snippetRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/validate-snippet", a.validateSnippet)
}

// validateSnippet answers whether nginx would accept a snippet, before it is
// attached to a host rather than after.
//
// Without it the feedback loop is: save, apply, watch the apply fail, read
// an error about a config you can no longer see, and guess which of your
// hosts caused it. The apply is already safe -- a bad bundle is refused and
// rolled back -- but safe is not the same as usable.
func (a *API) validateSnippet(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	tid, _ := a.tenant(r)
	var in struct {
		Scope string `json:"scope"`
		Body  string `json:"body"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := a.Svc.ValidateSnippet(r.Context(), tid, in.Scope, in.Body); err != nil {
		// A rejection is not a server error: the snippet is the input, and
		// the message is the useful part of the response.
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
