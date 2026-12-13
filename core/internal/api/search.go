package api

import (
	"net/http"
	"strings"
)

// search looks across every kind of object, on the server.
//
// The first version searched whatever the open screen had already
// loaded, which meant it found hosts and certificates and quietly
// missed redirections, streams, exceptions and the rest — a search
// that silently covers some of your configuration is worse than one
// that covers none, because an empty result reads as "not there".
//
// Done here rather than in the browser so it does not depend on which
// screen happens to be open, and so adding a kind is one query rather
// than another payload shipped to every page.
func (a *API) search(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len(q) < 2 {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	hits, err := a.Svc.Store.SearchEverything(r.Context(), tid, q)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, hits)
}
