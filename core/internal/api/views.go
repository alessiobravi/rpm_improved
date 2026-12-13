package api

import (
	"encoding/json"
	"errors"
	"net/http"
)

func (a *API) viewRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/views", a.listViews)
	mux.HandleFunc("POST /api/v1/views", a.saveView)
	mux.HandleFunc("DELETE /api/v1/views/{id}", a.deleteView)
}

// Views belong to a person, so every handler needs a signed-in user. A
// token has no person behind it and gets a clear refusal rather than
// somebody else's saved filters.
func (a *API) viewUser(w http.ResponseWriter, r *http.Request) (int64, bool) {
	u := userOf(r)
	if u == nil {
		fail(w, http.StatusForbidden,
			errors.New("saved views belong to a person; an API token does not have any"))
		return 0, false
	}
	return u.ID, true
}

func (a *API) listViews(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.viewUser(w, r)
	if !ok {
		return
	}
	tid, _ := a.tenant(r)
	v, err := a.Svc.Store.SavedViews(r.Context(), tid, uid, r.URL.Query().Get("screen"))
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) saveView(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.viewUser(w, r)
	if !ok {
		return
	}
	var in struct {
		Screen string          `json:"screen"`
		Name   string          `json:"name"`
		Query  json.RawMessage `json:"query"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	id, err := a.Svc.Store.SaveView(r.Context(), tid, uid, in.Screen, in.Name, in.Query)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (a *API) deleteView(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.viewUser(w, r)
	if !ok {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := a.Svc.Store.DeleteView(r.Context(), uid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
