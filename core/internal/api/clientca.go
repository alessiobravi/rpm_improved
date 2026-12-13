package api

import (
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func (a *API) clientCARoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/client-cas", a.listClientCAs)
	mux.HandleFunc("POST /api/v1/client-cas", a.createClientCA)
	mux.HandleFunc("PUT /api/v1/client-cas/{id}", a.updateClientCA)
	mux.HandleFunc("DELETE /api/v1/client-cas/{id}", a.deleteClientCA)
}

func (a *API) listClientCAs(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	cas, err := a.Svc.Store.ClientCAs(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, cas)
}

func (a *API) createClientCA(w http.ResponseWriter, r *http.Request) { a.saveClientCA(w, r, 0) }

func (a *API) updateClientCA(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.saveClientCA(w, r, id)
}

// Deciding who may connect at all is a protection decision, not a
// day-to-day host edit, so it needs policy.write rather than host.write.
func (a *API) saveClientCA(w http.ResponseWriter, r *http.Request, id int64) {
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	var in store.ClientCAIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	newID, err := a.Svc.Store.SaveClientCA(r.Context(), tid, id, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "client_ca.save", "client_ca", newID, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteClientCA(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteClientCA(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "client_ca.delete", "client_ca", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
