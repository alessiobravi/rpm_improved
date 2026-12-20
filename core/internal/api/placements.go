package api

import (
	"errors"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"net/http"
)

func (a *API) placementRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/hosts/{id}/placements", a.listPlacements)
	// The pool with each member's own health. Registered here beside
	// placements because both answer "where does this host actually
	// run", one across proxies and one across backends.
	mux.HandleFunc("GET /api/v1/hosts/{id}/backends", a.hostBackends)
	mux.HandleFunc("PUT /api/v1/hosts/{id}/placements", a.setPlacements)
	mux.HandleFunc("POST /api/v1/hosts/{id}/move", a.moveSite)
	mux.HandleFunc("POST /api/v1/placements/{id}/drain", a.drainPlacement)
	mux.HandleFunc("POST /api/v1/placements/{id}/resume", a.resumePlacement)
	mux.HandleFunc("GET /api/v1/capacity", a.capacity)
}

func (a *API) listPlacements(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	p, err := a.Svc.Store.PlacementsForHost(r.Context(), id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *API) setPlacements(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var body struct {
		NodeIDs []int64 `json:"node_ids"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := a.Svc.Store.SetPlacements(r.Context(), tid, id, body.NodeIDs); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "placement.set", "proxy_host", id, nodeList(body.NodeIDs))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// drainPlacement takes one proxy out of rotation for one site. The node keeps
// serving what it has, so a reload there -- and the few seconds where
// protection is reloading with it -- happens with no new traffic arriving.
func (a *API) drainPlacement(w http.ResponseWriter, r *http.Request) { a.setDrain(w, r, true) }

func (a *API) resumePlacement(w http.ResponseWriter, r *http.Request) { a.setDrain(w, r, false) }

func (a *API) setDrain(w http.ResponseWriter, r *http.Request, draining bool) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := a.Svc.Store.Drain(r.Context(), tid, id, draining); err != nil {
		fail(w, status(err), err)
		return
	}
	action := "placement.resume"
	if draining {
		action = "placement.drain"
	}
	a.audit(r, tid, action, "placement", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) moveSite(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var body struct {
		FromNodeID int64 `json:"from_node_id"`
		ToNodeID   int64 `json:"to_node_id"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if body.FromNodeID == 0 || body.ToNodeID == 0 {
		fail(w, http.StatusBadRequest, errors.New("from_node_id and to_node_id are both required"))
		return
	}
	if err := a.Svc.Store.MoveSite(r.Context(), tid, id, body.FromNodeID, body.ToNodeID); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "placement.move", "proxy_host", id, "")
	// The source is drained rather than removed, so there is a way back until
	// someone confirms the destination is actually serving.
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"note": "the destination is placed and the source is draining; apply, confirm it serves, " +
			"then remove the source placement",
	})
}

func (a *API) capacity(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	c, err := a.Svc.Store.Capacity(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func nodeList(ids []int64) string {
	s := ""
	for i, id := range ids {
		if i > 0 {
			s += ","
		}
		s += itoa(id)
	}
	return s
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
