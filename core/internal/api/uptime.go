package api

import (
	"net/http"
	"strconv"
)

func (a *API) uptimeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/uptime", a.uptime)
	mux.HandleFunc("GET /api/v1/outages", a.outages)
}

func (a *API) uptime(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	var hostID *int64
	if v := r.URL.Query().Get("host"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			hostID = &id
		}
	}
	days2, err := a.Svc.Store.Uptime(r.Context(), tid, hostID, days)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": days2})
}

func (a *API) outages(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	out, err := a.Svc.Store.Outages(r.Context(), tid, days, 100)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
