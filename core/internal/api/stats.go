package api

import "net/http"

// siteTrend is what a statistics row shows when it is opened.
//
// A table of current values says what is true now and nothing about
// whether it is getting better, which is the only question worth
// asking of a number you cannot act on directly.
func (a *API) siteTrend(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	days, err := a.Svc.Store.WAFDaily(r.Context(), tid, &id, 30)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": days})
}
