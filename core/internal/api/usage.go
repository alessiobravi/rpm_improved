package api

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// Usage export, as CSV.
//
// CSV rather than JSON because the thing people do with this is put it in a
// spreadsheet and send an invoice. A JSON export would mean everyone writes
// the same conversion script.
func (a *API) usageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/usage.csv", a.usageCSV)
	mux.HandleFunc("GET /api/v1/conflicts", a.conflicts)
}

func (a *API) usageCSV(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 400 {
		days = 31
	}

	rows, err := a.Svc.Store.UsageRows(r.Context(), tid, days)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}

	name := fmt.Sprintf("rpm-usage-%s.csv", time.Now().UTC().Format("2006-01-02"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)

	cw := csv.NewWriter(w)
	defer cw.Flush()
	_ = cw.Write([]string{
		"day", "host_id", "host", "requests", "attacks_blocked", "attacks_detected",
		"uptime_checks", "uptime_failures", "uptime_percent",
	})
	for _, u := range rows {
		pct := ""
		if u.Checks > 0 {
			pct = strconv.FormatFloat(float64(u.Checks-u.Failures)*100/float64(u.Checks), 'f', 2, 64)
		}
		_ = cw.Write([]string{
			u.Day, strconv.FormatInt(u.HostID, 10), u.Host,
			strconv.FormatInt(u.Requests, 10),
			strconv.FormatInt(u.Blocked, 10),
			strconv.FormatInt(u.Detected, 10),
			strconv.Itoa(u.Checks), strconv.Itoa(u.Failures), pct,
		})
	}
}

// conflicts reports domains claimed by more than one enabled host.
func (a *API) conflicts(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	c, err := a.Svc.Store.DomainConflicts(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}
