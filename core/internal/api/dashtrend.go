package api

import (
	"net/http"
	"sort"
	"strconv"
)

// dashTrend is the fleet's last N days as four series.
//
// Aggregated from the same daily rows the usage export bills from,
// so the dashboard and the invoice cannot disagree. Days with no row
// are emitted as zeroes rather than omitted: a gap in a line chart
// reads as "we stopped measuring", which is a different claim from
// "nothing happened".
func (a *API) dashTrend(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	days := 30
	if v, cerr := strconv.Atoi(r.URL.Query().Get("days")); cerr == nil && v >= 7 && v <= 90 {
		days = v
	}
	rows, err := a.Svc.Store.UsageRows(r.Context(), tid, days)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}

	type agg struct{ req, blocked, detected, checks, failures int64 }
	byDay := map[string]*agg{}
	for _, u := range rows {
		d := byDay[u.Day]
		if d == nil {
			d = &agg{}
			byDay[u.Day] = d
		}
		d.req += int64(u.Requests)
		d.blocked += int64(u.Blocked)
		d.detected += int64(u.Detected)
		d.checks += int64(u.Checks)
		d.failures += int64(u.Failures)
	}
	keys := make([]string, 0, len(byDay))
	for k := range byDay {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		d := byDay[k]
		// Uptime only where something was actually sampled. Reporting
		// 100% for a day nobody checked is the most flattering lie a
		// reliability chart can tell.
		var up any
		if d.checks > 0 {
			up = float64(d.checks-d.failures) / float64(d.checks) * 100
		}
		out = append(out, map[string]any{
			"day": k, "requests": d.req, "blocked": d.blocked,
			"detected": d.detected, "uptime": up,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": out})
}
