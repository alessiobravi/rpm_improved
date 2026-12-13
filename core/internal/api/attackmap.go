package api

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
)

// attackGeo groups recent attacks by the country they came from.
//
// Resolved here, at display time, from the database already stored
// for country rules. One lookup per distinct address rather than per
// event: a thousand attacks from one scanner is one lookup.
func (a *API) attackGeo(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)

	hours := 24
	if v := r.URL.Query().Get("hours"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 24*30 {
			hours = n
		}
	}
	var hostID *int64
	if v := r.URL.Query().Get("host"); v != "" && v != "all" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			hostID = &n
		}
	}

	// The database is loaded on demand and kept: a 60 MB file should
	// not be re-read because somebody changed the time window.
	if !geoip.Ready() {
		body, sum, err := a.Svc.Store.GeoIPBody(r.Context(), tid)
		if err != nil || len(body) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{
				"ready": false, "countries": []any{},
				"note": "No GeoIP database is loaded, so attacks cannot be placed on a " +
					"map. Add one under Settings — the same database country rules use.",
			})
			return
		}
		if lerr := geoip.Load(body, sum); lerr != nil {
			fail(w, http.StatusInternalServerError, lerr)
			return
		}
	}

	rows, err := a.Svc.Store.AttackSources(r.Context(), tid, hostID, hours)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}

	type agg struct {
		Country  string `json:"country"`
		Blocked  int    `json:"blocked"`
		Detected int    `json:"detected"`
		Sources  int    `json:"sources"`
	}
	byCC := map[string]*agg{}
	unplaced := 0
	for _, s := range rows {
		// What the event recorded beats what the address resolves to:
		// the edge knew, and re-deriving it can only lose.
		cc := s.Country
		if cc == "" {
			cc = geoip.Country(s.IP)
		}
		if cc == "" {
			// A private address or one the database does not know.
			// Counted and named, never folded into a country it might
			// not be in.
			unplaced += s.Blocked + s.Detected
			continue
		}
		g := byCC[cc]
		if g == nil {
			g = &agg{Country: cc}
			byCC[cc] = g
		}
		g.Blocked += s.Blocked
		g.Detected += s.Detected
		g.Sources++
	}
	out := make([]agg, 0, len(byCC))
	for _, g := range byCC {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Blocked+out[i].Detected > out[j].Blocked+out[j].Detected
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ready": true, "hours": hours, "countries": out, "unplaced": unplaced,
	})
}

// attackFeedHosts is the filter list: the sites that actually saw
// something in the window, so the control offers real choices.
func (a *API) attackFeedHosts(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	rows, err := a.Svc.Store.Pool.Query(r.Context(), `
		SELECT h.id, h.domains[1], count(*)
		FROM waf_event e JOIN proxy_host h ON h.id = e.proxy_host_id
		WHERE e.tenant_id=$1 AND e.at > now() - interval '24 hours' AND NOT e.internal
		GROUP BY 1,2 ORDER BY 3 DESC`, tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	defer rows.Close()
	type h struct {
		ID     int64  `json:"id"`
		Domain string `json:"domain"`
		Count  int    `json:"count"`
	}
	out := []h{}
	for rows.Next() {
		var x h
		if rows.Scan(&x.ID, &x.Domain, &x.Count) == nil {
			out = append(out, x)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

var _ = strings.TrimSpace
