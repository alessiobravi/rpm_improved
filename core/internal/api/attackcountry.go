package api

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
)

// attacksByCountry lists the individual attacks behind one country on
// the map.
//
// Geography is resolved on read, so there is no country column to
// filter on: the rows are fetched for the window and placed here, the
// same way the map's totals are. One lookup per distinct address
// rather than one per row, because a single scanner is usually most
// of the result.
func (a *API) attacksByCountry(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	cc := r.URL.Query().Get("cc")
	if cc == "" {
		fail(w, http.StatusBadRequest, fmt.Errorf("a country code is required"))
		return
	}
	hours := 24
	if v, cerr := strconv.Atoi(r.URL.Query().Get("hours")); cerr == nil && v > 0 && v <= 24*90 {
		hours = v
	}
	var hostID *int64
	if v, cerr := strconv.ParseInt(r.URL.Query().Get("host"), 10, 64); cerr == nil && v > 0 {
		hostID = &v
	}

	rows, err := a.Svc.Store.RecentAttacks(r.Context(), tid, hostID, hours, 4000)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if !geoip.Ready() {
		body, sum, gerr := a.Svc.Store.GeoIPBody(r.Context(), tid)
		if gerr != nil || len(body) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{
				"ready": false, "country": cc, "rows": []any{},
				"note": "No GeoIP database is loaded, so nothing can be placed.",
			})
			return
		}
		if lerr := geoip.Load(body, sum); lerr != nil {
			fail(w, http.StatusInternalServerError, lerr)
			return
		}
	}

	place := map[string]string{}
	out := make([]map[string]any, 0, 64)
	for _, e := range rows {
		got := e.SourceCountry
		if got == "" {
			var seen bool
			got, seen = place[e.SourceIP]
			if !seen {
				got = geoip.Country(e.SourceIP)
				place[e.SourceIP] = got
			}
		}
		if got != cc {
			continue
		}
		out = append(out, map[string]any{
			"id": e.ID, "at": e.At, "host": e.Host, "source_ip": e.SourceIP,
			"action": e.Action, "attack_type": e.AttackType,
			"severity": e.Severity, "uri": e.URI,
		})
		if len(out) >= 300 {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ready": true, "country": cc, "hours": hours, "rows": out,
	})
}
