package api

import (
	"net/http"
	"strconv"
)

// dashFleet is what the dashboard needs beyond the host counts: how
// each proxy is bearing up, and what the services around it hold.
//
// One request rather than six, because a dashboard that opens with a
// handful of parallel fetches arrives in pieces and shifts under the
// pointer as each lands.
func (a *API) dashFleet(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	ctx := r.Context()
	out := map[string]any{}

	if m, merr := a.Svc.Store.LatestNodeMetrics(ctx, tid); merr == nil {
		// Keyed by node id as a string: JSON object keys are strings
		// and a numeric key round-trips differently in every client.
		byID := map[string]any{}
		for id, p := range m {
			byID[strconv.FormatInt(id, 10)] = p
		}
		out["metrics"] = byID
	}
	if n, cerr := a.Svc.Store.OpenUnblockCount(ctx, tid); cerr == nil {
		out["unblock_open"] = n
	}
	if src, serr := a.Svc.Store.BlocklistSources(ctx, tid); serr == nil {
		total := 0
		for _, b := range src {
			total += b.LastCount
		}
		out["blocklists"] = map[string]any{
			"sources": len(src), "addresses": total,
		}
	}
	if g, gerr := a.Svc.Store.GeoIPInfo(ctx, tid); gerr == nil && g != nil {
		out["geoip"] = map[string]any{
			"filename": g.Filename, "origin": g.Origin,
			"build_date": g.BuildDate, "size_bytes": g.SizeBytes,
		}
	}
	writeJSON(w, http.StatusOK, out)
}
