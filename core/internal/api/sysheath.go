package api

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// systemHealth is what the status bar along the bottom reads.
//
// Each part is probed on the spot rather than read from a cache: the
// point of the bar is to say what is true now, and a cached "healthy"
// from four minutes ago is worse than no bar at all.
func (a *API) systemHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()

	type part struct {
		OK     bool   `json:"ok"`
		Detail string `json:"detail,omitempty"`
	}
	out := map[string]any{}

	// The database: a round trip, not a pool statistic. A pool can look
	// healthy while every connection in it is dead.
	db := part{}
	if err := a.Svc.Store.Pool.Ping(ctx); err != nil {
		db.Detail = "not answering: " + err.Error()
	} else {
		db.OK = true
		db.Detail = "answering"
	}
	out["db"] = db

	cs := part{}
	if a.CrowdSec == nil {
		cs.Detail = "not configured"
	} else if err := a.CrowdSec.CheckWrite(ctx); err != nil {
		// Read-only still counts as reachable: the bouncers work, only
		// banning from this panel does not.
		if _, derr := a.CrowdSec.Decisions(ctx); derr != nil {
			cs.Detail = "not reachable: " + derr.Error()
		} else {
			cs.OK = true
			cs.Detail = "reachable, read-only (no machine credentials)"
		}
	} else {
		cs.OK = true
		cs.Detail = "reachable, read and write"
	}
	out["crowdsec"] = cs

	// The proxies, judged by whether they have checked in recently.
	// A node row that exists but has not been heard from in minutes is
	// the failure this bar is for.
	prox := part{}
	var total, fresh int
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.Pool.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE last_seen_at > now() - interval '3 minutes')
		FROM node WHERE tenant_id=$1 AND enabled`, tid).Scan(&total, &fresh); err != nil {
		prox.Detail = "cannot read the fleet"
	} else {
		switch {
		case total == 0:
			prox.Detail = "no proxy has registered yet"
		case fresh == total:
			prox.OK = true
			prox.Detail = fmt.Sprintf("all %d checked in within three minutes", total)
		default:
			prox.Detail = fmt.Sprintf("%d of %d have not checked in for three minutes",
				total-fresh, total)
		}
	}
	out["waf"] = prox

	writeJSON(w, http.StatusOK, out)
}
