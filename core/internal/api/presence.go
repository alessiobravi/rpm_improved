package api

import (
	"fmt"
	"net/http"
)

func (a *API) presenceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/presence", a.presenceBeat)
	mux.HandleFunc("GET /api/v1/presence", a.presenceList)
	mux.HandleFunc("GET /api/v1/health/systems", a.systemsHealth)
}

// presenceBeat records where this person is, and answers with everyone
// else — one round trip, because the two always happen together.
func (a *API) presenceBeat(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	if u == nil {
		// An API token is not a person and has no presence. Not an
		// error: a token polling the API should not appear as a
		// colleague leaning over the configuration.
		writeJSON(w, http.StatusOK, map[string]any{"others": []any{}})
		return
	}
	tid, _ := a.tenant(r)
	var in struct {
		Route       string `json:"route"`
		ObjectKind  string `json:"object_kind"`
		ObjectID    string `json:"object_id"`
		ObjectLabel string `json:"object_label"`
		Editing     bool   `json:"editing"`
		Leaving     bool   `json:"leaving"`
	}
	if derr := decodeOptional(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if in.Leaving {
		_ = a.Svc.Store.PresenceClear(r.Context(), u.ID)
		writeJSON(w, http.StatusOK, map[string]any{"others": []any{}})
		return
	}
	if err := a.Svc.Store.PresenceBeat(r.Context(), tid, u.ID,
		in.Route, in.ObjectKind, in.ObjectID, in.ObjectLabel, in.Editing); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	others, err := a.Svc.Store.PresenceOthers(r.Context(), tid, u.ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"others": others})
}

func (a *API) presenceList(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	tid, _ := a.tenant(r)
	var me int64
	if u != nil {
		me = u.ID
	}
	others, err := a.Svc.Store.PresenceOthers(r.Context(), tid, me)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"others": others})
}

// actorName is who to name in a notice sent to other screens.
//
// A person gets their name; a token gets its label. Neither gets an
// email address: these go to every signed-in screen, and a colleague's
// address is not this panel's to broadcast.
func (a *API) actorName(r *http.Request) string {
	if u := userOf(r); u != nil {
		if u.Name != "" {
			return u.Name
		}
		return "another signed-in user"
	}
	return "an API token"
}

// systemsHealth is each part of this installation, named.
//
// The bar used to show four aggregate dots. "2/2 proxies" is a useful
// summary and a poor diagnosis: when one is wrong you want to know
// which one, and the answer was two clicks away on another screen.
func (a *API) systemsHealth(w http.ResponseWriter, r *http.Request) {
	type part struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
	}
	ctx := r.Context()
	tid, _ := a.tenant(r)
	out := []part{}

	if err := a.Svc.Store.Pool.Ping(ctx); err != nil {
		out = append(out, part{"database", false, "not answering: " + err.Error()})
	} else {
		out = append(out, part{"database", true, "answering"})
	}

	// Each proxy by name, with how long since it last checked in.
	rows, err := a.Svc.Store.Pool.Query(ctx, `
		SELECT name,
		       coalesce(EXTRACT(EPOCH FROM (now() - last_seen_at))::int, 99999),
		       coalesce(nginx_version,'')
		FROM node WHERE tenant_id=$1 AND enabled ORDER BY name`, tid)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var n, ver string
			var ago int
			if rows.Scan(&n, &ago, &ver) != nil {
				continue
			}
			ok := ago < 180
			d := "checked in just now"
			switch {
			case ago > 90000:
				d = "has never checked in"
			case !ok:
				d = fmt.Sprintf("%d minutes since it last checked in", ago/60)
			case ver != "":
				d = "nginx " + ver
			}
			out = append(out, part{n, ok, d})
		}
	}

	cs := part{Name: "crowdsec"}
	switch {
	case a.CrowdSec == nil:
		cs.Detail = "not configured"
	default:
		if _, derr := a.CrowdSec.Decisions(ctx); derr != nil {
			cs.Detail = "not reachable"
		} else if werr := a.CrowdSec.CheckWrite(ctx); werr != nil {
			cs.OK, cs.Detail = true, "reachable, read-only"
		} else {
			cs.OK, cs.Detail = true, "reachable, read and write"
		}
	}
	out = append(out, cs)
	writeJSON(w, http.StatusOK, out)
}
