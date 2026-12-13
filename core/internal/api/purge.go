package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/nodeclient"
)

func (a *API) purgeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/hosts/{id}/purge", a.purgeHost)
}

// purgeHost empties a host's cache on every proxy that serves it.
//
// Fanned out, because there is no shared cache: each proxy keeps its own
// copy on its own disk. Purging one and reporting success would leave the
// other serving the stale page, which is the exact problem someone
// pressing "purge" is trying to solve.
func (a *API) purgeHost(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)

	var in struct {
		Path string `json:"path"`
	}
	_ = decode(r, &in)
	if in.Path == "" {
		in.Path = "/*"
	}
	if !strings.HasPrefix(in.Path, "/") {
		fail(w, http.StatusBadRequest, errors.New(`a path must start with "/"; use "/*" for everything`))
		return
	}

	hosts, err := a.Svc.Hosts(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var domain string
	var cached bool
	for _, h := range hosts {
		if h.ID == id {
			if len(h.Domains) > 0 {
				domain = h.Domains[0]
			}
			cached = h.Cache != nil
		}
	}
	if domain == "" {
		fail(w, http.StatusNotFound, errors.New("no such host"))
		return
	}
	if !cached {
		// Not an error, but not silence either: pressing purge on a host
		// that caches nothing should say so rather than report success.
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "purged": 0,
			"note": "this host has no cache profile, so there was nothing to purge",
		})
		return
	}

	nodes, err := a.Svc.Store.Nodes(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	type nodeResult struct {
		Node   string `json:"node"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail,omitempty"`
	}
	out := make([]nodeResult, 0, len(nodes))
	purged := 0
	for _, n := range nodes {
		res, err := nodeclient.New(n.AgentURL).Purge(r.Context(), domain, in.Path)
		switch {
		case err != nil:
			out = append(out, nodeResult{Node: n.Name, Detail: err.Error()})
		case !res.OK:
			out = append(out, nodeResult{Node: n.Name, Detail: res.Detail})
		default:
			out = append(out, nodeResult{Node: n.Name, OK: true})
			purged++
		}
	}
	a.audit(r, tid, "cache.purge", "proxy_host", id, domain+" "+in.Path)
	// ok is false if ANY node failed: a partial purge leaves someone
	// serving the stale copy, and reporting success would hide that.
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": purged == len(nodes), "purged": purged, "nodes": out,
	})
}
