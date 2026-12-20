package api

import (
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"net/http"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/health"
)

// preflight checks a backend and a name BEFORE a host is created.
//
// The two things that bite after creating a site are a backend that was
// never reachable and a name that does not point here. Both are
// knowable in advance, and finding out at creation time costs nothing;
// finding out afterwards means a site that looks configured and serves
// nothing.
//
// It reuses the same probes the health loop runs, so a green answer
// here means the same thing it will mean on the host list afterwards.
func (a *API) preflight(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostApply) {
		return
	}
	var in struct {
		Scheme string `json:"scheme"`
		Host   string `json:"host"`
		Port   int    `json:"port"`
		Domain string `json:"domain"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	out := map[string]any{}

	if strings.TrimSpace(in.Host) != "" && in.Port > 0 {
		scheme := in.Scheme
		if scheme == "" {
			scheme = "http"
		}
		b := health.CheckBackend(r.Context(), scheme, in.Host, in.Port)
		out["backend"] = map[string]any{
			"ok": b.OK, "status": b.Status, "ms": b.MS, "detail": b.Detail,
		}
	}

	if d := strings.TrimSpace(in.Domain); d != "" {
		// Compared against the proxies' own published addresses, which is
		// what the host list will compare it against later.
		tid, _ := a.tenant(r)
		// The same addresses the health loop compares against, so a
		// green answer here means what it will mean afterwards.
		expected, _ := a.Svc.Store.PublicAddresses(r.Context(), tid)
		res := health.CheckDNS(r.Context(), nil, d, expected)
		out["dns"] = map[string]any{
			"state": res.State, "detail": res.Detail, "resolved": res.Resolved,
		}
	}
	writeJSON(w, http.StatusOK, out)
}
