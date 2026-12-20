package api

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/crowdsec"
)

func (a *API) crowdsecRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/crowdsec/status", a.csStatus)
	mux.HandleFunc("GET /api/v1/crowdsec/lists", a.csLists)
	mux.HandleFunc("GET /api/v1/crowdsec/installed", a.csInstalled)
	mux.HandleFunc("GET /api/v1/appsec-agents", a.agentsList)
	mux.HandleFunc("POST /api/v1/appsec-agents/bind", a.agentBind)
	mux.HandleFunc("GET /api/v1/blocklists", a.blList)
	mux.HandleFunc("POST /api/v1/blocklists", a.blSave)
	mux.HandleFunc("DELETE /api/v1/blocklists/{id}", a.blDelete)
	mux.HandleFunc("POST /api/v1/crowdsec/origin/clear", a.csClearOrigin)
	mux.HandleFunc("POST /api/v1/blocklists/{id}/refresh", a.blRefresh)
	mux.HandleFunc("POST /api/v1/crowdsec/origin", a.csMute)
	mux.HandleFunc("GET /api/v1/crowdsec/decisions", a.csDecisions)
	mux.HandleFunc("GET /api/v1/crowdsec/why", a.csWhy)
	a.registerCSConsole(mux)
	a.registerCRSExempt(mux)
	mux.HandleFunc("POST /api/v1/crowdsec/ban", a.csBan)
	mux.HandleFunc("POST /api/v1/crowdsec/unban", a.csUnban)
	mux.HandleFunc("GET /api/v1/crowdsec/blocklist", a.csBlocklist)
}

func (a *API) cs(w http.ResponseWriter) (*crowdsec.Client, bool) {
	if a.CrowdSec == nil {
		fail(w, http.StatusNotImplemented, errors.New(
			"CrowdSec is not configured; set RPM_CROWDSEC_LAPI_URL and RPM_CROWDSEC_BOUNCER_KEY"))
		return nil, false
	}
	return a.CrowdSec, true
}

// csStatus reports whether the panel can reach the decision service, and
// whether it can write as well as read. Those are different failures and
// lead to different fixes, so they are reported separately rather than as
// one "connected" flag.
func (a *API) csStatus(w http.ResponseWriter, r *http.Request) {
	if a.CrowdSec == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured": false,
			"note":       "set RPM_CROWDSEC_LAPI_URL and RPM_CROWDSEC_BOUNCER_KEY to enable",
		})
		return
	}
	out := map[string]any{"configured": true, "can_read": false, "can_ban": false}
	if d, err := a.CrowdSec.Decisions(r.Context()); err == nil {
		out["can_read"] = true
		out["decisions"] = len(d)
	} else {
		out["read_error"] = err.Error()
	}
	// Probed by attempting the credential exchange, not by assuming: a
	// machine password that is present but wrong would otherwise look fine
	// until the first ban failed.
	if err := a.CrowdSec.CheckWrite(r.Context()); err == nil {
		out["can_ban"] = true
	} else {
		out["ban_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) csDecisions(w http.ResponseWriter, r *http.Request) {
	c, ok := a.cs(w)
	if !ok {
		return
	}
	d, err := c.Decisions(r.Context())
	if err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		filtered := d[:0:0]
		for _, x := range d {
			if strings.Contains(x.Value, q) || strings.Contains(x.Scenario, q) ||
				strings.Contains(x.Origin, q) {
				filtered = append(filtered, x)
			}
		}
		d = filtered
	}
	writeJSON(w, http.StatusOK, d)
}

func (a *API) csBan(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCrowdSecWrite) {
		return
	}
	c, ok := a.cs(w)
	if !ok {
		return
	}
	var body struct {
		Value    string `json:"value"`
		Duration string `json:"duration"`
		Reason   string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Checked here so a typo is a 400 against the request, not a 502 against
	// the decision service -- which would send someone to debug the wrong
	// component.
	if err := crowdsec.ValidateTarget(body.Value); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if body.Duration == "" {
		body.Duration = "4h"
	}
	if strings.TrimSpace(body.Reason) == "" {
		// Required. An unexplained ban is one nobody can review, and the
		// person who has to answer for it is rarely the one who made it.
		fail(w, http.StatusBadRequest, errors.New("a reason is required: it is what makes the ban reviewable"))
		return
	}
	tid, _ := a.tenant(r)
	actor := "system"
	if u := userOf(r); u != nil {
		actor = u.Email
	} else if t := tokenOf(r); t != nil {
		actor = "token:" + t.Name
	}
	// Refuse to ban an address the operator has allowlisted. The bouncer
	// would ignore it anyway, so accepting it would report a block that
	// never happens.
	if allow, err := a.Svc.Store.Settings(r.Context(), tid); err == nil {
		for _, cidr := range allow.GlobalAllowlist {
			if crowdsec.Covers(cidr, body.Value) {
				fail(w, http.StatusBadRequest, errors.New(
					body.Value+" is on the global allowlist ("+cidr+
						"), so a ban would have no effect. Remove it from the allowlist first"))
				return
			}
		}
	}
	if err := c.Ban(r.Context(), body.Value, body.Duration, body.Reason, actor); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	a.audit(r, tid, "crowdsec.ban", "decision", 0, body.Value+" for "+body.Duration+": "+body.Reason)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"note": "the proxies pick this up at their next poll, within a few seconds",
	})
}

func (a *API) csUnban(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCrowdSecWrite) {
		return
	}
	c, ok := a.cs(w)
	if !ok {
		return
	}
	var body struct {
		Value string `json:"value"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := crowdsec.ValidateTarget(body.Value); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := c.Unban(r.Context(), body.Value); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	tid, _ := a.tenant(r)
	a.audit(r, tid, "crowdsec.unban", "decision", 0, body.Value)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// csBlocklist publishes decisions as a plain list, one per line, for a
// firewall to consume.
//
// Layer 3 is where a known-bad address should be dropped: refusing it in
// nginx still costs a TCP handshake, a worker and a log line. This endpoint
// exists so cs-firewall-bouncer, nftables, or anything else that reads a URL
// can do that without talking to the decision service directly -- which
// matters when the proxies are on a different network from it.
func (a *API) csBlocklist(w http.ResponseWriter, r *http.Request) {
	c, ok := a.cs(w)
	if !ok {
		return
	}
	d, err := c.Decisions(r.Context())
	if err != nil {
		// 503, not 500: the data is unavailable right now rather than wrong.
		// A consumer should keep its previous list, not replace it with
		// nothing, and the status code is how it knows which.
		w.Header().Set("Retry-After", "30")
		fail(w, http.StatusServiceUnavailable, err)
		return
	}
	tid, _ := a.tenant(r)
	var allow []string
	if s, err := a.Svc.Store.Settings(r.Context(), tid); err == nil {
		allow = s.GlobalAllowlist
	}

	var b strings.Builder
	b.WriteString("# RPM Improved blocklist\n")
	b.WriteString("# One address or range per line. Allowlisted entries are already removed.\n")
	var written, skipped int
	for _, x := range d {
		if x.Type != "ban" {
			continue // captcha and throttle cannot be expressed as a drop
		}
		covered := false
		for _, cidr := range allow {
			if crowdsec.Covers(cidr, x.Value) {
				covered = true
				break
			}
		}
		if covered {
			// Filtered HERE rather than left for the consumer. A firewall
			// that drops an allowlisted address is unreachable in a way that
			// is very hard to diagnose from the inside.
			skipped++
			continue
		}
		b.WriteString(x.Value)
		b.WriteByte('\n')
		written++
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-RPM-Entries", itoa(int64(written)))
	w.Header().Set("X-RPM-Allowlisted-Skipped", itoa(int64(skipped)))
	// Deliberately not cached: a stale blocklist keeps someone banned after
	// they were released, which is the complaint nobody can explain.
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}

// csLists is what reputation is actually made of, and how much of it
// comes from where.
//
// CrowdSec's own collections are installed with cscli inside its
// container and there is no LAPI call to enable one, so this does not
// pretend to offer that. What it can say — and what matters in
// practice — is which sources are feeding decisions here, how many
// each contributes, and which scenarios are doing the work. A source
// can be switched off at the edge, which is a decision this panel does
// own.
func (a *API) csLists(w http.ResponseWriter, r *http.Request) {
	c, ok := a.cs(w)
	if !ok {
		return
	}
	ds, err := c.Decisions(r.Context())
	if err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	tid, _ := a.tenant(r)
	off, _ := a.Svc.Store.CrowdSecMutedOrigins(r.Context(), tid)
	muted := map[string]bool{}
	for _, o := range off {
		muted[o] = true
	}

	type grp struct {
		Name    string `json:"name"`
		Count   int    `json:"count"`
		Enabled bool   `json:"enabled"`
		Kind    string `json:"kind"`
		Note    string `json:"note,omitempty"`
	}
	origins := map[string]int{}
	scenarios := map[string]int{}
	// What each origin is actually made of. "rpm-improved" kept being
	// read as a subscribed list because it sat in the same table as
	// real ones with nothing to distinguish it; naming the scenarios
	// underneath it answers "which list is this?" on the screen.
	perOrigin := map[string]map[string]int{}
	for _, d := range ds {
		o := d.Origin
		if o == "" {
			o = "unknown"
		}
		origins[o]++
		if d.Scenario != "" {
			scenarios[d.Scenario]++
			if perOrigin[o] == nil {
				perOrigin[o] = map[string]int{}
			}
			perOrigin[o][d.Scenario]++
		}
	}
	note := map[string]string{
		"rpm-improved": "not a subscribed list — every ban this panel pushed into CrowdSec itself, tagged so it can be told apart from one a scenario made",
		"CAPI":         "the community blocklist — addresses reported by every CrowdSec installation",
		"cscli":        "bans added by hand, here or with cscli",
		"crowdsec":     "scenarios that fired on traffic this fleet saw",
		"lists":        "subscribed third-party blocklists",
	}
	outO := []grp{}
	for k, v := range origins {
		if strings.HasPrefix(k, "list:") {
			note[k] = "a blocklist you added, fetched on a schedule"
		}
		n := note[k]
		if parts := perOrigin[k]; len(parts) > 0 {
			keys := make([]string, 0, len(parts))
			for sc := range parts {
				keys = append(keys, sc)
			}
			sort.Slice(keys, func(i, j int) bool { return parts[keys[i]] > parts[keys[j]] })
			if len(keys) > 4 {
				keys = keys[:4]
			}
			bits := make([]string, 0, len(keys))
			for _, sc := range keys {
				bits = append(bits, fmt.Sprintf("%s (%d)", sc, parts[sc]))
			}
			n = strings.TrimSpace(n + ". Made up of: " + strings.Join(bits, ", "))
		}
		outO = append(outO, grp{Name: k, Count: v, Enabled: !muted[k],
			Kind: "origin", Note: n})
	}
	sort.Slice(outO, func(i, j int) bool { return outO[i].Count > outO[j].Count })

	outS := []grp{}
	for k, v := range scenarios {
		outS = append(outS, grp{Name: k, Count: v, Enabled: true, Kind: "scenario"})
	}
	sort.Slice(outS, func(i, j int) bool { return outS[i].Count > outS[j].Count })
	if len(outS) > 25 {
		outS = outS[:25]
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total": len(ds), "origins": outO, "scenarios": outS,
		"note": "Collections are installed with cscli inside the CrowdSec container; " +
			"this panel cannot enable one. Switching a source off here stops the edge " +
			"acting on its decisions, which is the part the proxies own.",
	})
}

// csMute turns a whole source off at the edge without unbanning
// anything — the decisions stay in CrowdSec and stop being enforced.
func (a *API) csMute(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCrowdSecWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in struct {
		Origin  string `json:"origin"`
		Enabled bool   `json:"enabled"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.CrowdSecSetOrigin(r.Context(), tid, in.Origin, in.Enabled); serr != nil {
		fail(w, http.StatusInternalServerError, serr)
		return
	}
	a.audit(r, tid, "crowdsec.origin", "settings", 0,
		in.Origin+" "+map[bool]string{true: "enabled", false: "muted"}[in.Enabled])
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"note": "apply to push this to the proxies"})
}

// Blocklist sources: lists the operator chose, as against CAPI's.
//
// CrowdSec's third-party lists are Console subscriptions that arrive
// through CAPI and cscli offers no way to add one locally. These are
// the other half — a plain list of addresses at a URL, fetched on a
// schedule and pushed in as decisions under their own origin, so the
// bouncer that already runs on every proxy enforces them and they
// appear beside CAPI in the per-source counts.
func (a *API) blList(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	src, err := a.Svc.Store.BlocklistSources(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, src)
}

func (a *API) blSave(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in struct {
		ID           int64  `json:"id"`
		Name         string `json:"name"`
		URL          string `json:"url"`
		Enabled      bool   `json:"enabled"`
		RefreshHours int    `json:"refresh_hours"`
		TTLHours     int    `json:"ttl_hours"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if in.RefreshHours == 0 {
		in.RefreshHours = 12
	}
	if in.TTLHours == 0 {
		in.TTLHours = in.RefreshHours * 3
	}
	id, serr := a.Svc.Store.SaveBlocklistSource(r.Context(), tid, in.ID,
		in.Name, in.URL, in.Enabled, in.RefreshHours, in.TTLHours)
	if serr != nil {
		fail(w, status(serr), serr)
		return
	}
	a.audit(r, tid, "blocklist.save", "blocklist", id, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (a *API) blDelete(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if serr := a.Svc.Store.DeleteBlocklistSource(r.Context(), tid, id); serr != nil {
		fail(w, status(serr), serr)
		return
	}
	a.audit(r, tid, "blocklist.delete", "blocklist", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"note": "the addresses it added expire on their own; nothing is unbanned now"})
}

func (a *API) blRefresh(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	n, rerr := a.Svc.RefreshBlocklistNow(r.Context(), tid, id)
	if rerr != nil {
		fail(w, http.StatusBadGateway, rerr)
		return
	}
	a.audit(r, tid, "blocklist.refresh", "blocklist", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "added": n})
}

// Event sources: which open-appsec agent speaks for which proxy.
func (a *API) agentsList(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	out, err := a.Svc.Store.AppsecAgents(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) agentBind(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	tid, _ := a.tenant(r)
	var in struct {
		AgentID string `json:"agent_id"`
		NodeID  *int64 `json:"node_id"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := a.Svc.Store.BindAppsecAgent(r.Context(), tid, in.AgentID, in.NodeID); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "appsec_agent.bind", "node", 0, in.AgentID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"note": "past events from this agent have been named too"})
}

// csClearOrigin removes every decision under one origin.
//
// Needed because decisions outlive whatever created them. A blocklist
// deleted from this panel leaves its bans running in CrowdSec, and
// bans pushed before per-list origins existed all sit under
// "rpm-improved" with only a scenario to say where they came from.
// Without this they could only be removed one address at a time.
func (a *API) csClearOrigin(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCrowdSecWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	c, ok := a.cs(w)
	if !ok {
		return
	}
	var in struct {
		Origin   string `json:"origin"`
		Scenario string `json:"scenario"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	n, cerr := c.UnbanOrigin(r.Context(), in.Origin, in.Scenario)
	if cerr != nil {
		fail(w, http.StatusBadGateway, cerr)
		return
	}
	what := in.Origin
	if in.Scenario != "" {
		what += " / " + in.Scenario
	}
	a.audit(r, tid, "crowdsec.origin.clear", "crowdsec", 0, what)
	writeJSON(w, http.StatusOK, map[string]any{"removed": n})
}

// csWhy answers "why was this address banned?" -- the question that
// used to need `cscli alerts inspect <id> -d` in a shell, and the
// twenty minutes a false positive costs before anybody can decide
// anything about it.
func (a *API) csWhy(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		fail(w, http.StatusBadRequest, errors.New("give an address to explain"))
		return
	}
	if a.CrowdSec == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ip": ip, "alerts": []any{},
			"note": "CrowdSec is not configured on this instance.",
		})
		return
	}
	alerts, err := a.CrowdSec.Explain(r.Context(), ip, 10)
	if err != nil {
		// Not a failure of the panel: say what could not be reached
		// rather than showing an empty page that looks like "nothing
		// happened here".
		writeJSON(w, http.StatusOK, map[string]any{
			"ip": ip, "alerts": []any{},
			"note": "The local API could not be asked: " + err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ip": ip, "alerts": alerts})
}
