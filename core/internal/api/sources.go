package api

import (
	"errors"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"net/http"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/crowdsec"
)

// Source decisions made by something outside this installation.
//
// A SIEM correlating across an estate knows things one proxy cannot: an
// address probing three hosts is a scan, and the third host never sees
// the first two. This is how it says so.
//
// Enforced through the CrowdSec local API rather than a second
// mechanism of our own. That is not laziness: the proxy already polls
// decisions every few seconds and caches them in shared memory, so a
// ban placed here is enforced in seconds without a reload, with a TTL
// the store understands and a per-origin grouping the panel already
// shows. A parallel path would have to earn all of that again, and
// would have its own way of being wrong.
//
// Precedence, as agreed and as the rendered configuration already
// arranges it:
//
//	global allowlist  outranks everything, the operator's way back in
//	this                outranks CrowdSec's own decisions
//	CrowdSec            its own scenarios and shared blocklists
//	WAF                 request content, which nothing automated overrides
//
// The last line is the one worth stating. An allow here clears source
// decisions; it does NOT stop the request being inspected. Otherwise
// anything that could get an address cleared could deliver an attack
// unexamined, and a SIEM-driven allow is automated and broad where the
// operator's allowlist is deliberate and narrow.
func (a *API) sourceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/sources/ban", a.sourceBan)
	mux.HandleFunc("POST /api/v1/sources/allow", a.sourceAllow)
}

// origin names who decided, so the panel can group and mute by it and
// the Unblock screen can say which rule did this rather than showing a
// decision with no author.
func (a *API) decisionOrigin(r *http.Request) (string, string) {
	if t := tokenOf(r); t != nil {
		return "siem:" + t.Name, "token:" + t.Name
	}
	if u := userOf(r); u != nil {
		return "rpm-improved", u.Email
	}
	return "rpm-improved", "system"
}

func (a *API) sourceBan(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCrowdSecWrite) {
		return
	}
	c, ok := a.cs(w)
	if !ok {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var body struct {
		Value    string `json:"value"`
		Duration string `json:"duration"`
		Reason   string `json:"reason"`
		Rule     string `json:"rule"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := crowdsec.ValidateTarget(body.Value); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// A ban with no end is how a false positive becomes permanent, and
	// the thing placing it is automated. Four hours is long enough to
	// stop a scan and short enough to forgive a mistake.
	if strings.TrimSpace(body.Duration) == "" {
		body.Duration = "4h"
	}
	if _, err := time.ParseDuration(body.Duration); err != nil {
		fail(w, http.StatusBadRequest,
			fmt.Errorf("%q is not a duration; use something like 30m, 4h or 24h", body.Duration))
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		fail(w, http.StatusBadRequest,
			errors.New("a reason is required: an unexplained ban is one nobody can review"))
		return
	}
	if body.Rule != "" {
		reason = fmt.Sprintf("%s (%s)", reason, strings.TrimSpace(body.Rule))
	}

	origin, actor := a.decisionOrigin(r)
	if err := c.BanAs(r.Context(), body.Value, body.Duration, reason, actor, origin); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	a.audit(r, tid, "source.ban", "source", 0,
		fmt.Sprintf("%s for %s: %s", body.Value, body.Duration, reason))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "value": body.Value, "duration": body.Duration, "origin": origin,
	})
}

func (a *API) sourceAllow(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCrowdSecWrite) {
		return
	}
	c, ok := a.cs(w)
	if !ok {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var body struct {
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := crowdsec.ValidateTarget(body.Value); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Outranking CrowdSec means clearing what CrowdSec decided, not only
	// what we placed. That is the whole point of the ordering.
	if err := c.Unban(r.Context(), body.Value); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	_, actor := a.decisionOrigin(r)
	a.audit(r, tid, "source.allow", "source", 0,
		fmt.Sprintf("%s cleared by %s: %s", body.Value, actor, strings.TrimSpace(body.Reason)))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "value": body.Value,
		"note": "source decisions cleared. Requests from this address are still inspected.",
	})
}
