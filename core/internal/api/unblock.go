package api

import (
	"errors"
	"html"
	"net"
	"net/http"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// The route back for someone blocked by mistake.
//
// The form is unauthenticated -- it has to be, the person cannot reach
// anything else -- and it does NOT unblock anybody. It records a request
// against the incident id already printed on the refusal page, and a human
// decides. An unauthenticated endpoint that removes a security control is
// a worse problem than the one it would solve.
func (a *API) unblockPublicRoutes(mux *http.ServeMux) {
	if !a.UnblockForm {
		return
	}
	mux.HandleFunc("GET /unblock", a.unblockForm)
	mux.HandleFunc("POST /unblock", a.unblockSubmit)
}

func (a *API) unblockRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/unblock-requests", a.listUnblock)
	mux.HandleFunc("POST /api/v1/unblock-requests/{id}/decide", a.decideUnblock)
}

// clientIP is the address to record. Taken from the connection unless a
// trusted proxy header is configured, because a self-reported address on an
// unauthenticated form lets anyone file a request about anyone.
func (a *API) clientIP(r *http.Request) string {
	if a.TrustProxyHeaders {
		if v := r.Header.Get("X-Real-IP"); v != "" {
			return strings.TrimSpace(v)
		}
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			return strings.TrimSpace(strings.Split(v, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (a *API) unblockForm(w http.ResponseWriter, r *http.Request) {
	a.renderUnblock(w, a.clientIP(r), r.URL.Query().Get("id"), "", false)
}

func (a *API) unblockSubmit(w http.ResponseWriter, r *http.Request) {
	// Both encodings. A browser form posts urlencoded, which ParseForm
	// handles; anything posting multipart would otherwise arrive with every
	// field silently empty, which is how a working-looking submission
	// stores nothing.
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		// 64 KB: this form has four short fields and no file upload.
		if err := r.ParseMultipartForm(64 << 10); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	} else if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ip := a.clientIP(r)
	tid, err := a.Svc.DefaultTenant(r.Context())
	if err != nil {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	// The cap first, and it counts this attempt whatever happens next:
	// an address that has run out must not be able to keep trying for
	// free just because its requests are being refused.
	if rerr := a.Svc.Store.NoteUnblockAttempt(r.Context(), tid, ip, a.UnblockPerHour); rerr != nil {
		if errors.Is(rerr, store.ErrTooManyRequests) {
			// Said plainly. Unlike the duplicate case there is nothing to
			// leak here: the caller already knows how often they posted.
			a.renderUnblock(w, ip, r.FormValue("incident"),
				"Too many requests from this address. Try again in an hour.", false)
			return
		}
		a.renderUnblock(w, ip, r.FormValue("incident"), rerr.Error(), false)
		return
	}

	err = a.Svc.Store.CreateUnblockRequest(r.Context(), tid, ip,
		r.FormValue("incident"), r.FormValue("contact"), r.FormValue("reason"))
	if err == nil {
		_ = a.Svc.Store.SetUnblockDeadline(r.Context(), tid, ip, a.UnblockExpireDays)
		a.Svc.UnblockArrived(r.Context(), tid, ip)
	}

	// A duplicate reads as success. Telling the requester "you already have
	// one open" is harmless here, but the same page must not become a way
	// to probe whether an address has a pending request, and the honest
	// answer to "did you record my request" is yes either way.
	if err != nil && !errors.Is(err, store.ErrAlreadyOpen) {
		a.renderUnblock(w, ip, r.FormValue("incident"), err.Error(), false)
		return
	}
	a.renderUnblock(w, ip, r.FormValue("incident"), "", true)
}

func (a *API) renderUnblock(w http.ResponseWriter, ip, incident, errMsg string, done bool) {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Request access</title><style>
:root{--paper:#F2F5F8;--card:#fff;--ink:#13293F;--muted:#4A5E78;--rule:#D5DEE7;
      --navy:#16304D;--accent:#0E7C7B;--ok:#0F7B4F;--crit:#B3261E}
@media(prefers-color-scheme:dark){:root{--paper:#0C1B2A;--card:#13273A;--ink:#E8EFF6;
      --muted:#A3B6CA;--rule:#23394F;--navy:#8FB4DC;--accent:#2FB3AE;--ok:#3FBE84;--crit:#EF6E64}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);
     font:15px/1.55 ui-sans-serif,system-ui,-apple-system,sans-serif;
     display:grid;place-items:center;min-height:100dvh;padding:28px 16px}
.card{background:var(--card);border:1px solid var(--rule);border-radius:13px;
      padding:26px;max-width:460px;width:100%}
h1{font-size:18px;margin:0 0 6px}
p{color:var(--muted);font-size:13.5px;margin:0 0 16px}
label{display:block;font-size:12.5px;font-weight:600;margin:13px 0 5px}
input,textarea{width:100%;padding:9px 11px;border:1px solid var(--rule);border-radius:8px;
   background:var(--paper);color:var(--ink);font:inherit;font-size:14px}
textarea{min-height:88px;resize:vertical}
button{margin-top:17px;width:100%;padding:10px;border:0;border-radius:8px;
   background:var(--navy);color:#fff;font:inherit;font-weight:600;cursor:pointer}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
.note{margin-top:15px;font-size:12px;color:var(--muted)}
.ok{color:var(--ok);font-weight:600} .err{color:var(--crit);font-weight:600}
</style></head><body><div class="card">`)

	if done {
		b.WriteString(`<h1>Your request has been recorded</h1>`)
		b.WriteString(`<p class="ok">Someone will review it.</p>`)
		b.WriteString(`<p>Nothing has changed yet. This page cannot remove a block itself — a person
decides, and you will keep seeing the refusal until they do.</p>`)
		b.WriteString(`<p class="note">Your address: <span class="mono">` + html.EscapeString(ip) + `</span></p>`)
	} else {
		b.WriteString(`<h1>Request access</h1>`)
		b.WriteString(`<p>If you believe you were blocked by mistake, tell us who you are and we will look.
This form does not unblock anything — it records a request for a person to review.</p>`)
		if errMsg != "" {
			b.WriteString(`<p class="err">` + html.EscapeString(errMsg) + `</p>`)
		}
		b.WriteString(`<form method="post" action="/unblock">`)
		b.WriteString(`<label>Your address, as we see it</label>`)
		b.WriteString(`<input class="mono" value="` + html.EscapeString(ip) + `" disabled>`)
		b.WriteString(`<label>Incident id, from the page that refused you</label>`)
		b.WriteString(`<input class="mono" name="incident" value="` + html.EscapeString(incident) +
			`" placeholder="optional, but it is how we find what happened">`)
		b.WriteString(`<label>How to reach you</label>`)
		b.WriteString(`<input name="contact" placeholder="an email address or a phone number" required>`)
		b.WriteString(`<label>What you were doing</label>`)
		b.WriteString(`<textarea name="reason" placeholder="Which page, and roughly when."></textarea>`)
		b.WriteString(`<button type="submit">Send the request</button></form>`)
	}
	b.WriteString(`</div></body></html>`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(b.String()))
}

func (a *API) listUnblock(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	state := r.URL.Query().Get("state")
	if state == "" {
		state = "open"
	}
	rows, err := a.Svc.Store.UnblockRequests(r.Context(), tid, state)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Whether each address is still banned. A request about an address that
	// is no longer blocked needs no decision, and an operator should not
	// have to work that out by hand.
	//
	// One call, not one per row: the decision list is a single fetch, and
	// asking CrowdSec once per request would turn a queue of fifty into
	// fifty round trips.
	if a.CrowdSec != nil {
		if decisions, err := a.CrowdSec.Decisions(r.Context()); err == nil {
			banned := make(map[string]bool, len(decisions))
			for _, d := range decisions {
				banned[d.Value] = true
			}
			for i := range rows {
				v := banned[rows[i].IP]
				rows[i].StillBanned = &v
			}
		}
	}
	writeJSON(w, http.StatusOK, rows)
}

func (a *API) decideUnblock(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCrowdSecWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		State string `json:"state"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	who := "system"
	if u := userOf(r); u != nil {
		who = u.Email
	} else if t := tokenOf(r); t != nil {
		who = "token:" + t.Name
	}
	ip, err := a.Svc.Store.DecideUnblock(r.Context(), tid, id, in.State, who)
	if err != nil {
		fail(w, status(err), err)
		return
	}

	// Granting it actually lifts the ban. Recording a decision without
	// acting on it would be a queue that quietly does nothing.
	var lifted bool
	if in.State == "granted" && a.CrowdSec != nil {
		if err := a.CrowdSec.Unban(r.Context(), ip); err != nil {
			// Say so. The decision is recorded either way, but an operator
			// who is told "granted" and sees the person still blocked will
			// reasonably conclude the feature is broken.
			a.audit(r, tid, "unblock.granted_but_failed", "unblock_request", id, ip+": "+err.Error())
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "lifted": false,
				"warning": "the decision was recorded, but lifting the ban failed: " + err.Error(),
			})
			return
		}
		lifted = true
	}
	a.audit(r, tid, "unblock."+in.State, "unblock_request", id, ip)
	a.Hub.Publish("unblock", map[string]any{"id": id, "state": in.State})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "lifted": lifted})
}
