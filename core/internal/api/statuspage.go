package api

import (
	"html"
	"net/http"
	"strconv"
	"strings"
)

// The public status page.
//
// Unauthenticated by design, and therefore deliberately thin. It shows only
// hosts explicitly marked public, and only up, down or degraded -- never
// "connection refused to 10.0.0.4:8080", which would hand anyone mapping
// the estate a free inventory.
//
// Off unless RPM_STATUS_PAGE is set. A status page that appears the moment
// the software is installed is a disclosure nobody chose.
// Registered always, published only when it is switched on.
//
// This used to decide at startup from RPM_STATUS_PAGE, which meant the
// one place to publish a status page was a file on the host and a
// restart. The routes exist now and answer 404 until somebody turns
// the page on in the panel -- the same answer an unregistered route
// gives, so nothing is disclosed by the route existing.
func (a *API) statusPageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /status", a.statusPage)
	mux.HandleFunc("GET /status.json", a.statusJSON)
}

// published reports whether the status page is switched on, preferring
// the panel's setting and falling back to the environment for an
// installation that has never saved one.
func (a *API) published(r *http.Request) bool {
	tid, err := a.Svc.DefaultTenant(r.Context())
	if err != nil {
		return a.StatusPage
	}
	set, err := a.Svc.Store.Settings(r.Context(), tid)
	if err != nil || set.StatusPageEnabled == nil {
		return a.StatusPage
	}
	return *set.StatusPageEnabled
}

func (a *API) statusJSON(w http.ResponseWriter, r *http.Request) {
	if !a.published(r) {
		http.NotFound(w, r)
		return
	}
	tid, err := a.Svc.DefaultTenant(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	rows, err := a.Svc.Store.StatusPage(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": rows})
}

func (a *API) statusPage(w http.ResponseWriter, r *http.Request) {
	if !a.published(r) {
		http.NotFound(w, r)
		return
	}
	tid, err := a.Svc.DefaultTenant(r.Context())
	if err != nil {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	rows, err := a.Svc.Store.StatusPage(r.Context(), tid)
	if err != nil {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}

	// The saved heading wins, the environment is the fallback. Without
	// this the page could be switched on from the panel and still be
	// titled by whatever was in .env when the process started.
	title := a.StatusPageTitle
	if tid, terr := a.Svc.DefaultTenant(r.Context()); terr == nil {
		if set, serr := a.Svc.Store.Settings(r.Context(), tid); serr == nil &&
			set.StatusPageTitle != nil && *set.StatusPageTitle != "" {
			title = *set.StatusPageTitle
		}
	}
	if title == "" {
		title = "Service status"
	}

	down := 0
	for _, s := range rows {
		if s.State == "down" {
			down++
		}
	}
	headline := "All services are operating normally"
	tone := "ok"
	switch {
	case len(rows) == 0:
		headline, tone = "No services are published here", "mute"
	case down == len(rows):
		headline, tone = "All services are down", "crit"
	case down > 0:
		headline, tone = pluralDown(down), "crit"
	}

	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8">`)
	b.WriteString(`<meta name="viewport" content="width=device-width,initial-scale=1">`)
	b.WriteString(`<title>` + html.EscapeString(title) + `</title><style>
:root{--paper:#F2F5F8;--card:#fff;--ink:#13293F;--muted:#4A5E78;--rule:#D5DEE7;
      --ok:#0F7B4F;--crit:#B3261E;--navy:#16304D;--accent:#0E7C7B}
@media(prefers-color-scheme:dark){:root{--paper:#0C1B2A;--card:#13273A;--ink:#E8EFF6;
      --muted:#A3B6CA;--rule:#23394F;--ok:#3FBE84;--crit:#EF6E64;--navy:#8FB4DC;--accent:#2FB3AE}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);
     font:15px/1.55 ui-sans-serif,system-ui,-apple-system,sans-serif;padding:34px 16px}
.wrap{max-width:660px;margin:0 auto}
h1{font-size:19px;margin:0 0 3px}
.sub{color:var(--muted);font-size:13px;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--rule);border-radius:12px;overflow:hidden}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px;
     padding:13px 16px;border-top:1px solid var(--rule)}
.row:first-child{border-top:0}
.nm{font-family:ui-monospace,Menlo,monospace;font-size:13px;word-break:break-all}
.st{display:flex;align-items:center;gap:7px;font-size:13px;white-space:nowrap}
.dot{width:9px;height:9px;border-radius:50%;flex:none}
.up .dot{background:var(--ok)} .down .dot{background:var(--crit)}
.unknown .dot{background:var(--muted);opacity:.5}
.up{color:var(--ok)} .down{color:var(--crit)} .unknown{color:var(--muted)}
.pct{color:var(--muted);font-size:12px;font-family:ui-monospace,Menlo,monospace}
.head{padding:15px 16px;font-weight:600;display:flex;align-items:center;gap:9px}
.head.ok{color:var(--ok)} .head.crit{color:var(--crit)} .head.mute{color:var(--muted)}
footer{color:var(--muted);font-size:11.5px;margin-top:16px;text-align:center}
</style></head><body><div class="wrap">`)
	b.WriteString(`<h1>` + html.EscapeString(title) + `</h1>`)
	b.WriteString(`<div class="sub">Updated continuously. Percentages cover the last 30 days.</div>`)
	b.WriteString(`<div class="card"><div class="head ` + tone + `">` +
		`<span class="dot" style="background:currentColor"></span>` + html.EscapeString(headline) + `</div>`)
	for _, s := range rows {
		label := map[string]string{"up": "operational", "down": "down", "unknown": "not yet checked"}[s.State]
		b.WriteString(`<div class="row"><span class="nm">` + html.EscapeString(s.Name) + `</span>`)
		b.WriteString(`<span class="st ` + s.State + `">`)
		if s.Percent != nil {
			b.WriteString(`<span class="pct">` + formatPct(*s.Percent) + `</span>`)
		}
		b.WriteString(`<span class="dot"></span>` + label + `</span></div>`)
	}
	b.WriteString(`</div><footer>A service listed here is checked from the proxy, not from your network.</footer></div></body></html>`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Never cached: a cached status page is worse than none, because it
	// reports "operational" during the outage it exists to disclose.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(b.String()))
}

func pluralDown(n int) string {
	if n == 1 {
		return "One service is down"
	}
	return strconv.Itoa(n) + " services are down"
}

// formatPct trims a trailing ".00", because "100%" reads as a fact while
// "100.00%" reads as a measurement with false precision.
func formatPct(p float64) string {
	return strings.TrimSuffix(strconv.FormatFloat(p, 'f', 2, 64), ".00") + "%"
}
