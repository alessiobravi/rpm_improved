// Package api is the HTTP surface. The interface is a client of it and has no
// private endpoints: if a screen can do it, a script can do it.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/alessiobravi/rpm_improved/core/internal/crowdsec"
	"github.com/alessiobravi/rpm_improved/core/internal/service"
	"github.com/alessiobravi/rpm_improved/core/internal/siem"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

type API struct {
	Svc *service.Service
	Log *slog.Logger
	UI  fs.FS
	// WebAuthn is nil when passkeys are not configured; the endpoints then say
	// so plainly instead of failing with an opaque ceremony error.
	WebAuthn *webauthn.WebAuthn
	// CORSOrigins is empty unless RPM_CORS_ORIGINS names some.
	CORSOrigins []string
	// Certs is nil when ACME is not configured, and the endpoints say so
	// rather than failing somewhere deeper with a less useful message.
	Certs *service.CertService

	// SIEM copies attacks and configuration changes to somebody else's
	// collector. Nil when nothing is configured, which is the default.
	SIEM *siem.Forwarder
	// CrowdSec is nil when no local API is configured; the endpoints then say
	// so rather than failing somewhere deeper.
	CrowdSec *crowdsec.Client

	// OIDC is nil unless an issuer is configured; the routes are then not
	// registered at all, rather than existing and failing.
	OIDC *OIDC

	// Hub fans live notices out to open screens. Created in Routes so an
	// API built in a test still works without one.
	Hub *hub

	// StatusPage publishes an unauthenticated /status. Off unless asked for.
	StatusPage      bool
	StatusPageTitle string

	// Brand* replace what the panel calls itself. They never remove the
	// licence and attribution text: the licences require it, and a notice
	// that can be switched off is a notice that will be.
	BrandName       string
	BrandTagline    string
	BrandLogoURL    string
	BrandHideAuthor bool

	// UnblockForm publishes an unauthenticated /unblock. Off unless asked
	// for: it is a form anyone on the internet can submit.
	UnblockForm bool

	// UnblockPerHour and UnblockExpireDays bound the public form.
	UnblockPerHour    int
	UnblockExpireDays int
	// TrustProxyHeaders decides whether X-Real-IP is believed. Off by
	// default, because a self-reported address on an unauthenticated form
	// lets anyone file a request about anyone.
	TrustProxyHeaders bool
}

func (a *API) Handler() http.Handler {
	if a.Hub == nil {
		a.Hub = newHub()
	}
	mux := http.NewServeMux()
	// Open: health, and the auth ceremony itself.
	mux.HandleFunc("GET /api/v1/health", a.health)
	a.aboutRoutes(mux)
	a.authRoutes(mux)
	a.challengeRoutes(mux)
	a.passkeyRoutes(mux)

	// Everything else requires a session that has cleared its second factor.
	// The status page hangs off the PUBLIC mux by design: it exists to be
	// readable when nobody can sign in.
	a.statusPageRoutes(mux)
	a.oidcRoutes(mux)
	mux.HandleFunc("GET /api/v1/auth/oidc/status", a.oidcStatus)
	a.unblockPublicRoutes(mux)

	// Redeeming an enrolment token has no session, because the caller
	// is a proxy being installed and has no account. The token is its
	// whole authority: single use, fifteen minutes, bound to the name
	// and address the operator typed. Nothing secret comes back -- the
	// key stays on the machine that generated it.
	mux.HandleFunc("POST /api/v1/enrol", a.redeemEnrolment)

	protected := http.NewServeMux()
	a.entitlementRoutes(protected)
	a.membershipRoutes(protected)
	a.authProtected(protected)
	a.passkeyProtected(protected)
	a.resourceRoutes(protected)
	a.sourceRoutes(protected)
	a.placementRoutes(protected)
	a.certRoutes(protected)
	a.settingsRoutes(protected)
	a.geoipRoutes(protected)
	a.exceptionRoutes(protected)
	a.profileRoutes(protected)
	a.crowdsecRoutes(protected)
	a.notifyRoutes(protected)
	a.backupRoutes(protected)
	a.presenceRoutes(protected)
	a.userRoutes(protected)
	a.portableRoutes(protected)
	a.npmImportRoutes(protected)
	a.cacheRoutes(protected)
	a.purgeRoutes(protected)
	a.clientCARoutes(protected)
	a.snippetRoutes(protected)
	a.uptimeRoutes(protected)
	a.streamRoutes(protected)
	a.unblockRoutes(protected)
	a.usageRoutes(protected)
	a.viewRoutes(protected)
	a.dnsProviderRoutes(protected)
	a.orgRoutes(protected)
	protected.HandleFunc("GET /api/v1/hosts", a.listHosts)
	protected.HandleFunc("PATCH /api/v1/hosts/{id}", a.patchHost)
	protected.HandleFunc("GET /api/v1/nodes", a.listNodes)
	protected.HandleFunc("GET /api/v1/revisions", a.listRevisions)
	protected.HandleFunc("GET /api/v1/revisions/{id}", a.revisionDetail)
	protected.HandleFunc("POST /api/v1/apply", a.apply)
	protected.HandleFunc("GET /api/v1/apply/plan", a.applyPlan)
	protected.HandleFunc("GET /api/v1/dashboard", a.dashboard)
	protected.HandleFunc("GET /api/v1/waf-profiles", a.listProfiles)
	mux.Handle("/api/v1/", a.requireAuth(protected))
	if a.UI != nil {
		mux.Handle("/", a.spa())
	}
	return a.cors(securityHeaders(logging(a.Log, mux)))
}

// cors is a no-op unless origins are named. Same-origin is the safer
// arrangement -- no preflight, and cookies keep working -- so nothing is
// relaxed by default. Only listed origins are answered, and the origin is
// echoed rather than wildcarded, because credentials and "*" cannot coexist.
func (a *API) cors(next http.Handler) http.Handler {
	if len(a.CORSOrigins) == 0 {
		return next
	}
	allowed := make(map[string]bool, len(a.CORSOrigins))
	for _, o := range a.CORSOrigins {
		allowed[o] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && allowed[o] {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-RPM-CSRF")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Max-Age", "600")
			// Caches must not serve one origin'"'"'s response to another.
			h.Add("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// spa serves the built interface, falling back to index.html so client-side
// routes survive a refresh.
func (a *API) spa() http.Handler {
	files := http.FileServer(http.FS(a.UI))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := fs.Stat(a.UI, trim(r.URL.Path)); err != nil {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		// Cache headers, which there were none of.
		//
		// /app.js was served with no Cache-Control, no ETag and no
		// version in its name, so a browser cached it on its own
		// heuristics and kept serving an interface from several
		// deployments ago. Every "hard-refresh to see it" in this
		// project was this bug, not the deployment.
		//
		// The bundle carries a build id in its query string, so it may
		// be cached hard; index.html must never be, or the new id is
		// never read.
		switch {
		case r.URL.Path == "/" || strings.HasSuffix(r.URL.Path, ".html"):
			w.Header().Set("Cache-Control", "no-cache, must-revalidate")
		case r.URL.Query().Get("v") != "":
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		default:
			// Unversioned asset: revalidate every time rather than guess.
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

func trim(p string) string {
	if p == "/" || p == "" {
		return "index.html"
	}
	return p[1:]
}

func logging(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if log != nil {
			log.Info("request", "method", r.Method, "path", r.URL.Path, "ms", time.Since(start).Milliseconds())
		}
	})
}

// securityHeaders are cheap and catch whole classes of mistake. The CSP is
// deliberately tight: the interface is a single bundle we ship, so it needs no
// inline script and no third-party origin except the font files.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; "+
				"style-src 'self' 'unsafe-inline'; font-src 'self'; "+
				"script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "+
				"base-uri 'none'; form-action 'self'; object-src 'none'")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	// Every answer here describes state that changes. None of it was
	// marked uncacheable, so a browser applied heuristic freshness and
	// served a repeat GET from memory -- which is why saving a host and
	// watching the request-path diagram showed the configuration from
	// BEFORE the save, and doing the same edit a second time appeared to
	// fix it. It was not fixed; the second attempt simply fell outside
	// the window the first had created.
	//
	// no-store rather than no-cache: there is nothing here worth
	// revalidating, and a panel that shows an operator stale protection
	// settings is worse than one that is a little slower.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type hostView struct {
	ID       int64    `json:"id"`
	Domains  []string `json:"domains"`
	Upstream string   `json:"upstream"`
	Backends []string `json:"backends"`
	Port     int      `json:"listen_port"`
	Enabled  bool     `json:"enabled"`
	// Whether the other engine inspects this host. The list used to
	// carry only the WAF profile, so a host inspected by CrowdSec read
	// as unprotected -- marked red, counted in the badge, and described
	// as "inspecting nothing" while it inspected every request.
	CSAppSec    bool   `json:"cs_appsec_enabled"`
	WAFMode     string `json:"waf_mode"`
	ProfileID   int64  `json:"waf_profile_id,omitempty"`
	ProfileName string `json:"waf_profile,omitempty"`
	Cache       string `json:"cache,omitempty"`
	// Enough for the list to be worth reading without opening anything.
	// It showed four facts and left two thirds of the row empty.
	TLS       string `json:"tls,omitempty"`      // "" | "plain" | the certificate name
	TLSDays   *int   `json:"tls_days,omitempty"` // days until it expires
	Forced    bool   `json:"ssl_forced"`
	Proxies   int    `json:"proxies"`
	Balance   string `json:"balance_method,omitempty"`
	Attacks24 int    `json:"attacks_24h"`
	Routes    int    `json:"routes"`
}

func (a *API) listHosts(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	hosts, err := a.Svc.Hosts(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Two counts the list needs, fetched once for the whole page rather
	// than per row.
	places, _ := a.Svc.Store.PlacementCounts(r.Context(), tid)
	attacks, _ := a.Svc.Store.AttackCounts24h(r.Context(), tid)
	out := make([]hostView, 0, len(hosts))
	for _, h := range hosts {
		v := hostView{ID: h.ID, Domains: h.Domains, Upstream: h.Upstream.Name,
			Port: h.ListenPort, Enabled: h.Enabled, WAFMode: h.WAF.Mode,
			ProfileID: h.WAFProfileID, ProfileName: h.WAFProfileName,
			CSAppSec: h.CSAppSecEnabled}
		for _, b := range h.Upstream.Servers {
			v.Backends = append(v.Backends, b.Host+":"+strconv.Itoa(b.Port))
		}
		if h.Cache != nil {
			v.Cache = h.Cache.Name
		}
		v.Forced = h.SSLForced
		v.Balance = h.Upstream.BalanceMethod
		v.Routes = len(h.Locations)
		if h.Certificate != nil {
			v.TLS = h.Certificate.NiceName
			// Days from the stored expiry, so the list can colour a
			// certificate that is about to lapse without a second call.
			if t, err := time.Parse("2006-01-02", h.Certificate.ExpiresOn[:min(10, len(h.Certificate.ExpiresOn))]); err == nil {
				d := int(time.Until(t).Hours() / 24)
				v.TLSDays = &d
			}
		} else {
			v.TLS = "plain"
		}
		v.Proxies = places[h.ID]
		v.Attacks24 = attacks[h.ID]
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) patchHost(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, http.StatusBadRequest, errors.New("invalid host id"))
		return
	}
	var body struct {
		Enabled    *bool   `json:"enabled"`
		WAFMode    *string `json:"waf_mode"`
		WAFProfile *int64  `json:"waf_profile_id"`
	}
	// A field this endpoint does not know is refused, not ignored.
	//
	// It decoded leniently, so PATCH {"client_max_body_size": 1} wrote
	// nothing, answered 200 and claimed pending_apply. Anyone reading
	// the response -- a script, an operator, or an engineer verifying a
	// fix -- was told the change had been recorded. It had not. This is
	// the narrow endpoint for the two controls the host list offers;
	// everything else about a host goes through PUT, and asking it to
	// change anything else is a mistake worth hearing about.
	//
	// decode is the house helper and already refuses unknown fields; this
	// handler just was not using it.
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, fmt.Errorf(
			"%w: this endpoint changes only enabled, waf_mode and waf_profile_id; "+
				"everything else about a host is set with PUT /hosts/{id}", err))
		return
	}
	// An empty body changed nothing and still reported a pending apply.
	// Protection is a different permission from configuration. A
	// read-only account set waf_mode to inactive on a live site through
	// this endpoint and the WAF stopped inspecting it, so the field is
	// checked for what it actually is rather than for the shape of the
	// request carrying it.
	if (body.WAFMode != nil || body.WAFProfile != nil) &&
		!a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	if body.Enabled == nil && body.WAFMode == nil && body.WAFProfile == nil {
		fail(w, http.StatusBadRequest, errors.New(
			"nothing to change: name enabled, waf_mode or waf_profile_id"))
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Permission says this PERSON may change a policy; the grant says
	// their TENANT is allowed to have one at all. Both, and in that
	// order, because the first is about the account and the second about
	// what was sold.
	if (body.WAFMode != nil || body.WAFProfile != nil) &&
		!a.entitled(w, r, tid, "waf") {
		return
	}
	if body.Enabled != nil {
		if err := a.Svc.Store.SetHostEnabled(r.Context(), tid, id, *body.Enabled); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}
	if body.WAFProfile != nil {
		if err := a.Svc.Store.SetHostWAFProfile(r.Context(), tid, id, *body.WAFProfile); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}
	if body.WAFMode != nil {
		if err := a.Svc.Store.SetHostWAFMode(r.Context(), tid, id, *body.WAFMode); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}
	// Changing intent does NOT change the edge. An explicit apply does.
	//
	// Whether one is NEEDED is answered by the same planner the apply and
	// cancel endpoints use, not asserted. This said pending_apply: true
	// unconditionally -- after writing a mode an attached profile
	// overrides, after storing a value identical to the stored one,
	// after ignoring a field it did not understand. The next apply then
	// replied "nothing to apply; the fleet already matches this
	// configuration", and the pair reads like a lost write or a race
	// when in truth the first answer was simply a constant.
	//
	// It costs one render, which is what /apply and /apply/cancel each
	// already spend to answer the same question.
	out := map[string]any{"id": id}
	if plan, perr := a.Svc.Plan(r.Context(), tid); perr == nil {
		out["pending_apply"] = plan.Pending
	} else {
		// No claim at all beats a confident wrong one. The write did
		// happen; only the question of what it means for the fleet is
		// unanswered, and the caller is told which.
		out["note"] = "the change was recorded; whether the fleet needs an apply " +
			"could not be determined: " + perr.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) dashboard(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	d, err := a.Svc.Store.Dashboard(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (a *API) listProfiles(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	p, err := a.Svc.Store.WAFProfiles(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *API) listNodes(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	nodes, err := a.Svc.Nodes(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, nodes)
}

func (a *API) listRevisions(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	var before int64
	if n, cerr := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); cerr == nil && n > 0 {
		before = n
	}
	revs, err := a.Svc.Store.Revisions(r.Context(), tid, limit, before)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, revs)
}

func (a *API) apply(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostApply) {
		return
	}
	tid, _ := a.tenant(r)
	var body struct {
		Message string `json:"message"`
		Force   bool   `json:"force"`
		// Seconds to keep the change before putting the previous one
		// back on its own. Zero is an ordinary, permanent apply.
		TrialSeconds int `json:"trial_seconds"`
	}
	if derr := decodeOptional(r, &body); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if body.Message == "" {
		body.Message = "applied from the web interface"
	}
	// Refuse an apply that would change nothing.
	//
	// It used to go through: a fresh revision, a reload on every node, and
	// a "live" banner for a change that did not exist. A reload is not
	// free -- ADR-011 measured a window after one where the WAF is not yet
	// enforcing -- so applying nothing is not harmless, it is a short
	// unprotected gap in exchange for no benefit. force is kept for
	// putting a node back in step after someone edited it by hand.
	if !body.Force {
		plan, perr := a.Svc.Plan(r.Context(), tid)
		if perr == nil && !plan.Pending {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "skipped": true, "revision": plan.LiveRevision,
				"message": "nothing to apply; the fleet already matches this configuration",
			})
			return
		}
	}
	// Checked BEFORE applying: discovering there is nothing to roll
	// back to after the change is live is the one moment the answer is
	// useless.
	if body.TrialSeconds > 0 {
		if prev, _ := a.Svc.Store.LastLiveBefore(r.Context(), tid, 1<<62); prev == nil {
			fail(w, http.StatusBadRequest, errors.New(
				"there is no earlier live revision to roll back to, so this cannot be "+
					"a trial — apply it normally, or take a backup first"))
			return
		}
	}
	res, err := a.Svc.Apply(r.Context(), tid, body.Message)
	if err != nil {
		// A failed apply is published too. Someone watching a screen needs
		// to know the fleet did NOT change at least as much as that it did.
		a.Hub.Publish("apply", map[string]any{"state": "failed", "message": err.Error(),
			"by": a.actorName(r)})
		fail(w, http.StatusBadRequest, err)
		return
	}
	// The configuration as the fleet now runs it, so a later change can
	// be discarded without undoing it field by field. Taken after the
	// apply succeeded: a snapshot of a configuration that failed to
	// apply is a state nobody was ever running.
	if res != nil && res.OK {
		if serr := a.Svc.Store.SnapshotConfig(r.Context(), tid, res.Revision); serr != nil {
			// Not fatal: the change IS live. But Cancel will refuse
			// rather than restore something stale, so say it happened.
			a.Log.Warn("could not snapshot the applied configuration", "err", serr)
		}
	}

	// Every apply is recorded, trial or not. Only trials were, so a
	// revision could be inspected and never attributed — the question
	// an audit trail exists to answer.
	if res != nil && res.OK && res.Revision > 0 {
		note := body.Message
		if body.TrialSeconds > 0 {
			note = fmt.Sprintf("%s (on a %ds trial)", note, body.TrialSeconds)
		}
		a.audit(r, tid, "apply", "revision", res.Revision, note)
	}

	// Armed only once the change is actually live: arming first would
	// schedule a rollback for an apply that never happened.
	if body.TrialSeconds > 0 && res != nil && res.OK && res.Revision > 0 {
		if terr := a.Svc.ArmTrial(r.Context(), tid, res.Revision, body.TrialSeconds); terr != nil {
			res.Message = "applied, but the trial could not be armed: " + terr.Error()
		} else {
			a.audit(r, tid, "apply.trial", "revision", res.Revision,
				fmt.Sprintf("%ds trial", body.TrialSeconds))
		}
	}
	a.Hub.Publish("apply", map[string]any{
		"state": res.State, "revision": res.Revision, "message": res.Message,
		// Who did it. A revision appearing out of nowhere reads as a
		// fault; the same revision with a name on it reads as a
		// colleague, which is usually what it is.
		"by": a.actorName(r), "trial": body.TrialSeconds > 0})
	writeJSON(w, http.StatusOK, res)
}

// applyPlan answers what an apply would do, without doing it.
func (a *API) applyPlan(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	plan, err := a.Svc.Plan(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

var _ = store.Revision{}

// PublishAttack fans one attack out to open screens.
//
// Resolved at call time: the hub is created by Routes, which runs
// after the ingest loop has already started, so capturing it earlier
// would capture nothing.
func (a *API) PublishAttack(m map[string]any) {
	if a == nil || a.Hub == nil {
		return
	}
	a.Hub.Publish("attack", m)
}

// revisionDetail says who applied a revision and what went into it.
//
// The rendered bundle is not archived per revision — only its digest
// — so this reports the audit trail the revision carried rather than
// pretending the configuration itself can be recovered.
func (a *API) revisionDetail(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	id, cerr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if cerr != nil || id <= 0 {
		fail(w, http.StatusBadRequest, cerr)
		return
	}
	d, derr := a.Svc.Store.RevisionDetailGet(r.Context(), tid, id)
	if derr != nil {
		fail(w, http.StatusInternalServerError, derr)
		return
	}
	writeJSON(w, http.StatusOK, d)
}
