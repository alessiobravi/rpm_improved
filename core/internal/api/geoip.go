package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
)

// maxGeoIP bounds the upload. A country database is a few megabytes; a
// city-level one is far larger and is not what country rules need, so the
// limit doubles as a nudge away from shipping one to every proxy.
const maxGeoIP = 64 << 20

func (a *API) geoipRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/geoip/source", a.geoipSource)
	mux.HandleFunc("PUT /api/v1/geoip/source", a.geoipSourceSave)
	mux.HandleFunc("GET /api/v1/geoip/providers", a.geoipProviders)
	mux.HandleFunc("PUT /api/v1/geoip/provider", a.geoipSetProvider)
	mux.HandleFunc("POST /api/v1/geoip/refresh", a.geoipRefresh)
	mux.HandleFunc("GET /api/v1/geoip/lookup", a.geoLookup)
	mux.HandleFunc("GET /api/v1/geoip", a.geoipInfo)
	mux.HandleFunc("POST /api/v1/geoip", a.geoipUpload)
	mux.HandleFunc("DELETE /api/v1/geoip", a.geoipDelete)
}

func (a *API) geoipInfo(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	g, err := a.Svc.Store.GeoIPInfo(r.Context(), tid)
	if err != nil {
		// Not an error: having no database is a normal state, and country
		// rules simply do not render until one is uploaded.
		writeJSON(w, http.StatusOK, map[string]any{"present": false})
		return
	}
	out := map[string]any{"present": true, "database": g}
	if g.BuildEpoch != nil && *g.BuildEpoch > 0 {
		built := time.Unix(*g.BuildEpoch, 0).UTC()
		days := int(time.Since(built).Hours() / 24)
		out["built_on"] = built.Format("2006-01-02")
		out["age_days"] = days
		// MaxMind publish GeoLite2 twice a week. A month behind is
		// stale, two months is misleading: an address that changed
		// hands is resolved to whoever held it before.
		switch {
		case days > 60:
			out["freshness"] = "old"
		case days > 30:
			out["freshness"] = "ageing"
		default:
			out["freshness"] = "current"
		}
	}
	if src, serr := a.Svc.Store.GeoIPSourceGet(r.Context(), tid); serr == nil {
		out["source"] = src
	}
	writeJSON(w, http.StatusOK, out)
}

// geoipUpload takes the raw file, not multipart. The body is a single binary
// blob and multipart would add a parser between us and it for no benefit.
func (a *API) geoipUpload(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	name := r.URL.Query().Get("filename")
	if name == "" {
		name = "country.mmdb"
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxGeoIP+1))
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if len(body) > maxGeoIP {
		fail(w, http.StatusRequestEntityTooLarge,
			errors.New("that database is larger than 64 MB; country rules need the country database, not the city one"))
		return
	}
	// Validated before it is stored. nginx refuses to load with an unreadable
	// geoip2 database, so accepting a corrupt file here would take the whole
	// fleet down at the next reload.
	meta, err := geoip.Parse(body)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	var epoch *int64
	if meta.BuildEpoch > 0 {
		e := meta.BuildEpoch
		epoch = &e
	}
	if err := a.Svc.Store.PutGeoIP(r.Context(), tid, name, body, hexSum, epoch); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// The path is where the agent puts it on each proxy. Setting it is what
	// makes country rules start rendering.
	if err := a.Svc.Store.SaveGeoIP(r.Context(), tid, "/var/lib/rpm/geoip/country.mmdb", hexSum); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.audit(r, tid, "geoip.upload", "tenant", tid, meta.Describe())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "database": meta.Describe(), "sha256": hexSum,
		"note": "apply to distribute it to the proxies; country rules render once it is in place",
	})
}

func (a *API) geoipDelete(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := a.Svc.Store.DeleteGeoIP(r.Context(), tid); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.audit(r, tid, "geoip.delete", "tenant", tid, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"note": "country rules will stop being rendered at the next apply; the rules themselves are kept",
	})
}

// geoipSource reports where the database comes from and how it is kept
// current — the licence key never among it.
func (a *API) geoipSource(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	g, err := a.Svc.Store.GeoIPSourceGet(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (a *API) geoipSourceSave(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in struct {
		Edition     string `json:"edition"`
		AccountID   string `json:"account_id"`
		LicenceKey  string `json:"licence_key"`
		AutoRefresh bool   `json:"auto_refresh"`
		EveryHours  int    `json:"every_hours"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.GeoIPSourceSave(r.Context(), tid, in.Edition,
		in.AccountID, in.LicenceKey, in.AutoRefresh, in.EveryHours); serr != nil {
		fail(w, http.StatusInternalServerError, serr)
		return
	}
	a.audit(r, tid, "geoip.source", "settings", 0, in.Edition)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// geoipRefresh fetches it now, so the schedule can be trusted because
// it has been seen to work once.
func (a *API) geoipRefresh(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// A feed may be named, to pull a copy from it without handing the
	// installation over to it. Unnamed means the one in use.
	var in struct {
		Provider string `json:"provider"`
		// Force is the operator pressing Fetch. Adopting a feed, and
		// the weekly schedule, reuse a copy under a day old instead.
		Force bool `json:"force"`
	}
	if derr := decodeOptional(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	prov := strings.TrimSpace(in.Provider)
	if prov == "" {
		prov, _ = a.Svc.Store.GeoIPProvider(r.Context(), tid)
	}
	switch prov {
	case "dbip", "maxmind", "crowdsec":
	default:
		fail(w, http.StatusBadRequest, errors.New("provider must be dbip, maxmind or crowdsec"))
		return
	}
	if rerr := a.Svc.RefreshGeoIPFrom(r.Context(), tid, prov, in.Force); rerr != nil {
		fail(w, http.StatusBadGateway, rerr)
		return
	}
	// Say which feed. The line read "downloaded from MaxMind" whatever
	// the source actually was, so the audit trail disagreed with the
	// database it was describing.
	a.audit(r, tid, "geoip.refresh", "settings", 0, "downloaded from "+prov)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"note": "stored — apply to send it to the proxies"})
}

// geoipProviders says where a country database can come from, and
// whether each is actually available right now.
//
// The choice matters and is the operator's to make: MaxMind's licence
// is between them and MaxMind, so this states the facts and lets them
// decide rather than deciding for them.
func (a *API) geoipProviders(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	current, _ := a.Svc.Store.GeoIPProvider(r.Context(), tid)
	cs := a.Svc.CrowdSecGeoIPStatus()
	writeJSON(w, http.StatusOK, map[string]any{
		"current":  current,
		"crowdsec": cs,
		"default":  "dbip",
		"options": []map[string]any{{
			"id":        "dbip",
			"name":      "DB-IP free (default)",
			"available": true,
			"detail": "No account and no key. A country database in MaxMind's " +
				"own format, published monthly under CC BY 4.0, about 8MB.",
		}, {
			"id":        "maxmind",
			"name":      "MaxMind GeoLite2",
			"available": true,
			"detail": "Needs a free MaxMind account and a licence key, and the " +
				"licence agreement is between you and MaxMind.",
		}, {
			"id":        "crowdsec",
			"name":      "The copy CrowdSec keeps",
			"available": cs.Available,
			"detail":    cs.Detail,
		}},
		// CC BY 4.0 requires crediting DB-IP. This is a licence
		// condition rather than a courtesy: shipping the data without
		// the credit would put the operator in breach, so the panel
		// states it wherever the source is shown.
		"attribution": map[string]string{
			"dbip": "IP geolocation by DB-IP (https://db-ip.com), " +
				"licensed under CC BY 4.0.",
			"maxmind": "This product includes GeoLite2 data created by MaxMind, " +
				"available from https://www.maxmind.com.",
		},
		"note": "No option redistributes anything: each reads a database " +
			"fetched on this host by software you run. DB-IP needs no account, " +
			"which is why it is the default — geolocation that waits on a " +
			"signup form is geolocation that is switched off. CrowdSec's copy " +
			"is the City edition, which carries the country fields but is " +
			"several times larger, and that weight travels to every proxy in " +
			"every bundle.",
	})
}

func (a *API) geoipSetProvider(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in struct {
		Provider string `json:"provider"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	// Refusing to select a source that is not there beats accepting it
	// and failing at the next refresh, hours later.
	if in.Provider == "crowdsec" && !a.Svc.CrowdSecGeoIPStatus().Available {
		fail(w, http.StatusBadRequest, errors.New(
			a.Svc.CrowdSecGeoIPStatus().Detail))
		return
	}
	if serr := a.Svc.Store.GeoIPSetProvider(r.Context(), tid, in.Provider); serr != nil {
		fail(w, http.StatusBadRequest, serr)
		return
	}
	a.audit(r, tid, "geoip.provider", "settings", 0, in.Provider)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"note": "use Refresh now to load it, then apply to send it to the proxies"})
}
