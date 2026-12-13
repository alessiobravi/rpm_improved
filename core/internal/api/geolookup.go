package api

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
)

// geoLookup answers "where does this address say it is".
//
// The same lookup the country rules and the attack map perform, run
// on demand against one address, so an operator can check what a
// rule will do to a visitor before writing it — rather than writing
// it and finding out from a complaint.
func (a *API) geoLookup(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		fail(w, http.StatusBadRequest, fmt.Errorf("an address or a host name is required"))
		return
	}

	// A name is resolved first, because an operator pastes whichever
	// they have. Every address behind it is reported: a name on a CDN
	// legitimately answers from several countries, and showing only
	// the first would make a rule look safe that is not.
	addrs := []string{}
	if ip := net.ParseIP(q); ip != nil {
		addrs = append(addrs, ip.String())
	} else {
		hosts, rerr := net.DefaultResolver.LookupHost(r.Context(), q)
		if rerr != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"query": q, "resolved": false,
				"note": "That name does not resolve from this panel: " + rerr.Error(),
			})
			return
		}
		addrs = append(addrs, hosts...)
	}

	if !geoip.Ready() {
		body, sum, gerr := a.Svc.Store.GeoIPBody(r.Context(), tid)
		if gerr != nil || len(body) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{
				"query": q, "addresses": addrs, "ready": false,
				"note": "No country database is loaded, so nothing can be placed.",
			})
			return
		}
		if lerr := geoip.Load(body, sum); lerr != nil {
			fail(w, http.StatusInternalServerError, lerr)
			return
		}
	}

	// Whether the address is currently blocked, asked once for the
	// whole answer rather than once per address. The operator pasting
	// an address into this box usually wants both halves of the
	// question -- where is it, and is it getting in -- and finding the
	// second one meant going to another screen and reading a list.
	banned := map[string]bool{}
	banKnown := false
	if a.CrowdSec != nil {
		if decisions, derr := a.CrowdSec.Decisions(r.Context()); derr == nil {
			banKnown = true
			for _, d := range decisions {
				banned[d.Value] = true
			}
		}
	}

	out := make([]map[string]any, 0, len(addrs))
	for _, s := range addrs {
		row := map[string]any{"address": s}
		if banKnown {
			row["banned"] = banned[s]
		}
		ip := net.ParseIP(s)
		switch {
		case ip == nil:
			row["note"] = "not an address"
		case ip.IsLoopback() || ip.IsPrivate() || !ip.IsGlobalUnicast():
			// Worth saying rather than reporting "unknown": a private
			// address is not missing from the database, it is not the
			// kind of thing the database describes.
			row["note"] = "a private or local address — no country applies"
		default:
			if cc := geoip.Country(s); cc != "" {
				row["country"] = cc
			}
			if lat, lon, cc, ok := geoip.Where(s); ok {
				row["lat"], row["lon"] = lat, lon
				if cc != "" {
					row["country"] = cc
				}
			} else if row["country"] == nil {
				row["note"] = "the database does not place this address"
			} else {
				row["note"] = "country only — this database carries no coordinates"
			}
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"query": q, "ready": true, "resolved": true, "results": out,
		// False when CrowdSec is not configured or did not answer, so
		// the panel can say "not known" rather than draw "not banned"
		// over an unanswered question.
		"ban_known": banKnown,
	})
}
