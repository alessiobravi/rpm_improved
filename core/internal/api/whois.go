package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
	"github.com/alessiobravi/rpm_improved/core/internal/whois"
)

// whoisTTL is how long a registry answer is reused.
//
// Registration data moves on the order of years, and the servers
// rate-limit hard enough that clicking down a list of attackers can
// get an operator refused for the rest of the day. A week is far
// shorter than the data changes and far longer than a working session.
const whoisTTL = 7 * 24 * time.Hour

// addressReport answers "who is this, and what have they done here?".
//
// The registry record alone does not settle anything: knowing an
// address belongs to a hosting company does not say whether it has hit
// this installation once or eleven thousand times, or whether it is
// already blocked. Both halves come back together, because that is the
// decision being made -- report it, block it, or leave it alone.
func (a *API) addressReport(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		fail(w, http.StatusBadRequest, errors.New("an address is required"))
		return
	}

	out := map[string]any{"ip": ip}
	if a.ensureGeoIP(r.Context(), tid) {
		if cc := geoip.Country(ip); cc != "" {
			out["country"] = cc
		}
	}
	// What this installation has actually seen, which needs no network
	// and is the part an operator usually acts on.
	if act, aerr := a.Svc.Store.AddressSeen(r.Context(), tid, ip); aerr == nil {
		out["activity"] = act
	}
	// The registry record, from cache when it is recent.
	if res, at, cerr := a.Svc.Store.WhoisCached(r.Context(), ip, whoisTTL); cerr == nil && res != nil {
		out["whois"] = res
		out["whois_fetched"] = at.UTC().Format("2006-01-02 15:04:05")
		out["whois_cached"] = true
		writeJSON(w, http.StatusOK, out)
		return
	}
	res, werr := whois.Lookup(r.Context(), ip)
	if werr != nil {
		// Not a failure of the request: the rest of the report is
		// still worth showing, and "no registry has a record of a
		// private address" is an answer rather than an error.
		out["whois_error"] = werr.Error()
		out["whois_public"] = !errors.Is(werr, whois.ErrNotPublic)
		writeJSON(w, http.StatusOK, out)
		return
	}
	if serr := a.Svc.Store.WhoisStore(r.Context(), res); serr != nil && a.Log != nil {
		// Worth saying: a cache that silently never writes turns every
		// click into a fresh query against a rate-limited server, and
		// the only symptom is being refused later.
		//
		// res.IP, not the query parameter. The parameter is whatever
		// was in the URL and could carry newlines, which would let a
		// caller forge entries in this log. res.IP has been through
		// net.ParseIP and back out via String(), so it can only be an
		// address.
		a.Log.Warn("whois: caching the answer failed", "ip", res.IP, "err", serr)
	}
	out["whois"] = res
	out["whois_fetched"] = time.Now().UTC().Format("2006-01-02 15:04:05")
	out["whois_cached"] = false
	writeJSON(w, http.StatusOK, out)
}
