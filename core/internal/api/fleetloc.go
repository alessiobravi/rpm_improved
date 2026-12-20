package api

import (
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"net"
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
)

// fleetLocation says where to draw the fleet on the attack map.
//
// Three answers in order of trust: what the operator set, what the
// GeoIP database makes of the proxies' own public address, and
// nothing. The third is honest — a map with the fleet in the middle
// of the Atlantic because something had to go somewhere is worse
// than one that says it does not know.
func (a *API) fleetLocation(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)

	if lat, lon, place, ok := a.Svc.Store.FleetLocation(r.Context(), tid); ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"lat": lat, "lon": lon, "place": place, "source": "set here",
		})
		return
	}

	// Guess from the first public address a proxy publishes.
	addrs, _ := a.Svc.Store.PublicAddresses(r.Context(), tid)
	if geoip.Ready() {
		for _, s := range addrs {
			ip := net.ParseIP(s)
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
				continue
			}
			if lat, lon, cc, ok := geoip.Where(s); ok {
				writeJSON(w, http.StatusOK, map[string]any{
					"lat": lat, "lon": lon, "country": cc,
					"source": "guessed from " + s,
				})
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lat": nil, "lon": nil, "source": "unknown",
		"note": "Nothing placed the proxies. Set a location under Settings, or " +
			"load a GeoIP database and give a proxy a public address to be guessed from.",
	})
}

func (a *API) fleetLocationSave(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in struct {
		Lat *float64 `json:"lat"`
		Lon *float64 `json:"lon"`
		// What the operator picked, kept so the box can say it back.
		Place string `json:"place"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.FleetLocationSave(r.Context(), tid, in.Lat, in.Lon, in.Place); serr != nil {
		fail(w, http.StatusBadRequest, serr)
		return
	}
	a.audit(r, tid, "fleet.location", "settings", 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
