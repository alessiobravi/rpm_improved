package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
)

// Turning a place name into coordinates, so nobody has to go and look
// up a latitude to put a dot on the attack map.
//
// This is the second request in this product to a server the operator
// does not run, and the rules are the same as the first: it happens
// only when somebody presses the button, it sends only what they
// typed, and RPM_GEOCODER=off removes it. The place name is the
// operator's own site; it is not traffic, host or fleet data.
//
// OpenStreetMap's Nominatim asks callers for an identifying agent and
// no more than one request a second. One request per button press is
// comfortably inside that, and nothing here retries on a timer --
// a lesson from polling somebody else's API on a five-second loop.

func (a *API) registerGeocode(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/fleet/geocode", a.geocode)
}

func (a *API) geocode(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		fail(w, http.StatusBadRequest, fmt.Errorf("give a place to look up"))
		return
	}
	if len(q) > 120 {
		q = q[:120]
	}
	base := a.Svc.GeocoderBase()
	if base == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false,
			"note": "Looking up a place name is switched off on this instance " +
				"(RPM_GEOCODER=off). Enter the coordinates instead.",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()
	u := base + "/search?format=jsonv2&limit=5&q=" + url.QueryEscape(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Nominatim refuses callers that do not identify themselves. A
	// product name and nothing else: not the operator, not the host.
	req.Header.Set("User-Agent", "rpm-improved")
	req.Header.Set("Accept", "application/json")

	// One retry. This talks to a free public service that rate-limits to
	// roughly a request a second and is slow under load; a single attempt
	// timing out says nothing about whether the name is findable, and the
	// operator sees a failure for a place that resolves perfectly well a
	// moment later. Two short attempts beat one long one: the second
	// usually answers immediately, and a genuine outage still gives up
	// inside half a minute rather than hanging the form.
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		if r2, rerr := http.NewRequestWithContext(ctx, http.MethodGet, u, nil); rerr == nil {
			r2.Header = req.Header.Clone()
			time.Sleep(1200 * time.Millisecond)
			resp, err = client.Do(r2)
		}
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false,
			"note": "The lookup service did not answer in time. It is a free, " +
				"rate-limited public service, so this is usually momentary — try " +
				"again, or type the coordinates straight into the boxes. An " +
				"installation that must not depend on it can point RPM_GEOCODER " +
				"at its own Nominatim, or set it to off.",
		})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "note": "The lookup service answered " + resp.Status,
		})
		return
	}
	var raw []struct {
		Lat         string `json:"lat"`
		Lon         string `json:"lon"`
		DisplayName string `json:"display_name"`
		Type        string `json:"type"`
	}
	// Bounded: it is a response from a machine nobody here controls.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&raw); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "note": "The lookup service sent something unreadable.",
		})
		return
	}
	out := make([]map[string]any, 0, len(raw))
	for _, m := range raw {
		out = append(out, map[string]any{
			"lat": m.Lat, "lon": m.Lon, "name": m.DisplayName, "kind": m.Type,
		})
	}
	if len(out) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "note": "Nothing matched that place.",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": out})
}
