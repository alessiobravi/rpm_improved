package render

import (
	"fmt"
	"sort"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

// reqZone is one limit_req_zone declaration.
//
// A request-rate zone carries its rate in the declaration, so unlike the
// connection zones these cannot be shared: one per host that asks for a
// rate, and none at all for the rest.
type reqZone struct {
	ID   int64
	Rate int
}

// trafficZones collects the zones the main config must declare, and says
// whether any shaping exists at all.
//
// Returned together because emitting limit_conn_zone when nothing uses it
// wastes a few megabytes of shared memory on every proxy for nothing.
func trafficZones(hosts []model.ProxyHost) (on bool, zones []reqZone) {
	for _, h := range hosts {
		if h.Traffic == nil {
			continue
		}
		on = true
		if h.Traffic.RequestsPerSecond > 0 {
			zones = append(zones, reqZone{ID: h.ID, Rate: h.Traffic.RequestsPerSecond})
		}
	}
	return on, zones
}

// cacheZone is one proxy_cache_path declaration.
type cacheZone struct {
	// Zone is what nginx sees. Derived from the profile's id, never from
	// its name: the name used to BE the zone name, which meant it had to
	// survive nginx's rules for one, which meant somebody naming a
	// profile "Static 10 minutes" was told the name was invalid. A
	// person naming a cache profile should not have to know what an
	// nginx zone is.
	Zone     string
	Name     string
	Valid200 int
}

// cacheZones is the DISTINCT set of cache profiles in use.
//
// The template used to emit one proxy_cache_path per host, so two hosts
// sharing a profile -- which is the entire point of a shared profile --
// produced the same path twice and nginx refused the whole configuration:
// "the same path name ... used in ... and in ...". The feature was
// unusable beyond a single host, and the failure arrived as a rejected
// apply naming a generated file.
//
// Sorted, so the rendered config and its digest do not change just
// because hosts came back in a different order.
func cacheZones(hosts []model.ProxyHost) []cacheZone {
	seen := map[string]cacheZone{}
	for _, h := range hosts {
		if h.Cache == nil || h.Cache.Name == "" {
			continue
		}
		seen[h.Cache.Name] = cacheZone{
			Zone:     fmt.Sprintf("p%d", h.Cache.ID),
			Name:     h.Cache.Name,
			Valid200: h.Cache.Valid200S,
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]cacheZone, 0, len(names))
	for _, n := range names {
		out = append(out, seen[n])
	}
	return out
}
