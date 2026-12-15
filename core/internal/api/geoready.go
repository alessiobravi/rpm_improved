package api

import (
	"context"

	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
)

// ensureGeoIP loads the country database into this process if it is not
// already there, and reports whether a lookup can now be answered.
//
// The database lives in Postgres and is read into memory once. Three
// handlers each carried their own copy of this dance, and a fourth --
// the attack list -- simply forgot it, so every event came back with no
// country until something else had happened to load it first. A screen
// that is right only after you have visited another screen is worse
// than one that is plainly empty.
//
// Never an error: a missing database is a thing to say nothing about,
// not a reason to fail the request the caller actually made.
func (a *API) ensureGeoIP(ctx context.Context, tenant int64) bool {
	if geoip.Ready() {
		return true
	}
	body, sum, err := a.Svc.Store.GeoIPBody(ctx, tenant)
	if err != nil || len(body) == 0 {
		return false
	}
	return geoip.Load(body, sum) == nil
}
