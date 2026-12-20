package api

import (
	"errors"
	"net/http"
)

// Machinery the whole installation shares, as opposed to one
// organisation's configuration.
//
// These endpoints reach things that are not any single customer's to
// change: where the GeoIP database comes from, which blocklists every
// proxy fetches, the CrowdSec console this installation is enrolled in,
// when backups run, and whether to take an update. An organisation's
// own administrator has no business in them -- not because they are
// untrusted, but because the blast radius is every other organisation.
//
// A LIST rather than a flag on each handler, so the boundary can be read
// in one place and argued with. Frontends and the nodes behind them are
// deliberately NOT here: they are an organisation's own estate in this
// installation, and were left tenant-scoped on purpose.
var platformOnlyPrefixes = []string{
	// No trailing slash: "/api/v1/geoip/" left POST and DELETE on
	// /api/v1/geoip itself outside the gate, which is where the database
	// is uploaded and removed -- the one GeoIP file every organisation's
	// lookups read.
	"/api/v1/geoip",
	"/api/v1/blocklists",
	"/api/v1/crowdsec/console",
	"/api/v1/crowdsec/restart",
	"/api/v1/crowdsec/lists",
	// The whole of backup, not only its schedule: one archive holds
	// every organisation's configuration, so running one, downloading
	// one or uploading one over the top is not any single customer's to
	// do.
	"/api/v1/backup",
	"/api/v1/update",
	"/api/v1/organisations",
	// Deciding what a tenant may use is the platform's business, not
	// the tenant's. The handlers check for a platform owner too: this
	// list stops a token with "write" scope getting there at all.
	"/api/v1/tenants",
}

func isPlatformOnly(path string) bool {
	for _, p := range platformOnlyPrefixes {
		if len(path) >= len(p) && path[:len(p)] == p {
			return true
		}
	}
	return false
}

// refusePlatformChange reports whether this request must be stopped,
// and why. Reading is allowed: knowing which GeoIP database an
// installation uses tells an organisation something useful about its
// own data and leaks nothing about anyone else's.
//
// Checked in the middleware rather than in each handler. A gate every
// handler has to remember is a gate that will be missed by the next
// endpoint someone adds, and the missing case looks exactly like a
// working one.
func refusePlatformChange(method, path string, platformAdmin, isToken bool) error {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}
	if !isPlatformOnly(path) || platformAdmin {
		return nil
	}
	if isToken {
		// A token belongs to an organisation and never to the platform.
		return errors.New(
			"this is shared by every organisation on this installation, so it cannot " +
				"be changed with a token")
	}
	return errors.New(
		"this is shared by every organisation on this installation, so only a " +
			"platform owner can change it")
}
