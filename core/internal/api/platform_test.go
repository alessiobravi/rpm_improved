package api

import (
	"net/http"
	"testing"
)

// The boundary between one organisation's configuration and the
// machinery every organisation shares.
//
// Checked here as a table rather than trusted to each handler: a gate
// that every new endpoint has to remember is a gate the next endpoint
// will miss, and a missing gate looks exactly like a working one.
func TestSharedMachineryIsPlatformOnly(t *testing.T) {
	cases := []struct {
		path     string
		method   string
		platform bool
		token    bool
		refused  bool
		why      string
	}{
		// Shared: one organisation changing these changes them for all.
		{"/api/v1/geoip/provider", http.MethodPut, false, false, true,
			"the GeoIP source is the whole installation's"},
		{"/api/v1/blocklists", http.MethodPost, false, false, true,
			"every proxy fetches these lists"},
		{"/api/v1/crowdsec/console/quick", http.MethodPost, false, false, true,
			"the console enrolment belongs to the installation"},
		{"/api/v1/backup/schedule", http.MethodPut, false, false, true,
			"one backup covers every organisation"},
		{"/api/v1/organisations", http.MethodPost, false, false, true,
			"creating an organisation is not an organisation's own business"},

		// A platform owner may change them.
		{"/api/v1/geoip/provider", http.MethodPut, true, false, false,
			"a platform owner administers the installation"},
		{"/api/v1/organisations", http.MethodPost, true, false, false,
			"a platform owner creates organisations"},

		// Reading is open: which GeoIP database is in use says something
		// useful about an organisation's own data and nothing about
		// anyone else's.
		{"/api/v1/geoip/provider", http.MethodGet, false, false, false,
			"reading shared configuration leaks nothing"},
		{"/api/v1/blocklists", http.MethodGet, false, false, false,
			"reading shared configuration leaks nothing"},

		// A token belongs to an organisation, never to the platform --
		// whatever scopes it holds.
		{"/api/v1/geoip/provider", http.MethodPut, false, true, true,
			"a token cannot act for the installation"},

		// An organisation's own configuration stays its own.
		{"/api/v1/hosts/1", http.MethodPatch, false, false, false,
			"a host belongs to the organisation that owns it"},
		{"/api/v1/certificates/1", http.MethodPut, false, false, false,
			"certificates were deliberately left per-organisation"},
		{"/api/v1/nodes", http.MethodPost, false, false, false,
			"frontends were deliberately left per-organisation"},
		{"/api/v1/alerts/smtp", http.MethodPut, false, false, false,
			"an organisation's mail relay is its own"},
	}
	for _, c := range cases {
		err := refusePlatformChange(c.method, c.path, c.platform, c.token)
		if (err != nil) != c.refused {
			t.Errorf("%s %s (platform=%v token=%v): refused=%v, want %v: %s",
				c.method, c.path, c.platform, c.token, err != nil, c.refused, c.why)
		}
	}
}
