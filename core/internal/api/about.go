package api

import (
	_ "embed"
	"net/http"
)

// The licence texts are embedded rather than read from disk: the binary is
// shipped in a scratch-style image with no repository beside it, and a
// licence box that is empty in production is worse than none.
//
//go:embed licences.txt
var licences string

// Version is the build identifier, set from main.
var Version = "dev"

// about is public. It is reachable before sign-in because the login screen
// carries the same line, and a version string on a login page is ordinary
// practice -- the software announces itself in its server header anyway.
func (a *API) aboutRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/about", a.about)
	mux.HandleFunc("GET /api/v1/update", a.updateState)
	mux.HandleFunc("GET /api/v1/ui-build", a.uiBuild)
}

// uiBuild says which interface this binary is serving. A page compares
// it with the one it was loaded with, and reloads itself when they
// differ. Public, because a browser sitting on the login screen across
// an upgrade has the same problem as one inside.
func (a *API) uiBuild(w http.ResponseWriter, r *http.Request) {
	// It cannot change without the process changing, so let a proxy
	// hold it briefly rather than waking the core for every tab.
	w.Header().Set("Cache-Control", "public, max-age=10")
	writeJSON(w, http.StatusOK, map[string]string{
		"build":   UIBuild(),
		"version": Version,
	})
}

func (a *API) about(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"name":      "RPM Improved",
		"long_name": "Reverse Proxy Manager Improved",
		"author":    "Alessio Bravi",
		"version":   Version,
		"licence":   "MIT",
		"licences":  licences,
	}
	// White-labelling replaces what the panel CALLS itself. It does not
	// remove the attribution: the licences require it, and a box that can
	// be switched off is a box that will be.
	if a.BrandName != "" {
		out["brand_name"] = a.BrandName
	}
	if a.BrandTagline != "" {
		out["brand_tagline"] = a.BrandTagline
	}
	if a.BrandLogoURL != "" {
		out["brand_logo_url"] = a.BrandLogoURL
	}
	if a.BrandHideAuthor {
		out["brand_hide_author"] = true
	}
	writeJSON(w, http.StatusOK, out)
}
