package api

import (
	"embed"
	"io/fs"
	"regexp"
)

//go:embed all:ui
var uiFS embed.FS

// UIFS is the built interface. It is embedded in the binary so rpm-core is a
// single artefact with no runtime asset directory to go missing.
func UIFS() fs.FS {
	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		return nil
	}
	return sub
}

// UIBuild is the identity of the embedded interface: the cache-busting
// token the build puts on app.js, which changes whenever the interface
// changes and not otherwise.
//
// A browser left open overnight is running whatever was deployed when
// its tab was opened. After an upgrade that is an interface talking to
// an API it may no longer match, and the person has no way to know --
// the page looks exactly as it did. Serving this lets the page notice
// and reload itself.
func UIBuild() string {
	b, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		return ""
	}
	m := buildRe.FindSubmatch(b)
	if m == nil {
		return ""
	}
	return string(m[1])
}

var buildRe = regexp.MustCompile(`app\.js\?v=([a-f0-9]+)`)
