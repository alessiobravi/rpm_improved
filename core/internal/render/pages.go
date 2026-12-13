package render

import (
	"fmt"
	"sort"
	"strings"
)

/*
One template for every page a visitor can land on.

Before this there were two hand-written pages -- the refusal and the
maintenance holding page -- and everything else fell through to nginx's
built-in "404 Not Found" over a horizontal rule and the server name. Three
different designs for the same moment, and the bare one is the one most
people actually saw.

The code is the headline because it is the only part a visitor can usefully
repeat to anyone. Its colour carries the one thing they need to know before
reading a word: whether this is something they did, something they are not
allowed to do, or something that is our fault.
*/

// tone decides the colour of the number.
//
//	amber  -- the request asked for something that is not there or not
//	          allowed as framed. Nothing is broken.
//	orange -- we deliberately refused. Someone may need to intervene.
//	red    -- our side failed. Nobody did anything wrong.
//
// Maintenance is a 503 but is NOT red: it is planned, it is expected, and
// painting it the same colour as a crash trains people to ignore red.
type tone string

const (
	toneAmber  tone = "amber"
	toneOrange tone = "orange"
	toneRed    tone = "red"
)

func toneFor(code int) tone {
	switch code {
	case 401, 403, 407, 429:
		return toneOrange
	case 500, 501, 502, 503, 504, 505:
		return toneRed
	default:
		if code >= 500 {
			return toneRed
		}
		return toneAmber
	}
}

// errorNames are the names shown under the number. Deliberately plainer
// than the RFC wording: a visitor reads "we could not find that page", not
// "Not Found".
var errorNames = map[int]struct{ title, detail string }{
	400: {"That request did not make sense", "Something about the request was malformed, so it could not be read."},
	401: {"You need to sign in", "This page is not public. Signing in may be enough."},
	403: {"This request was blocked", "A security rule stopped it before it reached the site."},
	404: {"We could not find that page", "The address may be mistyped, or the page may have moved."},
	405: {"That method is not allowed here", "The page exists, but it does not accept requests of that kind."},
	408: {"The request took too long", "Nothing arrived in time. Trying again usually works."},
	410: {"That page is gone", "It existed once and was deliberately removed."},
	413: {"That upload is too large", "The file or form exceeded the size this site accepts."},
	414: {"That address is too long", "The URL exceeded what the server will read."},
	415: {"That file type is not accepted", "The site cannot handle the format that was sent."},
	429: {"Too many requests", "This address has been asked to slow down. Waiting a little will clear it."},
	431: {"The request headers are too large", "Clearing cookies for this site usually fixes it."},
	500: {"Something went wrong on our side", "The site failed while handling the request. This is not your fault."},
	501: {"That is not supported", "The server does not know how to handle this kind of request."},
	502: {"The site is not responding", "The server behind this address did not answer correctly."},
	503: {"The site is unavailable", "It may be overloaded or briefly down. This is usually short."},
	504: {"The site took too long to answer", "The server behind this address did not reply in time."},
}

// pageSpec is everything that varies between pages.
type pageSpec struct {
	Code int
	// Title and Detail override the catalogue. Used by the maintenance
	// page, which carries the operator's own words.
	Title  string
	Detail string
	// Tone overrides the colour the code would otherwise get.
	Tone tone
	// Reference prints the incident id with a server-side include. Only
	// meaningful where nginx set one, which is every request, but it is
	// only USEFUL where someone might quote it.
	Reference bool
	// Action is an optional call to action, already HTML.
	Action string
	// Footer is small print under everything.
	Footer string
}

// mark is the RPM Improved logo, inline.
//
// Inline, not a file: an error page is exactly the moment when fetching a
// second resource is least likely to work. A logo that 404s on the 404 page
// is worse than no logo.
const mark = `<svg class="mk" viewBox="0 0 48 48" width="72" height="72" aria-hidden="true">` +
	`<path d="M24 4.5 44 13.5 24 22.5 4 13.5z" fill="var(--navy)"/>` +
	`<path d="M24 26.2 44 17.2v6.1L24 32.3 4 23.3v-6.1z" fill="var(--teal)"/>` +
	`<path d="M24 36 44 27v6.1L24 42.1 4 33.1V27z" fill="var(--amber)"/>` +
	`</svg>` +
	`<div class="wm">RPM Improved</div>` +
	`<div class="wms">Reverse Proxy Manager Improved</div>`

func errorPage(s pageSpec) string {
	name := errorNames[s.Code]
	title := s.Title
	if title == "" {
		title = name.title
	}
	if title == "" {
		title = "Something went wrong"
	}
	detail := s.Detail
	if detail == "" {
		detail = name.detail
	}
	t := s.Tone
	if t == "" {
		t = toneFor(s.Code)
	}

	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8">`)
	b.WriteString(`<meta name="viewport" content="width=device-width,initial-scale=1">`)
	b.WriteString(`<title>` + esc(fmt.Sprintf("%d — %s", s.Code, title)) + `</title><style>`)
	b.WriteString(`:root{--paper:#F2F5F8;--card:#fff;--ink:#13293F;--muted:#4A5E78;--rule:#D5DEE7;` +
		`--navy:#16304D;--teal:#0E7C7B;--amber:#E0A23C;` +
		`--t-amber:#B07604;--t-orange:#C2560E;--t-red:#B3261E}`)
	b.WriteString(`@media(prefers-color-scheme:dark){:root{--paper:#0C1B2A;--card:#13273A;` +
		`--ink:#E8EFF6;--muted:#A3B6CA;--rule:#23394F;--navy:#8FB4DC;--teal:#2FB3AE;` +
		`--amber:#E5A93C;--t-amber:#E5A93C;--t-orange:#F0864A;--t-red:#EF6E64}}`)
	b.WriteString(`*{box-sizing:border-box}` +
		`body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:2rem 1.25rem;` +
		`background:var(--paper);color:var(--ink);` +
		`font-family:system-ui,-apple-system,"Segoe UI",sans-serif;line-height:1.6}` +
		`.w{max-width:32rem;text-align:center}` +
		`.mk{display:block;margin:0 auto .6rem}` +
		`.wm{text-align:center;font-weight:700;font-size:1rem;letter-spacing:.22em;` +
		`text-transform:uppercase;color:var(--ink)}` +
		`.wms{text-align:center;font-size:.72rem;letter-spacing:.16em;` +
		`text-transform:uppercase;color:var(--dim);margin:.25rem 0 1.4rem}` +
		`.code{font-size:clamp(3.6rem,15vw,5.5rem);font-weight:700;line-height:1;` +
		`letter-spacing:-.04em;margin:0}` +
		`.amber .code{color:var(--t-amber)}.orange .code{color:var(--t-orange)}` +
		`.red .code{color:var(--t-red)}` +
		`h1{font-size:1.2rem;margin:.65rem 0 .5rem;font-weight:600}` +
		`p{color:var(--muted);margin:0 0 .9rem}` +
		`.ref{margin-top:1.3rem;font-size:.78rem;color:var(--muted)}` +
		`code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.8rem;` +
		`background:var(--card);border:1px solid var(--rule);border-radius:.35rem;` +
		`padding:.25rem .5rem;word-break:break-all;color:var(--ink)}` +
		`a.btn{display:inline-block;margin-top:.4rem;background:var(--navy);color:#fff;` +
		`text-decoration:none;padding:.6rem 1.15rem;border-radius:.5rem;font-weight:600;font-size:.9rem}` +
		`@media(prefers-color-scheme:dark){a.btn{color:#0C1B2A}}` +
		`.sm{font-size:.78rem;margin-top:.8rem}`)
	b.WriteString(`</style></head><body><div class="w ` + string(t) + `">`)
	b.WriteString(mark)
	b.WriteString(`<p class="code">` + fmt.Sprint(s.Code) + `</p>`)
	b.WriteString(`<h1>` + esc(title) + `</h1>`)
	if detail != "" {
		b.WriteString(`<p>` + esc(detail) + `</p>`)
	}
	if s.Action != "" {
		b.WriteString(s.Action)
	}
	if s.Reference {
		b.WriteString(`<div class="ref">Reference<br><code>` +
			`<!--# echo var="request_id" default="not recorded" --></code></div>`)
	}
	if s.Footer != "" {
		b.WriteString(`<p class="sm">` + s.Footer + `</p>`)
	}
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func esc(v string) string {
	return strings.NewReplacer(
		`&`, "&amp;", `<`, "&lt;", `>`, "&gt;", `"`, "&quot;", `'`, "&#39;",
	).Replace(v)
}

// standardErrorCodes are the pages generated for every host.
//
// 403 and 503 are absent: both are produced with extra content elsewhere --
// the refusal page carries an unblock link, and 503 is the maintenance
// holding page when maintenance is on.
var standardErrorCodes = []int{400, 401, 404, 405, 408, 410, 413, 414, 415, 429, 431,
	500, 501, 502, 504}

// sortedErrorCodes is the canonical order, so the rendered config -- and
// therefore the bundle digest -- does not change just because a map
// iterated differently.
func sortedErrorCodes() []int {
	codes := append([]int(nil), standardErrorCodes...)
	sort.Ints(codes)
	return codes
}

// errorPages renders the standard set.
func errorPages() map[int]string {
	out := make(map[int]string, len(standardErrorCodes))
	codes := append([]int(nil), standardErrorCodes...)
	sort.Ints(codes)
	for _, c := range codes {
		out[c] = errorPage(pageSpec{
			Code:      c,
			Reference: c >= 500 || c == 429,
			Footer:    footerFor(c),
		})
	}
	return out
}

// footerFor adds the one extra sentence that is worth saying for a given
// code, and nothing for the ones where there is nothing useful to add.
func footerFor(c int) string {
	switch {
	case c == 404 || c == 410:
		return "If you followed a link to get here, the link is out of date."
	case c == 429:
		return "Automated tools hit this far sooner than people do."
	case c >= 500:
		return "Nobody needs to do anything; this is being served by the proxy, not the site."
	}
	return ""
}
