package health

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// Technology detection: what a backend appears to be running.
//
// Useful for two things. Deciding which WAF rules matter -- a WordPress
// site wants different exceptions from a JSON API -- and noticing that a
// backend started serving something nobody expected.
//
// Deliberately shallow. This reads ONE response: headers, the title, and a
// handful of well-known markers. A deep scan of someone's own origin from
// their own proxy is a scanner, it is slow, and it produces findings nobody
// asked for. Everything here is visible to any ordinary visitor.
type Tech struct {
	Server    string   `json:"server,omitempty"`
	PoweredBy string   `json:"powered_by,omitempty"`
	Title     string   `json:"title,omitempty"`
	Detected  []string `json:"detected"`
	// Notable is a short list of things worth a second look -- a directory
	// listing, a default install page, an exposed admin panel. Not a
	// vulnerability report: these are observations, and each one is
	// something an ordinary visitor could see.
	Notable []string `json:"notable"`
	Status  int      `json:"status"`
}

var (
	reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.{0,200}?)</title>`)
	reGen   = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{0,120})`)
)

// markers maps a case-insensitive needle in the body to a name. Body
// markers only: header-based detection is handled separately because a
// header is far more reliable and should not be diluted by guesses.
var markers = []struct{ needle, name string }{
	{"/wp-content/", "WordPress"},
	{"/wp-includes/", "WordPress"},
	{"name=\"generator\" content=\"joomla", "Joomla"},
	{"/sites/default/files", "Drupal"},
	{"window.__NUXT__", "Nuxt"},
	{"__NEXT_DATA__", "Next.js"},
	{"ng-version=", "Angular"},
	{"data-reactroot", "React"},
	{"/_next/static/", "Next.js"},
	{"content=\"Shopify", "Shopify"},
	{"cdn.shopify.com", "Shopify"},
	{"/media/com_", "Joomla"},
	{"laravel_session", "Laravel"},
	{"csrfmiddlewaretoken", "Django"},
	{"phpmyadmin", "phpMyAdmin"},
	{"<title>grafana", "Grafana"},
}

var notable = []struct{ needle, why string }{
	{"<title>index of /", "a directory listing is being served"},
	{"welcome to nginx!", "the default nginx page is being served"},
	{"apache2 ubuntu default page", "the default Apache page is being served"},
	{"it works!", "a default placeholder page is being served"},
	{"<title>phpmyadmin", "phpMyAdmin appears to be reachable"},
	{"<title>sign in · gitlab", "a GitLab sign-in page is reachable"},
	{"laravel", ""}, // handled as a framework, not notable
}

// DetectTech fetches one page and reports what it looks like.
func DetectTech(ctx context.Context, client *http.Client, url string) (*Tech, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// Identify honestly. A proxy that fetches its own backend pretending to
	// be a browser shows up in the customer's logs as a mystery.
	req.Header.Set("User-Agent", "rpm-improved/health (+technology detection)")
	req.Header.Set("Accept", "text/html,*/*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	t := &Tech{Status: resp.StatusCode, Detected: []string{}, Notable: []string{}}
	t.Server = resp.Header.Get("Server")
	t.PoweredBy = resp.Header.Get("X-Powered-By")

	// 256 KB. Enough for any <head>, small enough that a backend streaming
	// a large file cannot make this allocate without bound.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	low := strings.ToLower(string(body))

	if m := reTitle.FindSubmatch(body); len(m) == 2 {
		t.Title = strings.TrimSpace(collapse(string(m[1])))
	}
	if m := reGen.FindSubmatch(body); len(m) == 2 {
		add(&t.Detected, strings.TrimSpace(string(m[1])))
	}

	// Header evidence first, since it is the strongest.
	for _, h := range []string{t.Server, t.PoweredBy, resp.Header.Get("X-Generator")} {
		switch {
		case h == "":
		case strings.Contains(strings.ToLower(h), "php"):
			add(&t.Detected, "PHP")
		case strings.Contains(strings.ToLower(h), "express"):
			add(&t.Detected, "Express")
		}
	}
	if resp.Header.Get("X-Drupal-Cache") != "" || resp.Header.Get("X-Generator") == "Drupal" {
		add(&t.Detected, "Drupal")
	}
	if _, ok := resp.Header["X-Shopify-Stage"]; ok {
		add(&t.Detected, "Shopify")
	}
	for _, c := range resp.Cookies() {
		switch {
		case strings.HasPrefix(c.Name, "wordpress_"):
			add(&t.Detected, "WordPress")
		case c.Name == "laravel_session":
			add(&t.Detected, "Laravel")
		case c.Name == "JSESSIONID":
			add(&t.Detected, "Java")
		case c.Name == "ASP.NET_SessionId":
			add(&t.Detected, "ASP.NET")
		}
	}

	for _, m := range markers {
		if strings.Contains(low, m.needle) {
			add(&t.Detected, m.name)
		}
	}
	for _, n := range notable {
		if n.why != "" && strings.Contains(low, n.needle) {
			add(&t.Notable, n.why)
		}
	}
	return t, nil
}

// add keeps the MORE SPECIFIC of two overlapping names.
//
// The generator meta yields "WordPress 6.5.2" while the body markers yield
// "WordPress", and listing both reads as carelessness. Whichever carries
// the version wins; a bare duplicate is dropped.
func add(dst *[]string, v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	lv := strings.ToLower(v)
	for i, x := range *dst {
		lx := strings.ToLower(x)
		switch {
		case lx == lv:
			return
		case strings.HasPrefix(lx, lv+" "):
			// What is there is already more specific.
			return
		case strings.HasPrefix(lv, lx+" "):
			(*dst)[i] = v
			return
		}
	}
	*dst = append(*dst, v)
}

func collapse(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
