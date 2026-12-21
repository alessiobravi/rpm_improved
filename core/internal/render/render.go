// Package render turns configuration intent into a self-contained bundle that a
// node's reload agent can stage, validate and activate.
//
// The bundle is deliberately complete: nginx.conf, every server block, and the
// open-appsec policy. `nginx -t -p <prefix> -c <prefix>/nginx.conf` validates it
// without touching the running server, which is what makes validate-before-apply
// possible at all.
package render

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"text/template"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
	"github.com/alessiobravi/rpm_improved/core/internal/presets"
)

//go:embed templates
var templatesFS embed.FS

const (
	DefaultAttachmentModule = "/usr/lib/nginx/modules/ngx_cp_attachment_module.so"
	StreamModule            = "/usr/lib/nginx/modules/ngx_stream_module.so"
	// GeoIP2Module resolves $geoip2_country_code. Without it the geoip2
	// directive is unknown and nginx rejects the whole configuration.
	GeoIP2Module = "/usr/lib/nginx/modules/ngx_http_geoip2_module.so"
	// NJSModule provides js_shared_dict_zone, js_periodic and js_set, which
	// the CrowdSec remediation is built on.
	NJSModule = "/usr/lib/nginx/modules/ngx_http_js_module.so"

	// Loaded only when something caches. proxy_cache_purge is in the
	// image but was never loaded, so the purge location rendered and
	// nginx refused the whole configuration with "unknown directive" --
	// a module present on disk is not a module nginx has.
	CachePurgeModule = "/usr/lib/nginx/modules/ngx_http_cache_purge_module.so"
	DefaultProbePath = "/__rpm/probe"
	DefaultProbePort = 8081
)

// hostView is a ProxyHost plus anything the template needs that is not stored
// on the model -- currently the rendered access-list snippet.
type hostView struct {
	model.ProxyHost
	AccessListSnippet string
	// ACMEUpstream empty means the challenge location is not emitted at all,
	// rather than emitted pointing at an upstream that does not exist -- which
	// fails nginx -t for the whole fleet over one unrelated host.
	ACMEUpstream string
	// GeoOn is false when no GeoIP database is configured, whatever the host
	// asks for: a geoip2 lookup with no database fails to load and takes the
	// whole configuration down with it, so a country rule without a database
	// is dropped rather than rendered.
	GeoOn           bool
	MaintenanceOn   bool
	CrowdSecOn      bool
	AppSecOn        bool
	CSSkipPaths     []string
	AppSecEndpoint  string
	AppSecKey       string
	BlockPage       bool
	MaintenanceHTML string
	// Traffic mirrors the host's shaping, nil when nothing is shaped so
	// the template emits no directives rather than a set meaning
	// "unlimited".
	Traffic *model.HostTraffic
	// ClientCert is set only on a host that terminates TLS.
	ClientCert *model.ClientCertRule
	// NextUpstreamTries is how many backends one request may try. The
	// size of the pool, so every backend gets one chance and no request
	// loops.
	NextUpstreamTries int
	// ErrorCodes is the set of standard pages rendered for this host. Empty
	// when BlockPage is off, so the templates stay in step with the files
	// that were actually written -- an error_page pointing at a file that
	// does not exist turns a 404 into a 500.
	ErrorCodes []int
}

type File struct {
	Path string
	Body []byte
	Mode int64
}

type Result struct {
	Files  []File
	SHA256 string
}

func tmpl(name string) (*template.Template, error) {
	return template.New(name).ParseFS(templatesFS, "templates/"+name)
}

func exec(name string, data any) ([]byte, error) {
	t, err := tmpl(name)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute %s: %w", name, err)
	}
	return buf.Bytes(), nil
}

// policyView is what the v1beta1 policy template needs. The WAF mode of the
// bundle is the strictest mode any enabled host asks for, because v1beta1
// per-host rules are not yet verified against the agent (see the template).
// manifestView tells the node what this bundle expects of it. The enforcement
// gate must NOT demand a block when the operator deliberately chose detect or
// inactive mode -- otherwise a legitimate policy change would roll itself back.
type manifestView struct {
	Revision  int64
	Mode      string
	ProbePath string
	ProbePort int
}

type policyView struct {
	Revision      int64
	Mode          string
	OverrideMode  string
	MinConfidence string
	// Rules and Practices express per-host modes. The default above remains
	// the fallback for anything not named here -- including the default site,
	// which has no host of its own.
	Rules     []policyRule
	Practices []policyPractice
	// Where open-appsec sends events. Empty means it logs to stdout only,
	// and the attack feed stays empty rather than half-populated.
	SyslogAddress  string
	SyslogHost     string
	SyslogPort     string
	ExceptionDefs  []policyException
	ExceptionNames []string
}

type policyRule struct {
	Host     string
	Mode     string
	Practice string
}

type policyException struct {
	Name   string
	Action string
	// Hosts scopes the exception. Empty means every host, because the
	// reference itself lives on the default policy and cannot be narrowed
	// there.
	Hosts      []string
	URL        string
	SourceIP   string
	ParamName  string
	ParamValue string
	Protection string
}

type policyPractice struct {
	Name          string
	Mode          string
	MinConfidence string
}

// hostRules turns each host's intended mode into a specific-rule. One rule per
// DOMAIN, not per host: open-appsec matches on the Host header, and a host
// serving three names needs all three named or two of them fall through to
// the default -- which is the strictest mode, so they would block when the
// operator asked for detect.
func hostRules(hosts []model.ProxyHost, excs []model.WAFException) ([]policyRule, []policyPractice, []policyException, []string) {
	// Name them once; a rule references the name, so the same exception can
	// apply to several hosts without being written twice.
	// Every exception is referenced from the default policy; a host-scoped
	// one carries its domains as a hostName condition instead.
	defs := make([]policyException, 0, len(excs))
	names := make([]string, 0, len(excs))
	domainsOf := map[int64][]string{}
	for _, h := range hosts {
		if h.Enabled {
			domainsOf[h.ID] = h.Domains
		}
	}
	// Presets first, expanded per host. They are numbered in their own range
	// so a preset-derived rule is never confused with one somebody wrote.
	for _, h := range hosts {
		if !h.Enabled || len(h.WAFPresets) == 0 || len(h.Domains) == 0 {
			continue
		}
		for _, key := range h.WAFPresets {
			pre, ok := presets.ByKey(key)
			if !ok {
				continue
			}
			for i, px := range pre.Exceptions {
				name := fmt.Sprintf("rpm-preset-%d-%s-%d", h.ID, pre.Key, i)
				defs = append(defs, policyException{
					Name: name, Action: "accept", Hosts: h.Domains,
					URL: px.URL, ParamName: px.ParamName, Protection: px.Protection,
				})
				names = append(names, name)
			}
		}
	}

	for _, x := range excs {
		name := fmt.Sprintf("rpm-exc-%d", x.ID)
		def := policyException{
			Name: name, Action: x.Action, URL: x.URL, SourceIP: x.SourceIP,
			ParamName: x.ParamName, ParamValue: x.ParamValue, Protection: x.Protection,
		}
		if x.HostID != nil {
			d := domainsOf[*x.HostID]
			if len(d) == 0 {
				// The host is gone or disabled. Rendering it unscoped would
				// turn a one-host exception into a fleet-wide one, which is
				// the opposite of what was asked for.
				continue
			}
			def.Hosts = d
		}
		defs = append(defs, def)
		names = append(names, name)
	}

	var rules []policyRule
	var practices []policyPractice
	seen := map[string]bool{}
	for _, h := range hosts {
		if !h.Enabled {
			continue
		}
		mode := h.WAF.Mode
		if mode == "" {
			mode = "inactive"
		}
		conf := h.WAF.MinConfidence
		if conf == "" {
			conf = "high"
		}
		name := fmt.Sprintf("rpm-practice-%d", h.ID)
		practices = append(practices, policyPractice{Name: name, Mode: mode, MinConfidence: conf})
		// Host-specific first, then fleet-wide. Order is not significant to
		// the agent, but it keeps the rendered file readable.
		for _, d := range h.Domains {
			if d == "" || seen[d] {
				continue
			}
			seen[d] = true
			rules = append(rules, policyRule{Host: d, Mode: mode, Practice: name})
		}
	}
	return rules, practices, defs, names
}

// modeRank orders enforcement strength so "strictest wins" is explicit rather
// than implied by string comparison.
var modeRank = map[string]int{
	"inactive": 0, "detect": 1, "detect-learn": 2, "prevent-learn": 3, "prevent": 4,
}

func strictestMode(hosts []model.ProxyHost) (mode, confidence string) {
	mode, confidence = "inactive", "high"
	best := -1
	for _, h := range hosts {
		if !h.Enabled {
			continue
		}
		if r, ok := modeRank[h.WAF.Mode]; ok && r > best {
			best, mode = r, h.WAF.Mode
			if h.WAF.MinConfidence != "" {
				confidence = h.WAF.MinConfidence
			}
		}
	}
	return mode, confidence
}

// Render produces every file in the bundle plus a digest of their content, so a
// revision that renders identically is recognisable as a no-op.
func Render(b model.Bundle) (*Result, error) {
	if b.AttachmentModule == "" {
		b.AttachmentModule = DefaultAttachmentModule
	}
	if b.ProbePath == "" {
		b.ProbePath = DefaultProbePath
	}
	if b.ProbePort == 0 {
		b.ProbePort = DefaultProbePort
	}
	if b.DefaultSite.Mode == "" {
		// Unset means 404, never "serve whatever sorts first".
		b.DefaultSite.Mode = "404"
	}

	enabled := make([]model.ProxyHost, 0, len(b.Hosts))
	for _, h := range b.Hosts {
		if h.Enabled {
			enabled = append(enabled, h)
		}
	}
	sort.Slice(enabled, func(i, j int) bool { return enabled[i].ID < enabled[j].ID })

	// Whether any site on THIS node has country rules.
	//
	// Everything geoip hangs off this single answer: the module, the
	// http-block directive and the database file itself. They must agree
	// — a geoip2 directive naming a file that was not shipped is a
	// configuration nginx refuses outright, which takes the node down
	// rather than merely losing country rules.
	geoUsed := false
	for _, h := range enabled {
		if h.CountryMode != "" && h.CountryMode != "off" && len(h.Countries) > 0 {
			geoUsed = true
			break
		}
	}

	view := b
	if !geoUsed {
		// Nothing reads it, so nothing names it and nothing ships it.
		// The database CrowdSec keeps is 60 MB; carrying that to every
		// proxy on every apply for a feature no site uses is the
		// difference between an apply of a second and one of a minute.
		view.GeoIPDatabase = ""
	}
	// Computed before module selection: whether anything caches decides
	// whether the purge module is loaded at all.
	zones := cacheZones(enabled)

	// Shaping zones must be declared in http{}, so they are computed from
	// the ENABLED hosts before the main config is rendered.
	trafficOn, reqZones := trafficZones(enabled)
	view.Hosts = enabled

	var files []File

	// A module is loaded only when something in this bundle needs it. Loading
	// every available module on every proxy costs memory and widens the attack
	// surface for features nobody is using.
	needs := func(path string) {
		for _, m := range view.Modules {
			if m == path {
				return
			}
		}
		view.Modules = append(view.Modules, path)
	}
	// geoip2 is what resolves $geoip2_country_code. Without it the directive
	// is simply unknown and the whole configuration is rejected.
	if view.GeoIPDatabase != "" {
		needs(GeoIP2Module)
	}
	// Always: the request counters use njs whether or not CrowdSec does.
	needs(NJSModule)

	if len(zones) > 0 {
		needs(CachePurgeModule)
	}

	// Streams live in nginx's `stream` context, which needs its own module.
	if len(view.Streams) > 0 {
		needs(StreamModule)
	}

	// Wrapped rather than adding these to model.Bundle: zone names and
	// shared-memory sizing are rendering concerns, and the model should
	// not learn about them to save one line here.
	// Is any host inspected at all? The block-page filter is only
	// loaded when something could actually produce a WAF refusal --
	// importing a module to handle an event that cannot occur is cost
	// on every request for nothing.
	wafAnywhere := false
	for _, h := range view.Hosts {
		if h.WAF.Mode != "" && h.WAF.Mode != "inactive" {
			wafAnywhere = true
			break
		}
	}
	mainView := struct {
		model.Bundle
		TrafficOn    bool
		ReqZones     []reqZone
		CacheZones   []cacheZone
		WAFAnywhere  bool
		CrowdSecLogs string
	}{view, trafficOn, reqZones, zones, wafAnywhere, view.CrowdSec.LogSink}
	main, err := exec("nginx.conf.tmpl", mainView)
	if err != nil {
		return nil, err
	}
	files = append(files, File{Path: "nginx.conf", Body: main, Mode: 0o644})

	probe, err := exec("probe.conf.tmpl", view)
	if err != nil {
		return nil, err
	}
	files = append(files, File{Path: "conf.d/00-probe.conf", Body: probe, Mode: 0o644})

	// Default site first: it owns default_server, and reading it before the
	// real hosts makes the fallback obvious to whoever opens the bundle.
	if b.BlockPage {
		b.DefaultSite.ErrorCodes = sortedErrorCodes()
	}
	ds, err := exec("default_site.conf.tmpl", b.DefaultSite)
	if err != nil {
		return nil, err
	}
	files = append(files, File{Path: "conf.d/01-default-site.conf", Body: ds, Mode: 0o644})

	// Certificates: one file pair per certificate, written once however many
	// hosts share it. Paths are absolute as the proxy will see them, because
	// nginx resolves a relative ssl_certificate against its compiled-in prefix
	// rather than against the file that mentions it.
	seenCerts := map[int64]bool{}
	for i := range b.Hosts {
		c := b.Hosts[i].Certificate
		if c == nil {
			continue
		}
		c.CertPath = fmt.Sprintf("/var/lib/rpm/certs/%d.pem", c.ID)
		c.KeyPath = fmt.Sprintf("/var/lib/rpm/certs/%d.key", c.ID)
		if seenCerts[c.ID] {
			continue
		}
		seenCerts[c.ID] = true
		files = append(files,
			File{Path: fmt.Sprintf("certs/%d.pem", c.ID),
				Body: []byte(ensureNewline(c.FullChainPEM)), Mode: 0o644},
			// 0600: a private key readable by anything else on the box is a
			// private key you have to assume is no longer private.
			File{Path: fmt.Sprintf("certs/%d.key", c.ID),
				Body: []byte(ensureNewline(c.KeyPEM)), Mode: 0o600},
		)
	}

	// One holding page per host in maintenance. Opened per request rather than
	// at configuration load, so a bundle-relative path is correct here --
	// unlike certificates, and unlike the GeoIP database.
	for _, h := range enabled {
		if !h.Maintenance {
			continue
		}
		files = append(files, File{
			Path: fmt.Sprintf("pages/maintenance-%d.html", h.ID),
			Body: []byte(maintenanceHTML(h)), Mode: 0o644,
		})
	}

	// Client CAs, one file each, written next to the server certificates.
	seenCA := map[int64]bool{}
	for i := range b.Hosts {
		cc := b.Hosts[i].ClientCert
		if cc == nil {
			continue
		}
		cc.CAPath = fmt.Sprintf("/var/lib/rpm/certs/ca-%d.pem", cc.CAID)
		if cc.CRLPEM != "" {
			cc.CRLPath = fmt.Sprintf("/var/lib/rpm/certs/ca-%d.crl", cc.CAID)
		}
		if seenCA[cc.CAID] {
			continue
		}
		seenCA[cc.CAID] = true
		files = append(files, File{
			Path: fmt.Sprintf("certs/ca-%d.pem", cc.CAID),
			Body: []byte(ensureNewline(cc.CertPEM)), Mode: 0o644})
		if cc.CRLPEM != "" {
			files = append(files, File{
				Path: fmt.Sprintf("certs/ca-%d.crl", cc.CAID),
				Body: []byte(ensureNewline(cc.CRLPEM)), Mode: 0o644})
		}
	}

	if b.BlockPage {
		files = append(files, File{
			Path: "pages/refused.html", Body: []byte(blockPageHTML(b.UnblockURL)), Mode: 0o644})
		// Every other code a visitor can land on, so nobody meets nginx's
		// built-in page -- a bare line of text over a horizontal rule and
		// the server name, which is the one most people actually saw.
		for code, html := range errorPages() {
			files = append(files, File{
				Path: fmt.Sprintf("pages/error-%d.html", code),
				Body: []byte(html), Mode: 0o644,
			})
		}
	}

	if geoUsed && len(b.GeoIPBody) > 0 {
		files = append(files, File{Path: "geoip/country.mmdb", Body: b.GeoIPBody, Mode: 0o644})
	}

	// Access lists: one htpasswd file each, plus a snippet per host that uses it.
	snippets := map[int64]string{}
	for _, al := range b.AccessLists {
		// The template also needs the GLOBAL allowlist, which lives on
		// the bundle rather than on the access list. Passing the access
		// list alone made .GlobalAllowlist a field that does not exist,
		// and text/template reports that at EXECUTION time, not when the
		// template is parsed -- so the installation stayed renderable
		// until somebody created their first access list, and then every
		// apply failed, including ones that had nothing to do with it.
		//
		// Embedded so the access list's own fields keep their names.
		snip, err := exec("access_list.conf.tmpl", struct {
			model.AccessList
			GlobalAllowlist []string
		}{al, b.GlobalAllowlist})
		if err != nil {
			return nil, fmt.Errorf("access list %d: %w", al.ID, err)
		}
		snippets[al.ID] = strings.TrimRight(string(snip), "\n")
		if len(al.Auths) > 0 {
			var htp strings.Builder
			for _, a := range al.Auths {
				fmt.Fprintf(&htp, "%s:%s\n", a.Username, a.PasswordHash)
			}
			files = append(files, File{
				Path: fmt.Sprintf("auth/%d.htpasswd", al.ID),
				Body: []byte(htp.String()), Mode: 0o640,
			})
		}
	}

	for _, h := range enabled {
		hv := hostView{ProxyHost: h, ACMEUpstream: b.ACMEUpstream}
		hv.GeoOn = view.GeoIPDatabase != "" && h.CountryMode != "" &&
			h.CountryMode != "off" && len(h.Countries) > 0
		hv.MaintenanceOn = h.Maintenance
		// A site can opt out; it cannot opt in when the fleet has it off.
		hv.CrowdSecOn = b.CrowdSec.Enabled && h.CrowdSecEnabled
		hv.CSSkipPaths = h.CSSkipPaths
		// One inspection engine per host, never two. The open-appsec
		// profile wins if somebody has set both, because it is the
		// one that was already protecting the site -- switching
		// engines should be a deliberate act, not a side effect of
		// ticking a second box.
		openAppSecHere := h.WAFProfileID != 0 &&
			h.WAF.Mode != "" && h.WAF.Mode != "inactive"
		hv.AppSecOn = b.CrowdSec.AppSecEnabled && h.CSAppSecEnabled && !openAppSecHere
		hv.AppSecEndpoint = b.CrowdSec.AppSecEndpoint
		hv.AppSecKey = b.CrowdSec.AppSecKey
		hv.BlockPage = b.BlockPage
		hv.Traffic = h.Traffic
		hv.NextUpstreamTries = len(h.Upstream.Servers)
		if hv.NextUpstreamTries < 1 {
			hv.NextUpstreamTries = 1
		}
		// Only where TLS is terminated. There is no client certificate
		// in a plaintext connection, so rendering this on an http host
		// would be a control that silently does nothing.
		if h.ClientCert != nil && h.Certificate != nil {
			hv.ClientCert = h.ClientCert
		}
		if b.BlockPage {
			hv.ErrorCodes = sortedErrorCodes()
		}

		hv.MaintenanceHTML = maintenanceHTML(h)
		if h.AccessList != nil {
			hv.AccessListSnippet = snippets[h.AccessList.ID]
		}
		body, err := exec("proxy_host.conf.tmpl", hv)
		if err != nil {
			return nil, fmt.Errorf("host %d: %w", h.ID, err)
		}
		files = append(files, File{
			Path: fmt.Sprintf("conf.d/host-%d.conf", h.ID), Body: body, Mode: 0o644,
		})
	}

	for _, r := range b.Redirections {
		if !r.Enabled {
			continue
		}
		if b.BlockPage {
			r.ErrorCodes = sortedErrorCodes()
		}
		body, err := exec("redirection_host.conf.tmpl", r)
		if err != nil {
			return nil, fmt.Errorf("redirection %d: %w", r.ID, err)
		}
		files = append(files, File{Path: fmt.Sprintf("conf.d/redirect-%d.conf", r.ID), Body: body, Mode: 0o644})
	}

	for _, d := range b.DeadHosts {
		if !d.Enabled {
			continue
		}
		body, err := exec("dead_host.conf.tmpl", d)
		if err != nil {
			return nil, fmt.Errorf("404 host %d: %w", d.ID, err)
		}
		files = append(files, File{Path: fmt.Sprintf("conf.d/dead-%d.conf", d.ID), Body: body, Mode: 0o644})
	}

	for _, st := range b.Streams {
		if !st.Enabled {
			continue
		}
		body, err := exec("stream.conf.tmpl", st)
		if err != nil {
			return nil, fmt.Errorf("stream %d: %w", st.ID, err)
		}
		files = append(files, File{Path: fmt.Sprintf("stream.d/stream-%d.conf", st.ID), Body: body, Mode: 0o644})
	}

	mode, conf := strictestMode(enabled)
	rules, practices, excDefs, excNames := hostRules(enabled, b.Exceptions)
	pol, err := exec("local_policy.yaml.tmpl", policyView{
		Revision: b.Revision, Mode: mode, OverrideMode: mode, MinConfidence: conf,
		Rules: rules, Practices: practices,
		ExceptionDefs: excDefs, ExceptionNames: excNames,
		SyslogAddress: b.SyslogAddress,
		SyslogHost:    syslogHost(b.SyslogAddress),
		SyslogPort:    syslogPort(b.SyslogAddress),
	})
	if err != nil {
		return nil, err
	}
	files = append(files, File{Path: "appsec/local_policy.yaml", Body: pol, Mode: 0o644})

	// The inspection window, for the watcher in the agent's container.
	//
	// It cannot go in the policy: that schema accepts the key and
	// ignores it, which is documented at length in the policy template.
	// The value belongs to the HTTP transaction handler's own
	// configuration, so it travels as a plain number and is applied
	// there. In the bundle rather than written directly by the control
	// plane, so it reaches every node the same way the policy does.
	files = append(files, File{
		Path: "appsec/fail-open-ms",
		Body: []byte(fmt.Sprintf("%d\n", b.WAFFailOpenMS)),
		Mode: 0o644})

	// The mode travels the same way, for the same reason: every node
	// should learn it when it learns the policy, not from whatever was
	// in that node's .env when somebody last recreated the container.
	failMode := b.WAFFailMode
	if failMode != "open" {
		failMode = "closed"
	}
	files = append(files, File{
		Path: "appsec/fail-mode",
		Body: []byte(failMode + "\n"),
		Mode: 0o644})

	man, err := exec("bundle.json.tmpl", manifestView{
		Revision: b.Revision, Mode: mode,
		ProbePath: b.ProbePath, ProbePort: b.ProbePort,
	})
	if err != nil {
		return nil, err
	}
	files = append(files, File{Path: "bundle.json", Body: man, Mode: 0o644})

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	h := sha256.New()
	for _, f := range files {
		h.Write([]byte(f.Path))
		h.Write(f.Body)
	}
	return &Result{Files: files, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// TarGz packs a rendered bundle in the form the reload agent's /v1/stage accepts.
func TarGz(r *Result) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range r.Files {
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: f.Path, Mode: mode, Size: int64(len(f.Body)), Typeflag: tar.TypeReg,
		}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.Body); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ensureNewline keeps PEM well-formed. OpenSSL tolerates a missing final
// newline; some parsers in the chain do not, and the failure reads as a
// corrupt certificate rather than a missing byte.
func ensureNewline(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

// maintenanceHTML builds the holding page.
//
// A 503, but deliberately NOT red: this is planned, it is expected, and
// painting it the same colour as a crash trains people to ignore red.
//
// Still single-quoted into an nginx directive in one path, so a quote in
// the operator's message would end the string early and break the
// configuration. Escaped rather than rejected: refusing a message because
// it contains an apostrophe is not a reasonable thing to do to someone.
func maintenanceHTML(h model.ProxyHost) string {
	msg := h.MaintenanceMessage
	if strings.TrimSpace(msg) == "" {
		msg = "This site is temporarily unavailable for maintenance."
	}
	msg = strings.NewReplacer("'", "&#39;", "\\", "", "\n", " ", "\r", " ").Replace(msg)
	return errorPage(pageSpec{
		Code:   503,
		Tone:   toneAmber,
		Title:  "Back shortly",
		Detail: msg,
		Footer: "This is planned work, not a fault.",
	})
}

// syslogHost and syslogPort split "host:port". The policy wants them apart,
// and splitting here keeps the template free of logic.
func syslogHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func syslogPort(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	return "1514"
}

// blockPageHTML is the page a refused visitor sees.
//
// It states what happened, shows the one thing worth quoting, and offers a
// way back. It deliberately does NOT say what was detected: telling an
// attacker which rule fired is free tuning feedback, and telling an
// innocent visitor "SQL injection" is alarming and useless to them.
func blockPageHTML(unblockURL string) string {
	action := ""
	footer := "If you report this, include the reference above and roughly when it happened."
	if unblockURL != "" {
		// The id is carried into the form, so it arrives filled in. Someone
		// who has just been refused will not retype 32 hex characters
		// correctly, and a wrong id is worse than none: it points the
		// operator at somebody else's request.
		action = `<p><a class="btn" href="` + htmlAttr(unblockURL) +
			`?id=<!--# echo var="request_id" default="" -->">Ask us to look at this</a></p>`
		footer = "That form records a request for a person to review. " +
			"It does not unblock anything by itself."
	}
	return errorPage(pageSpec{
		Code: 403,
		Detail: "A security rule stopped it before it reached the site. " +
			"If you were doing something ordinary, this is a mistake on our side and worth reporting.",
		Reference: true,
		Action:    action,
		Footer:    footer,
	})
}

// htmlAttr escapes a value for a double-quoted HTML attribute. The unblock
// URL comes from configuration and is trusted, but a configuration value
// that breaks out of an attribute is still a bug, and this is one line.
func htmlAttr(v string) string {
	return strings.NewReplacer(`&`, "&amp;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;").Replace(v)
}
