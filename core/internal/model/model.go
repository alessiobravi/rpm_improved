// Package model holds the configuration intent the renderer turns into nginx
// config. These mirror the schema in migrations/.
package model

type Upstream struct {
	Name          string
	BalanceMethod string // round_robin | least_conn | ip_hash | sticky
	// StickyCookie is only read when BalanceMethod is "sticky". Empty
	// means the proxy issues its own cookie; a name means hash on that
	// application cookie instead and introduce none.
	StickyCookie string
	// ConnectTimeoutS bounds ONE attempt, not the retry sequence.
	ConnectTimeoutS int
	Keepalive       int
	MaxFails        int
	FailTimeoutS    int
	Servers         []UpstreamServer
}

type UpstreamServer struct {
	// ID identifies the row, so a health result attaches to the right
	// backend rather than to a host-and-index that shifts when the pool
	// is edited.
	ID     int64
	Host   string
	Port   int
	Weight int
	Backup bool
	// Down renders as "down", taking the server out of rotation without losing
	// its weight, its port, or the fact that it exists.
	Down bool
}

type CacheProfile struct {
	// ID so the API can report which profile a host carries. It was
	// accepted on write and never returned on read, so anything
	// round-tripping a host through the API silently dropped it.
	ID                   int64
	Name                 string
	Valid200S            int
	StaleWhileRevalidate bool
}

type WAFPolicy struct {
	Mode          string // inactive | detect | detect-learn | prevent-learn | prevent
	MinConfidence string // medium | high | critical
	// Premium Edition upstream. Rendered as inactive and shown gated in the UI
	// rather than offered as a toggle that silently does nothing.
	AntiBot          bool
	SchemaValidation bool
}

type ProxyHost struct {
	ID                int64
	Domains           []string
	ListenPort        int
	Scheme            string
	Upstream          Upstream
	Cache             *CacheProfile
	WAF               WAFPolicy
	Websockets        bool
	BlockExploits     bool
	ClientMaxBodySize string
	AdvancedConfig    string
	Enabled           bool
	// NPM parity
	Certificate         *Certificate
	AccessList          *AccessList
	Locations           []Location
	SSLForced           bool
	HTTP2               bool
	HTTP3               bool
	HSTS                bool
	HSTSSubdomains      bool
	TrustForwardedProto bool
	// CountryMode is off, block or allow. Rendered only when a GeoIP database
	// is present: a geoip2 lookup with no database fails to load and takes the
	// whole configuration with it.
	CountryMode string
	Countries   []string
	Maintenance bool

	// AttackAlertPerMin raises an alert when this site is hit harder
	// than this in one minute. 0 is off.
	AttackAlertPerMin int

	// CrowdSecEnabled lets one site opt out of reputation checking
	// while the rest of the fleet keeps it. The case it exists for is
	// a site behind a CDN, whose egress addresses collect bans earned
	// by other people's traffic. The global switch still decides
	// whether any of this runs at all; this cannot turn it on.
	CrowdSecEnabled bool

	// CSAppSecEnabled asks CrowdSec to inspect each request for this
	// site. Mutually exclusive with the open-appsec profile: two
	// inspection engines on one request is twice the latency and two
	// places a false positive can come from.
	CSAppSecEnabled bool

	// CSSkipPaths are path prefixes on this site where the reputation
	// check does not run at all. Coarser than an exemption, which
	// stops one rule: this stops the check. Last resort.
	CSSkipPaths        []string
	MaintenanceMessage string
	// WAFPresets are keys into the shipped preset catalogue. Expanded into
	// exceptions at render time rather than copied into the database, so an
	// upgrade that improves a preset improves every host using it.
	WAFPresets []string
	// MinConfidenceOverride is nil when the profile's value applies. Not a
	// string defaulting to "medium": a host quietly reverting to the loosest
	// setting is the kind of weakening this project exists to surface.
	MinConfidenceOverride *string
	// CachingEnabled is gone. There were two switches -- a cache profile
	// and a boolean -- and they could contradict each other. Nothing ever
	// loaded the boolean, so it was always false and caching NEVER
	// rendered for any host: the profiles, the zones and the screen all
	// produced nothing. Attaching a profile is now the switch, which
	// cannot disagree with itself.
	// Protection normally comes from a shared profile; waf_policy remains the
	// per-host override for the rare site that needs one (ADR-013).
	WAFProfileID   int64
	WAFProfileName string
	// StatusPublic lists this host on the public status page.
	StatusPublic bool
	// ClientCert is nil unless this host demands a client certificate.
	ClientCert *ClientCertRule
	// Traffic is nil when nothing is shaped, which is the default. Nil
	// rather than a zero struct so the renderer emits no directives at
	// all, rather than a set that happens to mean "unlimited".
	Traffic *HostTraffic
}

// ClientCertRule makes a host require a certificate from a named
// authority. Rendered only on a host that terminates TLS: there is no
// client certificate in a plaintext connection, and switching it on for
// an http host would silently do nothing.
type ClientCertRule struct {
	CAID    int64
	CAName  string
	CAPath  string // inside the bundle, as nginx sees it
	CRLPath string // empty when no revocation list was uploaded
	Mode    string // optional | on
	Depth   int
	CertPEM string
	CRLPEM  string
}

// HostTraffic is what one host is allowed to consume.
type HostTraffic struct {
	MaxConnections    int
	ConnectionsPerIP  int
	RateKBps          int
	BurstKB           int
	RequestsPerSecond int
	RequestBurst      int
	RequestNoDelay    bool
}

// PeakKBps is the hard ceiling this host can reach on ONE node: the
// per-connection rate times the number of connections allowed at once.
//
// Zero means unbounded, and that is the honest answer whenever either
// half is unset -- a rate with no connection limit is not a cap, and a
// connection limit with no rate is not one either.
func (t *HostTraffic) PeakKBps() int {
	if t == nil || t.RateKBps <= 0 || t.MaxConnections <= 0 {
		return 0
	}
	return t.RateKBps * t.MaxConnections
}

// Bundle is everything a node needs to serve a revision.
type Bundle struct {
	Revision     int64
	Hosts        []ProxyHost
	Redirections []RedirectionHost
	DeadHosts    []DeadHost
	Streams      []StreamHost
	AccessLists  []AccessList
	DefaultSite  DefaultSite
	// AttachmentModule is the path to ngx_cp_attachment_module.so inside the
	// proxy image. nginx refuses a module built for another nginx version, so
	// this is deliberately explicit rather than discovered at runtime.
	// ACMEUpstream is where a proxy forwards an HTTP-01 challenge: the control
	// plane, which holds the tokens. Centralising it means any node can answer
	// for any domain, so a certificate can be issued while its site is being
	// moved, or served from several proxies at once.
	ACMEUpstream string
	// Resolver is the DNS server nginx uses for names looked up at request
	// time. Docker's embedded resolver by default.
	Resolver string
	// SyslogAddress is where open-appsec sends attack events, as host:port
	// reachable from the proxy.
	SyslogAddress string
	// Exceptions apply to one host, or to every host when HostID is nil.
	Exceptions []WAFException
	CrowdSec   CrowdSecConfig
	// BlockPage replaces the vendor's bare 403 with our own, carrying a
	// reference a visitor can quote.
	BlockPage bool
	// UnblockURL, when set, turns that reference into a link to a form
	// where the person can ask for a review. Empty leaves the page as a
	// statement with nothing to act on.
	UnblockURL string
	// Fleet-wide settings rendered into the main config.
	GlobalAllowlist []string
	TrustedProxies  []string
	// WAFFailOpenMS is how long the attachment may take over a verdict
	// before the request is served anyway. It travels in the bundle so
	// it reaches every node through the one writer, like everything
	// else; 0 leaves whatever the attachment ships with.
	WAFFailOpenMS int

	// WAFFailMode: "closed" refuses what could not be inspected,
	// "open" serves it.
	WAFFailMode   string
	GeoIPDatabase string
	// GeoIPBody is written into the bundle when present. Like certificates,
	// the file has to exist at a stable path before nginx -t runs, because a
	// geoip2 directive is resolved at configuration load time.
	GeoIPBody        []byte
	AttachmentModule string
	// Modules are absolute paths to additional dynamic modules. Alpine's own
	// module conf files use prefix-relative paths and cannot be included from
	// a bundle, so anything needed is listed here explicitly.
	Modules []string
	// ProbePath is the loopback location nginx serves request counters
	// and CrowdSec status on.
	ProbePath string
	ProbePort int
}

// ---------------------------------------------------------------- NPM parity

type Certificate struct {
	ID        int64
	NiceName  string
	Provider  string
	Domains   []string
	CertPath  string // path inside the bundle, as nginx will see it
	KeyPath   string
	ExpiresOn string
	State     string

	// Material. Carried only as far as the renderer, which writes it into the
	// bundle; never serialised into a config file or a log line.
	FullChainPEM string
	KeyPEM       string
}

type AccessListAuth struct {
	Username     string
	PasswordHash string // htpasswd-format hash
}

type AccessListClient struct {
	Address   string
	Directive string // allow | deny
}

// NeedsImplicitDeny reports whether a closing "deny all" has to be added.
//
// A list of allow rules with nothing after it permits everything that did not
// match, which is almost never what someone building an allow-list means. The
// closing deny is therefore added automatically -- but not twice, if they
// already wrote it.
func (a AccessList) NeedsImplicitDeny() bool {
	for _, c := range a.Clients {
		if c.Directive == "deny" && (c.Address == "all" || c.Address == "0.0.0.0/0") {
			return false
		}
	}
	return len(a.Clients) > 0
}

type AccessList struct {
	ID         int64
	Name       string
	SatisfyAny bool
	// PassAuth false strips the Authorization header before proxying, so an
	// upstream never sees the credentials used to get past the gate.
	PassAuth bool
	Auths    []AccessListAuth
	Clients  []AccessListClient
}

// Location routes one path to its own pool.
//
// This was an NPM-parity stub -- a path and a single forward host --
// that nothing ever loaded or rendered, beside a table nothing read. It
// carries a full Upstream now: a path pinned to one machine goes down
// by itself while the rest of the site stays up around it, which hides
// the outage instead of showing it.
type Location struct {
	ID         int64
	Path       string
	MatchType  string // prefix | exact | regex
	Scheme     string
	Upstream   Upstream
	Websockets bool
	Advanced   string
}

type RedirectionHost struct {
	ID                int64
	Domains           []string
	ForwardHTTPCode   int
	ForwardScheme     string // auto | http | https
	ForwardDomainName string
	PreservePath      bool
	Certificate       *Certificate
	SSLForced         bool
	HTTP2             bool
	HSTS              bool
	HSTSSubdomains    bool
	BlockExploits     bool
	AdvancedConfig    string
	Enabled           bool
	// ErrorCodes is set by the renderer; see DefaultSite.ErrorCodes.
	ErrorCodes []int
}

type DeadHost struct {
	ID             int64
	Domains        []string
	Certificate    *Certificate
	SSLForced      bool
	HTTP2          bool
	HSTS           bool
	HSTSSubdomains bool
	AdvancedConfig string
	Enabled        bool
}

type StreamHost struct {
	ID             int64
	IncomingPort   int
	ForwardingHost string
	ForwardingPort int
	TCP            bool
	UDP            bool
	Enabled        bool
}

// DefaultSite is what answers a request for an unknown host. Without one, nginx
// serves whichever server block sorts first, quietly exposing an unrelated site.
type DefaultSite struct {
	Mode     string // 404 | 444 | redirect | html
	Redirect string
	HTML     string
	// ErrorCodes is set by the renderer, not by configuration. Empty when
	// the styled pages were not written, so the config never points at a
	// file that is not there -- an error_page whose target is missing
	// turns a 404 into a 500.
	ErrorCodes []int
}

// WAFException narrows where a protection applies. Conditions are ANDed: a
// request must match all the non-empty ones.
type WAFException struct {
	ID         int64
	HostID     *int64
	Action     string
	URL        string
	SourceIP   string
	ParamName  string
	ParamValue string
	Protection string
}

// CrowdSecConfig is the nginx-side half of reputation blocking. The local API
// address and key reach the proxy through its environment, not through the
// bundle: a bundle is rendered once for a node and sits on disk, and an API
// key does not belong in a file every revision copies around.
type CrowdSecConfig struct {
	Enabled  bool
	ZoneSize string
	TTL      string
	Interval string

	// The inband inspection engine. Separate from Enabled, which is
	// the IP decision poll: a fleet can have reputation without
	// inspection, and inspection is the expensive half.
	AppSecEnabled  bool
	AppSecEndpoint string // host:port of the CrowdSec AppSec listener
	AppSecKey      string // its own bouncer key, revocable separately

	// Where to send a copy of the access log, as host:port, for the
	// scenarios that read log lines rather than single requests.
	// Empty means do not send one, and the log-based collections stay
	// inert -- which is what they were before this existed.
	LogSink string
}
