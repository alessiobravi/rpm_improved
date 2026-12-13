// Package config reads every environment variable this process honours, in one
// place. Scattered os.Getenv calls are how documentation drifts: a variable
// gets renamed, the .env file keeps the old name, and nothing says a word.
//
// Anything not listed here is not read. If you find a variable in a compose
// file or a document that is not in this file, that variable does nothing.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/notify"
)

type Config struct {
	DSN       string
	Listen    string
	Tenant    string
	LogLevel  string
	UIEnabled bool

	// Whether to ask the public repository for newer releases, and
	// which repository to ask. This is the only request this product
	// makes to a server the operator does not run, so it is one
	// setting away from off.
	// Base64 32 bytes. Encrypts the secrets this product stores:
	// private keys, the ACME account key, two-factor seeds, the relay
	// password, a webhook secret, the MaxMind licence key. Empty
	// leaves them in plaintext, which is what every installation did
	// before this existed.
	// CrowdSec's inband inspection engine, off by default. Separate
	// from the IP decision poll: a fleet can have reputation without
	// inspection, and inspection is the expensive half.
	AppSecEnabled   bool
	AppSecEndpoint  string
	CrowdSecLogSink string
	AppSecKey       string

	DataEncryptionKey string

	UpdateCheck bool
	UpdateRepo  string

	// StatusPageEnabled publishes an unauthenticated /status listing the
	// hosts explicitly marked public. Off by default: a status page that
	// appears the moment the software is installed is a disclosure nobody
	// chose.
	StatusPageEnabled bool
	StatusPageTitle   string

	// UnblockForm publishes an unauthenticated /unblock where someone
	// blocked by mistake can ask for a review. It does not unblock anyone.
	UnblockForm bool

	// UnblockPerHour caps submissions from one address. 0 disables the cap.
	UnblockPerHour int

	// UnblockExpireDays closes unanswered requests. 0 keeps them forever.
	UnblockExpireDays int

	// Retention, in days. 0 keeps that table forever.
	KeepAttacksDays int
	KeepLoginsDays  int
	KeepAuditDays   int
	KeepUnblockDays int
	KeepMetricsDays int
	// UnblockURL is where the refusal page sends someone who wants a
	// review. It must be an address a BLOCKED visitor can still reach,
	// which is rarely the control plane's own address.
	UnblockURL string

	// Brand* rename the panel for a reseller. Attribution is unaffected.
	BrandName       string
	BrandTagline    string
	BrandLogoURL    string
	BrandHideAuthor bool

	OIDC OIDCConfig
	SMTP notify.SMTP
	// TrustProxyHeaders decides whether X-Real-IP is believed on those
	// public pages. Off by default: a self-reported address on an
	// unauthenticated form lets anyone file a request about anyone.
	TrustProxyHeaders bool
	CORSOrigins       []string
	SessionIdle       time.Duration
	SessionMax        time.Duration
	LoginAttempts     int
	LoginLockout      time.Duration
	WebAuthnRPID      string
	WebAuthnOrigin    string

	ACMEEnabled   bool
	ACMEEmail     string
	ACMEDirectory string
	ACMEUpstream  string
	// Resolver nginx uses for runtime name lookups. 127.0.0.11 is Docker's
	// embedded DNS; outside Docker, point it at a real resolver.
	Resolver string

	// EventsListen is where this process receives attack events; EventsTarget
	// is the same endpoint as a PROXY must address it. They differ whenever
	// the control plane binds a wildcard but is reached by name.
	EventsListen string
	EventsTarget string

	CrowdSecEnabled  bool
	CrowdSecZoneSize string
	CrowdSecTTL      string
	CrowdSecInterval string
	// Where the panel reaches the local API, and with what. The bouncer key
	// reads; the machine credentials are needed to create a ban.
	CrowdSecLAPIURL  string
	CrowdSecKey      string
	CrowdSecMachine  string
	CrowdSecPassword string
	BlockPage        bool
}

// Load fails loudly. A misspelled duration that silently becomes a default is
// a setting someone believes is in force and is not.
func Load() (*Config, error) {
	c := &Config{
		DSN:            os.Getenv("RPM_DB_DSN"),
		Listen:         str("RPM_LISTEN", ":8081"),
		Tenant:         str("RPM_TENANT", "default"),
		LogLevel:       strings.ToLower(str("RPM_LOG_LEVEL", "info")),
		WebAuthnRPID:   os.Getenv("RPM_WEBAUTHN_RPID"),
		WebAuthnOrigin: os.Getenv("RPM_WEBAUTHN_ORIGIN"),
	}
	// Enabled independently of the contact address. A CA accepts an account
	// with no contact; you simply get no expiry warnings from them, and this
	// panel raises its own. Requiring an address would mean handing one to a
	// third party just to turn the feature on.
	c.ACMEEnabled = os.Getenv("RPM_ACME_ENABLED") == "true" || os.Getenv("RPM_ACME_EMAIL") != ""
	c.ACMEEmail = strings.TrimSpace(os.Getenv("RPM_ACME_EMAIL"))
	c.ACMEDirectory = str("RPM_ACME_DIRECTORY", "https://acme-v02.api.letsencrypt.org/directory")
	// Where a proxy forwards an HTTP-01 challenge. Reachable from the proxy,
	// not from the internet.
	c.ACMEUpstream = str("RPM_ACME_UPSTREAM", "rpm-core:8081")
	c.Resolver = str("RPM_RESOLVER", "127.0.0.11")
	c.EventsListen = str("RPM_EVENTS_LISTEN", ":1514")
	c.EventsTarget = os.Getenv("RPM_EVENTS_TARGET")
	c.CrowdSecEnabled = os.Getenv("RPM_CROWDSEC_ENABLED") == "true"
	c.CrowdSecZoneSize = str("RPM_CROWDSEC_ZONE", "16M")
	c.CrowdSecTTL = str("RPM_CROWDSEC_TTL", "3600s")
	c.CrowdSecInterval = str("RPM_CROWDSEC_INTERVAL", "10s")
	// On by default: a refusal with no explanation and no reference is the
	// worst experience the product can give someone.
	c.BlockPage = os.Getenv("RPM_BLOCK_PAGE") != "false"
	c.CrowdSecLAPIURL = os.Getenv("RPM_CROWDSEC_LAPI_URL")
	c.CrowdSecKey = os.Getenv("RPM_CROWDSEC_BOUNCER_KEY")
	c.CrowdSecMachine = os.Getenv("RPM_CROWDSEC_MACHINE")
	c.CrowdSecPassword = os.Getenv("RPM_CROWDSEC_PASSWORD")

	var err error

	// Absent means enabled: the interface is the default experience, and a
	// typo in this variable must not silently take the panel away.
	c.UIEnabled = os.Getenv("RPM_UI_ENABLED") != "false"
	c.AppSecEnabled = os.Getenv("APPSEC_ENABLED") == "true"
	c.AppSecEndpoint = os.Getenv("RPM_APPSEC_ENDPOINT")
	if c.AppSecEndpoint == "" {
		c.AppSecEndpoint = "crowdsec:7422"
	}
	c.AppSecKey = os.Getenv("APPSEC_BOUNCER_KEY")
	// Where the proxy sends a copy of its access log for the scenarios
	// that read log lines. Defaults to the engine's syslog port on the
	// same name the decision poll already uses; "off" sends nothing,
	// and then the log-based collections do nothing, which is what they
	// did before this existed.
	c.CrowdSecLogSink = os.Getenv("RPM_CROWDSEC_LOG_SINK")
	switch c.CrowdSecLogSink {
	case "off", "false", "none":
		c.CrowdSecLogSink = ""
	case "":
		if c.CrowdSecEnabled {
			c.CrowdSecLogSink = "crowdsec:514"
		}
	}
	c.DataEncryptionKey = os.Getenv("DATA_ENCRYPTION_KEY")
	c.UpdateCheck = os.Getenv("RPM_UPDATE_CHECK") != "false"
	c.UpdateRepo = os.Getenv("RPM_UPDATE_REPO")
	if c.UpdateRepo == "" {
		c.UpdateRepo = "alessiobravi/rpm_improved"
	}
	c.StatusPageEnabled = os.Getenv("RPM_STATUS_PAGE") == "true"
	c.StatusPageTitle = os.Getenv("RPM_STATUS_PAGE_TITLE")
	c.UnblockForm = os.Getenv("RPM_UNBLOCK_FORM") == "true"

	// How long personal data is kept. An address is personal data,
	// and this records one for every attack, sign-in attempt and
	// unblock request; nothing aged them out because no table had a
	// delete path. 0 keeps a table forever, deliberately.
	if c.KeepAttacksDays, err = num("RPM_KEEP_ATTACKS_DAYS", 90); err != nil {
		return nil, err
	}
	if c.KeepLoginsDays, err = num("RPM_KEEP_LOGINS_DAYS", 90); err != nil {
		return nil, err
	}
	// Longer: an audit trail is usually the thing an investigation
	// needs, and it records operators rather than visitors.
	if c.KeepAuditDays, err = num("RPM_KEEP_AUDIT_DAYS", 365); err != nil {
		return nil, err
	}
	if c.KeepUnblockDays, err = num("RPM_KEEP_UNBLOCK_DAYS", 90); err != nil {
		return nil, err
	}
	if c.KeepMetricsDays, err = num("RPM_KEEP_METRICS_DAYS", 30); err != nil {
		return nil, err
	}
	// An unauthenticated form needs a ceiling. Five an hour is enough
	// for somebody retrying honestly and far short of useful for
	// anyone filling the queue on purpose.
	if c.UnblockPerHour, err = num("RPM_UNBLOCK_PER_HOUR", 5); err != nil {
		return nil, err
	}
	// An unanswered request is a promise nobody kept; it should lapse
	// rather than sit open forever making the queue worth ignoring.
	if c.UnblockExpireDays, err = num("RPM_UNBLOCK_EXPIRE_DAYS", 5); err != nil {
		return nil, err
	}
	c.UnblockURL = os.Getenv("RPM_UNBLOCK_URL")
	c.BrandName = os.Getenv("RPM_BRAND_NAME")
	c.BrandTagline = os.Getenv("RPM_BRAND_TAGLINE")
	c.BrandLogoURL = os.Getenv("RPM_BRAND_LOGO_URL")
	c.BrandHideAuthor = os.Getenv("RPM_BRAND_HIDE_AUTHOR") == "true"
	c.SMTP = loadSMTP()
	c.OIDC = loadOIDC()
	if err := c.OIDC.Validate(); err != nil {
		return nil, err
	}
	c.TrustProxyHeaders = os.Getenv("RPM_TRUST_PROXY_HEADERS") == "true"

	if o := strings.TrimSpace(os.Getenv("RPM_CORS_ORIGINS")); o != "" {
		for _, s := range strings.Split(o, ",") {
			s = strings.TrimSpace(strings.TrimRight(s, "/"))
			if s == "" {
				continue
			}
			if s == "*" {
				return nil, fmt.Errorf("RPM_CORS_ORIGINS: \"*\" cannot be used with credentials; name the origins")
			}
			if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
				return nil, fmt.Errorf("RPM_CORS_ORIGINS: %q needs a scheme, for example https://%s", s, s)
			}
			c.CORSOrigins = append(c.CORSOrigins, s)
		}
	}
	if c.SessionIdle, err = dur("RPM_SESSION_IDLE", 2*time.Hour); err != nil {
		return nil, err
	}
	if c.SessionMax, err = dur("RPM_SESSION_MAX", 12*time.Hour); err != nil {
		return nil, err
	}
	if c.SessionMax < c.SessionIdle {
		return nil, fmt.Errorf("RPM_SESSION_MAX (%s) is shorter than RPM_SESSION_IDLE (%s), so the idle timeout could never be reached",
			c.SessionMax, c.SessionIdle)
	}
	if c.LoginAttempts, err = num("RPM_LOGIN_MAX_ATTEMPTS", 8); err != nil {
		return nil, err
	}
	if c.LoginLockout, err = dur("RPM_LOGIN_LOCKOUT", 15*time.Minute); err != nil {
		return nil, err
	}
	if c.ACMEEmail != "" && !strings.Contains(c.ACMEEmail, "@") {
		return nil, fmt.Errorf("RPM_ACME_EMAIL: %q is not an email address; the CA sends expiry warnings there", c.ACMEEmail)
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return nil, fmt.Errorf("RPM_LOG_LEVEL: %q is not one of debug, info, warn, error", c.LogLevel)
	}
	// Both or neither: one alone is a half-configured ceremony that fails with
	// an error pointing at the browser rather than at this file.
	if (c.WebAuthnRPID == "") != (c.WebAuthnOrigin == "") {
		return nil, fmt.Errorf("RPM_WEBAUTHN_RPID and RPM_WEBAUTHN_ORIGIN must be set together, or neither")
	}
	return c, nil
}

func str(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func dur(k string, d time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return d, nil
	}
	p, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a duration; write it like 30m, 8h or 168h", k, v)
	}
	if p <= 0 {
		return 0, fmt.Errorf("%s must be greater than zero", k)
	}
	return p, nil
}

func num(k string, d int) (int, error) {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return d, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s: %q is not a whole number", k, v)
	}
	return n, nil
}

// OIDCConfig is single sign-on. Entirely optional: with no issuer set,
// the routes are not registered at all rather than existing and failing.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	GroupsClaim  string
	// RoleMap is "group=role,group=role", lower-cased on both sides.
	RoleMap      map[string]string
	DefaultRoles []string
	AllowSignup  bool
	Label        string
	// AllowInsecureIssuer permits a plain-http issuer that is not on
	// loopback. Real reasons exist -- a private link, a service mesh that
	// terminates TLS, a lab -- but on an ordinary network it exposes the
	// client secret and every ID token, so it is never implied and is
	// warned about on every start.
	AllowInsecureIssuer bool
}

// Enabled reports whether enough is configured to try.
func (o OIDCConfig) Enabled() bool { return o.Issuer != "" }

// Validate refuses a half-configuration at startup rather than at the
// moment somebody tries to sign in.
func (o OIDCConfig) Validate() error {
	if !o.Enabled() {
		return nil
	}
	switch {
	case o.ClientID == "":
		return fmt.Errorf("RPM_OIDC_ISSUER is set but RPM_OIDC_CLIENT_ID is not")
	case o.RedirectURL == "":
		return fmt.Errorf("RPM_OIDC_ISSUER is set but RPM_OIDC_REDIRECT_URL is not; " +
			"it must exactly match a redirect URI registered with the provider")
	case !strings.HasPrefix(o.Issuer, "https://") && !strings.HasPrefix(o.Issuer, "http://"):
		return fmt.Errorf("RPM_OIDC_ISSUER must be a URL, and it must be the issuer " +
			"exactly as the provider states it -- not the authorization endpoint")
	case strings.HasPrefix(o.Issuer, "http://") && !isLoopback(o.Issuer) && !o.AllowInsecureIssuer:
		return fmt.Errorf("RPM_OIDC_ISSUER is plain http to a non-loopback address: " +
			"the client secret and every ID token would cross the network in the clear. " +
			"Use https, or set RPM_OIDC_ALLOW_INSECURE_ISSUER=true if the link really is " +
			"private and you accept that")
	}
	return nil
}

func isLoopback(u string) bool {
	return strings.Contains(u, "://127.0.0.1") || strings.Contains(u, "://localhost") ||
		strings.Contains(u, "://[::1]")
}

func loadOIDC() OIDCConfig {
	o := OIDCConfig{
		Issuer:              strings.TrimRight(os.Getenv("RPM_OIDC_ISSUER"), "/"),
		ClientID:            os.Getenv("RPM_OIDC_CLIENT_ID"),
		ClientSecret:        os.Getenv("RPM_OIDC_CLIENT_SECRET"),
		RedirectURL:         os.Getenv("RPM_OIDC_REDIRECT_URL"),
		GroupsClaim:         envOr("RPM_OIDC_GROUPS_CLAIM", "groups"),
		AllowSignup:         os.Getenv("RPM_OIDC_ALLOW_SIGNUP") == "true",
		AllowInsecureIssuer: os.Getenv("RPM_OIDC_ALLOW_INSECURE_ISSUER") == "true",
		Label:               envOr("RPM_OIDC_LABEL", "single sign-on"),
		RoleMap:             map[string]string{},
	}
	o.Scopes = splitList(envOr("RPM_OIDC_SCOPES", "openid,profile,email"))
	o.DefaultRoles = splitList(os.Getenv("RPM_OIDC_DEFAULT_ROLES"))
	for _, pair := range splitList(os.Getenv("RPM_OIDC_ROLE_MAP")) {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		o.RoleMap[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
	}
	return o
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// loadSMTP reads the mail relay. Unset means email targets refuse rather
// than silently dropping an alert.
func loadSMTP() notify.SMTP {
	port, _ := strconv.Atoi(os.Getenv("RPM_SMTP_PORT"))
	s := notify.SMTP{
		Host:     strings.TrimSpace(os.Getenv("RPM_SMTP_HOST")),
		Port:     port,
		Username: os.Getenv("RPM_SMTP_USERNAME"),
		Password: os.Getenv("RPM_SMTP_PASSWORD"),
		From:     strings.TrimSpace(os.Getenv("RPM_SMTP_FROM")),
		HELO:     strings.TrimSpace(os.Getenv("RPM_SMTP_HELO")),
		Implicit: os.Getenv("RPM_SMTP_TLS") == "implicit",
		// STARTTLS unless explicitly turned off. The default has to be
		// the safe one: a relay reached in the clear exposes the
		// password and every alert.
		StartTLS:           os.Getenv("RPM_SMTP_TLS") != "none" && os.Getenv("RPM_SMTP_TLS") != "implicit",
		InsecureSkipVerify: os.Getenv("RPM_SMTP_INSECURE") == "true",
	}
	return s
}
