package api

import (
	"strconv"

	"golang.org/x/crypto/bcrypt"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

// hashBasicAuth produces a hash nginx's auth_basic can verify. bcrypt rather
// than APR1 or {SHA}: both of those are unsalted-or-MD5 relics that a modern
// GPU chews through, and musl's crypt() verifies $2a$ natively.
func hashBasicAuth(plain string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(plain), 10)
	return string(h), err
}

type backendView struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Weight int    `json:"weight"`
	Backup bool   `json:"backup"`
	Down   bool   `json:"down"`
}

type hostDetailView struct {
	ID            int64         `json:"id"`
	Domains       []string      `json:"domains"`
	Scheme        string        `json:"scheme"`
	ListenPort    int           `json:"listen_port"`
	Backends      []backendView `json:"backends"`
	BalanceMethod string        `json:"balance_method"`
	Keepalive     int           `json:"keepalive"`
	MaxFails      int           `json:"max_fails"`
	FailTimeoutS  int           `json:"fail_timeout_s"`

	CertificateID   *int64 `json:"certificate_id"`
	CertificateName string `json:"certificate_name,omitempty"`
	AccessListID    *int64 `json:"access_list_id"`
	AccessListName  string `json:"access_list_name,omitempty"`
	CacheName       string `json:"cache_profile_name,omitempty"`
	WAFProfileID    *int64 `json:"waf_profile_id"`
	WAFProfileName  string `json:"waf_profile_name,omitempty"`
	WAFMode         string `json:"waf_mode"`

	SSLForced         bool   `json:"ssl_forced"`
	HTTP2             bool   `json:"http2_support"`
	HSTS              bool   `json:"hsts_enabled"`
	HSTSSubdomains    bool   `json:"hsts_subdomains"`
	Websockets        bool   `json:"websockets"`
	BlockExploits     bool   `json:"block_exploits"`
	ClientMaxBodySize string `json:"client_max_body_size"`
	AdvancedConfig    string `json:"advanced_config"`
	Enabled           bool   `json:"enabled"`

	// Returned so the editor can load them. Omitting a field the form then
	// sends back empty is how an edit silently clears a setting nobody
	// touched.
	CountryMode        string   `json:"country_mode"`
	Countries          []string `json:"countries"`
	Maintenance        bool     `json:"maintenance"`
	MaintenanceMessage string   `json:"maintenance_message"`
	// AttackAlertPerMin raises an alert when this site is hit harder
	// than this in a minute. 0 is off.
	AttackAlertPerMin     int            `json:"attack_alert_per_min"`
	CrowdSecEnabled       bool           `json:"crowdsec_enabled"`
	CSAppSecEnabled       bool           `json:"cs_appsec_enabled"`
	CSSkipPaths           []string       `json:"cs_skip_paths"`
	WAFPresets            []string       `json:"waf_presets"`
	MinConfidenceOverride *string        `json:"min_confidence_override"`
	StatusPublic          bool           `json:"status_public"`
	Traffic               *TrafficView   `json:"traffic,omitempty"`
	CacheProfileID        *int64         `json:"cache_profile_id"`
	Locations             []LocationView `json:"locations"`
	ClientCAID            *int64         `json:"client_ca_id"`
	ClientCertMode        string         `json:"client_cert_mode"`
	ClientCertDepth       int            `json:"client_cert_depth"`
	// The value actually in force, whether it came from the profile or the
	// override, so the form can show what applies without recomputing it.
	EffectiveConfidence string `json:"effective_confidence"`
}

// hostDetail is what the edit form loads. It carries both the identifier and
// the display name for every reference, so the form can render without a
// second round of lookups.
func hostDetail(h model.ProxyHost) hostDetailView {
	v := hostDetailView{
		ID: h.ID, Domains: h.Domains, Scheme: h.Scheme, ListenPort: h.ListenPort,
		BalanceMethod: h.Upstream.BalanceMethod, Keepalive: h.Upstream.Keepalive,
		MaxFails: h.Upstream.MaxFails, FailTimeoutS: h.Upstream.FailTimeoutS,
		WAFProfileName: h.WAFProfileName, WAFMode: h.WAF.Mode,
		SSLForced: h.SSLForced, HTTP2: h.HTTP2, HSTS: h.HSTS, HSTSSubdomains: h.HSTSSubdomains,
		Websockets: h.Websockets, BlockExploits: h.BlockExploits,
		ClientMaxBodySize: h.ClientMaxBodySize, AdvancedConfig: h.AdvancedConfig,
		Enabled:     h.Enabled,
		CountryMode: h.CountryMode, Countries: h.Countries,
		Maintenance: h.Maintenance, MaintenanceMessage: h.MaintenanceMessage,
		AttackAlertPerMin: h.AttackAlertPerMin,
		CrowdSecEnabled:   h.CrowdSecEnabled,
		CSAppSecEnabled:   h.CSAppSecEnabled,
		CSSkipPaths:       h.CSSkipPaths,
		WAFPresets:        h.WAFPresets, MinConfidenceOverride: h.MinConfidenceOverride,
		StatusPublic:        h.StatusPublic,
		Traffic:             trafficView(h.Traffic),
		CacheProfileID:      cacheProfileID(h.Cache),
		Locations:           locationViews(h.Locations),
		ClientCertMode:      clientMode(h.ClientCert),
		ClientCertDepth:     clientDepth(h.ClientCert),
		ClientCAID:          clientCAID(h.ClientCert),
		EffectiveConfidence: h.WAF.MinConfidence,
	}
	if h.WAFProfileID != 0 {
		id := h.WAFProfileID
		v.WAFProfileID = &id
	}
	if v.CountryMode == "" {
		v.CountryMode = "off"
	}
	if v.Countries == nil {
		v.Countries = []string{}
	}
	if v.WAFPresets == nil {
		v.WAFPresets = []string{}
	}
	for _, b := range h.Upstream.Servers {
		v.Backends = append(v.Backends, backendView{
			Host: b.Host, Port: b.Port, Weight: b.Weight, Backup: b.Backup, Down: b.Down})
	}
	if h.Certificate != nil {
		id := h.Certificate.ID
		v.CertificateID, v.CertificateName = &id, h.Certificate.NiceName
	}
	if h.AccessList != nil {
		id := h.AccessList.ID
		v.AccessListID, v.AccessListName = &id, h.AccessList.Name
	}
	if h.Cache != nil {
		v.CacheName = h.Cache.Name
	}
	return v
}

var _ = strconv.Itoa

// The three below report "off" and sensible defaults when no rule is
// attached, so a front end round-tripping a host does not accidentally
// clear something by sending a zero value back.
func clientMode(c *model.ClientCertRule) string {
	if c == nil {
		return "off"
	}
	return c.Mode
}

func clientDepth(c *model.ClientCertRule) int {
	if c == nil {
		return 1
	}
	return c.Depth
}

func clientCAID(c *model.ClientCertRule) *int64 {
	if c == nil {
		return nil
	}
	id := c.CAID
	return &id
}

// cacheProfileID reports which cache profile a host carries.
//
// It was accepted on write, stored, and rendered -- and never returned on
// read, so anything round-tripping a host through the API dropped it.
func cacheProfileID(c *model.CacheProfile) *int64 {
	if c == nil {
		return nil
	}
	id := c.ID
	return &id
}

// LocationView is a routed path as the API reports it.
type LocationView struct {
	ID         int64         `json:"id"`
	Path       string        `json:"path"`
	MatchType  string        `json:"match_type"`
	Scheme     string        `json:"scheme"`
	Balance    string        `json:"balance_method"`
	Websockets bool          `json:"websockets"`
	Advanced   string        `json:"advanced_config"`
	ConnectS   int           `json:"connect_timeout_s"`
	Backends   []backendView `json:"backends"`
}

// locationViews reports the routed paths so a host read back from the
// API can be written straight back. The cache profile taught this
// lesson already: a field accepted on write and absent on read is a
// field every round trip silently drops.
func locationViews(ls []model.Location) []LocationView {
	out := make([]LocationView, 0, len(ls))
	for _, l := range ls {
		v := LocationView{
			ID: l.ID, Path: l.Path, MatchType: l.MatchType, Scheme: l.Scheme,
			Balance: l.Upstream.BalanceMethod, Websockets: l.Websockets,
			Advanced: l.Advanced, ConnectS: l.Upstream.ConnectTimeoutS,
			Backends: make([]backendView, 0, len(l.Upstream.Servers)),
		}
		for _, b := range l.Upstream.Servers {
			v.Backends = append(v.Backends, backendView{
				Host: b.Host, Port: b.Port, Weight: b.Weight, Backup: b.Backup, Down: b.Down})
		}
		out = append(out, v)
	}
	return out
}
