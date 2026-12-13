package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/alessiobravi/rpm_improved/core/internal/render"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The CrowdSec container is the only place cscli runs, so enrolling
// the console and installing collections cannot be done from here
// over the LAPI -- there is no API for either. What rpm-core can do
// is say what it wants, on a volume that container also mounts, in
// exactly the shape it already uses to hand the WAF its policy.
//
// RPM_CROWDSEC_CTL_DIR is where that goes. Unset, this does nothing
// and the container keeps using its COLLECTIONS variable, so an
// installation that has not added the volume is unaffected.

type csDesired struct {
	EnrollKey   string   `json:"enroll_key"`
	EnrollName  string   `json:"enroll_name"`
	Collections []string `json:"collections"`
	WrittenAt   string   `json:"written_at"`
	// Set when the operator asks to enroll without a key. The watcher
	// runs it once per distinct value and hands back the link.
	QuickRequested string `json:"quick_requested,omitempty"`
	// Set when the operator asks the container to restart itself.
	RestartRequested string `json:"restart_requested,omitempty"`
	// The rendered AppSec exemption config, base64, or "" for none.
	//
	// Not a plain JSON string: Go escapes & as \u0026, so the
	// filter's && reached the container as literal \u0026\u0026 and
	// CrowdSec refused to compile it. Carrying YAML through JSON
	// escaping and then shell printf is a class of bug rather than
	// one, and base64 has no escaping to get wrong.
	CRSConfigB64 string `json:"crs_config_b64,omitempty"`
}

type csState struct {
	EnrolledAt      string `json:"enrolled_at"`
	AppliedAt       string `json:"applied_at"`
	LastError       string `json:"last_error"`
	QuickURL        string `json:"quick_url"`
	QuickExpiresAt  string `json:"quick_expires_at"`
	ConsoleEnrolled string `json:"console_enrolled"`
}

// WriteCrowdSecDesired puts the current settings where the CrowdSec
// container's watcher will find them.
// quickWanted carries a request through to the next write. It is a
// moment, not a setting, so it does not belong in the database.
var quickWanted string

// restartWanted is the same, for a restart asked from the panel.
var restartWanted string

// quickAskedAt is when the link was requested. The link lasts
// fifteen minutes from then, and working that out here rather than in
// the container's shell avoids depending on a date(1) that busybox
// does not have -- the first version did, and silently produced no
// expiry at all.
var quickAskedAt time.Time

// RequestQuickEnroll asks the container for a one-time console link.
func (s *Service) RequestQuickEnroll(ctx context.Context, tenant int64) error {
	quickAskedAt = time.Now().UTC()
	quickWanted = quickAskedAt.Format(time.RFC3339Nano)
	return s.WriteCrowdSecDesired(ctx, tenant)
}

// RequestRestart asks the container to restart itself. There is no
// docker socket and there should not be: the watcher ends PID 1, and
// the restart policy in the compose file brings it back.
func (s *Service) RequestRestart(ctx context.Context, tenant int64) error {
	restartWanted = time.Now().UTC().Format(time.RFC3339Nano)
	return s.WriteCrowdSecDesired(ctx, tenant)
}

// QuickExpiry is when the outstanding link stops working, or the zero
// time when there is none.
func (s *Service) QuickExpiry() string {
	if quickAskedAt.IsZero() {
		return ""
	}
	return quickAskedAt.Add(15 * time.Minute).Format(time.RFC3339)
}

func (s *Service) WriteCrowdSecDesired(ctx context.Context, tenant int64) error {
	dir := os.Getenv("RPM_CROWDSEC_CTL_DIR")
	if dir == "" {
		return nil
	}
	c, err := s.Store.CSConsoleGet(ctx, tenant)
	if err != nil {
		return err
	}
	key, err := s.Store.CSConsoleKey(ctx, tenant)
	if err != nil {
		return err
	}
	// Exemptions, rendered. Empty when there are none, which leaves
	// the stock config in place rather than interposing an empty one.
	exs, err := s.Store.CRSExemptions(ctx, tenant)
	if err != nil {
		return err
	}
	ren := make([]render.CRSExemption, 0, len(exs))
	for _, e := range exs {
		if !e.Enabled {
			continue
		}
		ren = append(ren, render.CRSExemption{
			RuleID: e.RuleID, Band: e.Band, Host: e.Host,
			PathPrefix: e.PathPrefix, Reason: e.Reason,
		})
	}

	body, err := json.MarshalIndent(csDesired{
		EnrollKey:        key,
		EnrollName:       c.EnrollName,
		Collections:      c.Collections,
		WrittenAt:        time.Now().UTC().Format(time.RFC3339Nano),
		QuickRequested:   quickWanted,
		RestartRequested: restartWanted,
		CRSConfigB64:     encodeCRS(render.RenderCRSExemptions(ren)),
	}, "", "  ")
	if err != nil {
		return err
	}
	if mkerr := os.MkdirAll(dir, 0o700); mkerr != nil {
		return mkerr
	}
	// Written beside and renamed: the watcher must never read half a
	// file, and it polls rather than waits for a signal.
	tmp := filepath.Join(dir, ".desired.json.tmp")
	if werr := os.WriteFile(tmp, body, 0o600); werr != nil {
		return werr
	}
	return os.Rename(tmp, filepath.Join(dir, "desired.json"))
}

// ReadCrowdSecState reports back what the container managed to do.
func (s *Service) ReadCrowdSecState() csState {
	dir := os.Getenv("RPM_CROWDSEC_CTL_DIR")
	if dir == "" {
		return csState{}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return csState{}
	}
	var st csState
	if json.Unmarshal(raw, &st) != nil {
		return csState{}
	}
	return st
}

// CrowdSecControllable reports whether the control volume is mounted,
// so the panel can say "set this in compose" instead of offering a
// field that silently does nothing.
func (s *Service) CrowdSecControllable() bool {
	return os.Getenv("RPM_CROWDSEC_CTL_DIR") != ""
}

// CSCollection is one entry from the CrowdSec hub.
type CSCollection struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Installed   bool   `json:"installed"`
}

// CrowdSecCollections reads what the container last saw on the hub.
//
// These are parsers and scenarios, free and listable with no account
// -- not the console's blocklist catalogue, which is a different
// thing and arrives as decision origins once an engine is enrolled.
// Conflating the two is confusing, so the panel names them apart.
func (s *Service) CrowdSecCollections() []CSCollection {
	dir := os.Getenv("RPM_CROWDSEC_CTL_DIR")
	if dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "collections.json"))
	if err != nil {
		return nil
	}
	var doc struct {
		Collections []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Status      string `json:"status"`
		} `json:"collections"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	out := make([]CSCollection, 0, len(doc.Collections))
	for _, c := range doc.Collections {
		if !usableHere(c.Name) {
			continue
		}
		out = append(out, CSCollection{
			Name: c.Name, Description: c.Description,
			// cscli says "enabled" for what is installed locally.
			Installed: strings.Contains(c.Status, "enabled"),
		})
	}
	return out
}

// usableHere keeps the collections this deployment can actually feed.
//
// A collection is parsers and scenarios, and a parser needs the log it
// was written for. This installation produces exactly two streams: the
// requests the proxy forwards for inspection, and the proxy's own
// access log. Everything else the hub offers -- sshd, mysql, postfix,
// smb, the mail servers, the home-automation boxes -- parses a log
// that does not exist here.
//
// The whole hub was offered before this. An operator switched on
// crowdsecurity/nginx and crowdsecurity/base-http-scenarios, which ARE
// right for a reverse proxy, and they sat inert because nothing fed
// them -- and alongside them sat dozens that could never work at all.
// A list that offers what cannot work teaches nobody which is which.
//
// Deliberately a prefix list rather than a guess at intent: a new
// http-* collection appears and is offered, a new sshd one is not.
func usableHere(name string) bool {
	n := strings.ToLower(strings.TrimPrefix(name, "crowdsecurity/"))

	// Fed by the right acquisition and still unable to act.
	//
	// A bot challenge is not a verdict this proxy can carry out. It
	// needs the remediation component to serve an interstitial and
	// handle the callback; ours answers CrowdSec through auth_request,
	// whose whole contract is allow or refuse. There is no challenge
	// handling in the proxy, and the engine's own counters agree --
	// Ch. Requested, Ch. Accepted, Ch. Rejected all empty. Offering
	// these installs rules whose answer nothing reads.
	//
	// If the proxy ever learns to serve a challenge, delete this case
	// rather than working around it.
	if strings.HasPrefix(n, "appsec-bot-challenge") {
		return false
	}

	// Parses Nginx Proxy Manager's own log format, which this proxy
	// does not emit -- crowdsecurity/nginx already reads what it does.
	// It would sit installed, matching nothing.
	if n == "nginx-proxy-manager" {
		return false
	}

	switch {
	case strings.HasPrefix(n, "nginx"),
		strings.HasPrefix(n, "http-"),
		strings.HasPrefix(n, "base-http"),
		strings.HasPrefix(n, "appsec-"),
		strings.HasPrefix(n, "syslog-"),
		strings.HasPrefix(n, "whitelist"):
		return true
	}
	return false
}

// GeocoderBase is the place-name lookup service, or "" when the
// operator has switched it off. Overridable so an installation that
// must not talk to OpenStreetMap can point it at its own Nominatim.
func (s *Service) GeocoderBase() string {
	v := os.Getenv("RPM_GEOCODER")
	switch v {
	case "off", "false", "none":
		return ""
	case "":
		return "https://nominatim.openstreetmap.org"
	default:
		return strings.TrimRight(v, "/")
	}
}

// encodeCRS base64s the rendered config, or returns "" for none so
// the watcher leaves the stock configuration alone.
func encodeCRS(y string) string {
	if y == "" {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte(y))
}
