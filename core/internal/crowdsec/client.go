// Package crowdsec talks to a CrowdSec local API.
//
// Two credentials, because the API has two halves. A bouncer key reads
// decisions and nothing else; writing one means registering as a machine and
// exchanging those credentials for a short-lived token. Keeping them apart
// means the key sitting on every proxy cannot ban anyone.
package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Client struct {
	BaseURL    string
	BouncerKey string
	// Machine credentials, for writes.
	MachineID string
	Password  string

	HTTP *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

func New(baseURL, bouncerKey, machineID, password string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		BouncerKey: bouncerKey, MachineID: machineID, Password: password,
		// Bounded: the panel must not hang because the decision service is
		// slow, any more than the proxy does.
		HTTP: &http.Client{Timeout: 8 * time.Second},
	}
}

type Decision struct {
	ID       int64  `json:"id"`
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
	Until    string `json:"until,omitempty"`
	// Filled in by us, not the API.
	Country string `json:"country,omitempty"`
}

// Decisions lists what is currently in force. Uses the bouncer key: this is
// a read, and the panel should not need write credentials to show a list.
func (c *Client) Decisions(ctx context.Context) ([]Decision, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.BaseURL+"/v1/decisions", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Api-Key", c.BouncerKey)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the local API is unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return nil, errors.New("the local API rejected the bouncer key")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the local API returned %s", resp.Status)
	}
	var out []Decision
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	// A null body means "no decisions", which decodes to nil; an empty list
	// reads better everywhere downstream.
	if out == nil {
		out = []Decision{}
	}
	return out, nil
}

// token exchanges machine credentials for a short-lived JWT, reusing it
// until shortly before it expires.
func (c *Client) jwt(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expires.Add(-time.Minute)) {
		return c.token, nil
	}
	if c.MachineID == "" || c.Password == "" {
		return "", errors.New(
			"no machine credentials: the panel can read decisions but not create them. " +
				"Set RPM_CROWDSEC_MACHINE and RPM_CROWDSEC_PASSWORD")
	}
	body, _ := json.Marshal(map[string]string{
		"machine_id": c.MachineID, "password": c.Password,
	})
	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/v1/watchers/login", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("the local API is unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the local API refused the machine credentials (%s)", resp.Status)
	}
	var out struct {
		Code   int    `json:"code"`
		Token  string `json:"token"`
		Expire string `json:"expire"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	c.token = out.Token
	if t, err := time.Parse(time.RFC3339, out.Expire); err == nil {
		c.expires = t
	} else {
		c.expires = time.Now().Add(10 * time.Minute)
	}
	return c.token, nil
}

// Ban creates a decision. CrowdSec has no "add a decision" endpoint: a
// decision belongs to an alert, so one is synthesised. The origin is set to
// this panel so a manual ban is distinguishable from one a scenario made --
// which matters when someone asks why an address was blocked.
func (c *Client) Ban(ctx context.Context, value, duration, reason, actor string) error {
	return c.BanAs(ctx, value, duration, reason, actor, "rpm-improved")
}

// BanAs is Ban with the origin named.
//
// The origin is what the per-source counts group by, so every list
// pushed under one name collapses into a single row and there is no
// way to see, or mute, one of them.
func (c *Client) BanAs(ctx context.Context, value, duration, reason, actor, origin string) error {
	scope, err := scopeOf(value)
	if err != nil {
		return err
	}
	tok, err := c.jwt(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	alert := []map[string]any{{
		"scenario":         reason,
		"scenario_hash":    "",
		"scenario_version": "",
		"message":          fmt.Sprintf("%s (added by %s)", reason, actor),
		"events_count":     1,
		"start_at":         now,
		"stop_at":          now,
		"capacity":         0,
		"leakspeed":        "0",
		"simulated":        false,
		"events":           []any{},
		"remediation":      true,
		"source": map[string]any{
			"scope": scope, "value": value,
		},
		"decisions": []map[string]any{{
			"duration": duration,
			"origin":   origin,
			"scenario": reason,
			"scope":    scope,
			"type":     "ban",
			"value":    value,
		}},
	}}
	body, _ := json.Marshal(alert)
	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/v1/alerts", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("the local API is unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		return fmt.Errorf("the local API refused the ban (%s): %s", resp.Status, strings.TrimSpace(b.String()))
	}
	return nil
}

// Unban removes every decision for a value.
func (c *Client) Unban(ctx context.Context, value string) error {
	tok, err := c.jwt(ctx)
	if err != nil {
		return err
	}
	scope, err := scopeOf(value)
	if err != nil {
		return err
	}
	q := "?scopes=" + scope + "&value=" + value
	req, err := http.NewRequestWithContext(ctx, "DELETE", c.BaseURL+"/v1/decisions"+q, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("the local API is unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("the local API refused the removal (%s)", resp.Status)
	}
	return nil
}

// ValidateTarget is the same check the client performs, exposed so a caller
// can report a bad address as a client error rather than as a failure of the
// decision service. They are different problems and lead to different fixes.
func ValidateTarget(value string) error {
	_, err := scopeOf(value)
	return err
}

// scopeOf decides whether a value is a single address or a range, and
// refuses anything that is neither. A typo silently accepted as a scenario
// name would ban nothing and report success.
func scopeOf(value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", errors.New("an address or range is required")
	}
	if strings.Contains(v, "/") {
		if _, _, err := net.ParseCIDR(v); err != nil {
			return "", fmt.Errorf("%q is not a valid range", value)
		}
		return "Range", nil
	}
	if net.ParseIP(v) == nil {
		return "", fmt.Errorf("%q is not a valid address", value)
	}
	return "Ip", nil
}

// CheckWrite proves the machine credentials work, rather than assuming they
// do because they are set. A present-but-wrong password otherwise looks
// healthy until the first ban fails.
func (c *Client) CheckWrite(ctx context.Context) error {
	_, err := c.jwt(ctx)
	return err
}

// Covers reports whether a CIDR contains an address or range. Used to refuse
// a ban that the allowlist would override anyway.
func Covers(cidr, value string) bool {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	v := strings.TrimSpace(value)
	if i := strings.IndexByte(v, '/'); i >= 0 {
		v = v[:i]
	}
	ip := net.ParseIP(v)
	return ip != nil && n.Contains(ip)
}

// UnbanOrigin removes every decision CrowdSec recorded under one
// origin, optionally narrowed to a single scenario.
//
// This is how a group of bans becomes manageable instead of
// permanent. Decisions live in CrowdSec, not in this panel's
// database, so deleting whatever caused them here leaves them
// running: before per-list origins existed, every push landed under
// "rpm-improved" with only the scenario to say where it came from,
// and nothing could clear one of those groups.
//
// The count comes back so the caller can say what it did. CrowdSec's
// delete endpoint reports it.
func (c *Client) UnbanOrigin(ctx context.Context, origin, scenario string) (int, error) {
	if strings.TrimSpace(origin) == "" {
		return 0, fmt.Errorf("an origin is needed")
	}
	tok, err := c.jwt(ctx)
	if err != nil {
		return 0, err
	}
	q := url.Values{}
	q.Set("origin", origin)
	if s := strings.TrimSpace(scenario); s != "" {
		q.Set("scenario", s)
	}
	req, err := http.NewRequestWithContext(ctx, "DELETE",
		c.BaseURL+"/v1/decisions?"+q.Encode(), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("the local API is unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0, fmt.Errorf("the local API refused the removal (%s)", resp.Status)
	}
	var out struct {
		NbDeleted string `json:"nbDeleted"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	n, _ := strconv.Atoi(out.NbDeleted)
	return n, nil
}
