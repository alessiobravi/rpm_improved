// Package notify delivers alerts.
//
// Email is deliberately NOT implemented, and its absence is reported rather
// than hidden. A certificate-expiry alert that silently goes nowhere is
// worse than no alert at all: it is precisely the case where somebody is
// relying on being told.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type Event struct {
	Kind     string         `json:"kind"`
	Severity string         `json:"severity"` // info | warning | critical
	Title    string         `json:"title"`
	Detail   string         `json:"detail"`
	At       string         `json:"at"`
	Data     map[string]any `json:"data,omitempty"`
}

type Target struct {
	ID     int64
	Name   string
	Kind   string
	Target string
	Secret string
	Events []string
}

// Wants reports whether this target asked for this kind. Empty means
// everything: a target created without thinking about it should receive more
// rather than less.
func (t Target) Wants(kind string) bool {
	if len(t.Events) == 0 {
		return true
	}
	for _, e := range t.Events {
		if e == kind {
			return true
		}
	}
	return false
}

var client = &http.Client{Timeout: 10 * time.Second}

// Send delivers one event. The error is meant to be stored against the
// target: a webhook that has been failing for a week should be visible in
// the panel, not only in a log nobody reads.
// Send delivers one alert through one target, using the relay belonging
// to the organisation the alert is about.
//
// The relay used to be a package variable set at startup, on the stated
// grounds that an installation has exactly one. With an organisation
// per customer that is no longer true, and a global would have meant
// every alert leaving through whichever relay was configured last --
// one customer's mail server, with their from-address, carrying another
// customer's attack reports.
func Send(ctx context.Context, relay SMTP, t Target, e Event) error {
	switch t.Kind {
	case "webhook":
		return sendWebhook(ctx, t, e)
	case "email":
		return sendEmail(ctx, relay, t, e)
	case "telegram":
		return sendTelegram(ctx, t, e)
	}
	return fmt.Errorf("unknown target kind %q", t.Kind)
}

func sendWebhook(ctx context.Context, t Target, e Event) error {
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", t.Target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "rpm-improved")
	if t.Secret != "" {
		// Signed rather than carrying the secret: a shared secret sent in a
		// header is replayable by anyone who sees one request.
		mac := hmac.New(sha256.New, []byte(t.Secret))
		mac.Write(body)
		req.Header.Set("X-RPM-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach %s: %w", Redact(t.Target), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s answered %s", Redact(t.Target), resp.Status)
	}
	return nil
}

// Redact keeps a credential in a webhook URL out of logs and the panel.
// Many services put the token in the path.
func Redact(u string) string {
	i := strings.Index(u, "://")
	if i < 0 {
		return "the target"
	}
	rest := u[i+3:]
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		return u[:i+3] + rest[:j] + "/…"
	}
	return u
}
