package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func init() {
	register(Spec{
		ID:    "webhook",
		Label: "Webhook (your own script)",
		Blurb: "Calls an endpoint you run, which makes the DNS change however you like. " +
			"The escape hatch for a provider nobody has written yet, and for DNS that " +
			"is only reachable from inside your network.",
		Fields: []Field{
			{Key: "url", Label: "Endpoint URL", Required: true,
				Hint: "Receives a POST with {action, fqdn, value}, where action is present or cleanup. " +
					"Answer 2xx once the record is live."},
			{Key: "auth_header", Label: "Authorization header", Secret: true, Required: false,
				Hint: "Sent verbatim as Authorization. Use one unless the endpoint is on loopback: " +
					"anything that can call it can change your DNS."},
		},
	}, newWebhook)
}

type webhook struct {
	url, auth string
	hc        *http.Client
}

func newWebhook(s map[string]string) (Provider, error) {
	v, err := require(s, "url")
	if err != nil {
		return nil, err
	}
	u := v["url"]
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return nil, fmt.Errorf("the endpoint URL must start with http:// or https://")
	}
	return &webhook{
		url:  u,
		auth: strings.TrimSpace(s["auth_header"]),
		hc:   &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (w *webhook) Name() string { return "Webhook" }

func (w *webhook) Present(ctx context.Context, fqdn, value string) error {
	return w.call(ctx, "present", fqdn, value)
}

func (w *webhook) CleanUp(ctx context.Context, fqdn, value string) error {
	return w.call(ctx, "cleanup", fqdn, value)
}

func (w *webhook) call(ctx context.Context, action, fqdn, value string) error {
	b, _ := json.Marshal(map[string]string{"action": action, "fqdn": fqdn, "value": value})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if w.auth != "" {
		req.Header.Set("Authorization", w.auth)
	}
	resp, err := w.hc.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		// The endpoint's own body, truncated. Whoever wrote it knows more
		// about what went wrong than we do.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("the webhook answered %s: %s", resp.Status, msg)
	}
	return nil
}
