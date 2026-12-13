package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func init() {
	register(Spec{
		ID:    "cloudflare",
		Label: "Cloudflare",
		Blurb: "A scoped API token, not the global key. The token needs Zone:DNS:Edit " +
			"on the zones you will issue for, and nothing else.",
		Fields: []Field{
			{Key: "api_token", Label: "API token", Secret: true, Required: true,
				Hint: "Create it under My Profile → API Tokens with the Edit zone DNS template. " +
					"A global API key would also work and is a far worse idea: it can do anything to the account."},
			{Key: "zone_id", Label: "Zone ID", Required: false,
				Hint: "Optional. Left empty, the zone is looked up from the domain, which is " +
					"what you want when one token covers several zones."},
		},
	}, newCloudflare)
}

type cloudflare struct {
	token  string
	zoneID string
	hc     *http.Client
}

func newCloudflare(s map[string]string) (Provider, error) {
	v, err := require(s, "api_token")
	if err != nil {
		return nil, err
	}
	return &cloudflare{
		token:  v["api_token"],
		zoneID: strings.TrimSpace(s["zone_id"]),
		hc:     &http.Client{Timeout: 20 * time.Second},
	}, nil
}

func (c *cloudflare) Name() string { return "Cloudflare" }

const cfAPI = "https://api.cloudflare.com/client/v4"

type cfResp struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

func (c *cloudflare) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, cfAPI+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var r cfResp
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return fmt.Errorf("cloudflare returned %s and a body that is not JSON", resp.Status)
	}
	if !r.Success {
		// Cloudflare's own message is far more useful than anything we
		// could write, so it is passed through rather than summarised.
		msgs := make([]string, 0, len(r.Errors))
		for _, e := range r.Errors {
			msgs = append(msgs, fmt.Sprintf("%d %s", e.Code, e.Message))
		}
		if len(msgs) == 0 {
			msgs = append(msgs, resp.Status)
		}
		return fmt.Errorf("cloudflare refused: %s", strings.Join(msgs, "; "))
	}
	if out != nil && len(r.Result) > 0 {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

// zoneFor finds the zone that holds a name.
//
// Walks UP from the most specific label, so sub.example.com finds the
// example.com zone rather than failing because no zone is named
// "sub.example.com". A token scoped to one zone sees only that zone, which
// is exactly the behaviour we want.
func (c *cloudflare) zoneFor(ctx context.Context, fqdn string) (string, error) {
	if c.zoneID != "" {
		return c.zoneID, nil
	}
	name := strings.TrimSuffix(strings.TrimPrefix(fqdn, "_acme-challenge."), ".")
	labels := strings.Split(name, ".")
	for i := 0; i < len(labels)-1; i++ {
		candidate := strings.Join(labels[i:], ".")
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := c.do(ctx, http.MethodGet, "/zones?name="+candidate, nil, &zones); err != nil {
			return "", err
		}
		if len(zones) > 0 {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("no Cloudflare zone covers %s; check the token has access to it", name)
}

func (c *cloudflare) Present(ctx context.Context, fqdn, value string) error {
	zone, err := c.zoneFor(ctx, fqdn)
	if err != nil {
		return err
	}
	// An earlier failed attempt can leave a record behind. Several TXT
	// records at the same name are legal and the CA accepts any matching
	// one, but they accumulate, so the stale ones go first.
	_ = c.removeMatching(ctx, zone, fqdn, "")
	return c.do(ctx, http.MethodPost, "/zones/"+zone+"/dns_records", map[string]any{
		"type":    "TXT",
		"name":    strings.TrimSuffix(fqdn, "."),
		"content": value,
		"ttl":     60,
	}, nil)
}

func (c *cloudflare) CleanUp(ctx context.Context, fqdn, value string) error {
	zone, err := c.zoneFor(ctx, fqdn)
	if err != nil {
		return err
	}
	return c.removeMatching(ctx, zone, fqdn, value)
}

// removeMatching deletes TXT records at a name. An empty value removes all
// of them, which is what Present wants before publishing a fresh one.
func (c *cloudflare) removeMatching(ctx context.Context, zone, fqdn, value string) error {
	name := strings.TrimSuffix(fqdn, ".")
	var recs []struct {
		ID      string `json:"id"`
		Content string `json:"content"`
	}
	if err := c.do(ctx, http.MethodGet,
		"/zones/"+zone+"/dns_records?type=TXT&name="+name, nil, &recs); err != nil {
		return err
	}
	for _, r := range recs {
		if value != "" && r.Content != value {
			continue
		}
		// Errors are collected, not returned: tidying up must not fail an
		// issuance that otherwise worked.
		_ = c.do(ctx, http.MethodDelete, "/zones/"+zone+"/dns_records/"+r.ID, nil, nil)
	}
	return nil
}
