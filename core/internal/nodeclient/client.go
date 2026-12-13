// Package nodeclient drives a node's reload agent.
package nodeclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const Protocol = 1

type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// Mutual TLS to the agents, when the control plane has been given a
// certificate of its own.
//
// Until this existed the client was plain http.Client with no TLS
// configuration at all, so an agent demanding a client certificate
// could not have been talked to even by the control plane that is
// supposed to own it -- which is why entrypoint.sh fell back to
// -insecure and the link went unauthenticated. SetFleetIdentity is
// called once at startup with the material signed by this tenant's
// fleet CA.
var fleetTLS atomic.Pointer[tls.Config]

// SetFleetIdentity teaches every later client who we are and whom to
// trust. Empty arguments leave plain HTTP in place, which is what a
// single-container deployment reaching its own proxy over loopback
// wants.
func SetFleetIdentity(caPEM, certPEM, keyPEM string) error {
	if caPEM == "" || certPEM == "" || keyPEM == "" {
		return nil
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("the control plane's own certificate is unusable: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return errors.New("the fleet CA certificate is not readable as PEM")
	}
	fleetTLS.Store(&tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS12,
	})
	return nil
}

func New(baseURL string) *Client {
	c := &http.Client{Timeout: 3 * time.Minute}
	// Only for https agents. An http URL carries no certificate to
	// verify, and quietly "upgrading" it would turn a working loopback
	// deployment into a confusing failure.
	if t := fleetTLS.Load(); t != nil && strings.HasPrefix(baseURL, "https://") {
		c.Transport = &http.Transport{TLSClientConfig: t.Clone()}
	}
	return &Client{BaseURL: baseURL, HTTP: c}
}

type Status struct {
	ProtocolMin  int    `json:"protocol_min"`
	ProtocolMax  int    `json:"protocol_max"`
	NodeID       string `json:"node_id"`
	NginxVersion string `json:"nginx_version"`
	CurrentRev   int64  `json:"current_rev"`

	// Absent from an older agent, which is the point: absence means "cannot
	// do it", so no version-to-feature table has to be kept in step here.
	AgentVersion string            `json:"agent_version,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Inventory    map[string]string `json:"inventory,omitempty"`
	Requests     map[string]int64  `json:"requests,omitempty"`
	Metrics      *NodeMetrics      `json:"metrics,omitempty"`
	// WAFModes is the mode actually in force on that node, keyed by domain;
	// the "" key is the default for anything not named.
	WAFModes map[string]string `json:"waf_modes,omitempty"`
}

type ValidateResponse struct {
	Rev    int64  `json:"rev"`
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

type ActivateResponse struct {
	Rev          int64  `json:"rev"`
	OK           bool   `json:"ok"`
	Stage        string `json:"stage"`
	Output       string `json:"output"`
	RolledBackTo int64  `json:"rolled_back_to"`
	DurationMS   int64  `json:"duration_ms"`
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, hdr map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-RPM-Protocol", strconv.Itoa(Protocol))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(raw))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (c *Client) Status(ctx context.Context) (*Status, error) {
	var s Status
	return &s, c.do(ctx, http.MethodGet, "/v1/status", nil, nil, &s)
}

// CheckProtocol refuses to drive a node outside the range we speak, rather than
// shipping a bundle it may misparse (ADR-009 §10.5).
func (c *Client) CheckProtocol(s *Status) error {
	if Protocol < s.ProtocolMin || Protocol > s.ProtocolMax {
		return fmt.Errorf("node speaks protocol %d..%d, we speak %d: upgrade one side before deploying",
			s.ProtocolMin, s.ProtocolMax, Protocol)
	}
	return nil
}

func (c *Client) Stage(ctx context.Context, rev int64, tgz []byte) error {
	return c.do(ctx, http.MethodPost, "/v1/stage", bytes.NewReader(tgz),
		map[string]string{"X-RPM-Rev": strconv.FormatInt(rev, 10)}, nil)
}

func (c *Client) Validate(ctx context.Context, rev int64) (*ValidateResponse, error) {
	body, _ := json.Marshal(map[string]int64{"rev": rev})
	var v ValidateResponse
	return &v, c.do(ctx, http.MethodPost, "/v1/validate", bytes.NewReader(body),
		map[string]string{"Content-Type": "application/json"}, &v)
}

func (c *Client) Activate(ctx context.Context, rev int64) (*ActivateResponse, error) {
	body, _ := json.Marshal(map[string]int64{"rev": rev})
	var a ActivateResponse
	return &a, c.do(ctx, http.MethodPost, "/v1/activate", bytes.NewReader(body),
		map[string]string{"Content-Type": "application/json"}, &a)
}

// NodeMetrics is what a proxy is costing. Nil from an agent that predates
// it, which the panel reports as "not reported" rather than as zero.
type NodeMetrics struct {
	Load1      float64 `json:"load1"`
	Load5      float64 `json:"load5"`
	CPUPercent float64 `json:"cpu_percent"`
	MemUsedMB  int64   `json:"mem_used_mb"`
	MemTotalMB int64   `json:"mem_total_mb"`
	DiskUsedMB int64   `json:"disk_used_mb"`
	DiskFreeMB int64   `json:"disk_free_mb"`
	Uptime     int64   `json:"uptime_seconds"`
	At         string  `json:"at"`
}

// SnippetResult is nginx's verdict on a candidate snippet, with its output
// passed through verbatim. A paraphrase would lose the line number, which is
// the only part anyone acts on.
type SnippetResult struct {
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

func (c *Client) TestSnippet(ctx context.Context, scope, body string) (*SnippetResult, error) {
	req, _ := json.Marshal(map[string]string{"scope": scope, "body": body})
	var out SnippetResult
	err := c.do(ctx, http.MethodPost, "/v1/test-snippet", bytes.NewReader(req),
		map[string]string{"Content-Type": "application/json"}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

type PurgeResult struct {
	OK     bool   `json:"ok"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

func (c *Client) Purge(ctx context.Context, host, path string) (*PurgeResult, error) {
	body, _ := json.Marshal(map[string]string{"host": host, "path": path})
	var out PurgeResult
	err := c.do(ctx, http.MethodPost, "/v1/purge", bytes.NewReader(body),
		map[string]string{"Content-Type": "application/json"}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
