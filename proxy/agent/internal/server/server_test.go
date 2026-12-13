package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/bundle"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/nginx"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/protocol"
)

// fakeNginx stands in for the real binary: `-t` and `-s reload` succeed.
func fakeNginx(t *testing.T, ok bool) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "nginx")
	script := "#!/bin/sh\nexit 0\n"
	if !ok {
		script = "#!/bin/sh\necho 'nginx: [emerg] simulated failure' >&2\nexit 1\n"
	}
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func bundleTGZ(t *testing.T, extra map[string]string) io.Reader {
	t.Helper()
	files := map[string]string{"nginx.conf": "events{}\nhttp{}\n"}
	for k, v := range extra {
		files[k] = v
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return bytes.NewReader(buf.Bytes())
}

type harness struct {
	srv     http.Handler
	bundles *bundle.Manager
}

func newHarness(t *testing.T, nginxOK bool) *harness {
	t.Helper()
	m := bundle.New(t.TempDir())
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	s := &Server{
		NodeID:  "test",
		Bundles: m,
		Nginx:   nginx.New(fakeNginx(t, nginxOK)),
		Keep:    5,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return &harness{srv: s.Handler(), bundles: m}
}

func (h *harness) stage(t *testing.T, rev int64, extra ...map[string]string) {
	t.Helper()
	var ex map[string]string
	if len(extra) > 0 {
		ex = extra[0]
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/stage", bundleTGZ(t, ex))
	req.Header.Set(protocol.HeaderRev, strconv.FormatInt(rev, 10))
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stage rev %d: %d %s", rev, rec.Code, rec.Body)
	}
}

func (h *harness) activate(t *testing.T, rev int64) protocol.ActivateResponse {
	t.Helper()
	body, _ := json.Marshal(protocol.ActivateRequest{Rev: rev})
	req := httptest.NewRequest(http.MethodPost, "/v1/activate", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	var out protocol.ActivateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode activate response: %v (%s)", err, rec.Body)
	}
	return out
}

func TestActivateRefusesCandidateThatFailsNginxTest(t *testing.T) {
	h := newHarness(t, false) // nginx -t fails
	h.stage(t, 1)
	got := h.activate(t, 1)
	if got.OK {
		t.Fatal("activated a candidate that failed nginx -t")
	}
	if got.Stage != protocol.StageValidate {
		t.Fatalf("stage = %q, want %q", got.Stage, protocol.StageValidate)
	}
	if h.bundles.Current() != 0 {
		t.Fatalf("current = %d, want 0 -- nothing should have been flipped", h.bundles.Current())
	}
}

func TestRejectsUnsupportedProtocolVersion(t *testing.T) {
	h := newHarness(t, true)
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Header.Set(protocol.HeaderProtocol, strconv.Itoa(protocol.VersionMax+1))
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for an unsupported protocol version", rec.Code)
	}
}

// Activation with no WAF involved at all: validate, flip, reload, done.
func TestActivateFlipsAndReloads(t *testing.T) {
	h := newHarness(t, true)
	h.stage(t, 1)
	got := h.activate(t, 1)
	if !got.OK || got.Stage != protocol.StageActive {
		t.Fatalf("activate = %+v, want OK at stage active", got)
	}
	if h.bundles.Current() != 1 {
		t.Fatalf("current = %d, want 1", h.bundles.Current())
	}
}
