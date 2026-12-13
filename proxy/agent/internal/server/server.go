// Package server exposes the agent over mTLS HTTP/2 (ADR-005).
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/bundle"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/metrics"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/nginx"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/policy"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/protocol"
)

type Server struct {
	NodeID  string
	Bundles *bundle.Manager
	Nginx   *nginx.Runner
	Keep    int
	Log     *slog.Logger
	// LivePrefix/LiveConf are what the running nginx was started with, so a
	// reload signals the right master.
	LivePrefix string
	LiveConf   string
	// AppsecPolicyDir is the directory the open-appsec agent watches. Empty
	// means the bundle's policy is not delivered and whatever is already there
	// keeps enforcing.
	AppsecPolicyDir string

	// WorkerUser is the account nginx workers run as. Files those workers
	// open -- htpasswd, in particular -- must belong to it.
	WorkerUser string

	// CountersURL is where nginx reports its per-host request counts.
	CountersURL string

	// PurgePort is the ":port" nginx serves hosts on, used to reach the
	// purge location over loopback. Empty means :80.
	PurgePort string

	// Activations are serialised: two concurrent flips would race the symlink
	// and could leave nginx pointing at a half-promoted revision.
	mu sync.Mutex
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.handleStatus)
	mux.HandleFunc("POST /v1/test-snippet", s.testSnippet)
	mux.HandleFunc("POST /v1/purge", s.purge)
	mux.HandleFunc("POST /v1/stage", s.handleStage)
	mux.HandleFunc("POST /v1/validate", s.handleValidate)
	mux.HandleFunc("POST /v1/activate", s.handleActivate)
	mux.HandleFunc("POST /v1/rollback", s.handleRollback)
	return s.withProtocolCheck(mux)
}

// withProtocolCheck refuses a caller outside our supported range with a clear
// message instead of accepting a payload we would misparse (ADR-009 §10.5).
func (s *Server) withProtocolCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get(protocol.HeaderProtocol); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < protocol.VersionMin || n > protocol.VersionMax {
				writeJSON(w, http.StatusBadRequest, protocol.Error{Error: fmt.Sprintf(
					"caller protocol %q unsupported; this agent speaks %d..%d",
					v, protocol.VersionMin, protocol.VersionMax)})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := protocol.Status{
		ProtocolMin: protocol.VersionMin, ProtocolMax: protocol.VersionMax,
		NodeID:       s.NodeID,
		NginxVersion: s.Nginx.Version(r.Context()),
		CurrentRev:   s.Bundles.Current(),
		PreviousRev:  s.Bundles.Previous(),
		StagedRevs:   s.Bundles.Staged(),
		AgentVersion: protocol.AgentVersion,
		Capabilities: protocol.AgentCapabilities,
		Inventory:    s.inventory(),
		WAFModes:     s.observedModes(),
		Requests:     s.requestCounts(r.Context()),
		Metrics:      s.metrics(),
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleStage(w http.ResponseWriter, r *http.Request) {
	rev, err := strconv.ParseInt(r.Header.Get(protocol.HeaderRev), 10, 64)
	if err != nil || rev <= 0 {
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: "missing or invalid " + protocol.HeaderRev})
		return
	}
	defer r.Body.Close()
	if err := s.Bundles.Stage(rev, r.Body); err != nil {
		s.Log.Error("stage failed", "rev", rev, "err", err)
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: err.Error()})
		return
	}
	// Certificates go to their stable directory now, before validation.
	// nginx -t runs against the staging tree but the config names the stable
	// path, so the files have to be in place or every TLS host fails to
	// validate for a reason that has nothing to do with the config.
	if err := s.Bundles.SyncCerts(rev); err != nil {
		s.Log.Error("staging certificates failed", "rev", rev, "err", err)
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: "certificates: " + err.Error()})
		return
	}
	if err := s.Bundles.SyncGeoIP(rev); err != nil {
		s.Log.Error("staging the GeoIP database failed", "rev", rev, "err", err)
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: "geoip: " + err.Error()})
		return
	}
	// Files the workers read must be readable by the worker user before the
	// bundle goes live, or every authenticated request 500s.
	if err := s.Bundles.FixWorkerReadable(rev, s.WorkerUser); err != nil {
		s.Log.Error("setting worker ownership failed", "rev", rev, "err", err)
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: "auth files: " + err.Error()})
		return
	}
	s.Log.Info("staged", "rev", rev)
	writeJSON(w, http.StatusOK, map[string]any{"rev": rev, "staged": true})
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	var req protocol.ValidateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: err.Error()})
		return
	}
	out, ok := s.validate(r.Context(), req.Rev)
	writeJSON(w, http.StatusOK, protocol.ValidateResponse{Rev: req.Rev, OK: ok, Output: out})
}

func (s *Server) validate(ctx context.Context, rev int64) (string, bool) {
	prefix := s.Bundles.StagedPath(rev)
	out, err := s.Nginx.Test(ctx, prefix, prefix+"/nginx.conf")
	if err != nil {
		if nginx.ModuleMismatch(out) {
			out += "\n\n[rpm] A dynamic module was built for a different nginx version. " +
				"nginx refuses to start on a mismatch; rebuild the attachment against this nginx (ADR-007)."
		}
		return out, false
	}
	return out, true
}

func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request) {
	var req protocol.ActivateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.activate(r.Context(), req.Rev, true))
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	var req protocol.ActivateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: err.Error()})
		return
	}
	rev := req.Rev
	if rev == 0 {
		rev = s.Bundles.Previous()
	}
	if rev == 0 {
		writeJSON(w, http.StatusBadRequest, protocol.Error{Error: "no previous revision to roll back to"})
		return
	}
	// A rollback never recursively rolls back: if the previous revision cannot
	// be made to enforce either, that is a human's problem, not a loop.
	writeJSON(w, http.StatusOK, s.activate(r.Context(), rev, false))
}

// activate validates the candidate, flips it in atomically and reloads. Any
// failure after the flip reverts to the revision that was serving.
func (s *Server) activate(ctx context.Context, rev int64, allowRollback bool) protocol.ActivateResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	start := time.Now()
	resp := protocol.ActivateResponse{Rev: rev}
	done := func(stage protocol.Stage, ok bool, out string) protocol.ActivateResponse {
		resp.Stage, resp.OK, resp.Output = stage, ok, out
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}

	// Validate the candidate before anything is touched. A staged revision that
	// has already been activated before has no staging dir; skip in that case.
	if contains(s.Bundles.Staged(), rev) {
		if out, ok := s.validate(ctx, rev); !ok {
			s.Log.Warn("activate refused: candidate failed nginx -t", "rev", rev)
			return done(protocol.StageValidate, false, out)
		}
	}

	prev, err := s.Bundles.Activate(rev)
	if err != nil {
		return done(protocol.StageFlip, false, err.Error())
	}

	man, found := s.Bundles.ReadManifest(rev)
	if !found {
		// Fail safe: a bundle that does not say what it expects is required to
		// prove enforcement anyway.
		s.Log.Warn("bundle has no manifest; requiring enforcement", "rev", rev)
	}
	if err := s.Bundles.SyncPolicy(rev, s.AppsecPolicyDir, man.PolicyFile); err != nil {
		s.Log.Error("policy sync failed", "rev", rev, "err", err)
		return s.revert(ctx, prev, allowRollback, done, protocol.StageFlip,
			"delivering the WAF policy failed: "+err.Error())
	}

	// A proxy that came up before any bundle existed is running the image's
	// own configuration, and `nginx -s reload` re-reads the file nginx was
	// started with. So on a fresh installation the first apply reported
	// success, nginx carried on serving the default, and every request got
	// 404 with nothing to say why. A reload cannot adopt the first bundle;
	// only a restart can.
	if s.LiveConf == "" {
		prefix := filepath.Join(s.Bundles.Root, "current")
		conf := filepath.Join(prefix, "nginx.conf")
		if out, terr := s.Nginx.Test(ctx, prefix, conf); terr != nil {
			s.Log.Error("first bundle does not validate", "rev", rev, "err", terr)
			return s.revert(ctx, prev, allowRollback, done, protocol.StageReload, s.Nginx.Describe(out, terr))
		}
		s.Bundles.Prune(s.Keep)
		s.Log.Info("first bundle activated; restarting nginx to adopt it", "rev", rev)
		// Answer first, then go. The caller is waiting on this response, and
		// a connection that dies mid-reply is reported as a failed apply and
		// rolled back -- undoing the bundle that was just made to work.
		s.restartAfterReply()
		return done(protocol.StageActive, true,
			"first bundle activated; nginx is restarting to serve it")
	}

	out, err := s.Nginx.Reload(ctx, s.LivePrefix, s.LiveConf)
	if err != nil {
		s.Log.Error("reload failed", "rev", rev, "err", err)
		return s.revert(ctx, prev, allowRollback, done, protocol.StageReload, s.Nginx.Describe(out, err))
	}

	s.Bundles.Prune(s.Keep)
	s.Log.Info("activated", "rev", rev, "previous", prev, "ms", time.Since(start).Milliseconds())
	return done(protocol.StageActive, true, out)
}

func (s *Server) revert(ctx context.Context, prev int64, allow bool,
	done func(protocol.Stage, bool, string) protocol.ActivateResponse,
	stage protocol.Stage, msg string) protocol.ActivateResponse {

	if !allow || prev == 0 {
		return done(stage, false, msg+"\n[rpm] no rollback performed")
	}
	if _, err := s.Bundles.Activate(prev); err != nil {
		return done(stage, false, msg+"\n[rpm] ROLLBACK FAILED: "+err.Error())
	}
	if _, err := s.Nginx.Reload(ctx, s.LivePrefix, s.LiveConf); err != nil {
		return done(stage, false, msg+"\n[rpm] ROLLBACK RELOAD FAILED: "+err.Error())
	}
	// A rollback happened, so that is what the stage reports rather than the
	// stage that originally failed: burying it hides that the node moved.
	r := done(protocol.StageRolledBack, false, msg+fmt.Sprintf("\n[rpm] rolled back to revision %d", prev))
	r.RolledBackTo = prev
	return r
}

func contains(xs []int64, x int64) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// inventory hashes each host configuration actually present in the live
// bundle. It reads the files rather than trusting what was last delivered:
// the whole point is to notice when those two differ.
func (s *Server) inventory() map[string]string {
	dir := s.Bundles.CurrentDir()
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(dir, "conf.d"))
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "host-") || !strings.HasSuffix(name, ".conf") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "host-"), ".conf")
		b, err := os.ReadFile(filepath.Join(dir, "conf.d", name))
		if err != nil {
			continue
		}
		sum := sha256.Sum256(b)
		out[id] = hex.EncodeToString(sum[:])[:16]
	}
	return out
}

// observedModes reads the policy that is actually on disk for open-appsec,
// not the copy in the bundle: those are the same file until someone edits one
// of them, and telling them apart is the entire point.
func (s *Server) observedModes() map[string]string {
	if s.AppsecPolicyDir == "" {
		return nil
	}
	obs := policy.Read(filepath.Join(s.AppsecPolicyDir, "local_policy.yaml"))
	if obs.Default == "" && len(obs.ByHost) == 0 {
		return nil
	}
	out := map[string]string{"": obs.Default}
	for h, m := range obs.ByHost {
		out[h] = m
	}
	return out
}

// requestCounts reads the per-host counters nginx keeps in a shared
// dictionary. Over loopback on the probe listener, which is the only port
// that is never published.
func (s *Server) requestCounts(ctx context.Context) map[string]int64 {
	if s.CountersURL == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, "GET", s.CountersURL, nil)
	if err != nil {
		return nil
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// Not an error worth reporting: counters are a nicety, and a status
		// call must not fail because one could not be read.
		return nil
	}
	defer resp.Body.Close()
	var out map[string]int64
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil
	}
	return out
}

// metrics reads the node's own resource use. Measured against the bundle
// root, which is the filesystem that actually fills up here.
func (s *Server) metrics() *protocol.Metrics {
	m := metrics.Read(s.Bundles.Root)
	return &protocol.Metrics{
		Load1: m.Load1, Load5: m.Load5, CPUPercent: m.CPUPercent,
		MemUsedMB: m.MemUsedMB, MemTotalMB: m.MemTotalMB,
		DiskUsedMB: m.DiskUsedMB, DiskFreeMB: m.DiskFreeMB,
		Uptime: m.Uptime, At: m.At,
	}
}

// testSnippet renders a minimal config around a candidate snippet and asks
// the real nginx whether it is valid.
//
// Nothing is installed: the file goes to a temporary prefix and is removed
// whether the test passes or fails. It goes through the same Runner the
// bundle validation uses, so it inherits the -e handling that keeps a test
// from failing on a missing logs/ directory rather than on the snippet.
func (s *Server) testSnippet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Scope string `json:"scope"`
		Body  string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	dir, err := os.MkdirTemp("", "rpm-snippet-")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.RemoveAll(dir)

	// nginx opens its COMPILED-IN access log, logs/access.log relative to
	// the prefix, while parsing -- before it reaches any access_log the
	// config sets. Without this directory a perfectly valid snippet fails
	// on a missing file and the operator is told their snippet is wrong.
	// Runner.Test already handles the equivalent trap for the error log.
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o700); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// The wrapper mirrors where the snippet will actually live. A snippet
	// tested at the wrong nesting level passes here and fails on apply,
	// which is the failure this endpoint exists to prevent.
	var cfg string
	switch in.Scope {
	case "location":
		cfg = "events{}\nhttp{\n server{\n  listen 65535;\n  location / {\n" + in.Body + "\n  }\n }\n}\n"
	case "http":
		cfg = "events{}\nhttp{\n" + in.Body + "\n}\n"
	default: // server
		cfg = "events{}\nhttp{\n server{\n  listen 65535;\n" + in.Body + "\n }\n}\n"
	}
	path := filepath.Join(dir, "test.conf")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out, terr := s.Nginx.Test(r.Context(), dir, path)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     terr == nil,
		"output": out,
	})
}

// purge empties a cache entry, or a whole cache.
//
// Here rather than in the control plane because the cache lives on THIS
// node: there is no shared cache, so a purge has to reach every proxy
// that serves the host. The control plane fans out; each agent empties
// its own.
func (s *Server) purge(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host string `json:"host"`
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if in.Host == "" {
		http.Error(w, "a host is required", http.StatusBadRequest)
		return
	}
	if in.Path == "" {
		in.Path = "/*"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	// Over loopback, with the Host header set, so nginx picks the right
	// server block and therefore the right cache zone.
	url := "http://127.0.0.1" + s.PurgePort + "/__rpm_purge" + in.Path
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	req.Host = in.Host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	// 404 and 412 both mean "nothing was cached under that key", which is
	// a successful purge by any useful definition. 412 is what the module
	// answers for a wildcard that matched nothing -- confirmed by purging
	// the same host on two nodes where only one had a warm cache: the
	// warm one answered 200 and the cold one 412, and swapping which was
	// warm swapped the answers.
	//
	// Without this, a fan-out purge reports failure on every node that
	// happened not to be serving that page, which is most of them.
	ok := resp.StatusCode/100 == 2 ||
		resp.StatusCode == http.StatusNotFound ||
		resp.StatusCode == http.StatusPreconditionFailed
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": ok, "status": resp.StatusCode,
		"detail": strings.TrimSpace(string(body))[:min(200, len(strings.TrimSpace(string(body))))],
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// restartAfterReply ends nginx a moment after the current response has been
// written, so the supervisor starts it again on the bundle that is now in
// place. The entrypoint chooses its configuration at startup; this is what
// makes it choose again.
//
// `restart: unless-stopped` is what carries this out -- it is set on the
// proxy in every compose file here and in the command the enrolment wizard
// hands over, and it is what the agent relies on to come back.
func (s *Server) restartAfterReply() {
	go func() {
		time.Sleep(1500 * time.Millisecond)
		s.Log.Info("ending nginx so it restarts on the bundle")
		if out, err := s.Nginx.Quit(context.Background(), s.LivePrefix, s.LiveConf); err != nil {
			s.Log.Error("could not end nginx; restart the proxy by hand", "err", err, "out", out)
		}
	}()
}
