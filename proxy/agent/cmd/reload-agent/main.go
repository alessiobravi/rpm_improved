// reload-agent runs inside rpm-proxy. It is the only component permitted to
// change what nginx is serving, so every mutation is validate-first, atomic and
// reversible, and no activation succeeds until the WAF is proven to be
// enforcing (ADR-011).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/enrol"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/bundle"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/nginx"
	"github.com/alessiobravi/rpm_improved/proxy/agent/internal/server"
)

// Enrolment runs before anything else and then exits: it is a
// one-shot that a new machine does once, not a mode the agent lives in.
func maybeEnrol(log *slog.Logger) {
	token := os.Getenv("RPM_ENROL_TOKEN")
	core := os.Getenv("RPM_ENROL_CORE")
	dir := os.Getenv("RPM_AGENT_DIR")
	if dir == "" {
		dir = "/etc/rpm/agent"
	}
	if token == "" || core == "" {
		return
	}
	// Already enrolled: a container that restarts must not spend its
	// token again, and the token is single-use anyway.
	if _, err := os.Stat(filepath.Join(dir, "tls.crt")); err == nil {
		log.Info("already enrolled; ignoring RPM_ENROL_TOKEN", "dir", dir)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := enrol.Run(ctx, strings.TrimRight(core, "/"), token, dir); err != nil {
		log.Error("enrolment failed", "err", err)
		os.Exit(1)
	}
	log.Info("enrolled: certificate written", "dir", dir)
}

func main() {
	maybeEnrol(slog.Default())
	var (
		listen      = flag.String("listen", ":9443", "listen address")
		root        = flag.String("root", "/var/lib/rpm", "bundle root")
		nginxBin    = flag.String("nginx", "nginx", "nginx binary")
		nodeID      = flag.String("node-id", hostname(), "node identifier")
		caFile      = flag.String("ca", "", "PEM bundle of CAs permitted to call this agent (required unless -insecure)")
		certFile    = flag.String("cert", "", "server certificate")
		keyFile     = flag.String("key", "", "server private key")
		insecure    = flag.Bool("insecure", false, "serve plain HTTP; development only, never in a deployment")
		keep        = flag.Int("keep", 10, "revisions to retain")
		livePfx     = flag.String("live-prefix", "", "prefix the running nginx was started with")
		liveConf    = flag.String("live-conf", "", "config path the running nginx was started with")
		appsecDir   = flag.String("appsec-policy-dir", "", "directory the open-appsec agent watches; empty disables policy delivery")
		countersURL = flag.String("counters-url", "http://127.0.0.1:8081/__rpm/counters",
			"where nginx reports per-host request counts; loopback only")
		workerUser = flag.String("worker-user", "nginx",
			"account nginx workers run as; files they open must belong to it")
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	bundles := bundle.New(*root)
	if err := bundles.Init(); err != nil {
		log.Error("cannot initialise bundle root", "root", *root, "err", err)
		os.Exit(1)
	}

	srv := &server.Server{
		NodeID: *nodeID, Bundles: bundles, Nginx: nginx.New(*nginxBin),
		Keep: *keep, Log: log,
		LivePrefix: *livePfx, LiveConf: *liveConf,
		AppsecPolicyDir: *appsecDir,
		WorkerUser:      *workerUser,
		CountersURL:     *countersURL,
	}

	// Establish the enforcement baseline before serving status, so a restarted

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if *insecure {
		log.Warn("serving WITHOUT mTLS", "listen", *listen)
		log.Info("reload-agent ready", "node", *nodeID, "root", *root)
		if err := httpSrv.ListenAndServe(); err != nil {
			log.Error("server stopped", "err", err)
			os.Exit(1)
		}
		return
	}

	if *caFile == "" || *certFile == "" || *keyFile == "" {
		log.Error("-ca, -cert and -key are required unless -insecure is set")
		os.Exit(2)
	}
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		log.Error("cannot read CA bundle", "file", *caFile, "err", err)
		os.Exit(1)
	}
	if !pool.AppendCertsFromPEM(pem) {
		log.Error("CA bundle contains no certificates", "file", *caFile)
		os.Exit(1)
	}
	httpSrv.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	}
	log.Info("reload-agent ready", "node", *nodeID, "root", *root, "mtls", true)
	if err := httpSrv.ListenAndServeTLS(*certFile, *keyFile); err != nil {
		log.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}
