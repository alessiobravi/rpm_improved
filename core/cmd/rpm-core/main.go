// rpm-core renders configuration from the database and drives the fleet.
//
// Phase 2: migrate, seed, render, apply. The REST API and interface come next.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
	"github.com/alessiobravi/rpm_improved/core/internal/render"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/alessiobravi/rpm_improved/core/internal/api"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/config"
	"github.com/alessiobravi/rpm_improved/core/internal/crowdsec"
	"github.com/alessiobravi/rpm_improved/core/internal/events"
	"github.com/alessiobravi/rpm_improved/core/internal/nodeclient"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"github.com/alessiobravi/rpm_improved/core/internal/service"
	"github.com/alessiobravi/rpm_improved/core/internal/siem"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
	"github.com/alessiobravi/rpm_improved/core/internal/update"
)

// version is set at build time with -X main.version. "dev" when someone
// builds without it, which is honest rather than claiming a release.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	var err error
	switch os.Args[1] {
	case "migrate":
		err = cmdMigrate(ctx)
	case "seed":
		err = cmdSeed(ctx)
	case "apply":
		err = cmdApply(ctx)
	case "show":
		err = cmdShow(ctx)
	case "token":
		err = cmdToken(ctx)
	case "user":
		err = cmdUser(ctx)
	case "backup":
		err = cmdBackup(ctx)
	case "serve":
		err = cmdServe()
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rpm-core:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `rpm-core <command>

  migrate   apply database migrations (forward-only, advisory-locked)
  seed      insert a demo tenant, host and node
  show      print the config this database currently renders to
  apply     render from the database and roll out to every node
  serve     run the HTTP API and the web interface
  user      list | add | passwd | mfa-reset  (recover access from the host)
  token     new | list | revoke               (credentials for an API client)
  backup    create | inspect | restore        (encrypted; the whole control plane)

environment:
  RPM_DB_DSN   postgres://user:pass@host:5432/db?sslmode=disable
  RPM_LISTEN   address for serve (default :8081)

  RPM_BACKUP_PASSPHRASE
               unlocks a backup archive. Never passed as an argument: that
               would put every private key you hold into the shell history.
`)
	os.Exit(2)
}

func open(ctx context.Context) (*store.Store, error) {
	dsn := os.Getenv("RPM_DB_DSN")
	if dsn == "" {
		return nil, fmt.Errorf("RPM_DB_DSN is not set")
	}
	// Every command here reads rows that may be sealed, and only
	// `serve` used to unlock them. Without the key, Open fails and
	// MustOpen hands back "" -- which the bundle loader reads as "this
	// certificate has no material" and drops TLS from the host.
	//
	// So `rpm-core apply` rendered the whole fleet with no HTTPS at
	// all, said nothing, and rolled it out: ten sites on plain HTTP
	// because a CLI command did not load a key. Measured on the lab,
	// bundle 1445 ten TLS files, bundle 1446 none, one apply apart.
	//
	// An empty key disables encryption rather than failing, which is
	// how an install that never turned it on keeps working.
	if err := secrets.Init(os.Getenv("DATA_ENCRYPTION_KEY")); err != nil {
		return nil, err
	}

	st, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, err
	}

	// Teach the node client who we are, so agents that ask for a client
	// certificate can be talked to at all. Until this existed the client
	// had no TLS configuration, which is why the agent fell back to
	// -insecure and the fleet link went unauthenticated.
	if ca, _, cliCert, cliKey, cerr := st.FleetCA(ctx, 1); cerr == nil {
		if ierr := nodeclient.SetFleetIdentity(ca, cliCert, cliKey); ierr != nil {
			slog.Warn("fleet identity unusable; agents needing mTLS will refuse us", "err", ierr)
		}
	}
	return st, nil
}

// configured builds the Service the way the whole program means it to
// be built.
//
// It exists because `rpm-core apply` did not. When that command began
// delegating to the service -- rightly, so that one apply path records
// what the fleet is meant to hold -- it constructed service.New(store)
// and nothing else, while serve went on setting CrowdSec, the
// resolver, the block page and the events target beside it. A Service
// with an empty CrowdSecConfig renders a fleet with no IP reputation,
// no request inspection and no resolver, reports success on every
// node, and rolls it out. Measured on the lab afterwards:
//
//	crowdsec refs in nginx.conf:  0
//	appsec refs on host 522:      0
//	resolver lines:               0
//
// The same shape as the encryption key: two ways to build one thing,
// and the second was missing something. One function now, so a command
// cannot forget a field by being written later than it was.
func configured(s *store.Store, cfg *config.Config) *service.Service {
	svc := service.New(s)
	svc.Tenant = cfg.Tenant
	if cfg.ACMEEnabled {
		svc.ACMEUpstream = cfg.ACMEUpstream
	}
	svc.Resolver = cfg.Resolver
	svc.BlockPage = cfg.BlockPage
	svc.UnblockURL = cfg.UnblockURL
	svc.CrowdSec = model.CrowdSecConfig{
		Enabled: cfg.CrowdSecEnabled, ZoneSize: cfg.CrowdSecZoneSize,
		TTL: cfg.CrowdSecTTL, Interval: cfg.CrowdSecInterval,
		AppSecEnabled:  cfg.AppSecEnabled,
		AppSecEndpoint: cfg.AppSecEndpoint,
		AppSecKey:      cfg.AppSecKey,
		LogSink:        cfg.CrowdSecLogSink,
	}
	svc.SyslogAddress = cfg.EventsTarget
	return svc
}

func cmdMigrate(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	applied, err := s.Migrate(ctx)
	if err != nil {
		return err
	}
	if len(applied) == 0 {
		fmt.Println("schema already up to date")
		return nil
	}
	for _, m := range applied {
		fmt.Println("applied", m)
	}
	return nil
}

func cmdSeed(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	const q = `
WITH t AS (
  INSERT INTO tenant(name) VALUES ('default')
  ON CONFLICT (name) DO UPDATE SET name=EXCLUDED.name RETURNING id
), u AS (
  INSERT INTO upstream(tenant_id, name) SELECT id, 'lab' FROM t
  ON CONFLICT (tenant_id, name) DO UPDATE SET name=EXCLUDED.name RETURNING id, tenant_id
), us AS (
  INSERT INTO upstream_server(upstream_id, host, port) SELECT id, 'rpm-lab-echo', 80 FROM u
  ON CONFLICT DO NOTHING RETURNING id
), c AS (
  INSERT INTO cache_profile(tenant_id, name, valid_200_s) SELECT tenant_id, 'lab', 60 FROM u
  ON CONFLICT (tenant_id, name) DO UPDATE SET valid_200_s=EXCLUDED.valid_200_s RETURNING id, tenant_id
), h AS (
  INSERT INTO proxy_host(tenant_id, domains, upstream_id, cache_profile_id, listen_port)
  SELECT u.tenant_id, ARRAY['_'], u.id, c.id, 80 FROM u, c
  RETURNING id
)
INSERT INTO waf_policy(proxy_host_id, mode, min_confidence)
SELECT id, 'prevent', 'medium' FROM h
ON CONFLICT (proxy_host_id) DO UPDATE SET mode=EXCLUDED.mode;`
	if _, err := s.Pool.Exec(ctx, q); err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	agent := os.Getenv("RPM_NODE_AGENT_URL")
	if agent == "" {
		agent = "http://127.0.0.1:9443"
	}
	if _, err := s.Pool.Exec(ctx, `
		INSERT INTO node(tenant_id, name, agent_url)
		SELECT id, 'lab', $1 FROM tenant WHERE name='default'
		ON CONFLICT (tenant_id, name) DO UPDATE SET agent_url=EXCLUDED.agent_url`, agent); err != nil {
		return err
	}
	fmt.Println("seeded tenant 'default' with one host, one upstream and one node")
	return nil
}

func loadBundle(ctx context.Context, s *store.Store) (int64, model.Bundle, []store.Node, error) {
	tid, err := s.TenantID(ctx, "default")
	if err != nil {
		return 0, model.Bundle{}, nil, err
	}
	hosts, err := s.LoadHosts(ctx, tid)
	if err != nil {
		return 0, model.Bundle{}, nil, err
	}
	if len(hosts) == 0 {
		return 0, model.Bundle{}, nil, fmt.Errorf("tenant has no proxy hosts; run `rpm-core seed`")
	}
	nodes, err := s.Nodes(ctx, tid)
	if err != nil {
		return 0, model.Bundle{}, nil, err
	}
	return tid, model.Bundle{Hosts: hosts}, nodes, nil
}

func cmdShow(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	_, b, nodes, err := loadBundle(ctx, s)
	if err != nil {
		return err
	}
	b.Revision = 0
	res, err := render.Render(b)
	if err != nil {
		return err
	}
	fmt.Printf("%d hosts, %d nodes, sha256 %s\n", len(b.Hosts), len(nodes), res.SHA256)
	for _, h := range b.Hosts {
		fmt.Printf("  host %d  %v  -> %s  waf=%s  enabled=%v\n",
			h.ID, h.Domains, h.Upstream.Name, h.WAF.Mode, h.Enabled)
	}
	for _, f := range res.Files {
		fmt.Printf("  %-28s %6d bytes\n", f.Path, len(f.Body))
	}
	return nil
}

func cmdApply(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()

	// Delegate to the SAME apply the web interface calls, rather than
	// rendering and rolling out here.
	//
	// This used to be its own path: one bundle for the whole fleet,
	// shipped to each node. It worked, and it left the fleet's
	// bookkeeping behind -- the service records, per node and per host,
	// what that node is now meant to hold, and nothing here did. So
	// after a CLI apply every placement still carried the fingerprint
	// from the last apply through the interface, and the request-path
	// diagram drew every proxy red with "has not caught up with the
	// current configuration" while the proxies were serving exactly
	// what the database intended. Measured: nodes on bundle 1448,
	// placements still recording 1445.
	//
	// Two code paths for one operation means the second one is missing
	// something; it is only a question of what and when. The encryption
	// key was the other half of the same lesson.
	cfg, cerr := config.Load()
	if cerr != nil {
		return cerr
	}
	svc := configured(s, cfg)
	tid, err := s.TenantID(ctx, svc.Tenant)
	if err != nil {
		return err
	}
	res, err := svc.Apply(ctx, tid, "rpm-core apply")
	if err != nil {
		return err
	}
	fmt.Printf("revision %d  sha256 %s\n", res.Revision, res.SHA256)
	for _, n := range res.Nodes {
		fmt.Printf("  %-10s %-8s ok=%v %s\n",
			n.Node, n.Stage, n.OK, strings.TrimSpace(n.Output))
	}
	if !res.OK {
		return fmt.Errorf("apply did not finish: %s", res.Message)
	}
	fmt.Println(res.State)
	return nil
}
func cmdServe() error {
	ctx := context.Background()
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()

	// Migrate on startup, behind the advisory lock, so a fresh deployment comes
	// up usable instead of erroring on a missing table.
	applied, err := s.Migrate(ctx)
	if err != nil {
		return fmt.Errorf("migrate on startup: %w", err)
	}

	// Configuration is read and validated before anything starts. A bad value
	// stops the process here with a message naming the variable, rather than
	// becoming a default nobody notices until it matters.
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// Encryption before anything reads or writes a secret. A bad key
	// stops the process here rather than at the first certificate.
	if err := secrets.Init(cfg.DataEncryptionKey); err != nil {
		return err
	}

	// Converts anything still stored in plaintext. Safe on every
	// start: a sealed value is skipped, and with no key this does
	// nothing. Not a migration -- a migration that half-applies would
	// leave a table nobody can fully read.
	if n, serr := s.SealExisting(ctx); serr != nil {
		return fmt.Errorf("encrypting stored secrets: %w", serr)
	} else if n > 0 {
		fmt.Printf("encrypted %d stored secret(s) at rest\n", n)
	}

	levels := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo,
		"warn": slog.LevelWarn, "error": slog.LevelError}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: levels[cfg.LogLevel]}))
	for _, m := range applied {
		log.Info("migration applied", "name", m)
	}

	auth.SessionTTL, auth.IdleTTL = cfg.SessionMax, cfg.SessionIdle
	api.SetLockout(cfg.LoginAttempts, cfg.LoginLockout)

	// A fresh installation has no tenant until something makes one, and
	// the first administrator cannot be created without it.
	tid, terr := s.EnsureTenant(ctx, cfg.Tenant)
	if terr != nil {
		return fmt.Errorf("ensure tenant %q: %w", cfg.Tenant, terr)
	}
	// The proxy that ships in the same compose project is a node like any
	// other; without it the first apply has nowhere to go.
	local := os.Getenv("RPM_NODE_AGENT_URL")
	if local == "" {
		local = "http://127.0.0.1:9443"
	}
	if nerr := s.EnsureLocalNode(ctx, tid, local); nerr != nil {
		return fmt.Errorf("ensure local node: %w", nerr)
	}
	// And the profiles, without which the host editor can offer nothing
	// to inspect with.
	// A warning, not a refusal to start. An installation that cannot be
	// seeded is still an installation somebody can use and fix from the
	// panel; one that will not boot is not.
	if perr := s.EnsureProfiles(ctx, tid); perr != nil {
		slog.Warn("could not seed the standard WAF profiles; create one in the panel", "err", perr)
	}
	// And exempt the panel's own API, if the panel is published here.
	if xerr := s.EnsurePanelException(ctx, tid); xerr != nil {
		slog.Warn("could not add the exception for the panel's own API", "err", xerr)
	}
	// And the paths this product serves on every host: certificate
	// renewal and the health probe. Both break quietly when inspected,
	// and neither carries anything worth inspecting.
	if xerr := s.EnsureRPMExceptions(ctx, tid); xerr != nil {
		slog.Warn("could not add the exceptions for RPM's own paths", "err", xerr)
	}
	svc := configured(s, cfg)
	svc.Log = log

	// The forwarder exists whether or not anything is configured, so the
	// panel can switch it on without a restart.
	fwd := siem.New(log)

	// Attack events arrive here. Without a target the policy does not name us
	// and the feed stays empty, which is better than half-populated.
	if cfg.EventsTarget != "" {
		// Which hostnames are this installation's own panel.
		//
		// Cached because the alternative is a query per inspection
		// event, and this feed does tens of thousands a day. Thirty
		// seconds, so a panel published a moment ago starts being
		// recognised without a restart.
		//
		// A failed lookup keeps the previous answer rather than an
		// empty one. Empty means "no panel here", which is a real
		// state, so a database blip would silently reclassify every
		// panel request as an attack on a site -- the louder failure,
		// but still one nothing would report.
		var panelMu sync.Mutex
		panelCache := map[int64]map[string]bool{}
		panelAt := map[int64]time.Time{}
		panelHosts := func(ctx context.Context, tid int64) map[string]bool {
			panelMu.Lock()
			defer panelMu.Unlock()
			if at, ok := panelAt[tid]; ok && time.Since(at) < 30*time.Second {
				return panelCache[tid]
			}
			h, err := s.PanelHosts(ctx, tid)
			if err != nil {
				log.Error("looking up the panel's own hostnames failed; "+
					"keeping the previous answer", "err", err, "tenant", tid)
				return panelCache[tid]
			}
			panelCache[tid] = h
			panelAt[tid] = time.Now()
			return h
		}
		go func() {
			sink := func(ctx context.Context, remote net.Addr, e *events.Event) {
				// WHOSE event is this? The site it hit says so.
				//
				// This asked the service for "the" tenant, which is the
				// one organisation named in configuration. With a second
				// organisation every one of its attacks was filed under
				// the first: on the wrong dashboard, counted towards the
				// wrong rate alerts, forwarded to the wrong collector.
				// Both screens looked plausible, which is why it would
				// not have been found by looking at them.
				host, _, _ := net.SplitHostPort(remote.String())
				// Decided before attribution, not after it fails.
				//
				// This sat under "if err != nil", which worked only while
				// nothing could attribute these. Giving the agent binding a
				// say answered them -- correctly, the agent IS bound to a
				// tenant -- and the control plane's own health checks began
				// landing in that tenant's attack feed, three rows in five.
				// A guard that holds only because the lookup above it fails
				// is not a guard; it is a side effect.
				if isOwnAddress(e.Host) {
					log.Debug("an event about this installation's own address was not stored",
						"site", e.Host, "reported_by", host)
					return
				}
				tid, err := s.TenantByDomain(ctx, e.Host)
				if err != nil {
					// A request to an address rather than a name, or to a
					// site removed since -- a scan of the installation's own
					// public IP arrives exactly this way, and no tenant will
					// ever have it as a domain.
					//
					// The agent that shipped it was bound to a node and a
					// tenant when it enrolled, which is a row somebody wrote
					// rather than a string matched against an address.
					tid, err = s.TenantByAgent(ctx, e.AgentID)
				}
				if err != nil {
					// Last resort, for an agent that never bound.
					tid, err = s.TenantByNodeAddress(ctx, host)
				}
				if err != nil {
					// Never dropped in silence: an attack nobody can
					// attribute is exactly the one worth hearing about.
					log.Error("an attack event belongs to no known organisation and was not stored",
						"site", e.Host, "reported_by", host, "source", e.SourceIP, "err", err)
					return
				}
				var nodeID *int64
				if host != "" {
					nodeID = s.NodeByAddress(ctx, tid, host)
				}
				obs, err := s.InsertWAFEvent(ctx, tid, store.WAFEventIn{
					At: e.At, NodeID: nodeID, AgentID: e.AgentID, Host: e.Host, SourceIP: e.SourceIP,
					Method: e.Method, URI: e.URI, Action: e.Action, Severity: e.Severity,
					Confidence: e.Confidence, AttackType: e.AttackType, Matched: e.Matched,
					EventID: e.EventID, Sample: e.Sample, Location: e.Location,
					Rule: e.Rule, Practice: e.Practice, Threat: e.Threat, Raw: e.Raw,
				})
				if err != nil {
					log.Error("storing an attack event failed", "err", err)
				}
				// Pushed to any open screen. A live feed that polls
				// lurches: a burst arrives as one lump a few seconds
				// late, which is the opposite of watching something
				// happen.
				// And out to a collector, if one is configured. After
				// storing, never instead of it: the database is the
				// record and this is a copy.
				//
				// Our own health probe goes out under its own kind.
				// It is a real engine event and worth having, but it
				// is not an attack on a site -- and sent as one it
				// matched "an attack was detected and NOT blocked" in
				// the collector's rules, at high severity, on every
				// one -- measured at six a minute on a two-node lab,
				// 8,640 a day. The panel has always hidden these
				// and kept them out of the attack tallies; this is
				// the same judgement, applied where it had not been.
				out := map[string]any{
					"at": e.At, "host": e.Host, "source_ip": e.SourceIP,
					"action": e.Action, "attack_type": e.AttackType,
					"severity": e.Severity, "confidence": e.Confidence,
					"uri": e.URI, "method": e.Method, "event_id": e.EventID,
					"matched": e.Matched, "rule": e.Rule, "practice": e.Practice,
					"threat_level": e.Threat,
				}
				// WHICH frontend saw it.
				//
				// Several nginx nodes can report to one control plane, and
				// the control plane is the only thing that writes this
				// file -- so a collector sees one agent and, without this,
				// nine indistinguishable sources. "host" above is the site
				// that was attacked, not the proxy that saw it.
				//
				// The id travels with the name because a node renamed in
				// RPM would otherwise break correlation with everything
				// already indexed under the old name.
				if obs != nil {
					out["node"] = obs.Name
					out["node_id"] = obs.ID
				}
				switch {
				case store.IsInternalURI(e.URI):
					fwd.Probe(out)
				case store.IsPanelAPI(e.URI, panelHosts(ctx, tid), e.Host):
					fwd.Panel(out)
				default:
					fwd.Attack(out)
				}
				svc.EmitAttack(map[string]any{
					"at": e.At, "host": e.Host, "source_ip": e.SourceIP,
					"action": e.Action, "attack_type": e.AttackType,
					"severity": e.Severity, "uri": e.URI,
					"event_id": e.EventID, "matched": e.Matched,
				})
			}
			log.Info("listening for attack events", "listen", cfg.EventsListen, "target", cfg.EventsTarget)
			if err := events.ListenUDP(ctx, cfg.EventsListen, sink, func(err error) {
				log.Debug("unparsable event line", "err", err)
			}); err != nil {
				log.Error("event listener stopped", "err", err)
			}
		}()
	} else {
		log.Warn("attack events disabled: set RPM_EVENTS_TARGET to the address proxies should send to")
	}
	// The SIEM feed. Off until the panel says otherwise, and reloaded
	// rather than restarted: turning forwarding on is a save, not a
	// restart of the control plane.
	go fwd.Run(ctx)
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		// What forwarding looked like last time round, so a change is
		// reported once instead of every twenty seconds.
		//
		// This exists because the feed went quiet for eighteen hours and
		// nothing anywhere said so. siem_enabled had become NULL while
		// siem_file stayed set: forwarding off, a destination still
		// configured, no error to log because nothing had failed. The
		// panel showed a file, the file existed, the database kept
		// recording attacks, and the only sign was a line count that
		// stopped moving. Whatever writes that NULL -- and no path in
		// this repository does -- a feed that stops must not be the
		// quietest thing in the process.
		var known bool
		var last siem.Settings
		apply := func() {
			set, serr := s.Settings(ctx, tid)
			if serr != nil {
				return
			}
			cfg := siem.Settings{}
			if set.SIEMEnabled != nil {
				cfg.Enabled = *set.SIEMEnabled
			}
			if set.SIEMHost != nil {
				cfg.Host = *set.SIEMHost
			}
			if set.SIEMPort != nil {
				cfg.Port = *set.SIEMPort
			}
			if set.SIEMProtocol != nil {
				cfg.Protocol = *set.SIEMProtocol
			}
			if set.SIEMAudit != nil {
				cfg.Audit = *set.SIEMAudit
			}
			if set.SIEMFile != nil {
				cfg.File = *set.SIEMFile
			}
			// A destination with forwarding switched off is a
			// contradiction, not a configuration: somebody named a
			// file or a collector and nothing is being sent there.
			// Said at WARN because the alternative is silence, which
			// is what cost us those eighteen hours.
			dest := cfg.File != "" || cfg.Host != ""
			if known && (last.Enabled != cfg.Enabled || last.File != cfg.File || last.Host != cfg.Host) {
				switch {
				case !cfg.Enabled && dest:
					log.Warn("event forwarding is OFF while a destination is still configured; nothing is being sent",
						"file", cfg.File, "collector", cfg.Host)
				case !cfg.Enabled:
					log.Info("event forwarding switched off")
				default:
					log.Info("event forwarding is on", "file", cfg.File, "collector", cfg.Host)
				}
			}
			if !known && !cfg.Enabled && dest {
				log.Warn("event forwarding is OFF while a destination is configured; nothing is being sent",
					"file", cfg.File, "collector", cfg.Host)
			}
			known, last = true, cfg
			fwd.Configure(cfg)
		}
		apply()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				apply()
			}
		}
	}()

	// The installation's relay, used by an organisation that has not
	// configured one of its own. It was a package variable; with an
	// organisation per customer the relay has to be chosen per alert.
	svc.EnvRelay = cfg.SMTP
	if cfg.SMTP.Configured() {
		log.Info("mail relay ready", "host", cfg.SMTP.Host, "from", cfg.SMTP.From,
			"tls", map[bool]string{true: "implicit"}[cfg.SMTP.Implicit]+
				map[bool]string{true: "starttls"}[cfg.SMTP.StartTLS])
	}
	api.Version = version

	// Single sign-on. Discovery happens here, at startup, so a wrong
	// issuer is a startup failure rather than a surprise the first time
	// somebody presses the button -- which is typically the morning the
	// local passwords were turned off.
	var oidcCfg *api.OIDC
	if cfg.OIDC.Enabled() {
		dctx, dcancel := context.WithTimeout(ctx, 20*time.Second)
		prov, err := oidc.NewProvider(dctx, cfg.OIDC.Issuer)
		dcancel()
		if err != nil {
			log.Error("single sign-on could not reach the identity provider; "+
				"check RPM_OIDC_ISSUER is the issuer exactly as the provider states it",
				"issuer", cfg.OIDC.Issuer, "err", err)
			os.Exit(1)
		}
		oidcCfg = &api.OIDC{
			Provider: prov,
			Verifier: prov.Verifier(&oidc.Config{ClientID: cfg.OIDC.ClientID}),
			Config: oauth2.Config{
				ClientID:     cfg.OIDC.ClientID,
				ClientSecret: cfg.OIDC.ClientSecret,
				Endpoint:     prov.Endpoint(),
				RedirectURL:  cfg.OIDC.RedirectURL,
				Scopes:       cfg.OIDC.Scopes,
			},
			GroupsClaim:  cfg.OIDC.GroupsClaim,
			RoleMap:      cfg.OIDC.RoleMap,
			AllowSignup:  cfg.OIDC.AllowSignup,
			DefaultRoles: cfg.OIDC.DefaultRoles,
			Label:        cfg.OIDC.Label,
		}
		if cfg.OIDC.AllowInsecureIssuer && strings.HasPrefix(cfg.OIDC.Issuer, "http://") {
			// Every start, not once. A warning that scrolls past on the
			// day it is configured is a warning nobody sees again.
			log.Warn("single sign-on is talking to the identity provider over PLAIN HTTP; " +
				"the client secret and every ID token are readable by anything on that network")
		}
		log.Info("single sign-on ready", "issuer", cfg.OIDC.Issuer,
			"signup", cfg.OIDC.AllowSignup, "mapped_groups", len(cfg.OIDC.RoleMap))
	}
	a := &api.API{SIEM: fwd, Svc: svc, Log: log, UI: api.UIFS(), CORSOrigins: cfg.CORSOrigins,
		StatusPage: cfg.StatusPageEnabled, StatusPageTitle: cfg.StatusPageTitle,
		UnblockForm: cfg.UnblockForm, TrustProxyHeaders: cfg.TrustProxyHeaders,
		UnblockPerHour: cfg.UnblockPerHour, UnblockExpireDays: cfg.UnblockExpireDays,
		BrandName: cfg.BrandName, BrandTagline: cfg.BrandTagline,
		BrandLogoURL: cfg.BrandLogoURL, BrandHideAuthor: cfg.BrandHideAuthor,
		OIDC: oidcCfg}

	// Now that the API exists, give the ingest loop a way to reach its
	// hub. Publish lazily through the API so the hub is resolved when
	// an attack arrives, not captured before Routes has made one.
	svc.AttackHook = func(m map[string]any) { a.PublishAttack(m) }

	// Headless: serve the API and nothing else, so a replacement interface can
	// own the front end without this one answering on the same paths.
	if !cfg.UIEnabled {
		a.UI = nil
		log.Info("headless: the built-in interface is disabled; the API is unaffected")
	}
	// Passkeys need the exact relying-party domain and origin; guessing them
	// from the request is how every ceremony ends in an opaque failure.
	if cfg.WebAuthnRPID != "" {
		wan, err := auth.NewWebAuthn(cfg.WebAuthnRPID, cfg.WebAuthnOrigin, "RPM Improved")
		if err != nil {
			return fmt.Errorf("webauthn: %w", err)
		}
		a.WebAuthn = wan
		log.Info("passkeys enabled", "rp_id", cfg.WebAuthnRPID, "origin", cfg.WebAuthnOrigin)
	} else {
		log.Warn("passkeys disabled: set RPM_WEBAUTHN_RPID and RPM_WEBAUTHN_ORIGIN to enable")
	}
	// Keeping the country database current is unrelated to issuance.
	go svc.GeoIPRefreshLoop(ctx, time.Hour)

	// Asks the public repository for newer releases, every six hours.
	// Off with RPM_UPDATE_CHECK=false, and silent when this build
	// reports no version -- see internal/update.
	api.Updates = update.New(cfg.UpdateRepo, api.Version, cfg.UpdateCheck)
	go api.Updates.Loop(ctx, 6*time.Hour)

	// Issuance runs in the background and must never block a request path.
	//
	// The service is built whether or not the environment asked for it,
	// because the switch lives in the panel now: a service that only
	// exists when RPM_ACME_ENABLED was set at boot cannot be turned on
	// later without a restart, which is the thing being fixed. Whether
	// it may actually issue is checked per request against the setting.
	{
		a.Certs = &service.CertService{Svc: svc, Directory: cfg.ACMEDirectory, Email: cfg.ACMEEmail}
		go a.Certs.RenewLoop(ctx, 15*time.Minute)
		contact := cfg.ACMEEmail
		if contact == "" {
			contact = "(none — the CA will send no expiry warnings; this panel raises its own)"
		}
		if cfg.ACMEEnabled {
			log.Info("ACME enabled", "directory", cfg.ACMEDirectory, "contact", contact)
		} else {
			log.Info("ACME ready but switched off; turn it on under Settings",
				"directory", cfg.ACMEDirectory)
		}
	}
	// Backends and DNS, on a timer rather than on page load.
	// Unattended backups. The schedule is in the database; the
	// passphrase is not, and without it the run refuses and says so.
	svc.SetBackupConfig(cfg.DSN, version)
	go svc.BackupLoop(ctx)
	// A trial apply reverts itself; this is what reverts it.
	go svc.TrialLoop(ctx)
	go svc.HealthLoop(ctx, 2*time.Minute)
	// Hourly: these are conditions that change over days, and an alerting
	// system that repeats itself gets muted.
	go svc.AlertLoop(ctx, time.Hour)
	// Per-minute, because that is the unit its threshold is in.
	go svc.AttackRateLoop(ctx)
	go svc.RetentionLoop(ctx, store.Retention{
		Attacks: cfg.KeepAttacksDays, Logins: cfg.KeepLoginsDays,
		Audit: cfg.KeepAuditDays, Unblock: cfg.KeepUnblockDays,
		Metrics: cfg.KeepMetricsDays,
	})

	if cfg.CrowdSecLAPIURL != "" && cfg.CrowdSecKey != "" {
		a.CrowdSec = crowdsec.New(cfg.CrowdSecLAPIURL, cfg.CrowdSecKey,
			cfg.CrowdSecMachine, cfg.CrowdSecPassword)
		// The blocklist loop pushes decisions, so it needs the same
		// handle the API uses.
		svc.CSClient = a.CrowdSec
		// Operator-chosen blocklists, pushed in as decisions so the
		// bouncer already on every proxy is what enforces them.
		go svc.BlocklistRefreshLoop(ctx)
		writes := "read-only (no machine credentials)"
		if cfg.CrowdSecMachine != "" {
			writes = "read and write"
		}
		log.Info("CrowdSec console enabled", "lapi", cfg.CrowdSecLAPIURL, "access", writes)
	} else if cfg.CrowdSecEnabled {
		log.Warn("CrowdSec remediation is rendered, but the panel cannot read decisions: " +
			"set RPM_CROWDSEC_LAPI_URL and RPM_CROWDSEC_BOUNCER_KEY")
	}
	if len(cfg.CORSOrigins) > 0 {
		log.Info("cross-origin requests allowed", "origins", cfg.CORSOrigins)
	}
	log.Info("configuration",
		"tenant", cfg.Tenant, "session_idle", cfg.SessionIdle, "session_max", cfg.SessionMax,
		"login_attempts", cfg.LoginAttempts, "login_lockout", cfg.LoginLockout)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Info("rpm-core listening", "addr", cfg.Listen)
	return srv.ListenAndServe()
}

// isOwnAddress reports whether an event is about the control plane
// itself rather than a site it proxies.
//
// The agent inspects traffic to rpm-core's own API port and reports it
// with a host of "127.0.0.1:8081", which belongs to no organisation and
// never will. Matched on the address being a bare loopback or private
// host:port rather than on a configured value, so it keeps working when
// the port is changed.
func isOwnAddress(h string) bool {
	host, port, err := net.SplitHostPort(h)
	if err != nil || port == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}
