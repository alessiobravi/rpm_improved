// Package service holds the operations the CLI and the HTTP API both perform,
// so a screen can never do something the command line cannot, or vice versa.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/crowdsec"
	"log/slog"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
	"github.com/alessiobravi/rpm_improved/core/internal/nodeclient"
	"github.com/alessiobravi/rpm_improved/core/internal/notify"
	"github.com/alessiobravi/rpm_improved/core/internal/render"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

type Service struct {
	Store  *store.Store
	Tenant string
	// ACMEUpstream is rendered into nginx so proxies forward HTTP-01
	// challenges here. Empty means the challenge location is not emitted at
	// all, rather than emitted pointing at an upstream that does not exist.
	ACMEUpstream string
	Resolver     string
	// EnvRelay is the installation's mail relay, from the environment.
	//
	// An organisation that has configured its own relay uses that one.
	// This is the fallback, which is what a single-organisation
	// installation has always relied on: RPM_SMTP_HOST and friends, set
	// once, with no row in the database at all.
	EnvRelay notify.SMTP
	// SyslogAddress is rendered into the WAF policy so events reach us.
	SyslogAddress string
	CrowdSec      model.CrowdSecConfig
	// CSClient is the LAPI handle, when one is configured. Nil means
	// CrowdSec is not set up, and the blocklist loop says so rather
	// than failing silently.
	CSClient *crowdsec.Client
	// AttackHook pushes an attack to open screens. The ingest loop
	// starts before the API does, so it cannot reach the hub directly;
	// the API sets this once its hub exists, and until then the nil
	// check below makes the call a no-op rather than a crash.
	AttackHook func(map[string]any)
	backup     backupCfg
	BlockPage  bool
	UnblockURL string
	Log        *slog.Logger
}

func New(s *store.Store) *Service { return &Service{Store: s, Tenant: "default"} }

// Can reports whether a node's agent advertises a capability. An agent that
// predates a feature does not list it, and is never handed work it would fail
// or, worse, accept and ignore.
func (n *NodeStatus) Can(capability string) bool {
	for _, c := range n.Capabilities {
		if c == capability {
			return true
		}
	}
	return false
}

type NodeStatus struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	AgentURL     string   `json:"agent_url"`
	Reachable    bool     `json:"reachable"`
	Error        string   `json:"error,omitempty"`
	NginxVersion string   `json:"nginx_version,omitempty"`
	CurrentRev   int64    `json:"current_rev"`
	AgentVersion string   `json:"agent_version,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	// WAFModes is what this node is ACTUALLY enforcing, by domain. Every
	// other field says what was sent.
	WAFModes map[string]string `json:"waf_modes,omitempty"`
	// Drifted counts hosts whose configuration on this node differs from what
	// was last sent to it. Non-zero means something changed the node outside
	// this panel, which is the one thing intent alone cannot reveal.
	Drifted int `json:"drifted"`
	// Metrics is nil when the agent does not report them. Nil and zero mean
	// different things on a dashboard, so they are kept apart.
	Metrics *nodeclient.NodeMetrics `json:"metrics,omitempty"`
}

// DefaultTenant is the tenant an unauthenticated request belongs to. There
// is exactly one today; when there are several, the status page will need
// to be addressed by host name rather than guessing.
func (s *Service) DefaultTenant(ctx context.Context) (int64, error) {
	return s.tenantID(ctx)
}

func (s *Service) tenantID(ctx context.Context) (int64, error) {
	return s.Store.TenantID(ctx, s.Tenant)
}

// TenantID is exported for the resource handlers, which need the tenant before
// they can write anything scoped to it.
func (s *Service) TenantID(ctx context.Context) (int64, error) { return s.tenantID(ctx) }

func (s *Service) Hosts(ctx context.Context, tenant int64) ([]model.ProxyHost, error) {
	return s.Store.LoadHosts(ctx, tenant)
}

// Nodes queries every agent concurrently. A node that is down must not stall
// the whole screen, so each lookup is bounded and failures are reported per
// node rather than failing the request.
func (s *Service) Nodes(ctx context.Context, tenant int64) ([]NodeStatus, error) {
	tid := tenant
	nodes, err := s.Store.Nodes(ctx, tid)
	if err != nil {
		return nil, err
	}
	out := make([]NodeStatus, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		out[i] = NodeStatus{ID: n.ID, Name: n.Name, AgentURL: n.AgentURL}
		wg.Add(1)
		go func(i int, n store.Node) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			c := nodeclient.New(n.AgentURL)
			st, err := c.Status(cctx)
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			out[i].Reachable = true
			out[i].NginxVersion = st.NginxVersion
			out[i].CurrentRev = st.CurrentRev
			out[i].AgentVersion = st.AgentVersion
			out[i].Capabilities = st.Capabilities
			out[i].WAFModes = st.WAFModes
			out[i].Metrics = st.Metrics

			// Record what the node says it actually holds. This is the only
			// moment the control plane learns fact rather than intent, so it
			// is worth the write even on a read path.
			if len(st.Inventory) > 0 {
				observed := make(map[int64]string, len(st.Inventory))
				for k, v := range st.Inventory {
					if id, err := strconv.ParseInt(k, 10, 64); err == nil {
						observed[id] = v
					}
				}
				_ = s.Store.RecordObserved(cctx, n.ID, observed)
			}
			_ = s.Store.RecordAgentInfo(cctx, n.ID, st.AgentVersion, st.Capabilities)
			if len(st.Requests) > 0 {
				_ = s.Store.RecordRequestCounts(cctx, tid, n.ID, st.Requests)
				// Cache outcomes and latency ride in the same map under
				// their own key prefixes.
				_ = s.Store.RecordPerf(cctx, tid, n.ID, st.Requests)
				// And what the backends actually did, which is the one
				// signal measured from where a visitor stands.
				if err := s.Store.RecordObservedHealth(cctx, tid, n.ID, st.Requests); err != nil {
					s.logf("health: recording what %s observed failed: %v", n.Name, err)
				}
			}
			// What this proxy is costing, kept rather than only shown.
			// "CPU is at 60%" is not something anyone can act on without
			// yesterday to compare it with.
			if st.Metrics != nil {
				_ = s.Store.RecordNodeMetrics(cctx, n.ID, store.NodeMetricIn{
					Load1: st.Metrics.Load1, CPUPercent: st.Metrics.CPUPercent,
					MemUsedMB: st.Metrics.MemUsedMB, MemTotalMB: st.Metrics.MemTotalMB,
					DiskUsedMB: st.Metrics.DiskUsedMB, DiskFreeMB: st.Metrics.DiskFreeMB,
				})
			}
		}(i, n)
	}
	wg.Wait()

	// Drift is counted from the database after the reports land, so the number
	// reflects what was just observed rather than the previous poll.
	if counts, err := s.Store.DriftByNode(ctx, tid); err == nil {
		for i := range out {
			out[i].Drifted = counts[out[i].ID]
		}
	}
	return out, nil
}

type ApplyNodeResult struct {
	Node  string `json:"node"`
	Stage string `json:"stage"`
	OK    bool   `json:"ok"`
	// EnforcementState distinguishes "nothing on this node blocks, so there
	// was nothing to prove" from "the check did not run" and from "the attack
	// got through". One boolean cannot carry three meanings, and treating them
	// alike teaches people to ignore the one that matters.
	Output       string `json:"output"`
	RolledBackTo int64  `json:"rolled_back_to,omitempty"`
	DurationMS   int64  `json:"duration_ms"`
}

type ApplyResult struct {
	Revision int64             `json:"revision"`
	SHA256   string            `json:"sha256"`
	OK       bool              `json:"ok"`
	State    string            `json:"state"`
	Nodes    []ApplyNodeResult `json:"nodes"`
	Message  string            `json:"message,omitempty"`
}

// Apply renders the current database state and rolls it out: validate on EVERY
// node before activating on ANY, then activate serially (ADR-005).
// probe renders what the fleet SHOULD look like right now, without
// creating a revision or touching a node.
//
// Apply used to do this inline, so the only way to learn whether anything
// had changed was to apply and find out -- which is how a revision got
// created for a configuration identical to the one already live.
func (s *Service) probe(ctx context.Context, tid int64) ([]store.Node, map[int64]*nodePlan, []string, string, *renderInputs, error) {
	nodes, err := s.Store.Nodes(ctx, tid)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	if len(nodes) == 0 {
		return nil, nil, nil, "", nil, fmt.Errorf("no enabled nodes")
	}
	set, err := s.Store.Settings(ctx, tid)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	// Carried in the bundle so a new proxy needs no separate provisioning
	// step, and so every node in the fleet looks up the same data.
	excs, err := s.Store.ExceptionsForRender(ctx, tid)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	modelExcs := make([]model.WAFException, 0, len(excs))
	for _, x := range excs {
		modelExcs = append(modelExcs, model.WAFException{
			ID: x.ID, HostID: x.HostID, Action: x.Action, URL: x.URL,
			SourceIP: x.SourceIP, ParamName: x.ParamName,
			ParamValue: x.ParamValue, Protection: x.Protection,
		})
	}

	redirects, err := s.Store.LoadRedirections(ctx, tid)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	deadHosts, err := s.Store.LoadDeadHosts(ctx, tid)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	streams, err := s.Store.LoadStreams(ctx, tid)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}

	var geoBody []byte
	if set.GeoIPDatabase != "" {
		if body, _, err := s.Store.GeoIPBody(ctx, tid); err == nil {
			geoBody = body
		}
	}

	// Each node gets the hosts placed on it, and therefore its own bundle and
	// its own digest. Rendering once for the fleet would put every site on
	// every proxy, which is the thing placements exist to stop.
	plans := make(map[int64]*nodePlan, len(nodes))
	empty := []string{}
	for _, n := range nodes {
		hs, err := s.Store.LoadHostsForNode(ctx, tid, n.ID)
		if err != nil {
			return nil, nil, nil, "", nil, err
		}
		if len(hs) == 0 {
			empty = append(empty, n.Name)
			continue
		}
		probe, err := render.Render(model.Bundle{
			Hosts: hs, AccessLists: collectAccessLists(hs), ACMEUpstream: s.ACMEUpstream,
			GlobalAllowlist: set.GlobalAllowlist, TrustedProxies: set.TrustedProxies,
			WAFFailOpenMS: set.WAFFailOpenMS,
			WAFFailMode:   set.WAFFailMode,
			GeoIPDatabase: set.GeoIPDatabase, GeoIPBody: geoBody, Resolver: s.Resolver,
			SyslogAddress: s.SyslogAddress, Exceptions: modelExcs, CrowdSec: s.CrowdSec, BlockPage: s.BlockPage, UnblockURL: s.UnblockURL,
			Redirections: redirects, DeadHosts: deadHosts, Streams: streams})
		if err != nil {
			return nil, nil, nil, "", nil, fmt.Errorf("render for node %s: %w", n.Name, err)
		}
		// Per-host fingerprints come from THIS render, not the later
		// revision-stamped one. The revision appears only in nginx.conf,
		// the policy and the bundle manifest -- never in a host file --
		// so the two agree, and a plan can be compared against what was
		// recorded at the last apply.
		plans[n.ID] = &nodePlan{hosts: hs, digest: probe.SHA256,
			fingerprints: hostFileFingerprints(probe)}
	}
	if len(plans) == 0 {
		return nil, nil, nil, "", nil, fmt.Errorf("no proxy hosts are placed on any node")
	}

	// The revision digest covers the whole fleet: the per-node digests in node
	// order. Two fleets that differ only in which node holds which site must
	// not share a revision identity.
	fleet := sha256.New()
	for _, n := range nodes {
		if p := plans[n.ID]; p != nil {
			fmt.Fprintf(fleet, "%d:%s\n", n.ID, p.digest)
		}
	}
	in := &renderInputs{set: set, geoBody: geoBody, excs: modelExcs,
		redirects: redirects, deadHosts: deadHosts, streams: streams}
	return nodes, plans, empty, hex.EncodeToString(fleet.Sum(nil)), in, nil
}

// renderInputs is everything a bundle needs besides the hosts themselves.
// Gathered once by probe and reused for the revision-stamped render, so an
// apply reads the database once rather than twice.
type renderInputs struct {
	set       *store.TenantSettings
	geoBody   []byte
	excs      []model.WAFException
	redirects []model.RedirectionHost
	deadHosts []model.DeadHost
	streams   []model.StreamHost
}

// nodePlan is what one node is meant to receive.
type nodePlan struct {
	hosts        []model.ProxyHost
	digest       string
	fingerprints map[int64]string // per host, over the rendered bytes
}

func (s *Service) Apply(ctx context.Context, tenant int64, message string) (*ApplyResult, error) {
	tid := tenant
	nodes, plans, empty, fleetSHA, in, err := s.probe(ctx, tid)
	if err != nil {
		return nil, err
	}
	rev, err := s.Store.NextRevision(ctx, tid, fleetSHA, message)
	if err != nil {
		return nil, err
	}

	// Re-render with the revision stamped in, and package per node.
	tgzs := make(map[int64][]byte, len(plans))
	for id, p := range plans {
		res, err := render.Render(model.Bundle{Revision: rev, Hosts: p.hosts,
			AccessLists: collectAccessLists(p.hosts), ACMEUpstream: s.ACMEUpstream,
			GlobalAllowlist: in.set.GlobalAllowlist, TrustedProxies: in.set.TrustedProxies,
			WAFFailOpenMS: in.set.WAFFailOpenMS,
			WAFFailMode:   in.set.WAFFailMode,
			GeoIPDatabase: in.set.GeoIPDatabase, GeoIPBody: in.geoBody, Resolver: s.Resolver,
			SyslogAddress: s.SyslogAddress, Exceptions: in.excs, CrowdSec: s.CrowdSec, BlockPage: s.BlockPage, UnblockURL: s.UnblockURL,
			Redirections: in.redirects, DeadHosts: in.deadHosts, Streams: in.streams})
		if err != nil {
			return nil, err
		}
		tgz, err := render.TarGz(res)
		if err != nil {
			return nil, err
		}
		tgzs[id] = tgz
		p.digest = res.SHA256
		p.fingerprints = hostFileFingerprints(res)
	}

	out := &ApplyResult{Revision: rev}
	if len(empty) > 0 {
		// Said out loud: a node with nothing placed on it is skipped, not
		// failed, but silently skipping it looks identical to a bug.
		out.Message = fmt.Sprintf("no hosts placed on %v; skipped", empty)
	}
	clients := make(map[int64]*nodeclient.Client, len(nodes))

	for _, n := range nodes {
		if plans[n.ID] == nil {
			continue
		}
		c := nodeclient.New(n.AgentURL)
		st, err := c.Status(ctx)
		if err != nil {
			_ = s.Store.SetRevisionState(ctx, rev, "failed")
			out.State, out.Message = "failed", fmt.Sprintf("node %s unreachable: %v", n.Name, err)
			return out, nil
		}
		if err := c.CheckProtocol(st); err != nil {
			_ = s.Store.SetRevisionState(ctx, rev, "failed")
			out.State, out.Message = "failed", fmt.Sprintf("node %s: %v", n.Name, err)
			return out, nil
		}
		if err := c.Stage(ctx, rev, tgzs[n.ID]); err != nil {
			_ = s.Store.SetRevisionState(ctx, rev, "failed")
			out.State, out.Message = "failed", fmt.Sprintf("node %s stage: %v", n.Name, err)
			return out, nil
		}
		v, err := c.Validate(ctx, rev)
		if err != nil {
			_ = s.Store.SetRevisionState(ctx, rev, "failed")
			out.State, out.Message = "failed", fmt.Sprintf("node %s validate: %v", n.Name, err)
			return out, nil
		}
		if !v.OK {
			_ = s.Store.SetRevisionState(ctx, rev, "failed")
			out.State = "failed"
			out.Message = "configuration rejected; nothing was activated"
			out.Nodes = append(out.Nodes, ApplyNodeResult{
				Node: n.Name, Stage: "validate", OK: false, Output: v.Output})
			return out, nil
		}
		clients[n.ID] = c
	}
	_ = s.Store.SetRevisionState(ctx, rev, "staged")

	out.OK = true
	for _, n := range nodes {
		if plans[n.ID] == nil {
			continue
		}
		a, err := clients[n.ID].Activate(ctx, rev)
		if err != nil {
			out.OK = false
			out.Nodes = append(out.Nodes, ApplyNodeResult{Node: n.Name, Stage: "activate", Output: err.Error()})
			break
		}
		r := ApplyNodeResult{
			Node: n.Name, Stage: a.Stage, OK: a.OK,
			Output: a.Output, RolledBackTo: a.RolledBackTo, DurationMS: a.DurationMS,
		}
		out.Nodes = append(out.Nodes, r)

		d := store.Deployment{
			NodeID: n.ID, RevisionID: rev, Stage: a.Stage, OK: a.OK,
			Output: a.Output, DurationMS: a.DurationMS,
			SHA256: plans[n.ID].digest,
		}
		if a.RolledBackTo != 0 {
			rb := a.RolledBackTo
			d.RolledBackTo = &rb
		}
		_ = s.Store.RecordDeployment(ctx, d)

		// Record what this node is now meant to hold, per host, so a later
		// report from the agent can be compared against something specific
		// rather than against "the newest revision", which is true of every
		// node at once and therefore says nothing about any of them.
		if a.OK {
			_ = s.Store.RecordIntent(ctx, n.ID, rev, plans[n.ID].fingerprints)
		}

		if !a.OK {
			out.OK = false
			break
		}
	}
	out.State = "live"
	if !out.OK {
		out.State = "rolled_back"
		_ = s.Store.SetRevisionState(ctx, rev, out.State)
	} else {
		// Exactly one revision is live, and this is now it.
		_ = s.Store.MarkLive(ctx, tenant, rev)
	}
	return out, nil
}

// hostFileFingerprints hashes each rendered host file exactly as the agent
// hashes the file it finds on disk. Comparing a model summary against a file
// digest would report permanent drift, because the two are hashes of
// different things.
func hostFileFingerprints(res *render.Result) map[int64]string {
	out := map[int64]string{}
	for _, f := range res.Files {
		base := path.Base(f.Path)
		if !strings.HasPrefix(base, "host-") || !strings.HasSuffix(base, ".conf") {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(base, "host-"), ".conf"), 10, 64)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(f.Body)
		out[id] = hex.EncodeToString(sum[:])[:16]
	}
	return out
}

// collectAccessLists gathers the distinct lists used by these hosts. Rendering
// every list in the tenant would write credentials onto proxies that have no
// host using them.
func collectAccessLists(hosts []model.ProxyHost) []model.AccessList {
	seen := map[int64]bool{}
	var out []model.AccessList
	for _, h := range hosts {
		if h.AccessList == nil || seen[h.AccessList.ID] {
			continue
		}
		seen[h.AccessList.ID] = true
		out = append(out, *h.AccessList)
	}
	return out
}

// HostProtection pairs what each host is meant to be doing with what the
// nodes serving it are actually doing.
//
// This is the field that matters most in the product. Every panel shows the
// setting; none shows the truth, and the gap between them is where silent
// non-enforcement lives.
type HostProtection struct {
	HostID   int64             `json:"host_id"`
	Domain   string            `json:"domain"`
	Intended string            `json:"intended"`
	Observed map[string]string `json:"observed"` // node name -> mode in force
	Agrees   bool              `json:"agrees"`
	Unknown  bool              `json:"unknown"` // no node could be read
}

func (s *Service) Protection(ctx context.Context, tenant int64) ([]HostProtection, error) {
	tid := tenant
	hosts, err := s.Store.LoadHosts(ctx, tid)
	if err != nil {
		return nil, err
	}
	nodes, err := s.Nodes(ctx, tenant)
	if err != nil {
		return nil, err
	}
	byNode := map[string]map[string]string{}
	for _, n := range nodes {
		if len(n.WAFModes) > 0 {
			byNode[n.Name] = n.WAFModes
		}
	}
	placements := map[int64][]string{}
	for _, n := range nodes {
		ids, err := s.Store.NodeHostIDs(ctx, n.ID)
		if err != nil {
			continue
		}
		for _, id := range ids {
			placements[id] = append(placements[id], n.Name)
		}
	}

	out := make([]HostProtection, 0, len(hosts))
	for _, h := range hosts {
		if !h.Enabled || len(h.Domains) == 0 {
			continue
		}
		p := HostProtection{
			HostID: h.ID, Domain: h.Domains[0], Intended: h.WAF.Mode,
			Observed: map[string]string{}, Agrees: true,
		}
		if p.Intended == "" {
			p.Intended = "inactive"
		}
		for _, nodeName := range placements[h.ID] {
			modes, ok := byNode[nodeName]
			if !ok {
				continue
			}
			actual, named := modes[h.Domains[0]]
			if !named {
				actual = modes[""] // falls through to the default
			}
			p.Observed[nodeName] = actual
			if actual != p.Intended {
				p.Agrees = false
			}
		}
		// No node could be read: unknown, which is NOT the same as agreeing.
		if len(p.Observed) == 0 {
			p.Unknown, p.Agrees = true, false
		}
		out = append(out, p)
	}
	return out, nil
}

// EmitAttack publishes one attack to any open screen, if anything is
// listening yet.
func (s *Service) EmitAttack(m map[string]any) {
	if s.AttackHook != nil {
		s.AttackHook(m)
	}
}
