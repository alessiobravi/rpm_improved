// Package store is rpm-core's PostgreSQL layer: migrations, and reading the
// configuration intent the renderer turns into a bundle.
package store

import (
	"context"
	"embed"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// advisoryLockKey serialises migrations across concurrent rpm-core instances.
// Two cores starting together must not race the same DDL (ADR-009 §10.5).
const advisoryLockKey int64 = 0x52504d4d // "RPMM"

type Store struct{ Pool *pgxpool.Pool }

func Open(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse dsn: %w", err)
	}
	cfg.MaxConns = 8
	cfg.MaxConnLifetime = time.Hour
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	return &Store{Pool: pool}, nil
}

func (s *Store) Close() { s.Pool.Close() }

// Migrate applies every unapplied migration in order, under an advisory lock.
// Forward-only: a migration that has run is never re-run or rolled back.
func (s *Store) Migrate(ctx context.Context) ([]string, error) {
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, advisoryLockKey); err != nil {
		return nil, fmt.Errorf("acquire migration lock: %w", err)
	}
	defer conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, advisoryLockKey)

	if _, err := conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			name       TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`); err != nil {
		return nil, err
	}

	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	var applied []string
	for _, name := range names {
		var exists bool
		if err := conn.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name=$1)`, name).Scan(&exists); err != nil {
			return applied, err
		}
		if exists {
			continue
		}
		body, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return applied, err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return applied, err
		}
		if _, err := tx.Exec(ctx, string(body)); err != nil {
			_ = tx.Rollback(ctx)
			return applied, fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(name) VALUES($1)`, name); err != nil {
			_ = tx.Rollback(ctx)
			return applied, err
		}
		if err := tx.Commit(ctx); err != nil {
			return applied, err
		}
		applied = append(applied, name)
	}
	return applied, nil
}

func (s *Store) TenantID(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `SELECT id FROM tenant WHERE name=$1`, name).Scan(&id)
	if err == pgx.ErrNoRows {
		return 0, fmt.Errorf("no tenant named %q", name)
	}
	return id, err
}

// LoadHosts reads the configuration intent for a tenant. This is what replaces
// the CLI flags: the renderer's input now comes from the database.
func (s *Store) LoadHosts(ctx context.Context, tenantID int64) ([]model.ProxyHost, error) {
	return s.loadHosts(ctx, tenantID, 0)
}

// LoadHostsForNode returns only what this node should be serving. A draining
// placement is included: the node keeps answering for connections already in
// flight and for anyone still holding a cached DNS answer.
func (s *Store) LoadHostsForNode(ctx context.Context, tenantID, nodeID int64) ([]model.ProxyHost, error) {
	return s.loadHosts(ctx, tenantID, nodeID)
}

func (s *Store) loadHosts(ctx context.Context, tenantID, nodeID int64) ([]model.ProxyHost, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT ph.id, ph.domains, ph.listen_port, ph.scheme, ph.enabled,
		       ph.websockets, ph.block_exploits, ph.client_max_body_size, ph.advanced_config,
		       u.name, u.balance_method, u.keepalive, u.max_fails, u.fail_timeout_s, u.sticky_cookie, u.connect_timeout_s,
		       cp.id, cp.name, cp.valid_200_s, cp.stale_while_revalidate,
		       COALESCE(wp.mode, w.mode),
		       COALESCE(ph.min_confidence_override, wp.min_confidence, w.min_confidence),
		       w.anti_bot, w.schema_validation, wp.id, wp.name,
		       ct.id, ct.nice_name, ct.provider, ct.domain_names,
		       ct.cert_pem, ct.chain_pem, ct.key_ref, ct.state,
		       ph.ssl_forced, ph.http2_support, ph.hsts_enabled, ph.hsts_subdomains,
		       al.id, al.name, al.satisfy_any, al.pass_auth,
		       ph.country_mode, ph.countries, ph.maintenance, ph.maintenance_message,
		       ph.waf_presets, ph.min_confidence_override, ph.status_public,
		       tr.enabled, tr.max_connections, tr.connections_per_ip,
		       tr.rate_kbps, tr.burst_kb, tr.requests_per_second,
		       tr.request_burst, tr.request_nodelay,
		       ph.client_ca_id, ph.client_cert_mode, ph.client_cert_depth,
		       cca.name, cca.cert_pem, cca.crl_pem,
		       ph.attack_alert_per_min, ph.crowdsec_enabled, ph.cs_appsec_enabled, ph.cs_skip_paths
		FROM proxy_host ph
		JOIN upstream u        ON u.id = ph.upstream_id
		LEFT JOIN cache_profile cp ON cp.id = ph.cache_profile_id
		LEFT JOIN waf_policy w   ON w.proxy_host_id = ph.id
		LEFT JOIN waf_profile wp ON wp.id = ph.waf_profile_id
		LEFT JOIN certificate ct ON ct.id = ph.certificate_id
		LEFT JOIN access_list al ON al.id = ph.access_list_id
		LEFT JOIN host_traffic tr ON tr.proxy_host_id = ph.id
		LEFT JOIN client_ca cca ON cca.id = ph.client_ca_id
		WHERE ph.tenant_id = $1
		  AND ($2 = 0 OR EXISTS (
		        SELECT 1 FROM placement pl
		        WHERE pl.proxy_host_id = ph.id AND pl.node_id = $2))
		ORDER BY ph.id`, tenantID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.ProxyHost
	for rows.Next() {
		var h model.ProxyHost
		// Nullable because the join may miss: a host with no shaping row
		// has no shaping, which is not the same as shaping set to zero.
		var trEnabled, trNoDelay *bool
		var trMaxConn, trPerIP, trRate, trBurst, trRPS, trReqBurst *int
		var ccID *int64
		var ccMode string
		var ccDepth int
		var ccName, ccPEM, ccCRL *string
		var cacheName *string
		var cacheValid *int
		var cacheSWR *bool
		var cacheID *int64
		var wafMode, wafConf *string
		var antiBot, schemaVal *bool
		var profileID *int64
		var profileName *string
		var certID *int64
		var certName, certProvider, certCert, certChain, certKey, certState *string
		var certDomains []string
		var alID *int64
		var alName *string
		var alSatisfyAny, alPassAuth *bool
		if err := rows.Scan(
			&h.ID, &h.Domains, &h.ListenPort, &h.Scheme, &h.Enabled,
			&h.Websockets, &h.BlockExploits, &h.ClientMaxBodySize, &h.AdvancedConfig,
			&h.Upstream.Name, &h.Upstream.BalanceMethod, &h.Upstream.Keepalive,
			&h.Upstream.MaxFails, &h.Upstream.FailTimeoutS, &h.Upstream.StickyCookie, &h.Upstream.ConnectTimeoutS,
			&cacheID, &cacheName, &cacheValid, &cacheSWR,
			&wafMode, &wafConf, &antiBot, &schemaVal, &profileID, &profileName,
			&certID, &certName, &certProvider, &certDomains,
			&certCert, &certChain, &certKey, &certState,
			&h.SSLForced, &h.HTTP2, &h.HSTS, &h.HSTSSubdomains,
			&alID, &alName, &alSatisfyAny, &alPassAuth,
			&h.CountryMode, &h.Countries, &h.Maintenance, &h.MaintenanceMessage,
			&h.WAFPresets, &h.MinConfidenceOverride, &h.StatusPublic,
			&trEnabled, &trMaxConn, &trPerIP, &trRate, &trBurst,
			&trRPS, &trReqBurst, &trNoDelay,
			&ccID, &ccMode, &ccDepth, &ccName, &ccPEM, &ccCRL,
			&h.AttackAlertPerMin, &h.CrowdSecEnabled, &h.CSAppSecEnabled, &h.CSSkipPaths,
		); err != nil {
			return nil, err
		}
		// Attached only when a CA is chosen AND a mode is set. "off"
		// with a CA still selected is someone who turned it off and left
		// the choice behind; rendering it would switch mTLS back on.
		if ccID != nil && (ccMode == "on" || ccMode == "optional") && ccPEM != nil {
			d := ccDepth
			if d < 1 {
				d = 1
			}
			r := &model.ClientCertRule{
				CAID: *ccID, Mode: ccMode, Depth: d, CertPEM: *ccPEM,
			}
			if ccName != nil {
				r.CAName = *ccName
			}
			if ccCRL != nil {
				r.CRLPEM = *ccCRL
			}
			h.ClientCert = r
		}

		// Only attached when shaping is switched ON. A stored row with
		// enabled=false must render nothing, not a set of zeroes that
		// happen to mean unlimited -- the renderer distinguishes nil
		// from zero and this is where that distinction is made.
		if trEnabled != nil && *trEnabled {
			d := func(p *int) int {
				if p == nil {
					return 0
				}
				return *p
			}
			h.Traffic = &model.HostTraffic{
				MaxConnections:    d(trMaxConn),
				ConnectionsPerIP:  d(trPerIP),
				RateKBps:          d(trRate),
				BurstKB:           d(trBurst),
				RequestsPerSecond: d(trRPS),
				RequestBurst:      d(trReqBurst),
				RequestNoDelay:    trNoDelay != nil && *trNoDelay,
			}
		}
		if alID != nil {
			h.AccessList = &model.AccessList{
				ID: *alID, Name: deref2(alName),
				SatisfyAny: alSatisfyAny != nil && *alSatisfyAny,
				PassAuth:   alPassAuth != nil && *alPassAuth,
			}
		}
		if certID != nil {
			// nginx wants leaf-then-intermediates in one file. Serving the leaf
			// alone validates in a browser that happens to have the
			// intermediate cached and fails everywhere else, which is the
			// worst kind of bug: intermittent and environment-dependent.
			full := deref2(certCert)
			if ch := deref2(certChain); ch != "" {
				if !strings.HasSuffix(full, "\n") {
					full += "\n"
				}
				full += ch
			}
			openedKey, oerr := secrets.Open(deref2(certKey))
			if oerr != nil {
				return nil, fmt.Errorf(
					"certificate %d (%s) is stored encrypted and could not be decrypted; "+
						"check DATA_ENCRYPTION_KEY. Refusing to render, because continuing "+
						"would serve this site over plain HTTP",
					derefI64(certID), deref2(certName))
			}
			h.Certificate = &model.Certificate{
				ID: *certID, NiceName: deref2(certName), Provider: deref2(certProvider),
				Domains: certDomains, State: deref2(certState),
				FullChainPEM: full, KeyPEM: openedKey,
			}
			// A host pointing at a certificate with no material would render
			// ssl_certificate for a file that is never written, and nginx -t
			// would fail the whole fleet for one bad row.
			//
			// But "no material" and "material we cannot unseal" are not the
			// same thing, and treating them alike is how ten HTTPS sites
			// quietly became plain HTTP: the key was simply not loaded, every
			// Open failed, MustOpen returned "", and this dropped the lot
			// without a word. A missing row is a configuration state; a key
			// that will not open one is a fault, and a fault that silently
			// removes TLS is worse than an apply that refuses to finish.
			if deref2(certKey) != "" && h.Certificate.KeyPEM == "" {
				return nil, fmt.Errorf(
					"certificate %d (%s) is stored encrypted and could not be "+
						"decrypted; check DATA_ENCRYPTION_KEY. Refusing to render, "+
						"because continuing would serve this site over plain HTTP",
					h.Certificate.ID, h.Certificate.NiceName)
			}
			if h.Certificate.FullChainPEM == "" || h.Certificate.KeyPEM == "" {
				h.Certificate = nil
			}
		}
		if cacheName != nil {
			h.Cache = &model.CacheProfile{ID: derefI64(cacheID), Name: *cacheName, Valid200S: *cacheValid, StaleWhileRevalidate: *cacheSWR}
		}
		// A host with no WAF row is INACTIVE, not silently prevent. Protection
		// is always explicit.
		h.WAF = model.WAFPolicy{Mode: "inactive", MinConfidence: "high"}
		if wafMode != nil {
			h.WAF = model.WAFPolicy{Mode: *wafMode, MinConfidence: *wafConf}
			if antiBot != nil {
				h.WAF.AntiBot = *antiBot
			}
			if schemaVal != nil {
				h.WAF.SchemaValidation = *schemaVal
			}
		}
		if profileID != nil {
			h.WAFProfileID, h.WAFProfileName = *profileID, *profileName
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		// The rules and users are what actually gate traffic; a list loaded
		// without them renders an empty snippet, which allows everyone while
		// looking configured.
		if out[i].AccessList != nil {
			if err := s.fillAccessList(ctx, out[i].AccessList); err != nil {
				return nil, err
			}
		}
		srv, err := s.loadUpstreamServers(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Upstream.Servers = srv
	}
	// Routed paths for the whole set in one query, rather than one per
	// host on every render.
	if len(out) > 0 {
		ids := make([]int64, 0, len(out))
		for _, h := range out {
			ids = append(ids, h.ID)
		}
		locs, lerr := s.LocationsForHosts(ctx, ids)
		if lerr != nil {
			return nil, lerr
		}
		for i := range out {
			out[i].Locations = locs[out[i].ID]
		}
	}
	return out, nil
}

func (s *Store) loadUpstreamServers(ctx context.Context, hostID int64) ([]model.UpstreamServer, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT us.id, us.host, us.port, us.weight, us.backup, us.down
		FROM upstream_server us
		JOIN proxy_host ph ON ph.upstream_id = us.upstream_id
		WHERE ph.id = $1
		ORDER BY us.id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.UpstreamServer
	for rows.Next() {
		var u model.UpstreamServer
		if err := rows.Scan(&u.ID, &u.Host, &u.Port, &u.Weight, &u.Backup, &u.Down); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// NextRevision records a new revision and returns its id.
func (s *Store) NextRevision(ctx context.Context, tenantID int64, sha, message string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO config_revision(tenant_id, rendered_sha, message, state, parent_id)
		VALUES ($1,$2,$3,'draft',
		        -- The revision this one replaces: the newest that
		        -- actually went live. A rollback can then say what it
		        -- went back TO, which "rolled back" on its own does not.
		        (SELECT id FROM config_revision
		         WHERE tenant_id=$1 AND state IN ('live', 'superseded')
		         ORDER BY id DESC LIMIT 1))
		RETURNING id`, tenantID, sha, message).Scan(&id)
	return id, err
}

func (s *Store) SetRevisionState(ctx context.Context, rev int64, state string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE config_revision SET state=$2 WHERE id=$1`, rev, state)
	return err
}

// MarkLive makes one revision the live one and demotes whichever was.
//
// "live" was being set on each successful apply and never cleared,
// so the revision list showed a column of them with nothing saying
// which the fleet was actually running. Only one can be live; the
// rest are superseded, which is a different thing from failed or
// rolled back and deserves its own word.
func (s *Store) MarkLive(ctx context.Context, tenant, rev int64) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		UPDATE config_revision SET state='superseded'
		 WHERE tenant_id=$1 AND state='live' AND id <> $2`, tenant, rev); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE config_revision SET state='live' WHERE tenant_id=$1 AND id=$2`,
		tenant, rev); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type Deployment struct {
	NodeID       int64
	RevisionID   int64
	Stage        string
	OK           bool
	Output       string
	RolledBackTo *int64
	DurationMS   int64
	// SHA256 of the bundle this node received. Per node, because each node now
	// gets only the hosts placed on it.
	SHA256 string
}

func (s *Store) RecordDeployment(ctx context.Context, d Deployment) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO node_deployment
		  (node_id, revision_id, stage, ok, output, rolled_back_to, duration_ms, sha256)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (node_id, revision_id) DO UPDATE SET
		  stage=EXCLUDED.stage, ok=EXCLUDED.ok,
		  output=EXCLUDED.output, rolled_back_to=EXCLUDED.rolled_back_to,
		  duration_ms=EXCLUDED.duration_ms, sha256=EXCLUDED.sha256`,
		d.NodeID, d.RevisionID, d.Stage, d.OK, d.Output, d.RolledBackTo,
		d.DurationMS, d.SHA256)
	return err
}

type Node struct {
	ID       int64
	Name     string
	AgentURL string
}

func (s *Store) Nodes(ctx context.Context, tenantID int64) ([]Node, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT id, name, agent_url FROM node WHERE tenant_id=$1 AND enabled ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		if err := rows.Scan(&n.ID, &n.Name, &n.AgentURL); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// RevisionNode is what one node did for one revision, kept so the log can
// be read later instead of only at the moment of applying.
type RevisionNode struct {
	Node       string `json:"node"`
	Stage      string `json:"stage"`
	OK         bool   `json:"ok"`
	DurationMS int64  `json:"duration_ms"`
	Output     string `json:"output,omitempty"`
}

type Revision struct {
	ID      int64  `json:"id"`
	SHA     string `json:"sha256"`
	Message string `json:"message"`
	State   string `json:"state"`
	// Replaces is the revision that was live when this one was created.
	// A rollback that cannot say what it went back TO leaves someone
	// reading two identical-looking entries.
	Replaces  *int64 `json:"replaces,omitempty"`
	CreatedAt string `json:"created_at"`
	// Per-node results, nested rather than joined.
	//
	// They used to be flattened into the revision row by a LEFT JOIN, so a
	// two-node fleet listed every revision twice and LIMIT counted joined
	// rows -- asking for 50 revisions returned 25. The transcript also had
	// nowhere to live, so it was shown once after an apply and then lost.
	Nodes []RevisionNode `json:"nodes"`
	// Kept so existing callers still compile; the first node, if any.
	Node       *string `json:"node,omitempty"`
	Stage      *string `json:"stage,omitempty"`
	OK         *bool   `json:"ok,omitempty"`
	DurationMS *int64  `json:"duration_ms,omitempty"`
}

func (s *Store) Revisions(ctx context.Context, tenantID int64, limit int, beforeID int64) ([]Revision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	// Paged on the id, which is already the sort key. beforeID 0 means
	// the newest page; after that it is the last id the caller holds.
	rows, err := s.Pool.Query(ctx, `
		SELECT r.id, r.rendered_sha, r.message, r.state, r.parent_id,
		       to_char(r.created_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM config_revision r
		WHERE r.tenant_id = $1 AND ($3 = 0 OR r.id < $3)
		ORDER BY r.id DESC LIMIT $2`, tenantID, limit, beforeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Revision{}
	byID := map[int64]int{}
	ids := []int64{}
	for rows.Next() {
		var r Revision
		if err := rows.Scan(&r.ID, &r.SHA, &r.Message, &r.State, &r.Replaces, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Nodes = []RevisionNode{}
		byID[r.ID] = len(out)
		ids = append(ids, r.ID)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return out, nil
	}
	drows, err := s.Pool.Query(ctx, `
		SELECT d.revision_id, n.name, d.stage, d.ok,
		       d.duration_ms, COALESCE(d.output,'')
		FROM node_deployment d JOIN node n ON n.id = d.node_id
		WHERE d.revision_id = ANY($1) ORDER BY n.name`, ids)
	if err != nil {
		return nil, err
	}
	defer drows.Close()
	for drows.Next() {
		var rid int64
		var dn RevisionNode
		if err := drows.Scan(&rid, &dn.Node, &dn.Stage, &dn.OK,
			&dn.DurationMS, &dn.Output); err != nil {
			return nil, err
		}
		i, ok := byID[rid]
		if !ok {
			continue
		}
		out[i].Nodes = append(out[i].Nodes, dn)
		if out[i].Node == nil {
			n, st, o, d := dn.Node, dn.Stage, dn.OK, dn.DurationMS
			out[i].Node, out[i].Stage, out[i].OK, out[i].DurationMS = &n, &st, &o, &d
		}
	}
	return out, drows.Err()
}

// SetHostEnabled and SetHostWAFMode are deliberately narrow: the interface
// changes intent in the database and then applies, it never edits a node.
func (s *Store) SetHostEnabled(ctx context.Context, tenantID, hostID int64, enabled bool) error {
	ct, err := s.Pool.Exec(ctx,
		`UPDATE proxy_host SET enabled=$3, updated_at=now() WHERE id=$2 AND tenant_id=$1`,
		tenantID, hostID, enabled)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("no such host %d", hostID)
	}
	return nil
}

func (s *Store) SetHostWAFMode(ctx context.Context, tenantID, hostID int64, mode string) error {
	switch mode {
	case "inactive", "detect", "detect-learn", "prevent-learn", "prevent":
	default:
		return fmt.Errorf("invalid waf mode %q", mode)
	}
	var owned bool
	if err := s.Pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM proxy_host WHERE id=$2 AND tenant_id=$1)`,
		tenantID, hostID).Scan(&owned); err != nil {
		return err
	}
	if !owned {
		return fmt.Errorf("no such host %d", hostID)
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO waf_policy(proxy_host_id, mode) VALUES ($1,$2)
		ON CONFLICT (proxy_host_id) DO UPDATE SET mode=EXCLUDED.mode`, hostID, mode)
	return err
}

// ------------------------------------------------------------- WAF profiles

type WAFProfile struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	Description        string `json:"description"`
	Mode               string `json:"mode"`
	MinConfidence      string `json:"min_confidence"`
	CustomerSelectable bool   `json:"customer_selectable"`
	IsDefault          bool   `json:"is_default"`
	SiteCount          int    `json:"site_count"`
}

func (s *Store) WAFProfiles(ctx context.Context, tenantID int64) ([]WAFProfile, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT w.id, w.name, w.description, w.mode, w.min_confidence,
		       w.customer_selectable, w.is_default,
		       (SELECT count(*) FROM proxy_host ph WHERE ph.waf_profile_id = w.id)
		FROM waf_profile w WHERE w.tenant_id=$1 ORDER BY w.sort_order, w.name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WAFProfile{}
	for rows.Next() {
		var p WAFProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Mode, &p.MinConfidence,
			&p.CustomerSelectable, &p.IsDefault, &p.SiteCount); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) SetHostWAFProfile(ctx context.Context, tenantID, hostID, profileID int64) error {
	ct, err := s.Pool.Exec(ctx, `
		UPDATE proxy_host SET waf_profile_id=$3, updated_at=now()
		WHERE id=$2 AND tenant_id=$1
		  AND EXISTS (SELECT 1 FROM waf_profile w WHERE w.id=$3 AND w.tenant_id=$1)`,
		tenantID, hostID, profileID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("no such host or profile")
	}
	return nil
}

// ---------------------------------------------------------------- dashboard

// Watch is one actionable count. Every row is a filter into the hosts list, not
// a number to admire: an operator should be able to click it and see the rows.
type Watch struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Count int    `json:"count"`
	Tone  string `json:"tone"` // ok | warn | crit | info
}

type Dashboard struct {
	Hosts         int          `json:"hosts"`
	HostsEnabled  int          `json:"hosts_enabled"`
	Protected     int          `json:"protected"`
	Detecting     int          `json:"detecting"`
	Unprotected   int          `json:"unprotected"`
	CertsExpiring int          `json:"certs_expiring"`
	CertsExpired  int          `json:"certs_expired"`
	CertsUnused   int          `json:"certs_unused"`
	Redirections  int          `json:"redirections"`
	DeadHosts     int          `json:"dead_hosts"`
	Streams       int          `json:"streams"`
	AccessLists   int          `json:"access_lists"`
	Profiles      []WAFProfile `json:"profiles"`
	Watch         []Watch      `json:"watch"`
}

func (s *Store) Dashboard(ctx context.Context, tenantID int64) (*Dashboard, error) {
	d := &Dashboard{}
	err := s.Pool.QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM proxy_host WHERE tenant_id=$1),
		  (SELECT count(*) FROM proxy_host WHERE tenant_id=$1 AND enabled),
		  (SELECT count(*) FROM proxy_host ph LEFT JOIN waf_profile w ON w.id=ph.waf_profile_id
		     WHERE ph.tenant_id=$1 AND ph.enabled AND w.mode LIKE 'prevent%'),
		  (SELECT count(*) FROM proxy_host ph LEFT JOIN waf_profile w ON w.id=ph.waf_profile_id
		     WHERE ph.tenant_id=$1 AND ph.enabled AND w.mode LIKE 'detect%'),
		  -- Unprotected means NOTHING inspects this host. A site can be
		  -- inspected by the WAF profile or by CrowdSec, one engine per
		  -- request, so a host that chose CrowdSec has no profile by
		  -- design -- and used to be counted here, marked red and
		  -- reported as "inspecting nothing" while inspecting every
		  -- request. A warning that is wrong teaches people to ignore
		  -- the ones that are right.
		  (SELECT count(*) FROM proxy_host ph LEFT JOIN waf_profile w ON w.id=ph.waf_profile_id
		     WHERE ph.tenant_id=$1 AND ph.enabled AND NOT ph.cs_appsec_enabled
		       AND (w.id IS NULL OR w.mode='inactive')),
		  (SELECT count(*) FROM certificate WHERE tenant_id=$1 AND expires_on IS NOT NULL
		     AND expires_on < now() + interval '14 days' AND expires_on >= now()),
		  (SELECT count(*) FROM certificate WHERE tenant_id=$1 AND expires_on IS NOT NULL AND expires_on < now()),
		  (SELECT count(*) FROM certificate c WHERE c.tenant_id=$1
		     AND NOT EXISTS (SELECT 1 FROM proxy_host ph WHERE ph.certificate_id=c.id)
		     AND NOT EXISTS (SELECT 1 FROM redirection_host r WHERE r.certificate_id=c.id)
		     AND NOT EXISTS (SELECT 1 FROM dead_host dh WHERE dh.certificate_id=c.id)),
		  (SELECT count(*) FROM redirection_host WHERE tenant_id=$1),
		  (SELECT count(*) FROM dead_host WHERE tenant_id=$1),
		  (SELECT count(*) FROM stream_host WHERE tenant_id=$1),
		  (SELECT count(*) FROM access_list WHERE tenant_id=$1)`, tenantID).
		Scan(&d.Hosts, &d.HostsEnabled, &d.Protected, &d.Detecting, &d.Unprotected,
			&d.CertsExpiring, &d.CertsExpired, &d.CertsUnused,
			&d.Redirections, &d.DeadHosts, &d.Streams, &d.AccessLists)
	if err != nil {
		return nil, err
	}
	d.Profiles, err = s.WAFProfiles(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	d.Watch = []Watch{
		{"unprotected", "enabled hosts not blocking anything", d.Unprotected, tone(d.Unprotected)},
		{"detecting", "hosts detecting but not blocking", d.Detecting, "info"},
		{"certs-expired", "certificates already expired", d.CertsExpired, tone(d.CertsExpired)},
		{"certs-expiring", "certificates expiring within 14 days", d.CertsExpiring, warnTone(d.CertsExpiring)},
		{"certs-unused", "certificates no host uses", d.CertsUnused, "info"},
		{"disabled", "hosts configured but disabled", d.Hosts - d.HostsEnabled, "info"},
	}
	return d, nil
}

func tone(n int) string {
	if n > 0 {
		return "crit"
	}
	return "ok"
}

func warnTone(n int) string {
	if n > 0 {
		return "warn"
	}
	return "ok"
}

// deref2 keeps the long scan above readable; a nil column is an empty string
// everywhere it is used here.
func deref2(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// fillAccessList loads the rules and users for a list already identified.
// Order matters for the clients: nginx evaluates allow/deny in the order
// written, and the first match wins, so the rows must come back in the order
// they were entered.
func (s *Store) fillAccessList(ctx context.Context, al *model.AccessList) error {
	rows, err := s.Pool.Query(ctx,
		`SELECT directive, address FROM access_list_client WHERE access_list_id=$1 ORDER BY id`, al.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var c model.AccessListClient
		if err := rows.Scan(&c.Directive, &c.Address); err != nil {
			rows.Close()
			return err
		}
		al.Clients = append(al.Clients, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	arows, err := s.Pool.Query(ctx,
		`SELECT username, password_hash FROM access_list_auth WHERE access_list_id=$1 ORDER BY username`, al.ID)
	if err != nil {
		return err
	}
	defer arows.Close()
	for arows.Next() {
		var a model.AccessListAuth
		if err := arows.Scan(&a.Username, &a.PasswordHash); err != nil {
			return err
		}
		al.Auths = append(al.Auths, a)
	}
	return arows.Err()
}

// SchemaVersion is the count of migrations applied.
//
// Migrations are tracked by NAME, not by a number, so there is no version
// column to take a maximum of. The count works because they are
// forward-only and never removed: a database that has run more of them is
// newer, which is the only comparison a restore needs.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	// An EMPTY database answers 0, not an error.
	//
	// The restore path asks this before it does anything, and the whole
	// point of a restore is that the target may be empty -- a fresh
	// Postgres after the old one burned down. The first version queried
	// the table directly and failed with "relation schema_migrations does
	// not exist", which blocked exactly the case the feature exists for.
	// Two statements, not one CASE.
	//
	// The CASE version read correctly and did not work: PostgreSQL
	// parses and plans the whole statement before evaluating anything,
	// so the reference to schema_migrations in the ELSE branch fails at
	// parse time even when the condition would have chosen THEN. The
	// query written to tolerate an empty database could never tolerate
	// one, and restoring into a fresh Postgres — the case backups exist
	// for — died with the very error the comment said it avoided.
	var exists bool
	if err := s.Pool.QueryRow(ctx,
		`SELECT to_regclass('public.schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	var v int
	err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&v)
	return v, err
}

// RowCounts is for a backup manifest: enough for someone to recognise the
// right archive, with nothing secret in it.
func (s *Store) RowCounts(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	for _, t := range []string{
		"tenant", "app_user", "proxy_host", "certificate", "access_list",
		"node", "placement", "waf_profile", "waf_exception",
		"redirection_host", "stream_host", "dns_provider", "config_revision",
	} {
		var n int
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM `+t).Scan(&n); err != nil {
			continue // a table a future schema drops must not break a backup
		}
		if n > 0 {
			out[t] = n
		}
	}
	return out, nil
}

// derefI64 is for a nullable id from a LEFT JOIN.
func derefI64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// KnownSchema is the highest schema THIS BINARY can apply, counted
// from the migrations compiled into it.
//
// The restore path needs this rather than the target database's
// version. It is asking "was this archive taken from a newer build
// than me?", and a database being restored into is frequently empty —
// a fresh Postgres after the old one burned down — so comparing
// against what the target currently holds refused every restore that
// mattered, saying the archive came from a newer version when it had
// come from this one.
func KnownSchema() int {
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			n++
		}
	}
	return n
}

// EnsureTenant makes certain the configured tenant exists.
//
// Everything scoped to a tenant looks it up by name and fails when it is
// absent, which is the right behaviour for a query and the wrong
// behaviour for a fresh installation: the row was only ever created by
// the `seed` command, which exists for the lab. A clean deployment
// therefore came up with no tenant, and creating the first administrator
// answered 500 "no tenant named \"default\"" -- the installation could
// not be set up at all.
//
// It is idempotent, so it can run on every start, and it uses the
// configured name rather than a literal: an installation that sets
// RPM_TENANT gets that one.
func (s *Store) EnsureTenant(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO tenant (name, slug)
		VALUES ($1, lower(regexp_replace($1, '[^a-zA-Z0-9]+', '-', 'g')))
		ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
		RETURNING id`, name).Scan(&id)
	return id, err
}

// EnsureLocalNode gives a fresh installation the proxy it already ships.
//
// Applying configuration refuses with "no enabled nodes" when the tenant
// has none, and the node row was only ever created by the `seed`
// command. So a clean deployment could sign in, define a proxy host, and
// then be told there was nowhere to put it -- with a perfectly healthy
// rpm-proxy running beside it in the same compose project.
//
// It seeds only when the tenant has no nodes at all, so an operator who
// renames or removes this one does not find it back after a restart.
func (s *Store) EnsureLocalNode(ctx context.Context, tenantID int64, agentURL string) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO node (tenant_id, name, agent_url, enabled)
		SELECT $1, 'local', $2, true
		WHERE NOT EXISTS (SELECT 1 FROM node WHERE tenant_id = $1)`, tenantID, agentURL)
	return err
}

// seedFiles are the migrations that create the standard WAF profiles
// and then settle their names.
var seedFiles = []string{
	"migrations/0003_waf_profiles.sql",
	"migrations/0041_profiles.sql",
	"migrations/0052_profile_names.sql",
	"migrations/0062_watch_only_wording.sql",
	"migrations/0076_default_profile_prevents.sql",
}

// splitSQL breaks a migration into statements, ignoring semicolons
// inside string literals. A doubled quote inside a literal toggles
// twice and so takes care of itself.
func splitSQL(body string) []string {
	var out []string
	var b strings.Builder
	inStr := false
	for _, r := range body {
		switch {
		case r == '\'':
			inStr = !inStr
			b.WriteRune(r)
		case r == ';' && !inStr:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	out = append(out, b.String())
	return out
}

// seedStatements keeps only the statements that put profiles in place.
// The files also create the table and its indexes, and replaying those
// fails on a database that already has them -- which is every database
// this runs on.
func seedStatements(body string) []string {
	var out []string
	for _, st := range splitSQL(body) {
		t := st
		// Strip leading comment lines so the prefix test sees the verb.
		for {
			t = strings.TrimSpace(t)
			if strings.HasPrefix(t, "--") {
				if nl := strings.IndexByte(t, '\n'); nl >= 0 {
					t = t[nl+1:]
					continue
				}
				t = ""
			}
			break
		}
		u := strings.ToUpper(t)
		if strings.HasPrefix(u, "INSERT INTO WAF_PROFILE") ||
			strings.HasPrefix(u, "UPDATE WAF_PROFILE") {
			out = append(out, t)
		}
	}
	return out
}

// EnsureProfiles gives a tenant the standard WAF profiles.
//
// Those migrations seed with "FROM tenant t". On a database that
// already had an installation, that found one. On a fresh one it found
// nothing: the tenant is created by the server at startup, after
// migrations have run. The lab never showed it, because there
// `rpm-core seed` made the tenant first.
//
// So a real installation came up with no profiles at all, and the host
// editor could offer no engine to inspect with -- open-appsec, the
// product's main protection, unreachable from its own interface with
// nothing saying why.
//
// The statements are replayed rather than transcribed, because a second
// copy would be a second thing to keep in step. They are written to be
// idempotent, so a tenant that already has these keeps what it has.
func (s *Store) EnsureProfiles(ctx context.Context, tenantID int64) error {
	var n int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM waf_profile WHERE tenant_id = $1`, tenantID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	for _, f := range seedFiles {
		body, err := migrationsFS.ReadFile(f)
		if err != nil {
			return fmt.Errorf("read %s: %w", f, err)
		}
		for _, st := range seedStatements(string(body)) {
			if _, err := s.Pool.Exec(ctx, st); err != nil {
				return fmt.Errorf("seed from %s: %w", f, err)
			}
		}
	}
	return nil
}

// EnsureRPMExceptions exempts the paths this product serves itself.
//
// Two of them run on EVERY host, not just the one carrying the panel,
// and a WAF that refuses either breaks something the operator will
// struggle to connect back to protection:
//
//   /.well-known/acme-challenge/  — how a certificate is issued and
//     renewed. Blocked, issuance fails with a validation error from
//     the CA, renewals stop silently, and certificates expire ninety
//     days later with nothing in the logs that names the WAF.
//
//   /__rpm/probe — how a node reports that it is alive. Blocked, the
//     fleet shows the node down while it is serving perfectly well.
//
// Neither carries user input. The challenge path is answered by the
// control plane with a token the CA chose, and the probe returns a
// fixed response, so inspecting them buys nothing and costs the two
// failures above. Both are left as real, named, deletable exceptions
// rather than silent holes in the renderer, so anyone can see them on
// the Exceptions screen and remove them.
//
// Fleet-wide on purpose: proxy_host_id stays NULL, which renders with
// no hostName condition. Created once; deleting one keeps it deleted.
func (s *Store) EnsureRPMExceptions(ctx context.Context, tenantID int64) error {
	type ex struct{ name, url, comment string }
	for _, e := range []ex{
		{
			"RPM Improved — certificate renewal",
			"/.well-known/acme-challenge/",
			"How a certificate is issued and renewed. The CA fetches a token " +
				"over plain HTTP on every host with a certificate. Inspected and " +
				"refused, issuance fails and renewals stop without saying why, " +
				"and the certificate expires some weeks later. The path carries " +
				"no input of yours: the token is the CA's and the answer is this " +
				"installation's. Safe to delete if you issue certificates another way.",
		},
		{
			"RPM Improved — node health probe",
			"/__rpm/probe",
			"How a node answers that it is alive. Refused, the fleet reports " +
				"the node down while it is serving every site normally. The " +
				"response is fixed and carries no input. Safe to delete if you " +
				"probe your nodes some other way.",
		},
	} {
		if _, err := s.Pool.Exec(ctx, `
			INSERT INTO waf_exception
			  (tenant_id, proxy_host_id, name, action, url, comment, created_by)
			SELECT $1, NULL, $2, 'accept', $3, $4, 'rpm-core'
			WHERE NOT EXISTS (
			      SELECT 1 FROM waf_exception e
			       WHERE e.tenant_id = $1
			         AND e.proxy_host_id IS NULL
			         AND e.url = $3)`,
			tenantID, e.name, e.url, e.comment); err != nil {
			return err
		}
	}
	return nil
}

// EnsurePanelException exempts the panel's own API from inspection.
//
// Publishing the panel through its own proxy is the documented way to
// reach it, and the moment a WAF profile is put on that host the engine
// starts inspecting the panel's own traffic: long opaque tokens, JSON
// bodies, paths full of slashes and dots. In detect mode that fills the
// Attacks screen with /api/v1/presence; in a sensitive prevent profile
// it refuses the panel outright, which is how an administrator locks
// themselves out of the thing they would use to fix it.
//
// It is a real exemption and it is visible as one: named, listed on the
// Exceptions screen, and removable by anyone who would rather inspect
// their own control plane. Scoped to the host that forwards to
// rpm-core, and to /api/v1/ on it, so it exempts nothing else.
//
// Created once. An operator who deletes it does not find it back.
func (s *Store) EnsurePanelException(ctx context.Context, tenantID int64) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO waf_exception
		  (tenant_id, proxy_host_id, name, action, url, comment, created_by)
		SELECT $1, h.id,
		       'The panel''s own API',
		       'accept',
		       '/api/v1/',
		       'Added when this host was found to serve the control plane. ' ||
		       'Without it the panel''s own requests are inspected as though ' ||
		       'they came from a visitor: noise on the Attacks screen at ' ||
		       'best, and a locked-out administrator at worst. Safe to ' ||
		       'delete if you would rather inspect them.',
		       'rpm-core'
		FROM proxy_host h
		JOIN upstream u ON u.id = h.upstream_id
		JOIN upstream_server v ON v.upstream_id = u.id
		WHERE h.tenant_id = $1
		  AND v.host = 'rpm-core'
		  AND NOT EXISTS (
		        SELECT 1 FROM waf_exception e
		         WHERE e.tenant_id = $1 AND e.proxy_host_id = h.id
		           AND e.url = '/api/v1/')
		GROUP BY h.id`, tenantID)
	return err
}
