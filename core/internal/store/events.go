package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

type WAFEventIn struct {
	At         time.Time
	NodeID     *int64
	AgentID    string
	Host       string
	SourceIP   string
	Method     string
	URI        string
	Action     string
	Severity   string
	Confidence string
	AttackType string
	Matched    string
	EventID    string
	Sample     string
	Location   string
	Rule       string
	Practice   string
	Threat     int
	Raw        json.RawMessage
}

// IsInternalURI reports whether an event came from our own health probe
// rather than from a request aimed at a site.
//
// Exported, and the only definition, because there were nearly two. The
// store used it to keep probes out of the rollup and out of the panel,
// while the SIEM forwarder had no notion of it at all and shipped them
// to somebody else's collector as ordinary attacks -- where a rule for
// "an attack was detected and NOT blocked" fired on every one. Two
// places deciding what counts as an attack, disagreeing, is how that
// happened; one place is the fix.
func IsInternalURI(uri string) bool {
	return strings.HasPrefix(uri, "/__rpm/probe")
}

// InsertWAFEvent stores the event and updates the daily rollup in one
// statement each. The rollup is written as events arrive so "attacks per day"
// never has to scan the whole table, and so raw events can be pruned later
// without losing the history that answers "did the change help?".
// Observer names the frontend that saw the attack, as RPM knows it.
//
// The SIEM feed has to agree with this screen about which frontend saw
// an event, so the name is taken from the same resolution that writes
// the row rather than worked out a second time at the point of
// forwarding. Two lookups would be two answers the first time anything
// disagreed, and the disagreement would be invisible.
type Observer struct {
	ID   int64
	Name string
}

func (s *Store) InsertWAFEvent(ctx context.Context, tenant int64, e WAFEventIn) (*Observer, error) {
	// Our own loopback traffic, from the node's internal listener. Still
	// recorded, because anything arriving there is worth seeing, but never
	// counted as an attack on a site: it was not aimed at one.
	internal := IsInternalURI(e.URI)

	var hostID *int64
	// Resolve the domain to a host. An event for a name this panel does not
	// manage is still worth keeping -- it is often the first sign that
	// something is pointed here that should not be.
	if e.Host != "" {
		var id int64
		if err := s.Pool.QueryRow(ctx, `
			SELECT id FROM proxy_host
			WHERE tenant_id=$1 AND $2 = ANY(domains) LIMIT 1`, tenant, e.Host).Scan(&id); err == nil {
			hostID = &id
		}
	}
	// The sender's address is the open-appsec agent's, not the proxy's,
	// so fall back to the agent id the event carries.
	nodeID := e.NodeID
	if nodeID == nil {
		nodeID = s.NodeForAgent(ctx, tenant, e.AgentID, hostID)
	}

	// Name it, so the forwarder can say WHICH frontend saw this.
	//
	// With one frontend the question never came up; with nine, an event
	// attributed only to the control plane says nothing about where the
	// traffic actually arrived. A failed lookup leaves the observer unset
	// and the event still goes out -- an attack nobody can place is worth
	// more than no attack at all.
	var obs *Observer
	if nodeID != nil {
		obs = s.Observer(ctx, tenant, *nodeID)
	}

	if _, err := s.Pool.Exec(ctx, `
		INSERT INTO waf_event (tenant_id, at, node_id, host, proxy_host_id, source_ip,
		                       method, uri, action, severity, confidence, attack_type,
		                       matched, event_id, raw, internal,
		                       matched_sample, matched_location, rule_name,
		                       practice_name, threat_level, agent_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
		tenant, e.At, nodeID, e.Host, hostID, e.SourceIP, e.Method, e.URI,
		e.Action, e.Severity, e.Confidence, e.AttackType, e.Matched, e.EventID,
		e.Raw, internal, e.Sample, e.Location, e.Rule, e.Practice, e.Threat,
		agentOrNil(e.AgentID)); err != nil {
		return nil, err
	}
	if internal {
		return obs, nil
	}
	// Only what the engine was confident about.
	//
	// Every detection used to be rolled up, so a host in a detect
	// profile counted its own ordinary traffic: the attack map read
	// "25.8% of all traffic was an attack" on an installation whose
	// attacks were 32 events out of 15,562 requests. The Attacks
	// screen, the map and the live feed all treat high and critical as
	// an attack; a tile that says "was an attack" has to mean the same
	// thing or it is simply wrong.
	//
	// The event itself is still stored and still readable at any
	// severity. This is the tally, not the record.
	switch strings.ToLower(e.Severity) {
	case "high", "critical":
	default:
		return obs, nil
	}
	blocked, detected := 0, 1
	if e.Action == "Prevent" {
		blocked, detected = 1, 0
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO waf_daily (tenant_id, day, proxy_host_id, blocked, detected)
		VALUES ($1, $2::date, $3, $4, $5)
		ON CONFLICT (tenant_id, day, proxy_host_id) DO UPDATE SET
		  blocked = waf_daily.blocked + EXCLUDED.blocked,
		  detected = waf_daily.detected + EXCLUDED.detected`,
		tenant, e.At, hostID, blocked, detected)
	if err != nil {
		// Worth naming, because this used to arrive as "storing an attack
		// event failed" and read as though the attack had been lost. It
		// had not: the event is written above and shows on the Attacks
		// screen. What failed is the tally behind the dashboard's chart.
		return nil, fmt.Errorf("the attack was recorded but the daily tally was not: %w", err)
	}
	return obs, nil
}

type WAFEvent struct {
	ID         int64   `json:"id"`
	At         string  `json:"at"`
	Host       string  `json:"host"`
	HostID     *int64  `json:"proxy_host_id"`
	Node       *string `json:"node"`
	SourceIP   string  `json:"source_ip"`
	Method     string  `json:"method"`
	URI        string  `json:"uri"`
	Action     string  `json:"action"`
	Severity   string  `json:"severity"`
	Confidence string  `json:"confidence"`
	AttackType string  `json:"attack_type"`
	Matched    string  `json:"matched"`
	EventID    string  `json:"event_id"`
	Internal   bool    `json:"internal"`
	Sample     string  `json:"matched_sample"`
	Location   string  `json:"matched_location"`
	Rule       string  `json:"rule_name"`
	Practice   string  `json:"practice_name"`
	Threat     int     `json:"threat_level"`
	// Country is filled in when the row is served, not when it is
	// stored. Resolving at write time would freeze each row against
	// whichever database happened to be loaded that second, and would
	// leave every event recorded before this existed with no country
	// at all. Looking it up on the way out costs a memory read and
	// answers for the whole history.
	Country string `json:"country,omitempty"`
}

type EventFilter struct {
	HostID   *int64
	SourceIP string
	EventID  string
	Action   string
	// MinSeverity drops anything below it. In detect mode the engine
	// records every request it finds faintly odd, and a single-page
	// application generates thousands: on one installation here, 3695
	// Medium detections buried 16 High and 4 Critical. A profile set to
	// "critical only" governs what is BLOCKED, never what is logged, so
	// the screen filled with its own panel's API calls.
	MinSeverity string
	Limit       int
	// IncludeInternal surfaces our own probes, which are hidden by default.
	IncludeInternal bool
}

func (s *Store) WAFEvents(ctx context.Context, tenant int64, f EventFilter) ([]WAFEvent, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT e.id, to_char(e.at,'YYYY-MM-DD HH24:MI:SS'), e.host, e.proxy_host_id,
		       n.name, e.source_ip, e.method, e.uri, e.action, e.severity,
		       e.confidence, e.attack_type, e.matched, e.event_id, e.internal,
		       e.matched_sample, e.matched_location, e.rule_name, e.practice_name, e.threat_level
		FROM waf_event e LEFT JOIN node n ON n.id = e.node_id
		-- 'info' is the engine's lowest rating and a real one. It used
		-- to fall into ELSE 0, the same bucket as an event whose
		-- severity was never recorded at all -- so "rated
		-- informational" and "we do not know" were one value, and
		-- neither could be asked for. It ranks 1 now and the rest
		-- shift up, which leaves ELSE 0 meaning only what it says.
		CROSS JOIN LATERAL (SELECT CASE lower(e.severity)
		    WHEN 'critical' THEN 5 WHEN 'high' THEN 4
		    WHEN 'medium' THEN 3 WHEN 'low' THEN 2
		    WHEN 'info' THEN 1 ELSE 0 END AS rank) sev
		CROSS JOIN LATERAL (SELECT CASE lower($8)
		    WHEN 'critical' THEN 5 WHEN 'high' THEN 4
		    WHEN 'medium' THEN 3 WHEN 'low' THEN 2
		    WHEN 'info' THEN 1 ELSE 0 END AS rank) want
		WHERE e.tenant_id = $1
		  AND ($7 OR NOT e.internal)
		  AND ($2::bigint IS NULL OR e.proxy_host_id = $2)
		  AND ($3 = '' OR e.source_ip = $3)
		  AND ($4 = '' OR e.event_id = $4)
		  AND ($5 = '' OR e.action = $5)
		  AND ($8 = '' OR COALESCE(NULLIF(sev.rank, 0), 0) >= COALESCE(NULLIF(want.rank, 0), 0))
		ORDER BY e.at DESC LIMIT $6`,
		tenant, f.HostID, f.SourceIP, f.EventID, f.Action, f.Limit, f.IncludeInternal,
		f.MinSeverity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WAFEvent{}
	for rows.Next() {
		var e WAFEvent
		if err := rows.Scan(&e.ID, &e.At, &e.Host, &e.HostID, &e.Node, &e.SourceIP,
			&e.Method, &e.URI, &e.Action, &e.Severity, &e.Confidence,
			&e.AttackType, &e.Matched, &e.EventID, &e.Internal,
			&e.Sample, &e.Location, &e.Rule, &e.Practice, &e.Threat); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

type DayCount struct {
	Day      string `json:"day"`
	Blocked  int64  `json:"blocked"`
	Detected int64  `json:"detected"`
}

func (s *Store) WAFDaily(ctx context.Context, tenant int64, hostID *int64, days int) ([]DayCount, error) {
	if days <= 0 || days > 365 {
		days = 30
	}
	// generate_series so days with no attacks appear as zero rather than
	// vanishing -- a gap in a chart reads as "no data", which is a different
	// claim from "nothing happened".
	rows, err := s.Pool.Query(ctx, `
		SELECT to_char(d.day,'YYYY-MM-DD'),
		       COALESCE(sum(w.blocked),0), COALESCE(sum(w.detected),0)
		FROM generate_series(current_date - ($3::int - 1), current_date, '1 day') AS d(day)
		LEFT JOIN waf_daily w
		  ON w.day = d.day AND w.tenant_id = $1
		 AND ($2::bigint IS NULL OR w.proxy_host_id = $2)
		GROUP BY d.day ORDER BY d.day`, tenant, hostID, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DayCount{}
	for rows.Next() {
		var d DayCount
		if err := rows.Scan(&d.Day, &d.Blocked, &d.Detected); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// NodeByAddress maps a reporting address back to a node, so an event can say
// which proxy saw it.
// nodeIPCache maps a resolved address to a node, so the lookup below
// does not resolve every node on every event.
var nodeIPCache sync.Map // string -> int64

// NodeByAddress finds which proxy an event arrived from.
//
// Events arrive over syslog from the proxy's IP, while a node is
// registered by the hostname its agent answers on — so matching the
// literal string found nothing and every event was stored with no
// proxy against it. The names are resolved and compared, which is
// what they mean.
func (s *Store) NodeByAddress(ctx context.Context, tenant int64, ip string) *int64 {
	if ip == "" {
		return nil
	}
	if v, ok := nodeIPCache.Load(ip); ok {
		id := v.(int64)
		if id == 0 {
			return nil
		}
		return &id
	}

	// The literal still wins when a node was registered by address.
	var id int64
	if err := s.Pool.QueryRow(ctx, `
		SELECT id FROM node
		WHERE tenant_id=$1 AND (agent_url LIKE '%' || $2 || '%' OR name = $2)
		LIMIT 1`, tenant, ip).Scan(&id); err == nil {
		nodeIPCache.Store(ip, id)
		return &id
	}

	rows, err := s.Pool.Query(ctx,
		`SELECT id, agent_url FROM node WHERE tenant_id=$1 AND enabled`, tenant)
	if err != nil {
		return nil
	}
	type cand struct {
		id   int64
		host string
	}
	cands := []cand{}
	for rows.Next() {
		var c cand
		var raw string
		if err := rows.Scan(&c.id, &raw); err != nil {
			continue
		}
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			c.host = u.Hostname()
			cands = append(cands, c)
		}
	}
	rows.Close()

	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var r net.Resolver
	for _, c := range cands {
		addrs, err := r.LookupHost(rctx, c.host)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a == ip {
				nodeIPCache.Store(ip, c.id)
				return &c.id
			}
		}
	}
	// Remember the miss too: an address that is not a proxy would
	// otherwise resolve every node on every event it sends.
	nodeIPCache.Store(ip, int64(0))
	return nil
}

// ForgetNodeAddresses drops the cache when the fleet changes, so a
// re-addressed or newly registered proxy is found without a restart.
func ForgetNodeAddresses() {
	nodeIPCache.Range(func(k, _ any) bool { nodeIPCache.Delete(k); return true })
}

type RevisionMark struct {
	Day     string `json:"day"`
	Count   int    `json:"count"`
	Message string `json:"message"`
}

// RevisionDays lists the days configuration actually changed. A chart of
// attacks is only useful next to what was done: without it, every rise and
// fall invites a story and none of them can be checked.
func (s *Store) RevisionDays(ctx context.Context, tenant int64, days int) ([]RevisionMark, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT to_char(created_at::date,'YYYY-MM-DD'), count(*),
		       (array_agg(message ORDER BY id DESC))[1]
		FROM config_revision
		-- Applied, not currently-serving: "live" is now exactly one
		-- revision, and this marks every day a change actually went
		-- out. Superseded means it went out and something newer
		-- replaced it later.
		WHERE tenant_id=$1 AND state IN ('live', 'superseded')
		  AND created_at >= current_date - ($2::int - 1)
		GROUP BY created_at::date ORDER BY 1`, tenant, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RevisionMark{}
	for rows.Next() {
		var m RevisionMark
		if err := rows.Scan(&m.Day, &m.Count, &m.Message); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// agentOrNil keeps an absent agent absent rather than storing "".
func agentOrNil(id string) *string {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	return &id
}

// IsPanelAPI reports whether an event is the control plane's own API
// being called on a host that forwards to the control plane.
//
// Both halves are required, and the host half is the one that matters.
// "/api/v1/" is not ours in any meaningful sense: a tenant proxying
// their own application behind this is entitled to serve that path, and
// an attack on it is exactly the attack a WAF exists to report. Routing
// on the path alone would reclassify a customer's incident as our own
// plumbing -- the same silent loss this feed is written against, with a
// worse blast radius, because it would hide an attack rather than a
// field.
//
// So the host must be one whose upstream is rpm-core, which is the same
// scope EnsurePanelException uses, and that set is what PanelHosts
// returns.
func IsPanelAPI(uri string, panelHosts map[string]bool, host string) bool {
	if !panelHosts[host] {
		return false
	}
	return strings.HasPrefix(uri, "/api/v1/")
}

// PanelHosts returns the hostnames that forward to the control plane.
//
// The same selection EnsurePanelException uses, so the two cannot drift
// apart: a host is the panel's if any of its upstream servers is
// rpm-core.
// The error is returned rather than swallowed. An empty set here is
// indistinguishable from "this installation publishes no panel", and
// both would route every panel request to the attack dataset -- which
// is the current behaviour, so the bug would look exactly like success.
func (s *Store) PanelHosts(ctx context.Context, tenant int64) (map[string]bool, error) {
	out := map[string]bool{}
	// domains is a text[], so it is unnested: a panel published under
	// two names is two hostnames, both of them ours.
	rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT d
		  FROM proxy_host h
		  JOIN upstream u ON u.id = h.upstream_id
		  JOIN upstream_server v ON v.upstream_id = u.id
		  CROSS JOIN LATERAL unnest(h.domains) AS d
		 WHERE h.tenant_id = $1 AND v.host = 'rpm-core'`, tenant)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			out[d] = true
		}
	}
	return out, rows.Err()
}

// Observer names a node, for the frontend-attribution fields.
//
// Shared by the attack path and the audit path so the two cannot
// disagree about what a node is called: an attack attributed to
// "edge-fra-1" and a configuration change attributed to node 3 would
// need a human to connect them.
func (s *Store) Observer(ctx context.Context, tenant, nodeID int64) *Observer {
	var name string
	if err := s.Pool.QueryRow(ctx,
		`SELECT name FROM node WHERE id=$1 AND tenant_id=$2`,
		nodeID, tenant).Scan(&name); err != nil {
		return nil
	}
	return &Observer{ID: nodeID, Name: name}
}
