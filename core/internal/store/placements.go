package store

import (
	"context"
	"errors"
	"fmt"
)

type Placement struct {
	ID          int64   `json:"id"`
	HostID      int64   `json:"proxy_host_id"`
	NodeID      int64   `json:"node_id"`
	NodeName    string  `json:"node_name"`
	Role        string  `json:"role"`
	InDNS       bool    `json:"in_dns"`
	Drift       bool    `json:"drift"`
	Fingerprint string  `json:"fingerprint"`
	LastRev     *int64  `json:"last_applied_rev"`
	LastSeenAt  *string `json:"last_seen_at"`
}

// PlacementsForHost lists where a site lives. Drift is computed rather than
// stored as a flag: a stored flag goes stale the moment either side changes,
// and a stale "converged" is the one answer that must never be wrong.
func (s *Store) PlacementsForHost(ctx context.Context, hostID int64) ([]Placement, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT p.id, p.proxy_host_id, p.node_id, n.name, p.role, p.in_dns,
		       p.fingerprint <> '' AND p.intent_fingerprint <> ''
		           AND p.fingerprint <> p.intent_fingerprint AS drift,
		       p.fingerprint, p.last_applied_rev,
		       to_char(p.last_seen_at,'YYYY-MM-DD HH24:MI:SS')
		FROM placement p JOIN node n ON n.id = p.node_id
		WHERE p.proxy_host_id = $1 ORDER BY n.name`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Placement{}
	for rows.Next() {
		var p Placement
		if err := rows.Scan(&p.ID, &p.HostID, &p.NodeID, &p.NodeName, &p.Role,
			&p.InDNS, &p.Drift, &p.Fingerprint, &p.LastRev, &p.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetPlacements replaces the set of nodes a host lives on.
//
// Removing the last one would leave a site configured and served by nothing,
// which is indistinguishable from an outage to everyone except the database.
// Use drain to take a node out of rotation instead.
func (s *Store) SetPlacements(ctx context.Context, tenant, hostID int64, nodeIDs []int64) error {
	if len(nodeIDs) == 0 {
		return errors.New("a host needs at least one proxy; drain a placement instead of removing the last one")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// Every node must belong to this tenant. Without this check a placement
	// could reach across tenants, which is the whole isolation boundary.
	var valid int
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM node WHERE tenant_id=$1 AND id = ANY($2)`,
		tenant, nodeIDs).Scan(&valid); err != nil {
		return err
	}
	if valid != len(nodeIDs) {
		return errors.New("one of those proxies does not exist")
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM placement WHERE proxy_host_id=$1 AND NOT (node_id = ANY($2))`,
		hostID, nodeIDs); err != nil {
		return err
	}
	for _, n := range nodeIDs {
		if _, err := tx.Exec(ctx, `
			INSERT INTO placement (proxy_host_id, node_id) VALUES ($1,$2)
			ON CONFLICT (proxy_host_id, node_id) DO NOTHING`, hostID, n); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// PlaceOnAllNodes is what a newly created host gets when no nodes are named.
func (s *Store) PlaceOnAllNodes(ctx context.Context, tenant, hostID int64) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO placement (proxy_host_id, node_id)
		SELECT $2, n.id FROM node n WHERE n.tenant_id=$1 AND n.enabled
		ON CONFLICT (proxy_host_id, node_id) DO NOTHING`, tenant, hostID)
	return err
}

// Drain takes a placement out of DNS without deleting it. The node keeps
// serving what it already has until connections bleed off, so a reload -- and
// the few seconds where protection is reloading with it -- happens with no
// traffic arriving.
func (s *Store) Drain(ctx context.Context, tenant, placementID int64, draining bool) error {
	role, inDNS := "primary", true
	if draining {
		role, inDNS = "draining", false
	}
	// Refuse to drain the last placement still taking traffic: that is an
	// outage with extra steps.
	if draining {
		var remaining int
		if err := s.Pool.QueryRow(ctx, `
			SELECT count(*) FROM placement
			WHERE proxy_host_id = (SELECT proxy_host_id FROM placement WHERE id=$1)
			  AND in_dns AND id <> $1`, placementID).Scan(&remaining); err != nil {
			return err
		}
		if remaining == 0 {
			return errors.New("this is the only proxy still serving the site; draining it would take the site offline")
		}
	}
	ct, err := s.Pool.Exec(ctx, `
		UPDATE placement p SET role=$2, in_dns=$3
		FROM proxy_host h, node n
		WHERE p.id=$1 AND h.id=p.proxy_host_id AND n.id=p.node_id
		  AND h.tenant_id=$4 AND n.tenant_id=$4`,
		placementID, role, inDNS, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// --------------------------------------------------------------- per node

// NodeHostIDs returns the hosts a node should be serving. A draining placement
// is still rendered: the node keeps answering for connections already in
// flight and for anyone holding a cached DNS answer.
func (s *Store) NodeHostIDs(ctx context.Context, nodeID int64) ([]int64, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT proxy_host_id FROM placement WHERE node_id=$1`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// RecordIntent stores what this revision means each placement should hold, so
// the agent's later report can be compared against something specific rather
// than against "the latest revision", which is true of every node at once.
func (s *Store) RecordIntent(ctx context.Context, nodeID, rev int64, hostFingerprints map[int64]string) error {
	for hostID, fp := range hostFingerprints {
		if _, err := s.Pool.Exec(ctx, `
			UPDATE placement SET intent_fingerprint=$3, last_applied_rev=$4
			WHERE proxy_host_id=$1 AND node_id=$2`, hostID, nodeID, fp, rev); err != nil {
			return err
		}
	}
	return nil
}

// RecordObserved stores what an agent says is actually on the node.
func (s *Store) RecordObserved(ctx context.Context, nodeID int64, hostFingerprints map[int64]string) error {
	for hostID, fp := range hostFingerprints {
		if _, err := s.Pool.Exec(ctx, `
			UPDATE placement SET fingerprint=$3, last_seen_at=now()
			WHERE proxy_host_id=$1 AND node_id=$2`, hostID, nodeID, fp); err != nil {
			return err
		}
	}
	return nil
}

// ------------------------------------------------------------- capacity

type NodeCapacity struct {
	NodeID   int64  `json:"node_id"`
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Hosts    int    `json:"hosts"`
	Serving  int    `json:"serving"`
	Draining int    `json:"draining"`
	Drifted  int    `json:"drifted"`
	Share    int    `json:"share_percent"`
}

// Capacity answers "is this fleet balanced?" without needing metrics from the
// nodes: placement counts are intent, and intent is what you can act on.
func (s *Store) Capacity(ctx context.Context, tenant int64) ([]NodeCapacity, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT n.id, n.name, n.enabled,
		       count(p.id),
		       count(p.id) FILTER (WHERE p.in_dns),
		       count(p.id) FILTER (WHERE p.role = 'draining'),
		       count(p.id) FILTER (WHERE p.fingerprint <> '' AND p.intent_fingerprint <> ''
		                             AND p.fingerprint <> p.intent_fingerprint)
		FROM node n LEFT JOIN placement p ON p.node_id = n.id
		WHERE n.tenant_id=$1
		GROUP BY n.id, n.name, n.enabled ORDER BY n.name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NodeCapacity{}
	total := 0
	for rows.Next() {
		var c NodeCapacity
		if err := rows.Scan(&c.NodeID, &c.Name, &c.Enabled, &c.Hosts,
			&c.Serving, &c.Draining, &c.Drifted); err != nil {
			return nil, err
		}
		total += c.Hosts
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if total > 0 {
			out[i].Share = out[i].Hosts * 100 / total
		}
	}
	return out, nil
}

// MoveSite is a two-step change kept in one transaction: the site is placed on
// the destination and the source is drained rather than removed. Nothing is
// deleted until someone confirms the destination is actually serving, because
// a move that deletes first has no way back.
func (s *Store) MoveSite(ctx context.Context, tenant, hostID, fromNode, toNode int64) error {
	if fromNode == toNode {
		return errors.New("source and destination are the same proxy")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var ok int
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM node WHERE tenant_id=$1 AND id = ANY($2)`,
		tenant, []int64{fromNode, toNode}).Scan(&ok); err != nil {
		return err
	}
	if ok != 2 {
		return errors.New("one of those proxies does not exist")
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO placement (proxy_host_id, node_id, role) VALUES ($1,$2,'replica')
		ON CONFLICT (proxy_host_id, node_id) DO UPDATE SET role='replica', in_dns=true`,
		hostID, toNode); err != nil {
		return err
	}
	ct, err := tx.Exec(ctx, `
		UPDATE placement SET role='draining', in_dns=false
		WHERE proxy_host_id=$1 AND node_id=$2`, hostID, fromNode)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("that site is not on the source proxy")
	}
	return tx.Commit(ctx)
}

// DriftByNode counts, per node, the hosts whose configuration on disk differs
// from what was last sent. A host never yet reported is not counted as drift:
// "unknown" and "changed behind our back" are different problems.
func (s *Store) DriftByNode(ctx context.Context, tenant int64) (map[int64]int, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT p.node_id, count(*)
		FROM placement p JOIN node n ON n.id = p.node_id
		WHERE n.tenant_id = $1
		  AND p.fingerprint <> '' AND p.intent_fingerprint <> ''
		  AND p.fingerprint <> p.intent_fingerprint
		GROUP BY p.node_id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// RecordAgentInfo stores what an agent says it is and can do, so capability
// decisions do not need a live call and a version-to-feature table.
func (s *Store) RecordAgentInfo(ctx context.Context, nodeID int64, version string, caps []string) error {
	if version == "" && len(caps) == 0 {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE node SET agent_version=$2, capabilities=$3, last_seen_at=now()
		WHERE id=$1`, nodeID, version, caps)
	return err
}
