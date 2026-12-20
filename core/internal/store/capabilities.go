package store

import (
	"context"
	"fmt"
	"strings"
)

// TenantCapabilities lists what a tenant is allowed to use.
func (s *Store) TenantCapabilities(ctx context.Context, tenant int64) ([]string, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT capability FROM tenant_capability WHERE tenant_id = $1 ORDER BY capability`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// HasCapability reports whether a tenant may use one.
func (s *Store) HasCapability(ctx context.Context, tenant int64, cap string) (bool, error) {
	var n int
	err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM tenant_capability WHERE tenant_id = $1 AND capability = $2`,
		tenant, cap).Scan(&n)
	return n > 0, err
}

// capabilityUse names what each capability looks like once a tenant is
// actually using it.
//
// One query per capability, written against the columns that carry it,
// because "is the shaper in use" has no generic answer: the shaper is a
// row in host_traffic, country filtering is a mode on the host itself,
// and the WAF is either a profile or a per-host policy that is not
// inactive.
var capabilityUse = map[string]string{
	"waf": `SELECT DISTINCT h.domains[1] FROM proxy_host h
	          LEFT JOIN waf_policy w ON w.proxy_host_id = h.id
	         WHERE h.tenant_id = $1
	           AND (h.waf_profile_id IS NOT NULL
	                OR (w.mode IS NOT NULL AND w.mode <> 'inactive'))`,
	"shaper": `SELECT DISTINCT h.domains[1] FROM proxy_host h
	             JOIN host_traffic t ON t.proxy_host_id = h.id
	            WHERE h.tenant_id = $1`,
	"reputation": `SELECT DISTINCT h.domains[1] FROM proxy_host h
	                WHERE h.tenant_id = $1
	                  AND (h.crowdsec_enabled OR h.cs_appsec_enabled)`,
	"geoip": `SELECT DISTINCT h.domains[1] FROM proxy_host h
	           WHERE h.tenant_id = $1 AND coalesce(h.country_mode, 'off') <> 'off'`,
	"cache": `SELECT DISTINCT h.domains[1] FROM proxy_host h
	           WHERE h.tenant_id = $1
	             AND (h.cache_profile_id IS NOT NULL OR h.caching_enabled)`,
	"access": `SELECT DISTINCT h.domains[1] FROM proxy_host h
	            WHERE h.tenant_id = $1 AND h.access_list_id IS NOT NULL`,
	"mtls": `SELECT DISTINCT h.domains[1] FROM proxy_host h
	          WHERE h.tenant_id = $1
	            AND (h.client_ca_id IS NOT NULL
	                 OR coalesce(h.client_cert_mode, 'off') <> 'off')`,
}

// CapabilityInUse names the sites that would be affected by withdrawing
// a capability.
//
// Returned as site names rather than a count, because a platform owner
// deciding whether to take the shaper off a customer needs to know WHICH
// of their sites stops being shaped. A number tells them to go and look.
func (s *Store) CapabilityInUse(ctx context.Context, tenant int64, cap string) ([]string, error) {
	q, ok := capabilityUse[cap]
	if !ok {
		// An unknown capability is in use nowhere, but saying so quietly
		// would let a typo withdraw silently.
		return nil, fmt.Errorf("there is no capability called %q", cap)
	}
	rows, err := s.Pool.Query(ctx, q, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var d *string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		if d != nil && *d != "" {
			out = append(out, *d)
		}
	}
	return out, rows.Err()
}

// SetTenantCapabilities replaces the grants.
//
// Refusing a withdrawal that would change a running site is the caller's
// job, not this one's: the check needs to name the sites, and a store
// function that silently did it would hide the decision.
func (s *Store) SetTenantCapabilities(ctx context.Context, tenant int64, caps []string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx,
		`DELETE FROM tenant_capability WHERE tenant_id = $1`, tenant); err != nil {
		return err
	}
	for _, c := range caps {
		if _, err := tx.Exec(ctx,
			`INSERT INTO tenant_capability (tenant_id, capability) VALUES ($1, $2)
			 ON CONFLICT DO NOTHING`, tenant, c); err != nil {
			return fmt.Errorf("granting %s: %w", c, err)
		}
	}
	return tx.Commit(ctx)
}

// TenantNodeIDs lists the engines a tenant may place sites on.
func (s *Store) TenantNodeIDs(ctx context.Context, tenant int64) ([]int64, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT node_id FROM tenant_node WHERE tenant_id = $1 ORDER BY node_id`, tenant)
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

// NodeInUse names the sites a tenant has placed on an engine, so taking
// it away can say what it would take with it.
func (s *Store) NodeInUse(ctx context.Context, tenant, nodeID int64) ([]string, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT DISTINCT h.domains[1] FROM proxy_host h
		   JOIN placement p ON p.proxy_host_id = h.id
		  WHERE h.tenant_id = $1 AND p.node_id = $2`, tenant, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var d *string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		if d != nil && *d != "" {
			out = append(out, *d)
		}
	}
	return out, rows.Err()
}

// SetTenantNodes replaces the engine grants.
func (s *Store) SetTenantNodes(ctx context.Context, tenant int64, nodeIDs []int64) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx,
		`DELETE FROM tenant_node WHERE tenant_id = $1`, tenant); err != nil {
		return err
	}
	for _, id := range nodeIDs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO tenant_node (tenant_id, node_id) VALUES ($1, $2)
			 ON CONFLICT DO NOTHING`, tenant, id); err != nil {
			return fmt.Errorf("granting engine %d: %w", id, err)
		}
	}
	return tx.Commit(ctx)
}

// GrantEverything gives a new tenant what the installation can do.
//
// A tenant created with nothing granted looks broken rather than new:
// its owner signs in, finds every protection control refused, and has no
// way to tell an empty grant from a fault.
func (s *Store) GrantEverything(ctx context.Context, tenant int64, caps []string) error {
	if len(caps) == 0 {
		return nil
	}
	_, err := s.Pool.Exec(ctx,
		`INSERT INTO tenant_capability (tenant_id, capability)
		 SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`,
		tenant, caps)
	if err != nil {
		return fmt.Errorf("granting %s to the new tenant: %w", strings.Join(caps, ", "), err)
	}
	return nil
}

// GrantAllNodes puts a new tenant on every engine the installation has.
func (s *Store) GrantAllNodes(ctx context.Context, tenant int64) error {
	_, err := s.Pool.Exec(ctx,
		`INSERT INTO tenant_node (tenant_id, node_id)
		 SELECT $1, id FROM node ON CONFLICT DO NOTHING`, tenant)
	return err
}
