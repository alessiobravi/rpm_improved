package store

import (
	"context"
	"strings"
)

// Hit is one thing found, and where to go to see it.
type Hit struct {
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Sub    string `json:"sub"`
	Route  string `json:"route"`
	HostID *int64 `json:"host_id,omitempty"`
}

// SearchEverything is one query per kind of object.
//
// Written out rather than generated: each kind has its own idea of
// what a person would type to find it — a host by domain or by
// backend, a stream by the port it listens on, an exception by the
// path it exempts — and a generic "search every text column" would
// match the wrong things and rank them by accident.
func (s *Store) SearchEverything(ctx context.Context, tenant int64, q string) ([]Hit, error) {
	like := "%" + strings.ReplaceAll(strings.ReplaceAll(q, "%", `\%`), "_", `\_`) + "%"
	out := []Hit{}

	add := func(sql string, kind, route string, hostScoped bool) error {
		rows, err := s.Pool.Query(ctx, sql, tenant, like)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h Hit
			var id *int64
			if hostScoped {
				if err := rows.Scan(&h.Label, &h.Sub, &id); err != nil {
					return err
				}
				h.HostID = id
			} else if err := rows.Scan(&h.Label, &h.Sub); err != nil {
				return err
			}
			h.Kind, h.Route = kind, route
			out = append(out, h)
		}
		return rows.Err()
	}

	// Hosts: by name, or by the backend behind them.
	if err := add(`
		SELECT h.domains[1],
		       coalesce((SELECT string_agg(us.host || ':' || us.port, ', ')
		                 FROM upstream_server us WHERE us.upstream_id = h.upstream_id), ''),
		       h.id
		FROM proxy_host h
		WHERE h.tenant_id=$1 AND (
		      array_to_string(h.domains, ' ') ILIKE $2
		   OR EXISTS (SELECT 1 FROM upstream_server us
		              WHERE us.upstream_id = h.upstream_id AND us.host ILIKE $2))
		ORDER BY h.domains[1] LIMIT 8`, "proxy host", "hosts", true); err != nil {
		return nil, err
	}

	// A path someone remembers, without knowing the site it is on.
	if err := add(`
		SELECT l.path, h.domains[1], h.id
		FROM proxy_host_location l JOIN proxy_host h ON h.id = l.proxy_host_id
		WHERE h.tenant_id=$1 AND l.path ILIKE $2
		ORDER BY l.path LIMIT 6`, "route", "hosts", true); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT nice_name, array_to_string(domain_names, ', ')
		FROM certificate WHERE tenant_id=$1
		  AND (nice_name ILIKE $2 OR array_to_string(domain_names,' ') ILIKE $2)
		ORDER BY nice_name LIMIT 6`, "certificate", "certificates", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT a.name, coalesce((SELECT string_agg(c.address, ', ')
		                         FROM access_list_client c WHERE c.access_list_id = a.id), '')
		FROM access_list a WHERE a.tenant_id=$1 AND (
		     a.name ILIKE $2
		  OR EXISTS (SELECT 1 FROM access_list_client c
		             WHERE c.access_list_id = a.id AND c.address ILIKE $2))
		ORDER BY a.name LIMIT 6`, "access list", "access", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT domains[1], forward_domain_name
		FROM redirection_host WHERE tenant_id=$1
		  AND (array_to_string(domains,' ') ILIKE $2 OR forward_domain_name ILIKE $2)
		ORDER BY domains[1] LIMIT 6`, "redirection", "redirects", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT ':' || incoming_port::text, forwarding_host || ':' || forwarding_port::text
		FROM stream_host WHERE tenant_id=$1
		  AND (incoming_port::text ILIKE $2 OR forwarding_host ILIKE $2
		       OR forwarding_port::text ILIKE $2)
		ORDER BY incoming_port LIMIT 6`, "stream", "streams", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT name, coalesce(url, '')
		FROM waf_exception WHERE tenant_id=$1
		  AND (name ILIKE $2 OR url ILIKE $2 OR param_name ILIKE $2 OR comment ILIKE $2)
		ORDER BY name LIMIT 6`, "exception", "exceptions", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT name, mode || ', ' || min_confidence
		FROM waf_profile WHERE tenant_id=$1 AND (name ILIKE $2 OR description ILIKE $2)
		ORDER BY name LIMIT 6`, "WAF profile", "profiles", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT name, 'holds a copy for ' || valid_200_s::text || 's'
		FROM cache_profile WHERE tenant_id=$1 AND name ILIKE $2
		ORDER BY name LIMIT 6`, "cache profile", "cache", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT name, agent_url FROM node WHERE tenant_id=$1
		  AND (name ILIKE $2 OR agent_url ILIKE $2)
		ORDER BY name LIMIT 6`, "proxy", "fleet", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT name, url FROM blocklist_source WHERE tenant_id=$1
		  AND (name ILIKE $2 OR url ILIKE $2)
		ORDER BY name LIMIT 5`, "blocklist", "crowdsec", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT name, kind FROM notification_target WHERE tenant_id=$1
		  AND (name ILIKE $2 OR target ILIKE $2)
		ORDER BY name LIMIT 5`, "alert destination", "alerts", false); err != nil {
		return nil, err
	}

	if err := add(`
		SELECT name, subject FROM client_ca WHERE tenant_id=$1
		  AND (name ILIKE $2 OR subject ILIKE $2)
		ORDER BY name LIMIT 5`, "client CA", "security", false); err != nil {
		return nil, err
	}
	return out, nil
}
