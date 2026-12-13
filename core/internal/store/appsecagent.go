package store

import "context"

// NodeForAgent maps an open-appsec agent to the proxy it speaks for.
//
// Events arrive from the agent container, whose address is not any
// node's, so matching on the sender was never going to work. The agent
// id in the event is stable; this binds it to a node once and then
// answers from the binding.
//
// The binding is learned, not configured: an event for a site that
// only one proxy serves identifies the agent beyond doubt. A site on
// several proxies proves nothing, so nothing is written and the event
// is stored without a proxy rather than with a guessed one.
func (s *Store) NodeForAgent(ctx context.Context, tenant int64, agentID string, hostID *int64) *int64 {
	if agentID == "" {
		return nil
	}
	var nodeID *int64
	err := s.Pool.QueryRow(ctx,
		`UPDATE appsec_agent SET last_seen=now()
		  WHERE agent_id=$1 AND tenant_id=$2
		  RETURNING node_id`, agentID, tenant).Scan(&nodeID)
	if err == nil && nodeID != nil {
		return nodeID
	}

	// Not bound yet. One proxy serving this site is proof; anything
	// else is a guess.
	var learned *int64
	if hostID != nil {
		var n int64
		if qerr := s.Pool.QueryRow(ctx, `
			SELECT min(p.node_id) FROM placement p
			JOIN proxy_host h ON h.id = p.proxy_host_id
			WHERE h.tenant_id = $1 AND p.proxy_host_id = $2
			HAVING count(DISTINCT p.node_id) = 1`,
			tenant, *hostID).Scan(&n); qerr == nil {
			learned = &n
		}
	}
	if _, uerr := s.Pool.Exec(ctx, `
		INSERT INTO appsec_agent (agent_id, tenant_id, node_id)
		VALUES ($1,$2,$3)
		ON CONFLICT (agent_id) DO UPDATE
		   SET last_seen = now(),
		       node_id   = coalesce(appsec_agent.node_id, EXCLUDED.node_id)`,
		agentID, tenant, learned); uerr != nil {
		return nil
	}
	return learned
}

// AppsecAgent is one open-appsec agent and the proxy it speaks for.
type AppsecAgent struct {
	AgentID   string  `json:"agent_id"`
	NodeID    *int64  `json:"node_id,omitempty"`
	NodeName  *string `json:"node_name,omitempty"`
	FirstSeen string  `json:"first_seen"`
	LastSeen  string  `json:"last_seen"`
	Events    int64   `json:"events"`
	// Sites this agent has reported attacks for, most recent first.
	// An unbound agent is otherwise an opaque id, and these are the
	// only evidence of what it is watching.
	Sites []string `json:"sites"`
	// The proxies that serve every one of those sites. One name here
	// is the answer; several narrows it; none means the sites moved
	// since, or the agent is reporting on something this installation
	// does not serve -- which is worth knowing on its own.
	Candidates []string `json:"candidates"`
}

func (s *Store) AppsecAgents(ctx context.Context, tenant int64) ([]AppsecAgent, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT a.agent_id, a.node_id, n.name,
		       to_char(a.first_seen,'YYYY-MM-DD HH24:MI'),
		       to_char(a.last_seen, 'YYYY-MM-DD HH24:MI'),
		       (SELECT count(*) FROM waf_event w
		         WHERE w.tenant_id=a.tenant_id AND w.agent_id = a.agent_id),
		       coalesce((SELECT array_agg(DISTINCT w.host)
		                 FROM waf_event w
		                 WHERE w.tenant_id=a.tenant_id AND w.agent_id=a.agent_id
		                   AND w.host <> '' AND NOT w.internal), '{}'),
		       coalesce((SELECT array_agg(n2.name ORDER BY n2.name) FROM node n2
		                 WHERE n2.tenant_id = a.tenant_id
		                   AND EXISTS (
		                     SELECT 1 FROM waf_event w
		                     WHERE w.tenant_id=a.tenant_id AND w.agent_id=a.agent_id
		                       AND w.host <> '' AND NOT w.internal)
		                   AND NOT EXISTS (
		                     SELECT 1 FROM (
		                       SELECT DISTINCT w.host FROM waf_event w
		                       WHERE w.tenant_id=a.tenant_id AND w.agent_id=a.agent_id
		                         AND w.host <> '' AND NOT w.internal
		                     ) hs
		                     WHERE NOT EXISTS (
		                       SELECT 1 FROM placement p
		                       JOIN proxy_host ph ON ph.id = p.proxy_host_id
		                       WHERE p.node_id = n2.id AND hs.host = ANY(ph.domains)
		                     ))), '{}')
		FROM appsec_agent a
		LEFT JOIN node n ON n.id = a.node_id
		WHERE a.tenant_id=$1 ORDER BY a.last_seen DESC`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppsecAgent{}
	for rows.Next() {
		var a AppsecAgent
		if err := rows.Scan(&a.AgentID, &a.NodeID, &a.NodeName,
			&a.FirstSeen, &a.LastSeen, &a.Events, &a.Sites, &a.Candidates); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// BindAppsecAgent is the operator saying which proxy an agent speaks
// for, when a single-proxy site never appeared to prove it.
func (s *Store) BindAppsecAgent(ctx context.Context, tenant int64, agentID string, nodeID *int64) error {
	tag, err := s.Pool.Exec(ctx,
		`UPDATE appsec_agent SET node_id=$3 WHERE agent_id=$1 AND tenant_id=$2`,
		agentID, tenant, nodeID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	// Past events were stored with no proxy because nothing knew which
	// one. They are the same events; name them now.
	_, _ = s.Pool.Exec(ctx, `
		UPDATE waf_event SET node_id=$2
		 WHERE tenant_id=$1 AND node_id IS NULL
		   AND raw::jsonb #>> '{eventSource,agentId}' = $3`, tenant, nodeID, agentID)
	return nil
}
