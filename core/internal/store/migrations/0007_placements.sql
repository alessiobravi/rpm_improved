-- A site on several proxies at once.
--
-- Until now every host was rendered into one bundle and that bundle went to
-- every node, so "which proxies serve this site?" had only one possible
-- answer: all of them. That cannot express a site being moved, a node being
-- drained for maintenance, or a site that belongs on two edges out of five.
--
-- The link between a host and a node becomes its own row, carrying the state
-- that is per-node rather than per-site: what is actually on that node, and
-- whether it is currently taking traffic.
CREATE TABLE placement (
    id            BIGSERIAL PRIMARY KEY,
    proxy_host_id BIGINT NOT NULL REFERENCES proxy_host(id) ON DELETE CASCADE,
    node_id       BIGINT NOT NULL REFERENCES node(id) ON DELETE CASCADE,

    -- primary/replica are equals in traffic terms; the distinction exists so a
    -- move knows where the site came from. draining still serves what it has
    -- but is out of DNS and will not receive the site again.
    role          TEXT NOT NULL DEFAULT 'primary'
                  CHECK (role IN ('primary','replica','draining')),

    -- Whether this placement should appear in DNS. Taking a node out of
    -- rotation and removing the site from it are different acts: the first is
    -- reversible in seconds, the second loses the configuration.
    in_dns        BOOLEAN NOT NULL DEFAULT true,

    -- What the agent last reported as actually present, against what the
    -- database intends. Equal means converged; different means someone or
    -- something changed the node outside this panel.
    fingerprint      TEXT NOT NULL DEFAULT '',
    intent_fingerprint TEXT NOT NULL DEFAULT '',
    last_applied_rev BIGINT,
    last_seen_at     TIMESTAMPTZ,

    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (proxy_host_id, node_id)
);

CREATE INDEX placement_by_node ON placement (node_id) WHERE in_dns;
CREATE INDEX placement_by_host ON placement (proxy_host_id);

-- Backfill preserves exactly what happens today: every host on every node of
-- its tenant. Nothing changes behaviour until someone edits a placement.
INSERT INTO placement (proxy_host_id, node_id)
SELECT p.id, n.id
FROM proxy_host p
JOIN node n ON n.tenant_id = p.tenant_id;

-- Each node now receives its own bundle, so each has its own digest. One
-- revision still covers the whole fleet, but "the digest" is no longer a
-- single value across it.
ALTER TABLE node_deployment ADD COLUMN sha256 TEXT NOT NULL DEFAULT '';

-- Capability negotiation. An agent that predates a job type must never be
-- handed one: it would either fail loudly on every apply or, worse, accept and
-- ignore it.
ALTER TABLE node ADD COLUMN agent_version TEXT NOT NULL DEFAULT '';
ALTER TABLE node ADD COLUMN capabilities  TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE node ADD COLUMN last_seen_at  TIMESTAMPTZ;
