-- Which open-appsec agent speaks for which proxy.
--
-- Events are shipped by the agent, not by nginx, so the syslog source
-- address is the agent container's and matches no node — which is why
-- every event was stored with no proxy against it. The agent id in the
-- event is stable, so it only needs binding to a node once.
--
-- The binding is learned rather than configured: the first event for a
-- site that only one proxy serves identifies that agent beyond doubt.
-- A site on several proxies tells us nothing, and is left alone.
CREATE TABLE IF NOT EXISTS appsec_agent (
    agent_id   TEXT PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    node_id    BIGINT REFERENCES node(id) ON DELETE SET NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT now()
);
