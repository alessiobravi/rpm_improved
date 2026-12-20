-- What a tenant is allowed to use, and which engines it may use them on.
--
-- Until now a tenant could configure everything the installation could
-- do. That is right for one tenant and wrong for several: a provider
-- sells the WAF to one customer and not the shaper to another, and
-- nothing in the panel could express it.
--
-- Two grants, kept apart because they answer different questions:
-- capability says WHAT a tenant may switch on, engine says WHERE.

CREATE TABLE IF NOT EXISTS tenant_capability (
    tenant_id  BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    capability TEXT   NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, capability)
);

-- Engines a tenant may place sites on.
--
-- node.tenant_id stays as the tenant that registered an engine. This
-- table is the grant, so one engine can serve several tenants -- which is
-- the point of a shared fleet, and was impossible while ownership and
-- permission were the same column.
CREATE TABLE IF NOT EXISTS tenant_node (
    tenant_id  BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    node_id    BIGINT NOT NULL REFERENCES node(id)   ON DELETE CASCADE,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, node_id)
);

CREATE INDEX IF NOT EXISTS tenant_node_node_idx ON tenant_node (node_id);

-- Every tenant that exists today keeps everything it can do today.
--
-- An upgrade that quietly withdrew a capability would stop a site being
-- inspected, or stop it being shaped, with a release note as the only
-- warning. The grants start permissive and a platform owner narrows
-- them deliberately.
INSERT INTO tenant_capability (tenant_id, capability)
SELECT t.id, c.cap
FROM tenant t
CROSS JOIN (VALUES ('waf'), ('shaper'), ('reputation'), ('geoip'),
                   ('cache'), ('access'), ('mtls')) AS c(cap)
ON CONFLICT DO NOTHING;

-- And keeps the engines it already runs on.
INSERT INTO tenant_node (tenant_id, node_id)
SELECT tenant_id, id FROM node
ON CONFLICT DO NOTHING;
