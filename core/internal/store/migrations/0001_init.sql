-- RPM Improved initial schema.
-- Tenant-scoped from the first migration (ADR-012 rationale applies to data too:
-- retrofitting multi-tenancy is a rewrite, not a feature).

CREATE TABLE tenant (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE upstream (
    id             BIGSERIAL PRIMARY KEY,
    tenant_id      BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    -- Passive health only. Active probing is an nginx Plus feature and this
    -- schema does not pretend otherwise.
    balance_method TEXT NOT NULL DEFAULT 'round_robin'
                   CHECK (balance_method IN ('round_robin','least_conn','ip_hash','hash')),
    keepalive      INT  NOT NULL DEFAULT 32,
    max_fails      INT  NOT NULL DEFAULT 3,
    fail_timeout_s INT  NOT NULL DEFAULT 10,
    UNIQUE (tenant_id, name)
);

CREATE TABLE upstream_server (
    id          BIGSERIAL PRIMARY KEY,
    upstream_id BIGINT NOT NULL REFERENCES upstream(id) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    port        INT  NOT NULL CHECK (port BETWEEN 1 AND 65535),
    weight      INT  NOT NULL DEFAULT 1,
    backup      BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE cache_profile (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    valid_200_s     INT NOT NULL DEFAULT 60,
    stale_while_revalidate BOOLEAN NOT NULL DEFAULT true,
    UNIQUE (tenant_id, name)
);

CREATE TABLE proxy_host (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    domains         TEXT[] NOT NULL CHECK (array_length(domains,1) >= 1),
    upstream_id     BIGINT NOT NULL REFERENCES upstream(id),
    cache_profile_id BIGINT REFERENCES cache_profile(id),
    scheme          TEXT NOT NULL DEFAULT 'http' CHECK (scheme IN ('http','https')),
    listen_port     INT  NOT NULL DEFAULT 80,
    websockets      BOOLEAN NOT NULL DEFAULT true,
    block_exploits  BOOLEAN NOT NULL DEFAULT false,
    client_max_body_size TEXT NOT NULL DEFAULT '1m',
    advanced_config TEXT NOT NULL DEFAULT '',
    enabled         BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX proxy_host_tenant_idx ON proxy_host(tenant_id);

-- WAF intent per host. Rendered into the open-appsec local policy.
-- Schema is v1beta1: v1beta2 parses but never enforces under Docker with agent
-- 1.1.36 (ADR-010). The target schema is a property of the pinned agent, so it
-- is recorded here rather than hard-coded in the renderer.
CREATE TABLE waf_policy (
    id              BIGSERIAL PRIMARY KEY,
    proxy_host_id   BIGINT NOT NULL UNIQUE REFERENCES proxy_host(id) ON DELETE CASCADE,
    mode            TEXT NOT NULL DEFAULT 'detect'
                    CHECK (mode IN ('inactive','detect','detect-learn','prevent-learn','prevent')),
    min_confidence  TEXT NOT NULL DEFAULT 'high'
                    CHECK (min_confidence IN ('medium','high','critical')),
    -- Premium Edition upstream; surfaced as gated in the UI, never as a toggle
    -- that silently does nothing.
    anti_bot        BOOLEAN NOT NULL DEFAULT false,
    schema_validation BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE node (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    agent_url     TEXT NOT NULL,
    nginx_version TEXT NOT NULL DEFAULT '',
    enabled       BOOLEAN NOT NULL DEFAULT true,
    UNIQUE (tenant_id, name)
);

CREATE TABLE config_revision (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    rendered_sha TEXT NOT NULL,
    message      TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'draft'
                 CHECK (state IN ('draft','staged','live','rolled_back','failed')),
    parent_id    BIGINT REFERENCES config_revision(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Per-node truth of what is actually running, including whether the node was
-- ever proven to be ENFORCING -- not merely alive (ADR-011).
CREATE TABLE node_deployment (
    id              BIGSERIAL PRIMARY KEY,
    node_id         BIGINT NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    revision_id     BIGINT NOT NULL REFERENCES config_revision(id) ON DELETE CASCADE,
    stage           TEXT NOT NULL,
    ok              BOOLEAN NOT NULL,
    enforcing       BOOLEAN NOT NULL DEFAULT false,
    output          TEXT NOT NULL DEFAULT '',
    rolled_back_to  BIGINT,
    duration_ms     BIGINT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (node_id, revision_id)
);

CREATE TABLE audit_log (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT REFERENCES tenant(id) ON DELETE SET NULL,
    actor       TEXT NOT NULL,
    actor_type  TEXT NOT NULL CHECK (actor_type IN ('user','api_key','system')),
    action      TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id   TEXT NOT NULL DEFAULT '',
    before      JSONB,
    after       JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_log_tenant_created_idx ON audit_log(tenant_id, created_at DESC);
