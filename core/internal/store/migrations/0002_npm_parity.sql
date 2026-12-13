-- NPM feature parity. Field names follow NginxProxyManager's own API schema so
-- the importer (Phase 6) is a straight mapping rather than a guess.

-- ---------------------------------------------------------------- certificates
CREATE TABLE certificate (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    nice_name     TEXT NOT NULL,
    provider      TEXT NOT NULL DEFAULT 'letsencrypt'
                  CHECK (provider IN ('letsencrypt','other','selfsigned')),
    domain_names  TEXT[] NOT NULL,
    -- ACME
    acme_account_id   BIGINT,
    dns_challenge     BOOLEAN NOT NULL DEFAULT false,
    dns_provider      TEXT NOT NULL DEFAULT '',
    dns_credentials   TEXT NOT NULL DEFAULT '',   -- encrypted at rest
    propagation_s     INT  NOT NULL DEFAULT 0,
    le_email          TEXT NOT NULL DEFAULT '',
    key_type          TEXT NOT NULL DEFAULT 'ecdsa_p256',
    -- material + state
    cert_pem      TEXT NOT NULL DEFAULT '',
    chain_pem     TEXT NOT NULL DEFAULT '',
    key_ref       TEXT NOT NULL DEFAULT '',
    not_before    TIMESTAMPTZ,
    expires_on    TIMESTAMPTZ,
    serial        TEXT NOT NULL DEFAULT '',
    issuer        TEXT NOT NULL DEFAULT '',
    must_staple   BOOLEAN NOT NULL DEFAULT false,
    last_error    TEXT NOT NULL DEFAULT '',
    state         TEXT NOT NULL DEFAULT 'requested'
                  CHECK (state IN ('requested','validating','issued','deployed','expiring','expired','failed','revoked')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX certificate_tenant_idx ON certificate(tenant_id);
CREATE INDEX certificate_expiry_idx ON certificate(expires_on);

-- ---------------------------------------------------------------- access lists
CREATE TABLE access_list (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    satisfy_any BOOLEAN NOT NULL DEFAULT true,
    pass_auth   BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE access_list_auth (
    id             BIGSERIAL PRIMARY KEY,
    access_list_id BIGINT NOT NULL REFERENCES access_list(id) ON DELETE CASCADE,
    username       TEXT NOT NULL,
    -- htpasswd hash, never the plaintext NPM keeps in its own table
    password_hash  TEXT NOT NULL,
    UNIQUE (access_list_id, username)
);

CREATE TABLE access_list_client (
    id             BIGSERIAL PRIMARY KEY,
    access_list_id BIGINT NOT NULL REFERENCES access_list(id) ON DELETE CASCADE,
    address        TEXT NOT NULL,
    directive      TEXT NOT NULL DEFAULT 'allow' CHECK (directive IN ('allow','deny'))
);

-- ------------------------------------------------------- proxy host extensions
ALTER TABLE proxy_host
    ADD COLUMN access_list_id       BIGINT REFERENCES access_list(id) ON DELETE SET NULL,
    ADD COLUMN certificate_id       BIGINT REFERENCES certificate(id) ON DELETE SET NULL,
    ADD COLUMN ssl_forced           BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN http2_support        BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN http3_support        BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN hsts_enabled         BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN hsts_subdomains      BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN trust_forwarded_proto BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN caching_enabled      BOOLEAN NOT NULL DEFAULT false;

-- NPM's "custom locations"
CREATE TABLE proxy_host_location (
    id              BIGSERIAL PRIMARY KEY,
    proxy_host_id   BIGINT NOT NULL REFERENCES proxy_host(id) ON DELETE CASCADE,
    path            TEXT NOT NULL,
    forward_scheme  TEXT NOT NULL DEFAULT 'http' CHECK (forward_scheme IN ('http','https')),
    forward_host    TEXT NOT NULL,
    forward_port    INT  NOT NULL CHECK (forward_port BETWEEN 1 AND 65535),
    advanced_config TEXT NOT NULL DEFAULT '',
    sort_order      INT  NOT NULL DEFAULT 0
);
CREATE INDEX proxy_host_location_host_idx ON proxy_host_location(proxy_host_id);

-- ----------------------------------------------------------- redirection hosts
CREATE TABLE redirection_host (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    domains             TEXT[] NOT NULL CHECK (array_length(domains,1) >= 1),
    forward_http_code   INT  NOT NULL DEFAULT 301
                        CHECK (forward_http_code IN (300,301,302,303,307,308)),
    forward_scheme      TEXT NOT NULL DEFAULT 'auto'
                        CHECK (forward_scheme IN ('auto','http','https')),
    forward_domain_name TEXT NOT NULL,
    preserve_path       BOOLEAN NOT NULL DEFAULT true,
    certificate_id      BIGINT REFERENCES certificate(id) ON DELETE SET NULL,
    ssl_forced          BOOLEAN NOT NULL DEFAULT false,
    http2_support       BOOLEAN NOT NULL DEFAULT true,
    hsts_enabled        BOOLEAN NOT NULL DEFAULT false,
    hsts_subdomains     BOOLEAN NOT NULL DEFAULT false,
    block_exploits      BOOLEAN NOT NULL DEFAULT false,
    advanced_config     TEXT NOT NULL DEFAULT '',
    enabled             BOOLEAN NOT NULL DEFAULT true,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX redirection_host_tenant_idx ON redirection_host(tenant_id);

-- -------------------------------------------------- 404 hosts (NPM: dead hosts)
CREATE TABLE dead_host (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    domains         TEXT[] NOT NULL CHECK (array_length(domains,1) >= 1),
    certificate_id  BIGINT REFERENCES certificate(id) ON DELETE SET NULL,
    ssl_forced      BOOLEAN NOT NULL DEFAULT false,
    http2_support   BOOLEAN NOT NULL DEFAULT true,
    hsts_enabled    BOOLEAN NOT NULL DEFAULT false,
    hsts_subdomains BOOLEAN NOT NULL DEFAULT false,
    advanced_config TEXT NOT NULL DEFAULT '',
    enabled         BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX dead_host_tenant_idx ON dead_host(tenant_id);

-- -------------------------------------------------------------------- streams
CREATE TABLE stream_host (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    incoming_port   INT  NOT NULL CHECK (incoming_port BETWEEN 1 AND 65535),
    forwarding_host TEXT NOT NULL,
    forwarding_port INT  NOT NULL CHECK (forwarding_port BETWEEN 1 AND 65535),
    tcp_forwarding  BOOLEAN NOT NULL DEFAULT true,
    udp_forwarding  BOOLEAN NOT NULL DEFAULT false,
    certificate_id  BIGINT REFERENCES certificate(id) ON DELETE SET NULL,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (tcp_forwarding OR udp_forwarding)
);
CREATE INDEX stream_host_tenant_idx ON stream_host(tenant_id);

-- ---------------------------------------------------------- users and settings
CREATE TABLE app_user (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    nickname      TEXT NOT NULL DEFAULT '',
    email         TEXT NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    roles         TEXT[] NOT NULL DEFAULT ARRAY['viewer'],
    is_disabled   BOOLEAN NOT NULL DEFAULT false,
    totp_secret   TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, email)
);

CREATE TABLE setting (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    value      JSONB NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (tenant_id, name)
);

-- NPM's "Default Site": what answers a request for an unknown host. Left
-- unconfigured, nginx serves the first server block to any unmatched name,
-- which leaks whichever site happens to sort first.
INSERT INTO setting(tenant_id, name, value)
SELECT id, 'default-site', '{"mode":"404"}'::jsonb FROM tenant
ON CONFLICT DO NOTHING;
