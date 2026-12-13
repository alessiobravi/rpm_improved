-- API tokens let something other than a browser drive this control plane: a
-- replacement interface, a deployment pipeline, a monitoring job.
--
-- Only the hash is stored. A token readable from the database is a token every
-- backup and every operator with read access also holds.
CREATE TABLE api_token (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    -- SHA-256 of the presented secret. Not argon2: this is a 32-byte random
    -- value, not a human-chosen password, so there is nothing to brute-force
    -- and a per-request KDF would only add latency to every API call.
    token_hash  BYTEA NOT NULL UNIQUE,
    -- First 8 characters of the token, shown in listings so an operator can
    -- tell which token a log line refers to without holding the secret.
    prefix      TEXT NOT NULL,
    -- read: every GET. write: everything except applying.
    -- apply: may roll configuration out to nodes.
    scopes      TEXT[] NOT NULL DEFAULT ARRAY['read'],
    created_by  BIGINT REFERENCES app_user(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    last_used_ip TEXT,
    revoked     BOOLEAN NOT NULL DEFAULT false,
    UNIQUE (tenant_id, name)
);
CREATE INDEX api_token_lookup ON api_token (token_hash) WHERE NOT revoked;
