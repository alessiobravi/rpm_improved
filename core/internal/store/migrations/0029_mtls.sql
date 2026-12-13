-- Mutual TLS: require a client certificate for a host.
--
-- The strongest access control this product can offer. An IP allow-list
-- is a guess about who is behind an address and basic auth is a password
-- that gets pasted into chat; a client certificate is the only one of the
-- three that proves possession of a key.
CREATE TABLE client_ca (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name        TEXT   NOT NULL,
    cert_pem    TEXT   NOT NULL,
    -- Read from the certificate rather than typed, so the panel can show
    -- when the CA itself expires. A CA that quietly expires takes every
    -- host using it offline at once.
    subject     TEXT   NOT NULL DEFAULT '',
    not_after   TIMESTAMPTZ,
    fingerprint TEXT   NOT NULL DEFAULT '',
    -- Optional revocation list. Without one, a stolen certificate works
    -- until it expires, so the panel says so rather than implying
    -- otherwise.
    crl_pem     TEXT   NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX client_ca_name ON client_ca (tenant_id, lower(name));

ALTER TABLE proxy_host ADD COLUMN client_ca_id BIGINT
    REFERENCES client_ca(id) ON DELETE RESTRICT;

-- off | optional | on
--   on       -- no certificate, no connection.
--   optional -- the handshake succeeds either way and the backend is told
--               what happened. For a migration, where some clients have a
--               certificate and some do not yet.
ALTER TABLE proxy_host ADD COLUMN client_cert_mode TEXT NOT NULL DEFAULT 'off';
ALTER TABLE proxy_host ADD CONSTRAINT proxy_host_client_cert_mode_ck
    CHECK (client_cert_mode IN ('off','optional','on'));

-- How deep a chain to accept. 1 means the client certificate must be
-- signed directly by the CA you uploaded.
ALTER TABLE proxy_host ADD COLUMN client_cert_depth INT NOT NULL DEFAULT 1;
