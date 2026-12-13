-- DNS provider credentials, for DNS-01 challenges and wildcards.
--
-- Settings are a flat JSON map so adding a provider needs no migration.
-- The trade-off is that a typo in a key is not caught by the schema, so
-- each provider validates its own keys and names the missing one.
CREATE TABLE dns_provider (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name       TEXT   NOT NULL,
    kind       TEXT   NOT NULL,
    settings   JSONB  NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX dns_provider_name ON dns_provider (tenant_id, lower(name));

-- Which provider proves a certificate. NULL keeps HTTP-01, which stays the
-- default: it needs no credentials and cannot be misconfigured into
-- changing someone's DNS.
ALTER TABLE certificate ADD COLUMN dns_provider_id BIGINT
    REFERENCES dns_provider(id) ON DELETE SET NULL;
