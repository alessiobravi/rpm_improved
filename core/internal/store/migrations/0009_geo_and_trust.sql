-- Country rules, a global allowlist, and real-client-address handling.

-- Per host: block these countries, or allow only these.
ALTER TABLE proxy_host ADD COLUMN country_mode TEXT NOT NULL DEFAULT 'off'
    CHECK (country_mode IN ('off','block','allow'));
ALTER TABLE proxy_host ADD COLUMN countries TEXT[] NOT NULL DEFAULT '{}';

-- Maintenance mode: a holding page for everyone except the allowlist.
ALTER TABLE proxy_host ADD COLUMN maintenance BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE proxy_host ADD COLUMN maintenance_message TEXT NOT NULL DEFAULT '';

-- Settings that apply to the whole tenant rather than to one host.
--
-- The allowlist exists because the first thing a new rule blocks is usually
-- the person who wrote it. Addresses here bypass country rules, maintenance
-- mode and CrowdSec decisions -- everything except an explicit per-host deny,
-- which someone had to type deliberately.
CREATE TABLE tenant_setting (
    tenant_id BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,

    global_allowlist TEXT[] NOT NULL DEFAULT '{}',

    -- Networks permitted to set X-Forwarded-For. Empty means the proxy
    -- believes nobody: $remote_addr is used as-is.
    --
    -- This must never be 0.0.0.0/0. Trusting any client to state its own
    -- address turns every address rule, country rule, rate limit and ban into
    -- a suggestion, because the attacker simply claims a different one.
    trusted_proxies TEXT[] NOT NULL DEFAULT '{}',

    -- Where the GeoIP database lives inside the proxy. Country rules render
    -- only when one is present; a geoip2 directive with no database fails to
    -- load and takes the whole configuration with it.
    geoip_database TEXT NOT NULL DEFAULT '',
    geoip_updated_at TIMESTAMPTZ,
    geoip_sha256 TEXT NOT NULL DEFAULT '',

    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO tenant_setting (tenant_id) SELECT id FROM tenant
ON CONFLICT (tenant_id) DO NOTHING;
