-- Blocklist sources the operator chooses.
--
-- CrowdSec's own third-party lists are Console subscriptions that
-- arrive through CAPI; cscli offers no way to add one locally. This is
-- the other half: a plain list of addresses at a URL, fetched on a
-- schedule and pushed into CrowdSec as decisions under its own origin,
-- so the existing bouncer enforces it and the counts show up per
-- source exactly like CAPI's do.
CREATE TABLE IF NOT EXISTS blocklist_source (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name          TEXT   NOT NULL,
    url           TEXT   NOT NULL,
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    refresh_hours INT    NOT NULL DEFAULT 12,
    -- How long a pushed decision lives. It is refreshed on every run,
    -- so an address drops out on its own once the list stops carrying
    -- it rather than needing a reconciliation pass.
    ttl_hours     INT    NOT NULL DEFAULT 36,
    last_fetch_at TIMESTAMPTZ,
    last_count    INT    NOT NULL DEFAULT 0,
    last_error    TEXT   NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT blocklist_refresh_sane CHECK (refresh_hours BETWEEN 1 AND 168),
    CONSTRAINT blocklist_ttl_sane     CHECK (ttl_hours BETWEEN 2 AND 720),
    UNIQUE (tenant_id, name)
);
