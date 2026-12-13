-- WAF exceptions: the thing you actually do when the feed shows a false
-- positive.
--
-- Scoped to a host by default. A fleet-wide exception is occasionally right
-- -- a health checker that trips a rule everywhere -- but it is the blunt
-- instrument, so it has to be chosen deliberately rather than reached by
-- leaving a field blank.
CREATE TABLE waf_exception (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    -- NULL means every host in the tenant.
    proxy_host_id BIGINT REFERENCES proxy_host(id) ON DELETE CASCADE,

    name        TEXT NOT NULL,
    -- What to do when every condition below matches.
    --   accept: allow the request through this rule
    --   drop:   block it outright
    action      TEXT NOT NULL DEFAULT 'accept' CHECK (action IN ('accept','drop')),

    -- Conditions. Empty means "not part of the match", so an exception with
    -- none would accept everything; that is refused at the API.
    url            TEXT NOT NULL DEFAULT '',
    source_ip      TEXT NOT NULL DEFAULT '',
    param_name     TEXT NOT NULL DEFAULT '',
    param_value    TEXT NOT NULL DEFAULT '',
    protection     TEXT NOT NULL DEFAULT '',

    comment     TEXT NOT NULL DEFAULT '',
    -- Where it came from, so a rule added in a hurry can be traced back to
    -- the event that prompted it.
    from_event  TEXT NOT NULL DEFAULT '',
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by  TEXT NOT NULL DEFAULT '',
    -- An exception nobody revisits becomes a permanent hole. A review date
    -- does not enforce anything, but it makes the stale ones visible.
    review_after TIMESTAMPTZ
);
CREATE INDEX waf_exception_host ON waf_exception (proxy_host_id) WHERE enabled;
