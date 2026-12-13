-- Attack events, as reported by open-appsec.
--
-- Kept so two questions can be answered: "what hit this site?" and "did the
-- change I made help?". The second needs history, which is why events are
-- stored rather than only streamed to a screen.
CREATE TABLE waf_event (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    at          TIMESTAMPTZ NOT NULL,
    node_id     BIGINT REFERENCES node(id) ON DELETE SET NULL,

    host        TEXT NOT NULL DEFAULT '',
    -- Resolved from host where possible. Null means an event for a name this
    -- panel does not manage, which is worth keeping rather than discarding.
    proxy_host_id BIGINT REFERENCES proxy_host(id) ON DELETE SET NULL,

    source_ip   TEXT NOT NULL DEFAULT '',
    method      TEXT NOT NULL DEFAULT '',
    uri         TEXT NOT NULL DEFAULT '',
    -- Prevent means it was blocked; Detect means it was only logged.
    action      TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT '',
    confidence  TEXT NOT NULL DEFAULT '',
    attack_type TEXT NOT NULL DEFAULT '',
    matched     TEXT NOT NULL DEFAULT '',
    -- open-appsec's own identifier, shown on its block page. The one thing a
    -- visitor can quote back, so lookups must work from it.
    event_id    TEXT NOT NULL DEFAULT '',
    raw         JSONB
);

CREATE INDEX waf_event_recent   ON waf_event (tenant_id, at DESC);
CREATE INDEX waf_event_by_host  ON waf_event (proxy_host_id, at DESC);
CREATE INDEX waf_event_by_eid   ON waf_event (event_id) WHERE event_id <> '';
CREATE INDEX waf_event_by_src   ON waf_event (tenant_id, source_ip, at DESC);

-- Daily rollup, so "attacks per day" does not scan the event table forever.
-- Written as events arrive; the raw rows can be pruned without losing it.
CREATE TABLE waf_daily (
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    day           DATE   NOT NULL,
    proxy_host_id BIGINT REFERENCES proxy_host(id) ON DELETE CASCADE,
    blocked       BIGINT NOT NULL DEFAULT 0,
    detected      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day, proxy_host_id)
);
