-- Uptime history.
--
-- Daily counters rather than every probe. A probe every 60 seconds is 1 440
-- rows per host per day, which buys precision nobody reads and a table that
-- has to be pruned. Counters answer the question people actually ask --
-- "what was uptime last month" -- in one row per host per day.
CREATE TABLE host_uptime_daily (
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    day           DATE   NOT NULL,
    proxy_host_id BIGINT NOT NULL REFERENCES proxy_host(id) ON DELETE CASCADE,
    samples       INT    NOT NULL DEFAULT 0,
    failures      INT    NOT NULL DEFAULT 0,
    -- Summed, not averaged, so an average over any window can be taken
    -- later without weighting error.
    total_ms      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day, proxy_host_id)
);

-- Outage windows, kept separately because a percentage does not tell you
-- WHEN. "99.2% last week" and "down for 80 minutes on Tuesday morning" are
-- the same fact, and only the second one is actionable.
CREATE TABLE host_outage (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    proxy_host_id BIGINT NOT NULL REFERENCES proxy_host(id) ON DELETE CASCADE,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at      TIMESTAMPTZ,
    detail        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX host_outage_open ON host_outage (proxy_host_id) WHERE ended_at IS NULL;
CREATE INDEX host_outage_recent ON host_outage (tenant_id, started_at DESC);

-- Whether a host appears on the public status page. Default false: a status
-- page that lists every host the moment it is switched on discloses the
-- customer's estate, and that should be a decision per site.
ALTER TABLE proxy_host ADD COLUMN status_public BOOLEAN NOT NULL DEFAULT false;
