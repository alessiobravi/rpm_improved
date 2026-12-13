-- Per-path routing, finally read.
--
-- proxy_host_location has existed since 0002 and nothing has ever loaded
-- it. Its shape was NginxProxyManager's: one forward_host and one
-- forward_port per path. RPM grew weighted pools with backup servers and
-- liveness since then, and a path deserves the same -- routing /api to a
-- single machine with no failover, while / has a pool behind it, would
-- be a strange thing to ship in 2026.
--
-- So the columns are restructured rather than extended. The table is
-- empty in every database that exists (nothing writes it either), so
-- this moves no data.

ALTER TABLE proxy_host_location DROP COLUMN IF EXISTS forward_scheme;
ALTER TABLE proxy_host_location DROP COLUMN IF EXISTS forward_host;
ALTER TABLE proxy_host_location DROP COLUMN IF EXISTS forward_port;

ALTER TABLE proxy_host_location
    ADD COLUMN IF NOT EXISTS scheme TEXT NOT NULL DEFAULT 'http'
        CHECK (scheme IN ('http','https')),
    -- prefix is nginx's default and what people mean by "/api goes
    -- there". exact wins over any prefix. regex is the escape hatch and
    -- is validated before it is rendered.
    ADD COLUMN IF NOT EXISTS match_type TEXT NOT NULL DEFAULT 'prefix'
        CHECK (match_type IN ('prefix','exact','regex')),
    ADD COLUMN IF NOT EXISTS balance_method TEXT NOT NULL DEFAULT 'round_robin'
        CHECK (balance_method IN ('round_robin','least_conn','ip_hash','sticky')),
    ADD COLUMN IF NOT EXISTS sticky_cookie TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS connect_timeout_s INT NOT NULL DEFAULT 5
        CHECK (connect_timeout_s BETWEEN 1 AND 75),
    ADD COLUMN IF NOT EXISTS max_fails INT NOT NULL DEFAULT 3
        CHECK (max_fails >= 0),
    ADD COLUMN IF NOT EXISTS fail_timeout_s INT NOT NULL DEFAULT 10
        CHECK (fail_timeout_s >= 1),
    ADD COLUMN IF NOT EXISTS websockets BOOLEAN NOT NULL DEFAULT TRUE;

-- One path may not be declared twice on a host: nginx would take the
-- first and ignore the rest, which looks configured and never serves.
CREATE UNIQUE INDEX IF NOT EXISTS proxy_host_location_unique
    ON proxy_host_location(proxy_host_id, match_type, path);

CREATE TABLE IF NOT EXISTS proxy_host_location_backend (
    id          BIGSERIAL PRIMARY KEY,
    location_id BIGINT NOT NULL REFERENCES proxy_host_location(id) ON DELETE CASCADE,
    host        TEXT   NOT NULL,
    port        INT    NOT NULL CHECK (port BETWEEN 1 AND 65535),
    weight      INT    NOT NULL DEFAULT 1 CHECK (weight BETWEEN 1 AND 100),
    backup      BOOLEAN NOT NULL DEFAULT FALSE,
    down        BOOLEAN NOT NULL DEFAULT FALSE,
    sort_order  INT    NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS proxy_host_location_backend_loc_idx
    ON proxy_host_location_backend(location_id);
