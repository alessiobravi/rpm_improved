-- Metrics over time.
--
-- Node resource use and per-host cache and latency were reported live
-- and then thrown away, so the panel could say what a proxy is doing now
-- and nothing at all about whether that is normal. "CPU is at 60%" is
-- not a fact anyone can act on without yesterday to compare it with.
--
-- Both tables are deliberately coarse. A sample every poll for every
-- node, kept for a month, is a few hundred thousand rows -- small enough
-- to query without an index strategy and large enough to see a trend.

CREATE TABLE IF NOT EXISTS node_metric_sample (
    node_id      BIGINT NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    load1        DOUBLE PRECISION NOT NULL DEFAULT 0,
    cpu_percent  DOUBLE PRECISION NOT NULL DEFAULT 0,
    mem_used_mb  BIGINT NOT NULL DEFAULT 0,
    mem_total_mb BIGINT NOT NULL DEFAULT 0,
    disk_used_mb BIGINT NOT NULL DEFAULT 0,
    disk_free_mb BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, at)
);
CREATE INDEX IF NOT EXISTS node_metric_sample_at_idx ON node_metric_sample(at DESC);

-- Cache outcomes and latency, per host per hour.
--
-- Hourly rather than per request: the counters are already aggregated in
-- nginx's shared dictionary, and storing a row per request would make
-- this the largest table in the database by three orders of magnitude
-- for a graph nobody reads at that resolution.
CREATE TABLE IF NOT EXISTS host_perf_hourly (
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    hour          TIMESTAMPTZ NOT NULL,
    proxy_host_id BIGINT REFERENCES proxy_host(id) ON DELETE CASCADE,
    hits          BIGINT NOT NULL DEFAULT 0,
    misses        BIGINT NOT NULL DEFAULT 0,
    bypass        BIGINT NOT NULL DEFAULT 0,
    expired       BIGINT NOT NULL DEFAULT 0,
    -- Exclusive latency buckets, matching proxy/njs/counters.js BUCKETS.
    -- Percentiles are interpolated from these and are approximate; the
    -- interface says so rather than printing a number that looks exact.
    b10 BIGINT NOT NULL DEFAULT 0, b25   BIGINT NOT NULL DEFAULT 0,
    b50 BIGINT NOT NULL DEFAULT 0, b100  BIGINT NOT NULL DEFAULT 0,
    b250 BIGINT NOT NULL DEFAULT 0, b500 BIGINT NOT NULL DEFAULT 0,
    b1000 BIGINT NOT NULL DEFAULT 0, b2500 BIGINT NOT NULL DEFAULT 0,
    b5000 BIGINT NOT NULL DEFAULT 0, bover BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, hour, proxy_host_id)
);

-- Where each node's cumulative counters stood at the last poll, so a
-- delta can be taken. The counters are monotonic and a worker restart
-- drops them to zero, which must read as a gap and never as a negative.
CREATE TABLE IF NOT EXISTS perf_cursor (
    node_id   BIGINT NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    key       TEXT   NOT NULL,
    counter   BIGINT NOT NULL,
    seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, key)
);
