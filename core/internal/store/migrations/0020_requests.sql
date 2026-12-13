-- Request counts per host per day, so attack numbers can be expressed as a
-- rate.
--
-- Without a denominator, "attacks fell by half" cannot be told apart from
-- "traffic fell by half", and the did-this-help comparison quietly measures
-- the wrong thing.
--
-- Deltas, not absolute counters: nginx's counters reset when a worker
-- restarts, and storing raw values would show a restart as a large negative.
CREATE TABLE request_daily (
    tenant_id     BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    day           DATE   NOT NULL,
    proxy_host_id BIGINT REFERENCES proxy_host(id) ON DELETE CASCADE,
    requests      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day, proxy_host_id)
);

-- The last absolute reading per node and host, so the next poll can take a
-- difference.
CREATE TABLE request_cursor (
    node_id   BIGINT NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    host_name TEXT   NOT NULL,
    counter   BIGINT NOT NULL,
    seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, host_name)
);
