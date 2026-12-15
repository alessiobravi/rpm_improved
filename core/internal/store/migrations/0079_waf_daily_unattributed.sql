-- An attack on a name this panel does not manage was never counted.
--
-- The event is kept on purpose: a request for a domain nobody here
-- configured is often the first sign that something is pointed at this
-- proxy that should not be. So waf_event.proxy_host_id is nullable and
-- 6,172 of 27,773 events on the lab had no host -- scans straight at
-- the address, and the panel's own loopback traffic.
--
-- The daily rollup then tried to put that NULL into its primary key,
-- which rejected it, and every one of those events logged
--
--   storing an attack event failed: null value in column
--   "proxy_host_id" of relation "waf_daily" violates not-null
--
-- 85 times a day on a quiet lab. The tally lost 22% of its attacks and
-- said nothing to anyone reading the dashboard.
--
-- A primary key cannot hold a NULL, so the key becomes a unique index
-- with NULLS NOT DISTINCT: Postgres then treats two unattributed rows
-- for the same day as the same row, which is what ON CONFLICT needs to
-- aggregate them instead of inserting duplicates. Needs Postgres 15 or
-- newer; rpm-db has shipped 16 or later since this table existed.
ALTER TABLE waf_daily DROP CONSTRAINT IF EXISTS waf_daily_pkey;
ALTER TABLE waf_daily ALTER COLUMN proxy_host_id DROP NOT NULL;

DROP INDEX IF EXISTS waf_daily_key;
CREATE UNIQUE INDEX waf_daily_key
  ON waf_daily (tenant_id, day, proxy_host_id) NULLS NOT DISTINCT;
