-- Rebuild the daily rollup from the events.
--
-- Split out of 0050 because 0050 had already run. Appending to an
-- applied migration is a no-op on every database that already has
-- it: the statements sit in the file looking applied and never
-- execute. Forward-only means a new file, every time.
--
-- waf_daily.proxy_host_id is NOT NULL with ON DELETE CASCADE, so
-- discarding pending changes did not merely unlink the rollup, it
-- deleted every row. The rollup is a summary of waf_event and nothing
-- else, so it can be derived again exactly.
--
-- Probe traffic is excluded, as it is at insert time: the panel
-- testing its own enforcement is not an attack on a customer's site.
INSERT INTO waf_daily (tenant_id, day, proxy_host_id, blocked, detected)
SELECT e.tenant_id,
       (e.at AT TIME ZONE 'UTC')::date,
       e.proxy_host_id,
       count(*) FILTER (WHERE e.action = 'Prevent'),
       count(*) FILTER (WHERE e.action <> 'Prevent')
FROM waf_event e
WHERE e.proxy_host_id IS NOT NULL
  AND NOT e.internal
GROUP BY 1, 2, 3
ON CONFLICT (tenant_id, day, proxy_host_id) DO UPDATE
  SET blocked  = EXCLUDED.blocked,
      detected = EXCLUDED.detected;
