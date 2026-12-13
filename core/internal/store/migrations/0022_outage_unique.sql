-- One open outage per host, enforced by the database.
--
-- The first version checked for an open window and then inserted one. Two
-- health passes overlapping -- which happens the moment a pass takes longer
-- than the interval, exactly when things are going wrong -- both saw none
-- and both inserted. The lab produced a duplicate within two minutes.
--
-- Application-side guards cannot fix this; only the database can hold the
-- invariant. Close the duplicates first, keeping the earliest start, since
-- that is the one that reflects when the outage actually began.
UPDATE host_outage o SET ended_at = now()
WHERE o.ended_at IS NULL
  AND EXISTS (
    SELECT 1 FROM host_outage e
    WHERE e.proxy_host_id = o.proxy_host_id
      AND e.ended_at IS NULL
      AND (e.started_at < o.started_at OR (e.started_at = o.started_at AND e.id < o.id))
  );

DROP INDEX IF EXISTS host_outage_open;
CREATE UNIQUE INDEX host_outage_open ON host_outage (proxy_host_id) WHERE ended_at IS NULL;
