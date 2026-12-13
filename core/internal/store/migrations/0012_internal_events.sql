-- Our own loopback traffic is still an event worth storing,
--
-- Counting it would be self-deception: every apply fires at least two probes,
-- so "attacks per day" would rise with deployment activity and the
-- did-the-change-help comparison would measure how often we deployed. They
-- are kept -- a probe that stops being blocked is worth seeing -- but marked,
-- and left out of counts and the default feed.
ALTER TABLE waf_event ADD COLUMN internal BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX waf_event_real ON waf_event (tenant_id, at DESC) WHERE NOT internal;

-- Recompute the rollup without them.
DELETE FROM waf_daily;
INSERT INTO waf_daily (tenant_id, day, proxy_host_id, blocked, detected)
SELECT tenant_id, at::date, proxy_host_id,
       count(*) FILTER (WHERE action = 'Prevent'),
       count(*) FILTER (WHERE action <> 'Prevent')
FROM waf_event
WHERE NOT internal
  AND uri NOT LIKE '/__rpm/probe%'
GROUP BY tenant_id, at::date, proxy_host_id;

UPDATE waf_event SET internal = true WHERE uri LIKE '/__rpm/probe%';
