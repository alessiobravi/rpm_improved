-- Re-attach stored attacks to the sites they were aimed at.
--
-- waf_event.proxy_host_id is ON DELETE SET NULL. Discarding pending
-- changes deletes and reinserts proxy_host rows, so every event lost
-- its link the first time somebody used it — the events were all
-- still there and every per-site figure read zero, which is the worst
-- shape a bug can take: the data intact and every screen quietly
-- wrong about it.
--
-- The restore path re-links as part of its transaction now. This
-- repairs what was already severed.
UPDATE waf_event e SET proxy_host_id = h.id
FROM proxy_host h
WHERE e.proxy_host_id IS NULL
  AND e.tenant_id = h.tenant_id
  AND e.host = ANY(h.domains);
