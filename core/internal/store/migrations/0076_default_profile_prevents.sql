-- The default profile did not block.
--
-- A new host with nothing chosen took "Prevent-high", whose mode is
-- prevent-LEARN: it builds a model and lets everything through. The
-- name says prevent, the behaviour is detect, and the dashboard counted
-- the site as protected. A default is what most sites end up running,
-- so it should be the setting that actually refuses something.
--
-- "Prevent, critical only" refuses what the engine is certain about and
-- nothing else, which is the one prevent setting that does not need
-- exceptions written before it can be left on. Tested on a real panel:
-- it blocks a traversal attempt and passes ordinary application
-- traffic, where the sensitive profile refuses both.
--
-- Matched on behaviour rather than name, so an installation that
-- renamed its profiles still lands on the right one.

UPDATE waf_profile p
   SET is_default = FALSE
 WHERE p.is_default
   AND EXISTS (SELECT 1 FROM waf_profile q
                WHERE q.tenant_id = p.tenant_id
                  AND q.mode = 'prevent'
                  AND q.min_confidence = 'critical');

UPDATE waf_profile
   SET is_default = TRUE
 WHERE id IN (
   SELECT DISTINCT ON (tenant_id) id
     FROM waf_profile
    WHERE mode = 'prevent' AND min_confidence = 'critical'
    ORDER BY tenant_id, sort_order, id);
