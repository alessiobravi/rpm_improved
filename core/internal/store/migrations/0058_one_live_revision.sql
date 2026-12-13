-- Only one revision is live.
--
-- "live" was written on every successful apply and never cleared, so
-- the history showed hundreds of live revisions and none of them said
-- which one the fleet was actually running. Everything older than the
-- newest live revision was superseded by it -- a different outcome
-- from failing or being rolled back, and worth its own word.
--
-- The state column carries a CHECK constraint, so the vocabulary has
-- to be widened before a row can use the new word. Writing the UPDATE
-- first is how this migration failed on its first attempt and took
-- the service down with it: a migration that errors is fatal at
-- startup, by design, because a half-applied schema is worse than a
-- service that refuses to start.
ALTER TABLE config_revision DROP CONSTRAINT IF EXISTS config_revision_state_check;
ALTER TABLE config_revision ADD CONSTRAINT config_revision_state_check
  CHECK (state IN ('draft', 'staged', 'live', 'rolled_back', 'failed', 'superseded'));

UPDATE config_revision c
   SET state = 'superseded'
 WHERE c.state = 'live'
   AND c.id <> (SELECT max(id) FROM config_revision x
                 WHERE x.tenant_id = c.tenant_id AND x.state = 'live');
