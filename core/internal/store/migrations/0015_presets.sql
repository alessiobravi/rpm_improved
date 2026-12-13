-- Which exception presets are switched on for a host.
--
-- The presets themselves live in code so an upgrade improves everyone's
-- without a migration, and so a change to one is reviewed in version control
-- rather than edited live. Only the choice is stored here.
ALTER TABLE proxy_host ADD COLUMN waf_presets TEXT[] NOT NULL DEFAULT '{}';
