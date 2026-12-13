-- How long a trial apply runs, and whether one is offered at all.
--
-- The right length is a property of the installation, not of this
-- code: a fleet whose operator is sitting in front of the screen wants
-- sixty seconds, and one where a change has to be checked from another
-- network wants twenty minutes.
ALTER TABLE tenant_setting
    ADD COLUMN IF NOT EXISTS trial_enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE tenant_setting
    ADD COLUMN IF NOT EXISTS trial_seconds INT NOT NULL DEFAULT 300;
ALTER TABLE tenant_setting
    ADD CONSTRAINT trial_seconds_sane CHECK (trial_seconds BETWEEN 15 AND 3600);
