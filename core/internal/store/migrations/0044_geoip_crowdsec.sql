-- Where the country database comes from.
--
-- Until now the only answer was "the operator's own MaxMind account",
-- which means signing up for a credential and storing it here just to
-- get a file that CrowdSec, on the same machine, already downloads
-- and keeps current.
--
-- 'maxmind'  — fetched with the operator's own licence key (the default)
-- 'crowdsec' — read from the copy CrowdSec maintains on this host
--
-- Nothing is redistributed either way: both are fetched at run time on
-- the operator's own machine, by the operator's own software. This
-- project ships no MaxMind data.
ALTER TABLE geoip_source ADD COLUMN IF NOT EXISTS provider TEXT NOT NULL DEFAULT 'maxmind'
    CHECK (provider IN ('maxmind','crowdsec'));
