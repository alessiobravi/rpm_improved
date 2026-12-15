-- Keep the country database current without being asked twice.
--
-- auto_refresh defaulted to FALSE, from when the only feed was MaxMind
-- and refreshing meant using somebody's licence key on a schedule they
-- had not agreed to. The default feed now needs no key and no account,
-- so there is nobody to ask: a fresh installation should simply stay
-- current rather than fetch a country database once and then quietly
-- let it age for a year.
--
-- Only the default changes, so existing installations keep whatever
-- they set. A tenant that deliberately turned this off stays off.
ALTER TABLE geoip_source ALTER COLUMN auto_refresh SET DEFAULT TRUE;

-- Weekly, which is what the column already defaults to, is the right
-- cadence for all three feeds and is not changed here:
--
--   DB-IP free   one file per month, published on the 1st and never
--                touched again, so the refresh now skips the download
--                entirely when the current month's file is the one
--                already stored
--   MaxMind      GeoLite2 is published twice a week
--   CrowdSec     a local copy, refreshed by CrowdSec on its own schedule
--
-- Neither is daily, and a daily check would be load on their servers
-- for a file that has not changed.

-- Tenants already on a keyless feed were never due for refresh at all,
-- because the scheduler required a licence key whatever the feed. They
-- may have had auto_refresh on for months with nothing happening, so
-- clear last_try_at and let them be picked up on the next pass.
UPDATE geoip_source
   SET last_try_at = NULL
 WHERE auto_refresh AND provider <> 'maxmind';
