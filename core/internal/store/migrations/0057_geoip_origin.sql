-- Where the loaded country database actually came from.
--
-- It was only ever encoded in the filename string -- "GeoLite2-City.mmdb
-- via CrowdSec, dated ..." -- so the screen could not tell the file's
-- origin apart from the source configured for the NEXT fetch. Both were
-- labelled "in use", and on this fleet they disagreed: the provider was
-- set to MaxMind while the file in use had come from CrowdSec months
-- earlier. Two different facts wearing one word.
ALTER TABLE geoip_database
  ADD COLUMN IF NOT EXISTS origin TEXT NOT NULL DEFAULT '';

-- Recover what can be recovered from the names already stored, so an
-- existing installation does not show "unknown" for a file it knows
-- the provenance of.
UPDATE geoip_database
   SET origin = CASE
     WHEN filename ILIKE '%via CrowdSec%' THEN 'crowdsec'
     WHEN filename ILIKE '%GeoLite2%'     THEN 'maxmind'
     ELSE 'upload'
   END
 WHERE origin = '';
