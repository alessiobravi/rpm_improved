-- A free country database, so geolocation works on a fresh install.
--
-- Country rules, the attack map and every per-country view are
-- security features, and until now they did nothing at all until
-- somebody went to MaxMind, accepted a licence agreement, created an
-- account, generated a key and pasted it in. A security feature that
-- stays off until a stranger's signup form has been completed is, for
-- most installations, a security feature that stays off.
--
-- DB-IP publishes a free country database in MaxMind's own MMDB
-- format, under CC BY 4.0, with no account and no key. It carries
-- country.iso_code at the same path the rendered nginx configuration
-- already reads, so it is a drop-in -- verified against the real file,
-- not assumed. It is also 8MB against GeoLite2-City's 50MB, and that
-- weight travels to every proxy in every bundle.
ALTER TABLE geoip_source DROP CONSTRAINT IF EXISTS geoip_source_provider_check;
ALTER TABLE geoip_source ADD CONSTRAINT geoip_source_provider_check
    CHECK (provider IN ('maxmind','crowdsec','dbip'));

-- An existing installation keeps what it chose.
--
-- The code's fallback for a tenant with no stored choice becomes
-- 'dbip', so without this an installation that had been running on a
-- MaxMind key but never wrote a provider row would silently change
-- source on upgrade -- a different vendor's data, different answers on
-- the edges, and no decision by the operator. Writing every existing
-- tenant's choice down explicitly means the new fallback only ever
-- answers for a tenant created from here on.
INSERT INTO geoip_source (tenant_id, provider)
SELECT t.id,
       CASE WHEN EXISTS (
                SELECT 1 FROM geoip_source g
                 WHERE g.tenant_id = t.id AND btrim(g.licence_key) <> ''
            ) THEN 'maxmind' ELSE 'dbip' END
  FROM tenant t
ON CONFLICT (tenant_id) DO UPDATE
   SET provider = CASE
         WHEN btrim(geoip_source.licence_key) <> '' THEN 'maxmind'
         WHEN geoip_source.provider IS NULL OR geoip_source.provider = '' THEN 'dbip'
         ELSE geoip_source.provider
       END;
