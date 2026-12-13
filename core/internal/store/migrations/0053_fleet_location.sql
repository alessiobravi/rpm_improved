-- Where the proxies are, for the attack map.
--
-- Arcs converging on an arbitrary point in the middle of the screen
-- are a picture. Converging on where the fleet actually sits is a
-- map. Guessed from the proxies' own public address when the GeoIP
-- database can place it, and overridable because a guess from an
-- anycast or a hosting provider's address is often wrong by a
-- continent.
ALTER TABLE tenant_setting ADD COLUMN IF NOT EXISTS fleet_lat DOUBLE PRECISION;
ALTER TABLE tenant_setting ADD COLUMN IF NOT EXISTS fleet_lon DOUBLE PRECISION;
