-- The name of the place, beside its coordinates.
--
-- Only latitude and longitude were stored, so after saving, the box
-- that had said "Milan" came back showing two numbers and no sign of
-- what had been chosen. The coordinates were right; the screen had
-- simply forgotten the answer somebody actually gave it.
ALTER TABLE tenant_setting
  ADD COLUMN IF NOT EXISTS fleet_place text NOT NULL DEFAULT '';
