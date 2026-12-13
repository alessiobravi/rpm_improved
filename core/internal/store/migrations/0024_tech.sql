-- What a backend appears to be running.
--
-- Stored on host_health beside the other probe results rather than in its
-- own table: it is produced by the same pass, read on the same screen, and
-- a separate table would mean a join for no benefit.
ALTER TABLE host_health ADD COLUMN tech_server    TEXT   NOT NULL DEFAULT '';
ALTER TABLE host_health ADD COLUMN tech_powered   TEXT   NOT NULL DEFAULT '';
ALTER TABLE host_health ADD COLUMN tech_title     TEXT   NOT NULL DEFAULT '';
ALTER TABLE host_health ADD COLUMN tech_detected  TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE host_health ADD COLUMN tech_notable   TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE host_health ADD COLUMN tech_at        TIMESTAMPTZ;
