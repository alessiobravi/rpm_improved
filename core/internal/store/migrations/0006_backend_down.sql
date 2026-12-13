-- Taking a backend out of rotation without deleting it. Deleting loses the
-- weight, the port and the fact that it exists at all, so a maintenance window
-- ends with someone retyping a row from memory.
ALTER TABLE upstream_server
    ADD COLUMN down BOOLEAN NOT NULL DEFAULT false;
