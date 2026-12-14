-- Settings that were only reachable by editing a file on the host.
--
-- The pattern repeated three times before anyone wrote it down: a
-- global switch lives in .env, the panel has no idea it exists, and
-- the person who needs it is told to edit a file and restart. The
-- failure mode went this way in 0077; these two are the rest of it.
--
-- status_page_enabled publishes an unauthenticated /status. Off by
-- default, and still gated per host: a host appears only when its own
-- "List on the public status page" toggle is on, so switching this on
-- publishes nothing by itself.
--
-- acme_email is the account an issuer registers with. One per
-- installation, not per host. Without it certificate issuance refuses
-- outright, and until now it refused by naming an environment
-- variable the operator had never seen.
--
-- NULL means "not set here", so an installation already carrying
-- RPM_STATUS_PAGE or RPM_ACME_EMAIL in its environment keeps working
-- until somebody saves a value in the panel.
-- acme_enabled switches issuance on. acme_directory is the authority
-- to ask: Let's Encrypt by default, their staging endpoint while you
-- are testing, or any other ACME CA.
ALTER TABLE tenant_setting
  ADD COLUMN IF NOT EXISTS status_page_enabled boolean,
  ADD COLUMN IF NOT EXISTS status_page_title   text,
  ADD COLUMN IF NOT EXISTS acme_enabled        boolean,
  ADD COLUMN IF NOT EXISTS acme_email          text,
  ADD COLUMN IF NOT EXISTS acme_directory      text;
