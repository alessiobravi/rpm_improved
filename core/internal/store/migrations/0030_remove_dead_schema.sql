-- Remove schema that represents nothing.
--
-- Each of these was found by diffing the columns the migrations create
-- against the identifiers the Go code ever names. A column nobody reads
-- is not harmless: it invites someone to fill it in and wait for an
-- effect that never comes, and `dns_credentials` invited them to put a
-- secret there.

-- Superseded by certificate.dns_provider_id, which arrived with DNS-01
-- and does the same job properly: credentials live in dns_provider, are
-- never returned by the API, and are shared between certificates rather
-- than copied into each one.
ALTER TABLE certificate DROP COLUMN IF EXISTS dns_challenge;
ALTER TABLE certificate DROP COLUMN IF EXISTS dns_credentials;
ALTER TABLE certificate DROP COLUMN IF EXISTS dns_provider;
ALTER TABLE certificate DROP COLUMN IF EXISTS propagation_s;

-- The account is found by directory URL and e-mail in acme_account; this
-- column was never written and never read.
ALTER TABLE certificate DROP COLUMN IF EXISTS acme_account_id;

-- Never populated, never shown, never used to address anyone.
ALTER TABLE app_user DROP COLUMN IF EXISTS nickname;

-- Roles are a map in code, deliberately, so a permission check needs no
-- database round trip on the request path -- ADR-013. This table was
-- seeded with 13 rows that nothing has ever read, and two sources of
-- truth for permissions is one too many: the day they disagree, the
-- table is the one people will believe.
DROP TABLE IF EXISTS role_permission;

-- NOT dropped, deliberately:
--   certificate.key_type and must_staple  -> implemented below.
--   config_revision.parent_id             -> implemented below.
--   proxy_host_location                   -> a real feature (per-path
--     routing) that is not built. Dropping the table would erase the
--     only record that it was intended. ROADMAP carries it instead.

-- Key type, now that it is honoured. ECDSA P-256 is the default: smaller,
-- faster, and accepted by everything current. RSA exists for the client
-- that is not current.
ALTER TABLE certificate ALTER COLUMN key_type SET DEFAULT 'ecdsa';
UPDATE certificate SET key_type = 'ecdsa' WHERE COALESCE(key_type,'') = '';
ALTER TABLE certificate ADD CONSTRAINT certificate_key_type_ck
    CHECK (key_type IN ('ecdsa','rsa2048','rsa4096'));

-- Revision lineage, so a rollback can say what it went back TO.
CREATE INDEX IF NOT EXISTS config_revision_parent ON config_revision (parent_id);
