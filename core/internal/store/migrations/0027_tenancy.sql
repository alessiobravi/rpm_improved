-- Per-organisation scoping.
--
-- The schema already carried tenant_id nearly everywhere; what was missing
-- was that anything ENFORCED it. Sessions resolved to a single configured
-- tenant, and several user-management statements acted on an id with no
-- tenant check at all. With one organisation that is invisible. With two
-- it is a cross-tenant hole.

-- An email identifies a PERSON, globally.
--
-- The old key was (tenant_id, email), which allowed the same address in two
-- organisations -- and then sign-in, which has only an address to go on,
-- picked whichever row the planner returned. An ambiguous login is not a
-- thing to leave in place, and asking people for an organisation name
-- before they can type their password is a worse answer than one account
-- per person.
--
-- Fails loudly if duplicates already exist, which is correct: silently
-- merging or deleting someone's account is not a migration's decision.
DO $$
DECLARE dup TEXT;
BEGIN
    SELECT string_agg(DISTINCT lower(email), ', ') INTO dup
    FROM app_user GROUP BY lower(email) HAVING count(*) > 1;
    IF dup IS NOT NULL THEN
        RAISE EXCEPTION
            'these addresses exist in more than one organisation: %. '
            'Rename or remove the duplicates before upgrading; which account '
            'to keep is not a decision this migration can make.', dup;
    END IF;
END $$;

ALTER TABLE app_user DROP CONSTRAINT IF EXISTS app_user_tenant_id_email_key;
CREATE UNIQUE INDEX IF NOT EXISTS app_user_email_key ON app_user (lower(email));

-- A platform owner administers every organisation. Distinct from an owner,
-- who owns one. Without the distinction, either nobody can create the
-- second organisation or every owner can read all of them.
ALTER TABLE app_user ADD COLUMN IF NOT EXISTS platform_admin BOOLEAN NOT NULL DEFAULT false;

-- The first account created becomes the platform owner: it is the one that
-- set the system up, and otherwise nobody could ever add an organisation.
UPDATE app_user SET platform_admin = true
WHERE id = (SELECT min(id) FROM app_user);

-- A human-readable handle, for choosing an organisation in the interface
-- and for addressing one in the API.
ALTER TABLE tenant ADD COLUMN IF NOT EXISTS slug TEXT;
UPDATE tenant SET slug = lower(regexp_replace(name, '[^a-zA-Z0-9]+', '-', 'g'))
WHERE slug IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS tenant_slug_key ON tenant (slug);
