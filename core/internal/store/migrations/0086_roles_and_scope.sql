-- Three roles, and people are the only thing an organisation's
-- administrator has that its read-write users do not.
--
-- The set was owner / admin / operator / viewer, where "admin" meant
-- everything operational but no user management, and "operator" meant
-- day-to-day changes but no policy. Four tiers is more than anyone
-- holds in their head, and the question that matters in a
-- multi-organisation installation is simpler: can this person change
-- things, and can they add people?
--
-- admin becomes owner. It is the nearer of the two: an admin already
-- had settings, protection and bans, so the only thing gained is user
-- management INSIDE their own organisation -- which is what we now
-- want an organisation's administrator to have. Demoting them to
-- operator would instead take away powers they have been using.
-- DISTINCT because an account holding both admin and owner would
-- otherwise end up holding owner twice, which grants no more and reads
-- as a mistake to whoever next looks at the row.
UPDATE app_user
SET roles = ARRAY(SELECT DISTINCT unnest(array_replace(roles, 'admin', 'owner')))
WHERE 'admin' = ANY(roles);

-- Anything left holding no known role can still read. A row with an
-- empty role array can sign in and see nothing, which looks like a
-- broken account rather than a configured one.
-- coalesce because cardinality(NULL) is NULL, not 0: a row with no
-- roles at all would otherwise sail past the very repair written for it.
UPDATE app_user
SET roles = ARRAY['viewer']
WHERE coalesce(cardinality(roles), 0) = 0;

-- Every organisation needs someone who can add people to it. An
-- installation upgraded from a single organisation may have none, in
-- which case the oldest account in it becomes the owner: it is the one
-- that set the organisation up.
UPDATE app_user u
SET roles = array_append(u.roles, 'owner')
WHERE u.id IN (
    SELECT DISTINCT ON (tenant_id) id
    FROM app_user
    WHERE tenant_id IN (
        SELECT tenant_id FROM app_user
        GROUP BY tenant_id
        HAVING count(*) FILTER (WHERE 'owner' = ANY(roles)) = 0
    )
    ORDER BY tenant_id, id
);

-- Repair: an installation with nobody who administers it.
--
-- 0027 gave this to the oldest account, which did nothing on a fresh
-- install because migrations run before anybody has registered. Those
-- installations have been running with no platform owner since, unable
-- to create a second organisation, and from this version on that would
-- also mean nobody could change the GeoIP source, the blocklists, the
-- backup schedule or take an update.
--
-- The oldest account is the one that set the installation up.
UPDATE app_user
SET platform_admin = true
WHERE id = (SELECT min(id) FROM app_user)
  AND NOT EXISTS (SELECT 1 FROM app_user WHERE platform_admin);
