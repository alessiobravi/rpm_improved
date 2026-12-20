-- A person can belong to several tenants, with a role in each.
--
-- app_user.tenant_id said a person belonged to exactly one, which is
-- right for a customer's own staff and wrong for everybody who works
-- across tenants: an engineer supporting three customers needed three
-- accounts and three passwords, and the audit log could not tell they
-- were one person.
--
-- The role lives HERE, not on the account, because it varies: somebody
-- can administer their own tenant and be read-only in a customer's.
-- Keeping one role on the account would have made the first grant of a
-- second tenant silently promote them there.
CREATE TABLE IF NOT EXISTS user_tenant (
    user_id   BIGINT NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    tenant_id BIGINT NOT NULL REFERENCES tenant(id)   ON DELETE CASCADE,
    roles     TEXT[] NOT NULL DEFAULT ARRAY['viewer'],
    added_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, tenant_id)
);

CREATE INDEX IF NOT EXISTS user_tenant_tenant_idx ON user_tenant (tenant_id);

-- Everybody keeps exactly what they have, in the tenant they have it in.
INSERT INTO user_tenant (user_id, tenant_id, roles)
SELECT id, tenant_id, coalesce(nullif(roles, '{}'), ARRAY['viewer'])
FROM app_user
WHERE tenant_id IS NOT NULL
ON CONFLICT DO NOTHING;

-- app_user.tenant_id stays as the tenant a person lands in when they
-- sign in. It is no longer the only one they may reach, so it is a
-- default rather than a boundary.
COMMENT ON COLUMN app_user.tenant_id IS
    'The tenant this person lands in at sign-in. Membership, and the role in each, is in user_tenant.';
