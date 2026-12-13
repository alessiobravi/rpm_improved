-- Roles, and who may see which organisation.
--
-- Roles are a fixed set rather than a permission matrix. A matrix is more
-- flexible and far easier to get quietly wrong: nobody audits forty
-- checkboxes, and "who can take a site offline?" stops being answerable.
--
--   owner     everything, including users and tenants
--   admin     everything operational; cannot manage users
--   operator  may change hosts and apply; cannot change protection policy
--   viewer    may read everything, change nothing
--
-- The split that matters is operator/admin: applying a configuration and
-- deciding what protection means are different jobs, and the second is the
-- one that quietly weakens a fleet.
CREATE TABLE IF NOT EXISTS role_permission (
    role       TEXT NOT NULL,
    permission TEXT NOT NULL,
    PRIMARY KEY (role, permission)
);

INSERT INTO role_permission (role, permission) VALUES
    ('owner','*'),
    ('admin','host.write'), ('admin','host.apply'), ('admin','policy.write'),
    ('admin','cert.write'), ('admin','crowdsec.write'), ('admin','settings.write'),
    ('admin','read'),
    ('operator','host.write'), ('operator','host.apply'), ('operator','cert.write'),
    ('operator','read'),
    ('viewer','read')
ON CONFLICT DO NOTHING;
