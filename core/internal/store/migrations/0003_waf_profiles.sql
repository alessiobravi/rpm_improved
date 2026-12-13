-- Shared, named WAF profiles instead of per-host tuning.
--
-- Per-host practice settings do not survive contact with scale: at a few
-- hundred sites nobody can answer "which sites block high-confidence attacks?"
-- A handful of named profiles, each with a plain-language description and a
-- count of sites using it, makes that answerable at a glance and makes a change
-- auditable across every site at once.

CREATE TABLE waf_profile (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    -- Written for an operator under pressure, not for a spec sheet.
    description TEXT NOT NULL DEFAULT '',
    mode        TEXT NOT NULL DEFAULT 'detect'
                CHECK (mode IN ('inactive','detect','detect-learn','prevent-learn','prevent')),
    min_confidence TEXT NOT NULL DEFAULT 'high'
                CHECK (min_confidence IN ('medium','high','critical')),
    -- Whether a non-admin may move their own site onto this profile.
    customer_selectable BOOLEAN NOT NULL DEFAULT false,
    is_default  BOOLEAN NOT NULL DEFAULT false,
    sort_order  INT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

-- A host points at a profile. waf_policy stays as the per-host OVERRIDE for the
-- rare site that genuinely needs its own settings, so the common case is a
-- profile and the exception is still possible.
ALTER TABLE proxy_host
    ADD COLUMN waf_profile_id BIGINT REFERENCES waf_profile(id) ON DELETE SET NULL;

CREATE INDEX proxy_host_waf_profile_idx ON proxy_host(waf_profile_id);

INSERT INTO waf_profile (tenant_id, name, description, mode, min_confidence, customer_selectable, is_default, sort_order)
SELECT t.id, p.name, p.description, p.mode, p.conf, p.sel, p.def, p.ord
FROM tenant t
CROSS JOIN (VALUES
  ('prevent-high',     'Blocks high-confidence attacks. The standard profile for a site in production.', 'prevent-learn', 'high',     true,  true,  10),
  ('prevent-critical', 'Blocks only critical-confidence attacks. For sites with many false positives.',  'prevent-learn', 'critical', true,  false, 20),
  ('detect',           'Records attacks without blocking. For a site''s first days, before tuning.',     'detect-learn',  'high',     true,  false, 30),
  ('inactive',         'WAF off. Honeypots and exceptional cases only.',                                 'inactive',      'high',     false, false, 40)
) AS p(name, description, mode, conf, sel, def, ord)
ON CONFLICT (tenant_id, name) DO NOTHING;

-- Existing hosts adopt the default profile rather than keeping a private copy.
UPDATE proxy_host ph
SET waf_profile_id = (
    SELECT id FROM waf_profile w
    WHERE w.tenant_id = ph.tenant_id AND w.is_default
    LIMIT 1
)
WHERE ph.waf_profile_id IS NULL;
