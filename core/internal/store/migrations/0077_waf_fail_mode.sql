-- What happens when inspection cannot finish in time.
--
-- The timeout beside this one (0070) has been settable from the panel
-- since it existed. The mode -- whether a request nobody could inspect
-- is served or refused -- was an environment variable only, which left
-- the panel offering the smaller half of the decision: how long to
-- wait, but not what the wait is for. It is also the half that can
-- take a node off the air, so it belongs where someone will see it.
--
-- 'closed' matches the shipped default. 'open' is open-appsec's own.
ALTER TABLE tenant_setting
  ADD COLUMN IF NOT EXISTS waf_fail_mode text NOT NULL DEFAULT 'closed';

ALTER TABLE tenant_setting
  DROP CONSTRAINT IF EXISTS tenant_setting_waf_fail_mode_check;

ALTER TABLE tenant_setting
  ADD CONSTRAINT tenant_setting_waf_fail_mode_check
  CHECK (waf_fail_mode IN ('open', 'closed'));
