-- How long inspection may take before a request is served anyway.
--
-- The open-appsec attachment allows a window for a verdict and then
-- passes the request through, so a slow or busy inspector degrades
-- availability rather than blocking traffic. The attachment ships with
-- 50ms. This product has set 500ms since the behaviour was measured --
-- at 50ms, back-to-back attacks had 9 of 30 served before inspection
-- finished; paced one per 300ms, all 40 were inspected.
--
-- It lived in RPM_WAF_FAIL_OPEN_MS, which meant editing a compose file
-- and recreating a container to change it. Here it is a setting, so the
-- trade between latency and inspection coverage can be made by whoever
-- owns the traffic.
--
-- 0 means "leave whatever the attachment ships with", for anyone
-- deliberately running the upstream default.
ALTER TABLE tenant_setting
  ADD COLUMN IF NOT EXISTS waf_fail_open_ms integer NOT NULL DEFAULT 500;

-- An upper bound exists because this window is spent holding a client
-- connection: a very large value turns a busy inspector into a stalled
-- site, which is the failure this setting is meant to let you avoid.
ALTER TABLE tenant_setting
  ADD CONSTRAINT waf_fail_open_ms_sane
  CHECK (waf_fail_open_ms = 0 OR (waf_fail_open_ms >= 50 AND waf_fail_open_ms <= 10000));
