-- Forwarding to a SIEM, configured where it can be seen.
--
-- The events already exist and already travel: event-shipper tails
-- open-appsec's logs and sends JSON to the control plane on 1514,
-- because open-appsec's own syslog-service key renders without
-- complaint and then sends nothing. What was missing is a second
-- destination -- somebody else's Wazuh, Graylog, or anything that
-- takes syslog.
--
-- Settings rather than environment, for the reason 0077 and 0078
-- record: a global switch that only exists in a file on the host is a
-- switch the panel cannot show you and cannot change.
--
-- siem_audit is separate because the two feeds answer different
-- questions. Attacks say what the internet tried. The audit log says
-- what an administrator changed, which is what a SIEM wants when
-- somebody asks who opened that port on Tuesday.
ALTER TABLE tenant_setting
  ADD COLUMN IF NOT EXISTS siem_enabled  boolean,
  ADD COLUMN IF NOT EXISTS siem_host     text,
  ADD COLUMN IF NOT EXISTS siem_port     integer,
  ADD COLUMN IF NOT EXISTS siem_protocol text,
  ADD COLUMN IF NOT EXISTS siem_audit    boolean;

ALTER TABLE tenant_setting
  DROP CONSTRAINT IF EXISTS tenant_setting_siem_protocol_check;

ALTER TABLE tenant_setting
  ADD CONSTRAINT tenant_setting_siem_protocol_check
  CHECK (siem_protocol IS NULL OR siem_protocol IN ('udp', 'tcp'));
