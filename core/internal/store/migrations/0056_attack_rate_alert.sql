-- Per-site attack-rate alert.
--
-- A burst against one site is the thing an operator wants to hear
-- about immediately, and it is invisible in a fleet-wide number: a
-- hundred a minute at one host is an incident, spread over forty
-- hosts it is a Tuesday.
--
-- 0 means off, which is the default: an alert nobody asked for that
-- fires at three in the morning is how alerting gets muted.
ALTER TABLE proxy_host
  ADD COLUMN IF NOT EXISTS attack_alert_per_min INTEGER NOT NULL DEFAULT 0;

ALTER TABLE proxy_host
  ADD CONSTRAINT proxy_host_attack_rate_sane
  CHECK (attack_alert_per_min >= 0 AND attack_alert_per_min <= 250)
  NOT VALID;
