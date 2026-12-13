-- A read-only role for the Zabbix collector.
--
-- Granted the columns it counts and nothing else. It can see that a
-- certificate expires on a date, that a backend answered in so many
-- milliseconds, that an attack was recorded against a site. It cannot
-- read private keys, certificate bodies, session tokens, password
-- hashes, API tokens, SMTP or CrowdSec credentials, the GeoIP file,
-- or the body of any backup.
--
-- Run it once against the RPM Improved database, with a password of
-- your own:
--
--   docker exec -i rpm-db psql -U rpm -d rpm \
--     -v pw="'a-password-of-your-own'" -f zbx_monitor.sql

\set ON_ERROR_STOP on

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zbx_monitor') THEN
    CREATE ROLE zbx_monitor LOGIN;
  END IF;
END $$;

ALTER ROLE zbx_monitor PASSWORD :pw;
ALTER ROLE zbx_monitor SET statement_timeout = '8s';

GRANT CONNECT ON DATABASE rpm TO zbx_monitor;
GRANT USAGE ON SCHEMA public TO zbx_monitor;

-- Sites, and whether they are being served. No upstream credentials,
-- no advanced config block, no maintenance text.
GRANT SELECT (id, tenant_id, domains, enabled, certificate_id,
              attack_alert_per_min)
  ON proxy_host TO zbx_monitor;

-- When a certificate expires and whether its last renewal worked.
-- Deliberately NOT cert_pem, chain_pem or key_ref.
GRANT SELECT (id, tenant_id, nice_name, domain_names, expires_on,
              state, last_error, auto_renew, attempts, renew_after)
  ON certificate TO zbx_monitor;

-- Whether a backend answered, and how quickly. Not what it said.
GRANT SELECT (proxy_host_id, backend_ok, backend_ms, backend_at,
              dns_state, dns_at)
  ON host_health TO zbx_monitor;

-- Proxies and what they are running.
GRANT SELECT (id, tenant_id, name, enabled, last_seen_at,
              nginx_version, agent_version)
  ON node TO zbx_monitor;
GRANT SELECT (id, node_id, revision_id, stage, ok, enforcing, created_at)
  ON node_deployment TO zbx_monitor;
GRANT SELECT (id, tenant_id, state, created_at) ON config_revision TO zbx_monitor;
GRANT SELECT (proxy_host_id, node_id) ON placement TO zbx_monitor;

-- That an attack happened, to which site, and whether it was stopped.
-- Not the request body, not the matched rule.
GRANT SELECT (id, tenant_id, proxy_host_id, at, action, severity, internal)
  ON waf_event TO zbx_monitor;

-- Whether sign-ins are failing. Not who, and not why.
GRANT SELECT (id, ok, created_at) ON login_attempt TO zbx_monitor;

-- Housekeeping the operator wants watched.
GRANT SELECT (tenant_id, enabled, every_hours, keep, last_run_at,
              last_ok_at, last_bytes)
  ON backup_schedule TO zbx_monitor;
GRANT SELECT (tenant_id, filename, sha256, size_bytes, build_epoch, uploaded_at)
  ON geoip_database TO zbx_monitor;
GRANT SELECT (id, tenant_id, state, created_at, expires_at)
  ON unblock_request TO zbx_monitor;
GRANT SELECT (tenant_id, revision_id, expires_at) ON apply_trial TO zbx_monitor;

-- Nothing else, now or later. A table added by a future migration is
-- not readable until someone grants it here on purpose.
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM zbx_monitor;
