-- Enrolling CrowdSec's console, and choosing its collections, from the
-- panel rather than from a variable in a file.
--
-- Both were environment settings, which meant changing either one was
-- an edit to compose and a restart -- and the enrolment key, which is
-- a credential, sat in plaintext in .env beside it. The MaxMind
-- licence key already lives here and is set in Settings; there was no
-- reason for this to be different.
--
-- The key is encrypted at rest like every other stored secret. See
-- internal/secrets.
--
-- One row per tenant. The desired state is written to a file on a
-- volume the CrowdSec container also mounts, because cscli only runs
-- inside that container -- the same shape as the WAF policy, which
-- rpm-core renders and the agent picks up.
CREATE TABLE IF NOT EXISTS crowdsec_console (
    tenant_id    BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
    enroll_key   TEXT NOT NULL DEFAULT '',
    enroll_name  TEXT NOT NULL DEFAULT 'rpm-improved',
    -- Chosen in the panel; applied by the container's watcher.
    collections  TEXT[] NOT NULL DEFAULT ARRAY[
                   'crowdsecurity/nginx',
                   'crowdsecurity/base-http-scenarios'
                 ],
    -- Written back by the watcher, so the panel can say what actually
    -- happened rather than what was asked for.
    enrolled_at  TIMESTAMPTZ,
    applied_at   TIMESTAMPTZ,
    last_error   TEXT NOT NULL DEFAULT ''
);
