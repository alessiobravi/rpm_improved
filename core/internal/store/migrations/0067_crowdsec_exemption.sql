-- Narrow exemptions from a CrowdSec AppSec rule.
--
-- The case this came from: a legitimate client banned twice in a day
-- by CRS rule 942100 on one API path. The fix was correct and took a
-- shell session -- find the rule, hand-write an AppSec config, validate
-- it in an isolated engine, repoint the acquisition, restart.
--
-- Everything there except the decision to exempt is mechanical.
--
-- Three axes, because the incident's fix used all three and said so:
-- the rule, the host, and the path. An exemption that drops any of
-- them is a hole somewhere nobody asked for one. Host may be empty
-- only deliberately, and the panel makes that awkward on purpose.
CREATE TABLE IF NOT EXISTS crowdsec_exemption (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,

    rule_id     TEXT NOT NULL,
    -- inband rules refuse the request; out-of-band rules score it and
    -- let a scenario ban later. CRS is out-of-band, which is why the
    -- incident's exemption used RemoveOutBandRuleByID. Removing the
    -- wrong one does nothing at all, silently, so it is recorded
    -- rather than guessed at render time.
    band        TEXT NOT NULL DEFAULT 'outofband'
                CHECK (band IN ('inband', 'outofband')),

    host        TEXT NOT NULL DEFAULT '',
    path_prefix TEXT NOT NULL DEFAULT '',

    reason      TEXT NOT NULL DEFAULT '',
    from_alert  BIGINT,
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- An exemption is a hole. It carries when somebody should look at
    -- it again, and the panel says so when nobody has.
    review_after TIMESTAMPTZ,
    enabled     BOOLEAN NOT NULL DEFAULT true,

    UNIQUE (tenant_id, rule_id, band, host, path_prefix)
);

CREATE INDEX IF NOT EXISTS crowdsec_exemption_tenant_idx
    ON crowdsec_exemption (tenant_id) WHERE enabled;
