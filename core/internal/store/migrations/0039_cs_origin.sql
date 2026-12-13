-- Sources of reputation the edge should ignore.
--
-- Not an unban: the decisions stay in CrowdSec and can be read there.
-- This says only that these proxies will not act on them, which is the
-- part this panel actually owns — collections are installed with cscli
-- inside CrowdSec's own container.
CREATE TABLE IF NOT EXISTS crowdsec_muted_origin (
    tenant_id BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    origin    TEXT   NOT NULL,
    PRIMARY KEY (tenant_id, origin)
);
