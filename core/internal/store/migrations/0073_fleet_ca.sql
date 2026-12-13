-- The authority that signs agent certificates.
--
-- ADR-005 requires mTLS between the control plane and each proxy's
-- agent, and nothing in the product issued the certificates that would
-- make it possible. The documented RPM_AGENT_CA, RPM_AGENT_CERT and
-- RPM_AGENT_KEY had to be satisfied from somebody's own PKI, by hand,
-- on both ends -- so in practice the agent fell back to -insecure and
-- the fleet transport was unauthenticated.
--
-- One authority per tenant, created on first use. The private key is
-- sealed like every other secret; losing it means re-enrolling every
-- frontend, which is unpleasant but not a data loss.
CREATE TABLE IF NOT EXISTS fleet_ca (
  tenant_id   BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
  cert_pem    TEXT        NOT NULL,
  key_pem     TEXT        NOT NULL,
  -- The control plane's own client certificate, signed by the same
  -- authority. Issued with the CA so the two always match.
  client_cert TEXT        NOT NULL DEFAULT '',
  client_key  TEXT        NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
