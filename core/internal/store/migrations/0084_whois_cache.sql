-- Answers from the registries, kept.
--
-- WHOIS servers rate-limit hard and silently: ARIN and RIPE will start
-- refusing a busy operator who clicks through a list of attackers, and
-- the refusal looks like an outage rather than a limit. Registration
-- data also barely moves -- a netblock's owner changes on the order of
-- years -- so asking again within a week buys nothing.
--
-- The raw text is kept whole rather than only the parsed fields,
-- because every registry spells things differently and the fields we
-- pick out today are not the ones somebody will need tomorrow.
CREATE TABLE IF NOT EXISTS whois_cache (
    ip          TEXT PRIMARY KEY,
    server      TEXT NOT NULL DEFAULT '',
    netname     TEXT NOT NULL DEFAULT '',
    netrange    TEXT NOT NULL DEFAULT '',
    org         TEXT NOT NULL DEFAULT '',
    asn         TEXT NOT NULL DEFAULT '',
    country     TEXT NOT NULL DEFAULT '',
    abuse       TEXT NOT NULL DEFAULT '',
    raw         TEXT NOT NULL DEFAULT '',
    fetched_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Not tenant-scoped on purpose. Who owns 200.24.52.0/24 is a fact
-- about the internet, not about a tenant, and one tenant's lookup
-- should spare every other tenant the same query against a
-- rate-limited server.
CREATE INDEX IF NOT EXISTS whois_cache_fetched ON whois_cache (fetched_at);
