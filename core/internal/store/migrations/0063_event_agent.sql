-- Record which agent sent each event.
--
-- Without this an unbound agent is an opaque id and nothing else. The
-- Fleet screen told the operator to "find out what it is first" and
-- gave them no way to: the only suggestion was to restart a proxy and
-- watch which agent's clock moved, which means restarting production
-- to answer a labelling question.
--
-- The events an agent has already sent say what it is. The sites it
-- reported on are served by some set of proxies, and that set is
-- usually one -- which is the same reasoning the automatic binding
-- already uses, just shown to the operator when it is not conclusive
-- enough to act on by itself.
--
-- Nullable: every row written before now has no agent recorded, and
-- guessing one would be worse than admitting it.
ALTER TABLE waf_event ADD COLUMN agent_id TEXT;

CREATE INDEX IF NOT EXISTS waf_event_agent_idx
    ON waf_event (tenant_id, agent_id, at DESC)
    WHERE agent_id IS NOT NULL;
