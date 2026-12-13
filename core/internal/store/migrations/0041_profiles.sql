-- The profiles the engine can actually express.
--
-- Two were seeded, "detect" and "prevent", both at high confidence —
-- which left the two learning modes and every other confidence level
-- reachable only by building a profile by hand. The point of profiles
-- is that the common choices are already made and named, so these are
-- the combinations that are genuinely useful, in the order they are
-- usually worked through: watch, learn, enforce.
--
-- ON CONFLICT DO NOTHING so an installation that already renamed or
-- tuned one of these keeps what it has.
INSERT INTO waf_profile
  (tenant_id, name, description, mode, min_confidence, customer_selectable, is_default, sort_order)
SELECT t.id, v.name, v.descr, v.mode, v.conf, v.cust, FALSE, v.ord
FROM tenant t
CROSS JOIN (VALUES
  ('watch only',
   'Inspects nothing and records nothing. Use while proving a site works at all.',
   'inactive', 'high', TRUE, 10),

  ('detect, critical only',
   'Records only what the engine is certain about. The quietest way to see whether anything is happening.',
   'detect', 'critical', TRUE, 20),

  ('detect, sensitive',
   'Records anything the engine finds slightly suspicious. Noisy on purpose — for working out what a site''s normal traffic looks like.',
   'detect', 'medium', FALSE, 30),

  ('learning, detect',
   'Builds a model of this site''s traffic while recording matches, never blocking. The usual first fortnight.',
   'detect-learn', 'high', FALSE, 40),

  ('learning, prevent',
   'Blocks while still learning. For a site that must be protected now and tuned as it goes.',
   'prevent-learn', 'high', FALSE, 50),

  ('prevent, critical only',
   'Blocks only what the engine is certain about. The safest enforcing profile for a site that cannot afford a false refusal.',
   'prevent', 'critical', TRUE, 60),

  ('prevent, sensitive',
   'Blocks anything slightly suspicious. Expect false refusals; pair it with exceptions.',
   'prevent', 'medium', FALSE, 70)
) AS v(name, descr, mode, conf, cust, ord)
ON CONFLICT (tenant_id, name) DO NOTHING;
