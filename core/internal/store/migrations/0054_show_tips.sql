-- Whether this person wants the explanations, on their account.
--
-- It was kept in the browser, which means signing in from a second
-- machine brought every hint back and turning them off had to be done
-- again per device. A preference about how someone reads the product
-- belongs to the person, not to the screen they happen to be at.
ALTER TABLE app_user ADD COLUMN IF NOT EXISTS show_tips BOOLEAN NOT NULL DEFAULT true;
