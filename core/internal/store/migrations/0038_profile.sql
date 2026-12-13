-- A person's own details.
--
-- There was no way for someone to change their own name, let alone
-- reach a phone number in an incident. An administrator could edit
-- other people; nobody could edit themselves.
ALTER TABLE app_user ADD COLUMN IF NOT EXISTS phone TEXT NOT NULL DEFAULT '';
