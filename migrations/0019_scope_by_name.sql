-- 0.23.0: how an engagement's scope treats the IP address behind a host name (owner: offer both).
-- false = name AND address must be in scope (as before); true = the name is enough, see forge_core::scope::decide_destination.
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS scope_by_name boolean NOT NULL DEFAULT false;
