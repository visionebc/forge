-- Per-user UI preferences (e.g. research list "active only"), saved on the profile. Additive.
ALTER TABLE users ADD COLUMN IF NOT EXISTS prefs jsonb NOT NULL DEFAULT '{}'::jsonb;
