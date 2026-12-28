-- 0.8.0: what SATOM reports it did with FORGE packages (GET /api/v1/forge/deployments on the
-- paired SATOM, read with the pairing's read token). Columns only = additive.
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS deployments jsonb;                 -- last answer's items; NULL = never read
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS deployments_at timestamptz;
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS deployments_error text NOT NULL DEFAULT '';
