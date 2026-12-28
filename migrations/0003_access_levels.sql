-- Two access levels (admin | operator) + per-user permissions (forge_core::access).
-- Old roles map onto operator permissions that reproduce what they could do.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD COLUMN IF NOT EXISTS permissions text[] NOT NULL DEFAULT '{}';
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at timestamptz;
UPDATE users SET permissions = CASE role
    WHEN 'researcher' THEN ARRAY['cves.manage','research.edit','signatures.edit','signatures.validate','lab.probe','coverage.edit','ai.run']
    WHEN 'reviewer'   THEN ARRAY['signatures.review','packages.manage']
    ELSE '{}'::text[] END,
  role = 'operator'
WHERE role <> 'admin';
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('admin','operator'));
