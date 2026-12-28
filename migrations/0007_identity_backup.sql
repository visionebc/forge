-- 0.7.0: service accounts + expiring API keys, password policy state, directory sign-in
-- (LDAP / Active Directory / FortiAuthenticator RADIUS). Columns only, all with defaults =
-- additive (a rolled-back binary keeps working on this schema).
ALTER TABLE users ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'human';          -- human | service (API keys only, no sign-in)
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_source text NOT NULL DEFAULT 'local';  -- local | ldap | ad | radius (pinned: bound only there)
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at timestamptz;            -- NULL = before 0.7.0 (age counts from the first change)
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_must_change boolean NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_history text[] NOT NULL DEFAULT '{}'; -- previous argon2 hashes, newest first
ALTER TABLE users ADD COLUMN IF NOT EXISTS created_by text NOT NULL DEFAULT '';
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS expires_at timestamptz;                -- NULL = tokens issued before 0.7.0
