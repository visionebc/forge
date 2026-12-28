-- Two-factor authentication (TOTP, RFC 6238) and per-user trusted hosts. Additive only
-- (a rolled-back binary keeps working on this schema).
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret_enc bytea;                 -- sealed with the instance secret box
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step bigint NOT NULL DEFAULT 0; -- anti-replay: a code is accepted once
ALTER TABLE users ADD COLUMN IF NOT EXISTS trusted_hosts text[] NOT NULL DEFAULT '{}'; -- CIDRs; empty = any source
-- A password-verified session waiting for its TOTP code is not a session yet.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS mfa_pending boolean NOT NULL DEFAULT false;
