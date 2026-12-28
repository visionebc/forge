-- 0.23.2: the private half of a package-signing key leaves the database (it becomes a sealed file, see
-- packages::adopt_db_keys), so a database dump or a FORGE backup can no longer sign packages. A key can be revoked.
ALTER TABLE signing_keys ALTER COLUMN private_key_enc DROP NOT NULL;
ALTER TABLE signing_keys ADD COLUMN IF NOT EXISTS revoked_at timestamptz;
ALTER TABLE signing_keys ADD COLUMN IF NOT EXISTS revoked_reason text;
-- One signer at a time: the newest, the one FORGE was already using.
UPDATE signing_keys SET active=false WHERE active AND key_id <> (SELECT key_id FROM signing_keys WHERE active ORDER BY created_at DESC LIMIT 1);
CREATE UNIQUE INDEX IF NOT EXISTS signing_keys_one_active ON signing_keys (active) WHERE active;
