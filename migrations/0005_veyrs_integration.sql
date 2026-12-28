-- VEYRS as the single CVE-intelligence source (0.5.0). Widening a CHECK is
-- additive: an older binary never writes 'veyrs' and keeps working.
ALTER TABLE integrations DROP CONSTRAINT IF EXISTS integrations_kind_check;
ALTER TABLE integrations ADD CONSTRAINT integrations_kind_check CHECK (kind IN ('satom','veyrs'));
