-- 0.24.0: revoking a leaked signing key can re-sign its packages with the new key. The signature may
-- change; what was signed (manifest and sha256) still may not.
DROP RULE packages_immutable ON packages;
CREATE RULE packages_immutable AS ON UPDATE TO packages
  WHERE (OLD.envelope - 'signature') IS DISTINCT FROM (NEW.envelope - 'signature')
     OR OLD.sha256 IS DISTINCT FROM NEW.sha256 DO INSTEAD NOTHING;
