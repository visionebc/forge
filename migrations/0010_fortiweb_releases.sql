-- 0.9.0: what a paired SATOM verified when it deployed a FORGE signature on a FortiWeb (write +
-- re-read, rolled back on failure). A 'verified' row IS the release FORGE publishes for that
-- (package, signature, exact build): GET /api/v1/packages/releases (forge.release/1). Additive.
CREATE TABLE IF NOT EXISTS fortiweb_verifications (
    id uuid PRIMARY KEY,
    integration_id uuid NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
    package_sha256 text NOT NULL,
    signature_slug text NOT NULL,
    signature_version integer NOT NULL DEFAULT 0,
    firmware text NOT NULL,
    device text NOT NULL DEFAULT '',
    verdict text NOT NULL CHECK (verdict IN ('verified', 'failed')),
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (integration_id, package_sha256, signature_slug, firmware, device)
);
