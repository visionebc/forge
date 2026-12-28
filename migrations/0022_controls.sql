-- 0.25.0: device controls (forge.control/1) live in `signatures` / `signature_versions` like any other document.
-- Rate and occurrence controls need the same request several times.
ALTER TABLE test_cases ADD COLUMN repeat integer NOT NULL DEFAULT 1 CHECK (repeat BETWEEN 1 AND 100);

-- 'device_traffic': the corpus sent through a lab FortiWeb with the control bound.
ALTER TABLE compat_results DROP CONSTRAINT IF EXISTS compat_results_check_kind_check;
ALTER TABLE compat_results ADD CONSTRAINT compat_results_check_kind_check CHECK (check_kind IN ('render','device_accept','device_traffic'));

-- Threat feeds a FortiGate reads from FORGE (External Connectors): one text list per kind.
CREATE TABLE feed_entries (
    id               bigserial PRIMARY KEY,
    kind             text NOT NULL CHECK (kind IN ('address','domain','category','malware')),
    value            text NOT NULL,
    reason           text NOT NULL,
    research_case_id uuid REFERENCES research_cases(id) ON DELETE SET NULL,
    created_by       uuid REFERENCES users(id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz,
    UNIQUE (kind, value)
);
