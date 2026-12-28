-- 0.10.0: research case PoC against a real FortiWeb, judged by its attack log (read through SATOM).
-- analysis/mitigation -> poc (FORGE fired the requests) -> checked (FORGE's rule caught every attack
-- request, no benign one) -> closed (a person approves). A failed PoC sends the case back to analysis.
-- Additive: the CHECK only widens (old values kept), new columns have defaults, new table.
ALTER TABLE research_cases DROP CONSTRAINT IF EXISTS research_cases_status_check;
ALTER TABLE research_cases ADD CONSTRAINT research_cases_status_check
    CHECK (status IN ('open','analysis','reproduction','mitigation','poc','checked','closed'));
-- Last PoC inputs of the case (SATOM deployment, target URL, request to prove), so a re-run is one click.
ALTER TABLE research_cases ADD COLUMN IF NOT EXISTS poc_input jsonb NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS research_poc_runs (
    id              uuid PRIMARY KEY,
    case_id         uuid NOT NULL REFERENCES research_cases(id) ON DELETE CASCADE,
    attempt         integer NOT NULL,
    integration_id  uuid REFERENCES integrations(id) ON DELETE SET NULL,
    satom_import_id bigint NOT NULL,          -- SATOM forge_imports.id = signature x FortiWeb
    signature_slug  text NOT NULL,
    rule_name       text NOT NULL,
    appliance       text NOT NULL DEFAULT '',
    firmware        text NOT NULL DEFAULT '',
    target_url      text NOT NULL,
    marker          text NOT NULL UNIQUE,     -- every request is tagged <marker>.<n>
    prev_status     text NOT NULL,            -- where an unconcluded (error) run returns the case
    status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running','passed','failed','error')),
    since_epoch     bigint NOT NULL DEFAULT 0,
    checks          integer NOT NULL DEFAULT 0,
    requests        jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence        jsonb NOT NULL DEFAULT '[]'::jsonb,   -- per request: outcome, action, msg_id
    log_rows        jsonb NOT NULL DEFAULT '[]'::jsonb,   -- what SATOM read off the attack log
    reason          text NOT NULL DEFAULT '',
    started_by      uuid REFERENCES users(id),
    started_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz
);
CREATE INDEX IF NOT EXISTS research_poc_runs_case ON research_poc_runs(case_id, started_at DESC);
