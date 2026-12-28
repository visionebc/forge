-- 0.20.0: Manual Lab — findings (vulnerability management) and the engagement report. Additive.
--
-- A finding is the record that turns manual/AI/tool observations into a reviewed result. It belongs
-- to an engagement (and optionally a research case), carries a severity and a lifecycle, and keeps
-- the SOURCE explicit (manual | ai_hypothesis | tool) so an AI hypothesis or a tool alert is never
-- silently presented as a confirmed vulnerability: only a human transition to `validated` confirms it.
-- Evidence rows point at a finding via evidence.finding_id (added below); no parallel evidence store.
CREATE TABLE IF NOT EXISTS findings (
    id            uuid PRIMARY KEY,
    engagement_id uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    case_id       uuid REFERENCES research_cases(id) ON DELETE SET NULL,
    title         text NOT NULL,
    description   text NOT NULL DEFAULT '',
    category      text NOT NULL DEFAULT '',            -- e.g. CWE-89, "SQL injection"
    severity      text NOT NULL DEFAULT 'medium' CHECK (severity IN ('info','low','medium','high','critical')),
    source        text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual','ai_hypothesis','tool')),
    status        text NOT NULL DEFAULT 'draft'
                  CHECK (status IN ('draft','ready','validated','rejected','archived')),
    impact        text NOT NULL DEFAULT '',
    recommendation text NOT NULL DEFAULT '',
    validated_by  uuid REFERENCES users(id),           -- set only on the human transition to validated
    validated_at  timestamptz,
    created_by    uuid REFERENCES users(id),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS findings_eng ON findings(engagement_id, severity, status);

ALTER TABLE evidence ADD COLUMN IF NOT EXISTS finding_id uuid REFERENCES findings(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS evidence_finding ON evidence(finding_id);
