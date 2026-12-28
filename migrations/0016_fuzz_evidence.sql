-- 0.18.0: Manual Lab — controlled fuzzing runs and the evidence store. Additive.
--
-- Fuzzing replaces the marker FUZZ in a base request with each payload and sends every one
-- through the single egress proxy (tagged `fuzzer`, scope-checked, landing in http_flows), one at
-- a time with a delay, capped and stoppable. A fuzz_run keeps the base request, the payload list
-- and the per-payload result summary (status/length/time) so anomalies are visible.
CREATE TABLE IF NOT EXISTS fuzz_runs (
    id            uuid PRIMARY KEY,
    engagement_id uuid REFERENCES engagements(id) ON DELETE CASCADE,
    created_by    uuid REFERENCES users(id),
    method        text NOT NULL DEFAULT 'GET',
    url_template  text NOT NULL,                 -- contains the marker FUZZ
    headers       text NOT NULL DEFAULT '',
    body          text NOT NULL DEFAULT '',
    payloads      text NOT NULL DEFAULT '',      -- one payload per line
    payloads_total integer NOT NULL DEFAULT 0,
    max_requests  integer NOT NULL DEFAULT 200,
    delay_ms      integer NOT NULL DEFAULT 200,
    status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','stopped','error')),
    sent          integer NOT NULL DEFAULT 0,
    results       jsonb NOT NULL DEFAULT '[]',   -- [{payload,status,len,ms,error}]
    error         text NOT NULL DEFAULT '',
    stop_requested boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz
);
CREATE INDEX IF NOT EXISTS fuzz_runs_eng ON fuzz_runs(engagement_id, created_at DESC);

-- Evidence: original artifacts are preserved byte-for-byte with their sha256; a sanitized copy is a
-- NEW row (redacted text) that references the original via sanitized_of — the original is never
-- modified in place. Evidence may belong to an engagement and optionally a research case.
CREATE TABLE IF NOT EXISTS evidence (
    id            uuid PRIMARY KEY,
    engagement_id uuid REFERENCES engagements(id) ON DELETE CASCADE,
    case_id       uuid REFERENCES research_cases(id) ON DELETE SET NULL,
    flow_id       uuid,                           -- source http_flows row, when captured from a flow
    kind          text NOT NULL,                  -- http_flow | note | fuzz | poc | file
    label         text NOT NULL DEFAULT '',
    content_type  text NOT NULL DEFAULT 'text/plain',
    sha256        text NOT NULL,
    bytes         integer NOT NULL,
    body          bytea NOT NULL,                 -- the original, stored verbatim
    sanitized_of  uuid REFERENCES evidence(id) ON DELETE CASCADE,
    created_by    uuid REFERENCES users(id),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS evidence_eng ON evidence(engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS evidence_case ON evidence(case_id);
