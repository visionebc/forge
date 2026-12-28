-- 0.11.0: full trace of what FORGE did for a research case (owner: "every job, request, payload,
-- response time and answer of each step: agents, SATOM, FortiWeb, backend, the whole path").
-- Additive only: new table + nullable job timing columns.
CREATE TABLE IF NOT EXISTS trace_events (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    subject     text NOT NULL,                 -- research:<uuid> | signature:<uuid>
    job_id      bigint,                        -- the jobs row that was running, if any
    step        text NOT NULL,                 -- poc.start | poc.request | satom.attack_log | poc.verdict | ai.chat
    actor       text NOT NULL DEFAULT '',      -- user name, agent slug or "forge"
    peer        text NOT NULL DEFAULT '',      -- who FORGE talked to (target site, SATOM, AI provider)
    method      text NOT NULL DEFAULT '',
    url         text NOT NULL DEFAULT '',
    request     jsonb,
    response    jsonb,
    status      integer,
    duration_ms integer,
    error       text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS trace_events_subject ON trace_events(subject, id);

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS started_at timestamptz;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS finished_at timestamptz;
