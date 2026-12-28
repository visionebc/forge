-- 0.15.0: Manual Lab — the interception proxy's single HTTP history. Every tool (the proxy, and
-- later Burp/ZAP/repeater/fuzzer) records here, so there is ONE history, not one per tool. The proxy
-- is the single egress: its addon asks FORGE to authorise each destination against the active
-- engagement's scope (forge_core::scope) BEFORE the request leaves, and posts the flow here. Additive.

CREATE TABLE IF NOT EXISTS http_flows (
    id            uuid PRIMARY KEY,
    engagement_id uuid REFERENCES engagements(id) ON DELETE CASCADE,
    tool          text NOT NULL DEFAULT 'proxy',   -- proxy | burp | zap | repeater | fuzzer
    at            timestamptz NOT NULL DEFAULT now(),
    client_ip     text NOT NULL DEFAULT '',
    method        text NOT NULL DEFAULT 'GET',
    scheme        text NOT NULL DEFAULT 'http',
    host          text NOT NULL DEFAULT '',
    port          integer NOT NULL DEFAULT 0,
    path          text NOT NULL DEFAULT '/',
    query         text NOT NULL DEFAULT '',
    req_headers   jsonb NOT NULL DEFAULT '[]',
    req_body      text NOT NULL DEFAULT '',
    req_truncated boolean NOT NULL DEFAULT false,
    status        integer,
    resp_headers  jsonb NOT NULL DEFAULT '[]',
    resp_body     text NOT NULL DEFAULT '',
    resp_truncated boolean NOT NULL DEFAULT false,
    resp_len      integer,
    content_type  text NOT NULL DEFAULT '',
    duration_ms   integer,
    in_scope      boolean NOT NULL DEFAULT false,
    blocked       boolean NOT NULL DEFAULT false,   -- refused at the proxy (out of scope / proxy off)
    block_reason  text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS http_flows_eng ON http_flows(engagement_id, at DESC);
CREATE INDEX IF NOT EXISTS http_flows_host ON http_flows(host);
