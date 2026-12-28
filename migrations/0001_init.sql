-- FORGE schema v1. UTC timestamps (timestamptz). Provenance kept for every external fact.

CREATE TABLE users (
    id            uuid PRIMARY KEY,
    username      text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9._-]{3,40}$'),
    display_name  text NOT NULL DEFAULT '',
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('admin','researcher','reviewer','viewer')),
    active        boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id         text PRIMARY KEY,            -- sha256(cookie token)
    user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE api_tokens (
    id           text PRIMARY KEY,          -- public id
    name         text NOT NULL,
    secret_hash  text NOT NULL,             -- sha256 hex of the secret part
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scopes       text[] NOT NULL DEFAULT '{read}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at   timestamptz
);

CREATE TABLE audit_log (
    id             bigserial PRIMARY KEY,
    at             timestamptz NOT NULL DEFAULT now(),
    actor_user_id  uuid REFERENCES users(id),
    actor_kind     text NOT NULL CHECK (actor_kind IN ('user','ai','system','integration','api')),
    action         text NOT NULL,
    target_type    text NOT NULL DEFAULT '',
    target_id      text NOT NULL DEFAULT '',
    detail         jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_at ON audit_log(at DESC);
CREATE INDEX audit_target ON audit_log(target_type, target_id);

CREATE TABLE settings (
    key   text PRIMARY KEY,
    value jsonb NOT NULL
);

-- ------------------------------------------------------------- CVE intel ---
CREATE TABLE cves (
    id                    text PRIMARY KEY CHECK (id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    description           text NOT NULL DEFAULT '',
    published             timestamptz,
    last_modified         timestamptz,
    cvss_score            numeric(3,1),
    cvss_version          text,
    cvss_vector           text,
    cvss                  jsonb NOT NULL DEFAULT '{}',   -- every metric NVD returned
    cwes                  text[] NOT NULL DEFAULT '{}',
    affected              jsonb NOT NULL DEFAULT '[]',   -- NVD CPE match criteria + version ranges
    refs                  jsonb NOT NULL DEFAULT '[]',
    vendor                text NOT NULL DEFAULT '',
    product               text NOT NULL DEFAULT '',
    kev                   boolean NOT NULL DEFAULT false,
    kev_date_added        date,
    kev_due_date          date,
    kev_ransomware        text,
    kev_required_action   text,
    epss                  numeric(6,5),
    epss_percentile       numeric(6,5),
    epss_date             date,
    mitigation_class      text NOT NULL DEFAULT 'research_required',
    mitigation_confidence text NOT NULL DEFAULT 'none',
    mitigation_evidence   text NOT NULL DEFAULT '',
    mitigation_source     text NOT NULL DEFAULT 'heuristic' CHECK (mitigation_source IN ('heuristic','human')),
    nvd_fetched_at        timestamptz,
    sources               text[] NOT NULL DEFAULT '{}',
    updated_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cves_kev ON cves(kev) WHERE kev;
CREATE INDEX cves_epss ON cves(epss DESC NULLS LAST);

CREATE TABLE cve_history (
    id         bigserial PRIMARY KEY,
    cve_id     text NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    changed_at timestamptz NOT NULL DEFAULT now(),
    old        jsonb NOT NULL,
    new        jsonb NOT NULL
);

CREATE FUNCTION cve_track_changes() RETURNS trigger AS $$
BEGIN
  IF (OLD.kev, OLD.cvss_score, OLD.cvss_vector, OLD.description, OLD.mitigation_class, OLD.cwes, OLD.kev_due_date)
     IS DISTINCT FROM
     (NEW.kev, NEW.cvss_score, NEW.cvss_vector, NEW.description, NEW.mitigation_class, NEW.cwes, NEW.kev_due_date) THEN
    INSERT INTO cve_history(cve_id, old, new) VALUES (
      NEW.id,
      jsonb_build_object('kev',OLD.kev,'cvss_score',OLD.cvss_score,'cvss_vector',OLD.cvss_vector,'description',OLD.description,
                         'mitigation_class',OLD.mitigation_class,'cwes',OLD.cwes,'kev_due_date',OLD.kev_due_date),
      jsonb_build_object('kev',NEW.kev,'cvss_score',NEW.cvss_score,'cvss_vector',NEW.cvss_vector,'description',NEW.description,
                         'mitigation_class',NEW.mitigation_class,'cwes',NEW.cwes,'kev_due_date',NEW.kev_due_date));
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
CREATE TRIGGER cves_history BEFORE UPDATE ON cves FOR EACH ROW EXECUTE FUNCTION cve_track_changes();

CREATE TABLE source_syncs (
    id          bigserial PRIMARY KEY,
    source      text NOT NULL,               -- kev | epss | nvd
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    ok          boolean,
    url         text NOT NULL,
    summary     jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE cve_raw (
    cve_id     text NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    source     text NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    url        text NOT NULL,
    payload    jsonb NOT NULL,
    PRIMARY KEY (cve_id, source)
);

-- -------------------------------------------------------------- Research ---
CREATE TABLE research_cases (
    id                     uuid PRIMARY KEY,
    title                  text NOT NULL,
    status                 text NOT NULL DEFAULT 'open' CHECK (status IN ('open','analysis','reproduction','mitigation','closed')),
    summary                text NOT NULL DEFAULT '',
    root_cause             text NOT NULL DEFAULT '',
    preconditions          text NOT NULL DEFAULT '',
    affected_versions      text NOT NULL DEFAULT '',
    mitigation_feasibility text NOT NULL DEFAULT '',
    confidence             text NOT NULL DEFAULT 'unknown' CHECK (confidence IN ('unknown','low','medium','high')),
    source                 text NOT NULL DEFAULT 'manual',        -- manual | pentest-finding
    owner_id               uuid REFERENCES users(id),
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE research_case_cves (
    case_id uuid NOT NULL REFERENCES research_cases(id) ON DELETE CASCADE,
    cve_id  text NOT NULL REFERENCES cves(id),
    PRIMARY KEY (case_id, cve_id)
);

CREATE TABLE research_notes (
    id             uuid PRIMARY KEY,
    case_id        uuid NOT NULL REFERENCES research_cases(id) ON DELETE CASCADE,
    author_kind    text NOT NULL CHECK (author_kind IN ('human','ai-accepted')),
    author_user_id uuid REFERENCES users(id),
    ai_task_id     uuid,
    body           text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------ Signatures ---
CREATE SEQUENCE signature_rule_ids START 9200001;

CREATE TABLE signatures (
    id               uuid PRIMARY KEY,
    slug             text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9-]{3,40}$'),
    rule_id          integer NOT NULL UNIQUE DEFAULT nextval('signature_rule_ids'),
    state            text NOT NULL DEFAULT 'draft',
    current_version  integer NOT NULL DEFAULT 1,
    research_case_id uuid REFERENCES research_cases(id),
    created_by       uuid REFERENCES users(id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE signature_versions (
    signature_id    uuid NOT NULL REFERENCES signatures(id) ON DELETE CASCADE,
    version         integer NOT NULL,
    doc             jsonb NOT NULL,
    author_id       uuid REFERENCES users(id),     -- human who created OR accepted the AI proposal
    author_kind     text NOT NULL CHECK (author_kind IN ('human','ai-accepted')),
    ai_task_id      uuid,
    change_note     text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (signature_id, version)
);

CREATE TABLE signature_transitions (
    id           bigserial PRIMARY KEY,
    signature_id uuid NOT NULL REFERENCES signatures(id) ON DELETE CASCADE,
    version      integer NOT NULL,
    from_state   text NOT NULL,
    to_state     text NOT NULL,
    actor_id     uuid REFERENCES users(id),
    actor_kind   text NOT NULL,
    reason       text NOT NULL DEFAULT '',
    evidence     jsonb NOT NULL DEFAULT '{}',
    at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE reviews (
    id           uuid PRIMARY KEY,
    signature_id uuid NOT NULL REFERENCES signatures(id) ON DELETE CASCADE,
    version      integer NOT NULL,
    reviewer_id  uuid NOT NULL REFERENCES users(id),
    decision     text NOT NULL CHECK (decision IN ('approve','reject')),
    comment      text NOT NULL DEFAULT '',
    at           timestamptz NOT NULL DEFAULT now()
);

-- ------------------------------------------------- Capabilities / adapters ---
CREATE TABLE capability_profiles (
    id          uuid PRIMARY KEY,
    engine      text NOT NULL,
    firmware    text NOT NULL,
    profile     jsonb NOT NULL,
    source_kind text NOT NULL CHECK (source_kind IN ('builtin','probe','pack','manual')),
    provenance  text NOT NULL,
    evidence    jsonb NOT NULL DEFAULT '[]',
    measured_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (engine, firmware, source_kind)
);

CREATE TABLE compat_results (
    id           uuid PRIMARY KEY,
    signature_id uuid NOT NULL REFERENCES signatures(id) ON DELETE CASCADE,
    version      integer NOT NULL,
    engine       text NOT NULL,
    firmware     text NOT NULL,
    check_kind   text NOT NULL CHECK (check_kind IN ('render','device_accept')),
    ok           boolean NOT NULL,
    detail       jsonb NOT NULL DEFAULT '{}',
    at           timestamptz NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------ Validation ---
CREATE TABLE test_cases (
    id           uuid PRIMARY KEY,
    corpus       text NOT NULL DEFAULT 'signature',   -- 'benign-baseline' cases apply to every signature
    signature_id uuid REFERENCES signatures(id) ON DELETE CASCADE,
    name         text NOT NULL,
    kind         text NOT NULL CHECK (kind IN ('positive','negative','evasion','regression')),
    method       text NOT NULL DEFAULT 'GET' CHECK (method ~ '^[A-Z]{3,10}$'),
    path         text NOT NULL DEFAULT '/' CHECK (path LIKE '/%'),
    query        text NOT NULL DEFAULT '',
    headers      jsonb NOT NULL DEFAULT '{}',
    body         text NOT NULL DEFAULT '',
    expect_block boolean NOT NULL,
    author_kind  text NOT NULL DEFAULT 'human' CHECK (author_kind IN ('human','ai-accepted','seed')),
    created_by   uuid REFERENCES users(id),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE validation_runs (
    id            uuid PRIMARY KEY,
    signature_id  uuid NOT NULL REFERENCES signatures(id) ON DELETE CASCADE,
    version       integer NOT NULL,
    engine        text NOT NULL,
    engine_image  text NOT NULL DEFAULT '',
    image_id      text NOT NULL DEFAULT '',
    status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','passed','failed','error')),
    requested_by  uuid REFERENCES users(id),
    rule_text     text NOT NULL DEFAULT '',
    corpus_size   integer NOT NULL DEFAULT 0,
    summary       jsonb NOT NULL DEFAULT '{}',
    evidence      jsonb NOT NULL DEFAULT '[]',
    error         text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz
);

-- -------------------------------------------------------------- Packages ---
CREATE TABLE signing_keys (
    key_id          text PRIMARY KEY,
    public_key      bytea NOT NULL,
    private_key_enc bytea NOT NULL,
    active          boolean NOT NULL DEFAULT true,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE packages (
    id             uuid PRIMARY KEY,
    name           text NOT NULL,
    version        text NOT NULL,
    envelope       jsonb NOT NULL,
    sha256         text NOT NULL,
    key_id         text NOT NULL REFERENCES signing_keys(key_id),
    created_by     uuid REFERENCES users(id),
    created_at     timestamptz NOT NULL DEFAULT now(),
    revoked_at     timestamptz,
    revoked_reason text,
    UNIQUE (name, version)
);
CREATE RULE packages_immutable AS ON UPDATE TO packages
  WHERE OLD.envelope IS DISTINCT FROM NEW.envelope OR OLD.sha256 IS DISTINCT FROM NEW.sha256 DO INSTEAD NOTHING;

-- -------------------------------------------------------------- Coverage ---
CREATE TABLE coverage (
    id           uuid PRIMARY KEY,
    cve_id       text NOT NULL REFERENCES cves(id),
    scope        text NOT NULL DEFAULT 'global',     -- device name/asset or 'global'
    state        text NOT NULL CHECK (state IN ('unknown','patched','mitigated_compensating','signature_installed',
                                                'signature_enabled','attached_to_policy','traffic_covered','verified_by_test')),
    signature_id uuid REFERENCES signatures(id),
    package_id   uuid REFERENCES packages(id),
    evidence     text NOT NULL DEFAULT '',
    updated_by   uuid REFERENCES users(id),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cve_id, scope)
);

-- -------------------------------------------------------------------- AI ---
CREATE TABLE ai_providers (
    id           uuid PRIMARY KEY,
    name         text NOT NULL UNIQUE,
    kind         text NOT NULL CHECK (kind IN ('ollama','openai','anthropic')),
    base_url     text NOT NULL,
    model        text NOT NULL,
    api_key_enc  bytea,
    hosted       boolean NOT NULL DEFAULT false,
    enabled      boolean NOT NULL DEFAULT true,
    is_default   boolean NOT NULL DEFAULT false,
    timeout_s    integer NOT NULL DEFAULT 180 CHECK (timeout_s BETWEEN 5 AND 900),
    capabilities jsonb NOT NULL DEFAULT '{}',
    last_ok_at   timestamptz,
    last_error   text,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ai_agents (
    slug        text PRIMARY KEY,
    name        text NOT NULL,
    summary     text NOT NULL,
    output_kind text NOT NULL,
    permissions text[] NOT NULL,
    prompt      text NOT NULL,
    prompt_hash text NOT NULL,
    provider_id uuid REFERENCES ai_providers(id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ai_tasks (
    id                uuid PRIMARY KEY,
    parent_task_id    uuid REFERENCES ai_tasks(id),
    agent_slug        text NOT NULL REFERENCES ai_agents(slug),
    provider_id       uuid REFERENCES ai_providers(id) ON DELETE SET NULL,
    provider_name     text NOT NULL DEFAULT '',
    model             text NOT NULL DEFAULT '',
    prompt_hash       text NOT NULL DEFAULT '',
    status            text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
    initiated_by      uuid REFERENCES users(id),
    subject_type      text NOT NULL,
    subject_id        text NOT NULL,
    instruction       text NOT NULL DEFAULT '',
    context_redactions integer NOT NULL DEFAULT 0,
    output            text NOT NULL DEFAULT '',
    artifact          jsonb,
    artifact_issues   jsonb NOT NULL DEFAULT '[]',
    review_state      text NOT NULL DEFAULT 'pending' CHECK (review_state IN ('pending','accepted','rejected')),
    reviewed_by       uuid REFERENCES users(id),
    reviewed_at       timestamptz,
    error             text NOT NULL DEFAULT '',
    prompt_tokens     integer,
    completion_tokens integer,
    duration_ms       integer,
    created_at        timestamptz NOT NULL DEFAULT now(),
    started_at        timestamptz,
    finished_at       timestamptz
);
CREATE INDEX ai_tasks_subject ON ai_tasks(subject_type, subject_id);

-- ------------------------------------------------------------------ Jobs ---
CREATE TABLE jobs (
    id           bigserial PRIMARY KEY,
    kind         text NOT NULL,
    payload      jsonb NOT NULL DEFAULT '{}',
    status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed','cancelled')),
    attempts     integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    run_after    timestamptz NOT NULL DEFAULT now(),
    last_error   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jobs_pending ON jobs(run_after) WHERE status = 'queued';

-- ---------------------------------------------------------- Integrations ---
CREATE TABLE integrations (
    id               uuid PRIMARY KEY,
    kind             text NOT NULL CHECK (kind IN ('satom')),
    name             text NOT NULL,
    base_url         text NOT NULL,
    token_enc        bytea,
    tls_fingerprint  text NOT NULL,
    remote_identity  jsonb NOT NULL DEFAULT '{}',
    state            text NOT NULL DEFAULT 'connected' CHECK (state IN ('connected','degraded','auth_failed','trust_error','disconnected')),
    enabled          boolean NOT NULL DEFAULT true,
    last_ok_at       timestamptz,
    last_error       text NOT NULL DEFAULT '',
    last_latency_ms  integer,
    created_by       uuid REFERENCES users(id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (kind, base_url)
);

CREATE TABLE devices (
    id                  uuid PRIMARY KEY,
    integration_id      uuid NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
    remote_id           text NOT NULL,
    name                text NOT NULL,
    kind                text NOT NULL DEFAULT '',
    host                text NOT NULL DEFAULT '',
    model               text NOT NULL DEFAULT '',
    firmware            text NOT NULL DEFAULT '',
    firmware_checked_at timestamptz,
    status              text NOT NULL DEFAULT '',
    present             boolean NOT NULL DEFAULT true,
    synced_at           timestamptz NOT NULL DEFAULT now(),
    raw                 jsonb NOT NULL DEFAULT '{}',
    UNIQUE (integration_id, remote_id)
);
