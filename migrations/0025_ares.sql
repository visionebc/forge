-- 0.31.0: ARES — performance and control validation. FORGE authorises, orders and judges; a separate
-- runner sends. Additive. The rules that must hold whatever the code does are constraints here.

CREATE TABLE range_runners (
    id          uuid PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    token_hash  text NOT NULL,
    enabled     boolean NOT NULL DEFAULT true,
    last_seen   timestamptz,
    info        jsonb NOT NULL DEFAULT '{}',            -- what the runner says of itself: version, networks, ceilings, browser
    created_by  uuid REFERENCES users(id),
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- What may be tested. Production is not a value: the first version only tests lab and test systems.
CREATE TABLE range_assets (
    id             uuid PRIMARY KEY,
    engagement_id  uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    name           text NOT NULL,
    base_url       text NOT NULL,                       -- http(s)://, tcp://, udp:// or dns://, through the device
    direct_url     text NOT NULL DEFAULT '',            -- the harmless target without the device: calibration
    servers        text[] NOT NULL DEFAULT '{}',        -- addresses of the ARES targets behind the device
    environment    text NOT NULL DEFAULT 'lab' CHECK (environment IN ('lab','test')),
    platform       text NOT NULL DEFAULT 'other' CHECK (platform IN ('fortiweb','fortiadc','modsecurity','coraza','haproxy','nginx','opnsense','other')),
    must_block     boolean NOT NULL DEFAULT true,       -- false: the policy only alerts
    log_source     text NOT NULL DEFAULT 'none' CHECK (log_source IN ('satom','runner','none')),
    integration_id uuid REFERENCES integrations(id) ON DELETE SET NULL,
    appliance      text NOT NULL DEFAULT '',            -- id of the device in that SATOM
    policy         text NOT NULL DEFAULT '',            -- server policy or virtual server that is tested
    known_rps      integer,                             -- what the device was measured or sold to take
    openapi        jsonb,
    enabled        boolean NOT NULL DEFAULT true,
    created_by     uuid REFERENCES users(id),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, name)
);

CREATE TABLE range_campaigns (
    id            uuid PRIMARY KEY,
    name          text NOT NULL,
    items         jsonb NOT NULL,                       -- the tests, each a complete request
    schedule      text NOT NULL DEFAULT 'manual' CHECK (schedule IN ('manual','daily','weekly')),
    hour          smallint NOT NULL DEFAULT 2 CHECK (hour BETWEEN 0 AND 23),
    stop_on_fail  boolean NOT NULL DEFAULT false,
    enabled       boolean NOT NULL DEFAULT true,
    next_at       timestamptz,
    last_at       timestamptz,
    last_error    text NOT NULL DEFAULT '',
    created_by    uuid NOT NULL REFERENCES users(id),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE range_runs (
    id            uuid PRIMARY KEY,
    n             bigserial UNIQUE,
    engagement_id uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id      uuid NOT NULL REFERENCES range_assets(id) ON DELETE CASCADE,
    runner_id     uuid NOT NULL REFERENCES range_runners(id) ON DELETE CASCADE,
    campaign_id   uuid REFERENCES range_campaigns(id) ON DELETE SET NULL,
    batch         uuid,                                 -- one launch of a campaign
    plan          jsonb NOT NULL,                       -- complete copy: later changes do not alter history
    plan_sha256   text NOT NULL,
    test_key      text NOT NULL,                        -- same test on the same asset: what a run is compared with
    marker        text NOT NULL UNIQUE,
    risk          text NOT NULL CHECK (risk IN ('R0','R1','R2')),
    status        text NOT NULL CHECK (status IN ('awaiting_approval','queued','running','collecting','done','stopped','failed','rejected','expired')),
    requested_by  uuid NOT NULL REFERENCES users(id),
    approved_by   uuid REFERENCES users(id),
    approved_at   timestamptz,
    stop_wanted   text NOT NULL DEFAULT '',
    lease_at      timestamptz,
    report        jsonb,                                -- what the runner reported
    device        jsonb,                                -- what SATOM read of the device around the run
    log_error     text NOT NULL DEFAULT '',
    checks        integer NOT NULL DEFAULT 0,
    verdict       text CHECK (verdict IN ('passed','failed','inconclusive')),
    reason        text NOT NULL DEFAULT '',
    summary       jsonb NOT NULL DEFAULT '{}',
    baseline_id   uuid REFERENCES range_runs(id) ON DELETE SET NULL,
    regression    boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    ended_at      timestamptz,
    CONSTRAINT two_people CHECK (approved_by IS DISTINCT FROM requested_by OR approved_by IS NULL),
    CONSTRAINT r2_needs_approval CHECK (risk <> 'R2' OR approved_by IS NOT NULL OR status IN ('awaiting_approval','rejected','expired','stopped'))
);
CREATE UNIQUE INDEX range_one_run_per_runner ON range_runs(runner_id) WHERE status = 'running';
CREATE INDEX range_runs_status ON range_runs(status, n);
CREATE INDEX range_runs_test ON range_runs(test_key, n DESC);

CREATE TABLE range_samples (
    run_id uuid NOT NULL REFERENCES range_runs(id) ON DELETE CASCADE,
    t      integer NOT NULL,
    want integer NOT NULL, sent integer NOT NULL, ok integer NOT NULL, errors integer NOT NULL,
    p50 double precision NOT NULL, p95 double precision NOT NULL, p99 double precision NOT NULL, bytes bigint NOT NULL,
    PRIMARY KEY (run_id, t)
);

CREATE TABLE range_results (
    run_id    uuid NOT NULL REFERENCES range_runs(id) ON DELETE CASCADE,
    n         integer NOT NULL,
    scenario  text NOT NULL,
    technique text NOT NULL DEFAULT '',
    name      text NOT NULL,
    attack    boolean NOT NULL,
    sent      boolean NOT NULL,
    code      integer NOT NULL,
    ms        double precision NOT NULL,
    arrived   boolean,
    outcome   text NOT NULL,
    request   text NOT NULL DEFAULT '',
    error     text NOT NULL DEFAULT '',
    log       jsonb NOT NULL DEFAULT '[]',
    PRIMARY KEY (run_id, n)
);

-- A finished run is a record: nobody edits it, in the code or in the database.
CREATE FUNCTION range_run_is_final() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status IN ('done','stopped','failed','rejected','expired') THEN
        RAISE EXCEPTION 'run % is finished and cannot change', OLD.n;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER range_run_is_final BEFORE UPDATE ON range_runs FOR EACH ROW EXECUTE FUNCTION range_run_is_final();

CREATE FUNCTION range_result_is_final() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'results of a run cannot change';
END $$;
CREATE TRIGGER range_result_is_final BEFORE UPDATE ON range_results FOR EACH ROW EXECUTE FUNCTION range_result_is_final();
CREATE TRIGGER range_sample_is_final BEFORE UPDATE ON range_samples FOR EACH ROW EXECUTE FUNCTION range_result_is_final();

-- Traffic captures: only what the packets were like is kept, never their content.
CREATE TABLE range_captures (
    id         uuid PRIMARY KEY,
    name       text NOT NULL,
    sha256     text NOT NULL,
    bytes      bigint NOT NULL,
    summary    jsonb NOT NULL,
    created_by uuid REFERENCES users(id),
    created_at timestamptz NOT NULL DEFAULT now()
);
