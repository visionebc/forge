<!-- group: 1 · Architecture -->
# Execution flow

This page follows the `forge` process from start to stop: startup, the path of one HTTP request, background work (job workers and the scheduler), the root update runner, and shutdown. Every statement cites the code. Function-level detail: [functions](/docs/dev/functions), [processes](/docs/dev/processes).

## Diagram F: lifecycle of the process

```mermaid
flowchart TD
  S0([forge args]) --> S1[init JSON tracing<br/>RUST_LOG or info,sqlx=warn]
  S1 --> S2[Config::load<br/>FORGE_CONFIG or /etc/forge/forge.toml]
  S2 --> C1{subcommand needs DB?}
  C1 -->|update-run| UR[update::run_pending as root<br/>no DB connection]
  C1 -->|docs-inventory / docs-snapshot / update-keygen / update-sign| X1[run and exit]
  C1 -->|serve, migrate, user-add, lab-fortiweb, provider-add, job| B1[build_state]
  B1 --> B2[PgPool max 16, acquire timeout 10 s]
  B2 --> B3[sqlx migrator, set_ignore_missing true, run]
  B3 --> B4[read secret.key, build SecretBox]
  B4 --> B5[minijinja env: path loader + filters short, pct, ts, tojson_pretty]
  B5 --> B6[reqwest client: UA FORGE/version, timeout 120 s]
  B6 --> B7[seed: upsert ai_agents + builtin capability_profiles]
  B7 --> C2{serve?}
  C2 -->|no| X2[run admin subcommand, exit]
  C2 -->|yes| D1[create update-staging, update-requests, update-status]
  D1 --> C3{cfg.workers?}
  C3 -->|true| J0[jobs::start: re-queue running jobs, ai_tasks, validation_runs<br/>spawn 3 workers + scheduler]
  C3 -->|false| R0
  J0 --> R0[web::router + TraceLayer]
  R0 --> R1[bind cfg.bind, axum::serve]
  R1 --> R2{SIGINT / ctrl_c?}
  R2 -->|yes| R3[graceful: stop accepting, finish in-flight requests, return]
  R2 -. SIGTERM from systemctl stop .-> R4[default signal disposition: process ends immediately]
```

## 1. Startup

| Step | What happens | Evidence |
|---|---|---|
| Logging | `tracing_subscriber` with JSON output. The filter comes from `RUST_LOG`, falling back to `info,sqlx=warn`. `deployment/forge.service` sets `RUST_LOG=info,sqlx=warn,tower_http=warn`. | `crates/forge-server/src/main.rs:74`; `deployment/forge.service:12` |
| Arguments | The first argument is the subcommand (default `serve`) | `crates/forge-server/src/main.rs:75-76` |
| Config | `Config::load()` reads `FORGE_CONFIG` or `/etc/forge/forge.toml` (TOML). A missing file or key aborts startup. | `crates/forge-server/src/state.rs:44-49` |
| DB-less subcommands | `update-run`, `docs-inventory`, `docs-snapshot`, `update-keygen`, `update-sign` return before any DB connection. The runner restarts the server, so it must not depend on it. | `crates/forge-server/src/main.rs:78-105` |
| DB pool | `PgPoolOptions` with max 16 connections and a 10 s acquire timeout. A failure aborts with "connecting to PostgreSQL". | `crates/forge-server/src/main.rs:31-32` |
| Migrations | `sqlx::migrate!("../../migrations")` is embedded at compile time. `set_ignore_missing(true)` lets a rolled-back binary run on a newer, additive schema. | `crates/forge-server/src/main.rs:33-36` |
| Secret box | Reads `secret_key_file`. `SecretBox::new` rejects any key that is not exactly 32 bytes. | `crates/forge-server/src/main.rs:37-38`; `crates/forge-core/src/secretbox.rs:12-17` |
| Templates | `minijinja::Environment::new()` with a path loader on `templates_dir`. Custom filters: `short`, `pct`, `ts`, `tojson_pretty`. | `crates/forge-server/src/main.rs:39-44` |
| HTTP client | Shared `reqwest::Client` with rustls, a 120 s timeout and UA `FORGE/<version>` | `crates/forge-server/src/main.rs:45` |
| Seed | Upserts every agent from `agents::AGENTS` into `ai_agents`. Rows are rewritten only when the prompt hash changed. Upserts the built-in capability profiles (`source_kind='builtin'`). | `crates/forge-server/src/main.rs:52-67` |
| Update directories | `serve` creates `update-staging`, `update-requests` and `update-status` under `data_dir` | `crates/forge-server/src/main.rs:110` |
| Workers | Started only when `workers = true` in the config. `forge-test.toml` sets `false`. | `crates/forge-server/src/main.rs:111`; `scripts/install.sh:51-52` |
| Router and listener | `web::router(st)` wrapped in `TraceLayer::new_for_http()`, bound to `cfg.bind` (`127.0.0.1:8090` from the installer) | `crates/forge-server/src/main.rs:112-116`; `scripts/install.sh:37` |

## 2. Request processing

### Layers (outermost first)

1. `TraceLayer` adds a request span and logs (`crates/forge-server/src/main.rs:113`).
2. Four `SetResponseHeaderLayer::overriding` layers: `Content-Security-Policy` (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`), `Referrer-Policy: same-origin`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` (`crates/forge-server/src/web/mod.rs:101-105`).
3. `DefaultBodyLimit::max(4 MiB)` for the whole router (`crates/forge-server/src/web/mod.rs:100`). `/settings/update/upload` carries its own route-level `DefaultBodyLimit::max(128 MiB)` (`:71`). nginx in front allows 8 MiB generally and 128 MiB on that path (`deployment/nginx-forge.conf:5`, `:14-15`).
4. Route match. HTML routes are listed one per line in `web/mod.rs:20-97`. `/api/v1/*` is merged from `api::router()` (`:98`). `/static` is served by `ServeDir` (`:99`). In production nginx serves `/static/` itself (`deployment/nginx-forge.conf:8-12`).

### Handler pattern (HTML)

```mermaid
sequenceDiagram
  participant B as Browser
  participant H as Handler (web/*.rs)
  participant A as auth.rs
  participant DB as PostgreSQL
  participant T as minijinja
  B->>H: POST form (cookie forge_session, field csrf)
  H->>A: post_guard / admin_post → auth::require
  A->>DB: sessions JOIN users WHERE sha256(token), not expired, active
  alt no valid session
    A-->>B: 303 → /login (AppError::login)
  end
  A->>A: check_csrf (constant-time) → 403 on mismatch
  H->>A: need(perm) / need_admin()
  alt missing permission
    A-->>B: 403 HTML error page "requires the permission …"
  end
  H->>DB: validated writes (sqlx binds)
  H->>DB: audit::log(...)
  H-->>B: 303 redirect with ?msg=… (flash) or 200 render(template)
```

- **Session lookup.** `auth::current` hashes the cookie value with SHA-256 and joins `sessions` with `users` where `expires_at > now()` and `active`. Permissions are recomputed on every request by `access::effective`, so a permission change applies to the user's next request (`crates/forge-server/src/auth.rs:113-121`).
- **CSRF.** POST handlers call `post_guard` (pages/sig) or `admin_post` (settings), which run `require` and then `check_csrf(field "csrf")` (`crates/forge-server/src/web/pages.rs:11-15`; `crates/forge-server/src/web/sig.rs:17-21`; `crates/forge-server/src/web/settings.rs:24-28`). The upload handler reads the token from the `X-CSRF-Token` header instead (`crates/forge-server/src/web/settings.rs:174`). `POST /login` has no CSRF check: there is no session yet (`crates/forge-server/src/web/pages.rs:29-40`).
- **Authorization.** `User::need(perm)` checks the effective permission list. A read-scoped API token holds none. `need_admin()` requires the admin level and refuses API tokens (`crates/forge-server/src/auth.rs:145-159`). Lifecycle transitions are also gated by `forge_core::lifecycle::check`, which receives an `Actor { edit, review }` derived from `signatures.edit` / `signatures.review` (`crates/forge-server/src/auth.rs:160-162`; `crates/forge-core/src/lifecycle.rs:90-102`).
- **Rendering.** `state::render` adds `version`, `year`, `me` (id, username, role, perms, is_admin) and `csrf` to the context, then renders the named template (`crates/forge-server/src/state.rs:134-147`). Read models are SQL `json_agg` / `row_to_json` turned into `serde_json::Value` (`state::list_sql`/`one_sql`, `crates/forge-server/src/state.rs:107-117`).
- **Errors.** Every error that converts into `anyhow::Error` becomes `AppError` 500 with the generic text "internal error (see server log)", and the detail is logged with `tracing::error!` (`crates/forge-server/src/state.rs:77-83`). `AppError` renders an HTML error page with the message escaped. A 303 status means a redirect (`:86-98`). User-input problems are usually reported as a flash redirect, not as an error status.

### API requests

`api::who` tries the Bearer token first (`auth::from_token`). Without a token it falls back to the session; in that case write endpoints require `X-CSRF-Token`. With a required permission, `u.has(perm)` must be true; a read token fails that check (`crates/forge-server/src/api.rs:27-41`). Errors are JSON `{"error": …}`. Internal errors are logged and returned as "internal error" (`:19-25`).

## 3. Background execution

### Workers

`jobs::start` runs once at boot (`crates/forge-server/src/jobs.rs:108-120`):

1. `UPDATE jobs SET status='queued' WHERE status='running'`, and the same for `ai_tasks` and `validation_runs`. Work interrupted by a crash or restart is retried.
2. Spawns **3** `worker` tasks and **1** `scheduler` task.

Each worker loops (`crates/forge-server/src/jobs.rs:45-73`):

- It claims the oldest `queued` job with `run_after <= now()` using `FOR UPDATE SKIP LOCKED`. The same statement sets `running` and increments `attempts`. With no job available it sleeps 800 ms.
- It dispatches by `kind` (table below).
- On success the job becomes `done`. On error the message is redacted (`forge_core::redact`). The job is re-queued when the error is retryable (its text does not start with `fatal:`) and `attempts < max_attempts` (default 3, `migrations/0001_init.sql:380`). `run_after` is pushed back by `10 × 2^attempts` seconds (capped at exponent 6). Otherwise the job becomes `failed`.
- There is no per-job timeout in the worker. Time limits come from each integration (HTTP timeouts, the 60 s `docker` command timeout, the 15 s `openssl` timeout).

| Job kind | Handler | Enqueued by | Evidence |
|---|---|---|---|
| `kev_sync` | `cve::kev_sync`: full catalogue upsert in one transaction, `reclassify`, then `enqueue_once(epss_sync)` | scheduler (when the last successful KEV sync is older than 24 h); `POST /cves/refresh` (default source) | `crates/forge-server/src/jobs.rs:27`, `:85-90`; `crates/forge-server/src/web/pages.rs:125-126` |
| `epss_sync` | `cve::epss_sync` | after a successful `kev_sync`; `POST /cves/refresh source=epss` | `crates/forge-server/src/cve.rs:66` |
| `nvd_enrich` | `cve::nvd_enrich(limit)`: KEV CVEs without NVD data, highest EPSS first, stops at the first rate limit | scheduler (when any KEV CVE lacks NVD data, limit 40); `POST /cves/refresh source=nvd` | `crates/forge-server/src/jobs.rs:91-95` |
| `nvd_fetch` | `cve::nvd_fetch(cve)` | `POST /cves/import`, `POST /cves/{id}/nvd` | `crates/forge-server/src/web/pages.rs:137`, `:145` |
| `validate` | `lab::run(run_id)` | `lab::request` ← `POST /signatures/{id}/validate` | `crates/forge-server/src/lab.rs:54-62` |
| `ai_task` | `ai::run_task(task_id)` | `ai::create_task` ← `POST /ai/run`, accepted ATLAS plans | `crates/forge-server/src/ai.rs:148-157` |
| `fortiweb_probe` | `fortiweb::probe` | `POST /capabilities/probe` (`enqueue_once`) | `crates/forge-server/src/web/sig.rs:296-302` |
| `fortiweb_push_test` | `fortiweb::push_test(signature_id)` | `POST /signatures/{id}/push-test` | `crates/forge-server/src/web/sig.rs:211-218` |
| `satom_sync` | `satom::sync(integration_id)` | scheduler (every tick, for each enabled integration with a token and no pending sync); `satom::confirm`; `POST /settings/integrations/{id}/sync` | `crates/forge-server/src/jobs.rs:96-104` |
| any other | `bail!("unknown job kind …")`: retried, then `failed` | `forge job <kind> [json]` (CLI) | `crates/forge-server/src/jobs.rs:36`; `crates/forge-server/src/main.rs:154-158` |

### Scheduler

`scheduler` calls `tick` immediately, then sleeps **600 s** between ticks. A failed tick is logged as a warning and does not stop the loop (`crates/forge-server/src/jobs.rs:75-82`). `tick` enqueues `kev_sync` if stale (more than 24 h), `nvd_enrich` if needed, and one `satom_sync` per connected integration (`:84-106`). `enqueue_once` deduplicates by **kind only**, not by payload (`:19-23`).

### State machines touched by workers

- `lab::run` moves the current version to `testing` when the run starts, then to `validated` or `failed`. It uses `transition_system`, which only applies a transition that `lifecycle::check(…, None, …)` allows; illegal transitions are silently skipped (`crates/forge-server/src/lab.rs:64-75`, `:86-105`).
- `packages::build` moves each packaged signature `approved → published` with the same function (`crates/forge-server/src/packages.rs:82-85`).
- `ai::run_task` sets `ai_tasks.status`: `running` → `succeeded`, or on error `failed` (`fatal:`) / `queued` (retryable) (`crates/forge-server/src/ai.rs:183-223`).

## 4. Software update runner

The web process (user `forge`) only stages, pre-checks and queues. Root does the install. User documentation: [FORGE_SOFTWARE_UPDATE](FORGE_SOFTWARE_UPDATE.md).

```mermaid
sequenceDiagram
  participant A as Admin browser
  participant W as forge serve (user forge)
  participant FS as /var/lib/forge
  participant SD as systemd path unit
  participant R as forge update-run (root)
  A->>W: POST /settings/update/upload?name=forge-update-V.tar.gz (X-CSRF-Token)
  W->>FS: write .upload-xxxx, rename into update-staging/
  W->>W: preflight (spawn_blocking): extract to .check-*, read update-keys (strict), verify Ed25519, verify file set + sha256, version rules
  W->>FS: <name>.preflight.json
  A->>W: POST /settings/update/apply (csrf, admin + system.update)
  W->>W: refuse if a queued/running status exists; preflight again
  W->>FS: update-status/<id>.json (queued) + update-requests/<id>.json
  SD->>R: PathExistsGlob matched → start forge-updater.service
  R->>FS: delete request file first (malformed requests are dropped)
  R->>R: copy package to /var/lib/forge-update/<id> (0700), extract, verify signature, verify hashes, version rules
  R->>R: scripts/backup.sh → data_dir/backups
  R->>R: snapshot binary + templates/static/docs/scripts/deployment
  R->>R: install trees, install binary (copy to .new, rename)
  R->>W: systemctl restart forge
  R->>W: GET http://bind/healthz up to 90 × (3 s timeout + 1 s pause), expects new version
  alt any step after snapshot fails
    R->>R: rollback: restore binary + trees, restart, health check old version
  end
  R->>FS: update-status/<id>.json (success / failed, rolled_back, recovered)
  A->>W: GET /settings/update/status/{id} (poll from static/forge.js)
```

Evidence: upload `crates/forge-server/src/web/settings.rs:172-188`; apply `:190-208`; preflight `crates/forge-server/src/update.rs:210-237`; enqueue `:248-254`; runner `:332-345`; per-request `run_one` `:347-384`; steps `apply` `:386-444`; rollback `:446-453`; health `:309-323`; path unit `deployment/forge-updater.path:6`; service `deployment/forge-updater.service:5-11`.

Notes confirmed in the code:
- The rollback restores files and the binary only. **The database is not restored.** Migrations applied by the new version stay in place, which is why migrations must be additive and the migrator ignores unknown ones (`crates/forge-server/src/update.rs:15-17`, `:446-453`; `crates/forge-server/src/main.rs:34-35`).
- Rollback runs only when the failure happened after the snapshot step (`installed = true` is set right after the snapshot, `crates/forge-server/src/update.rs:434`). Earlier failures leave the install untouched.
- The path unit watches the hard-coded path `/var/lib/forge/update-requests/*.json`, while the server writes under `cfg.data_dir`. The two agree only while `data_dir = /var/lib/forge` (the installer default) (`deployment/forge-updater.path:6`; `crates/forge-server/src/update.rs:60`; `scripts/install.sh:9`).

## 5. Shutdown

- `axum::serve(...).with_graceful_shutdown(ctrl_c)` is the only shutdown hook (`crates/forge-server/src/main.rs:116`). `tokio::signal::ctrl_c` listens for **SIGINT**. On SIGINT the server stops accepting connections, waits for in-flight requests, and then `main` returns, which drops the tokio runtime and with it the spawned worker and scheduler tasks.
- `systemctl stop/restart forge` sends SIGTERM (systemd default; `deployment/forge.service` sets no `KillSignal`). The code installs no SIGTERM handler, so the process ends without the graceful path. In-flight HTTP requests are cut off.
- **Running jobs** stay `running` in the DB, as do `ai_tasks` and `validation_runs`. The next `jobs::start` puts them back to `queued`, so they run again from the beginning (`crates/forge-server/src/jobs.rs:109-111`). Jobs must therefore be safe to repeat. Repeat-safe already: KEV/EPSS/NVD upserts, `ON CONFLICT` SATOM device upserts, probe objects deleted before re-creation (`crates/forge-server/src/fortiweb.rs:113-114`).
- **Lab containers.** A container started with `docker run -d` is removed only at the end of `lab::execute` (`crates/forge-server/src/lab.rs:150`). If the process dies mid-run, nothing removes containers labelled `forge.lab=1` or the run directory `data_dir/lab/<run_id>`; no startup cleanup exists in the code. **Hypothesis:** such containers keep running until removed by hand (`docker ps --filter label=forge.lab=1`).
- The update runner deliberately restarts `forge` (SIGTERM path) while it is itself a separate oneshot unit, so it survives the restart.

## Related

[FORGE_SYSTEM_OVERVIEW](FORGE_SYSTEM_OVERVIEW.md) · [FORGE_DATA_FLOW](FORGE_DATA_FLOW.md) · [processes](/docs/dev/processes) · [endpoints](/docs/dev/endpoints)
