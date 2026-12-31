<!-- group: 8 · Operations -->
# Developer guide

Architecture background: [FORGE_SYSTEM_OVERVIEW](FORGE_SYSTEM_OVERVIEW.md), [FORGE_EXECUTION_FLOW](FORGE_EXECUTION_FLOW.md), [FORGE_DATA_FLOW](FORGE_DATA_FLOW.md). Generated reference: [modules](/docs/dev/modules) · [functions](/docs/dev/functions) · [endpoints](/docs/dev/endpoints) · [tables](/docs/dev/tables) · [tests](/docs/dev/tests).

## Environment

- **Target host:** Debian 12, with PostgreSQL, Docker, nginx and a rustup toolchain. `scripts/install.sh` lists the bootstrap packages: build-essential, pkg-config, libssl-dev, libpcre2-dev, postgresql, docker.io, nginx, rustup (`scripts/install.sh:3`). Cargo is expected at `/root/.cargo/bin/cargo` (override with `CARGO=` in install/build-update) (`scripts/install.sh:7`).
- **Rust:** edition 2024, workspace version in `Cargo.toml` (`[workspace.package] version`). The release profile uses `opt-level = 2` and line-table debug info (`Cargo.toml:5-23`).
- **Lab images:** `owasp/modsecurity:nginx-alpine` and `forge/coraza-caddy:local` by default (config keys below). The Coraza image is a local build: `docker build -t forge/coraza-caddy:local deployment/docker/coraza`.

## Install

On a fresh server, from a checkout in `/opt/forge`:

```bash
bash scripts/install.sh
```

The installer is idempotent (`scripts/install.sh`). It:
- creates the system user `forge` and adds it to the `docker` group;
- creates `/var/lib/forge/{lab,test-results,backups,update-staging,update-requests,update-status}` (0750 forge) and `/var/lib/forge-update` (0700 root);
- generates `/etc/forge/secret.key` and `/etc/forge/db.password` if missing;
- creates the PostgreSQL role `forge` and the databases `forge` and `forge_test`;
- writes `/etc/forge/forge.toml` (workers on, secure cookie) and `/etc/forge/forge-test.toml` (DB `forge_test`, workers off, `cookie_secure=false`);
- builds the release, installs `/usr/local/bin/forge`, the systemd units and the nginx site;
- creates an empty `/etc/forge/update-keys`;
- enables `forge` and `forge-updater.path`, restarts the service, and waits for `/healthz`.

Create the first admin:

```bash
FORGE_PASSWORD='at-least-12-chars' forge user-add alice admin
FORGE_PASSWORD='…' forge user-add olga operator research.edit,signatures.edit   # omit the list for the operator defaults
```

(`crates/forge-server/src/main.rs:119-135`.) Deployment with Docker: [FORGE_DOCKER](FORGE_DOCKER.md).

## Layout

```
crates/forge-core/      pure domain logic + unit tests: access, adapters, capability, lifecycle, metrics,
                        mitigation, package, redact, secretbox, signature
crates/forge-server/    binary `forge`:
  src/main.rs           CLI + startup (build_state, seed, serve)
  src/state.rs          Config, AppState, AppError, SQL/HTML helpers
  src/auth.rs           passwords, sessions, CSRF, API tokens, permission checks
  src/web/mod.rs        router (one .route( per line)
  src/web/pages.rs      dashboard, CVEs, research, coverage, AI, integrations, audit, jobs, profile, docs
  src/web/sig.rs        signatures, lifecycle, lab requests, capabilities, packages, lab device
  src/web/settings.rs   Settings (admin): users, permissions, tokens, AI, lab, signing, software update
  src/api.rs            /api/v1
  src/jobs.rs           persisted job queue + scheduler
  src/cve.rs lab.rs fortiweb.rs satom.rs ai.rs agents.rs packages.rs   integrations
  src/update.rs         software update (web side + root runner)
  src/docs.rs devref.rs audit.rs    Documentation Center, developer reference engine, audit helper
  src/http_tests.rs     HTTP end-to-end tests (test builds only)
migrations/             SQL, applied at start (sqlx, embedded at compile time)
templates/ static/      minijinja templates (settings/ = Settings area), CSS, vanilla JS, vendored assets (offline)
schemas/                JSON Schema of forge.signature/1
docs/                   this Documentation Center (Markdown; `<!-- group: … -->` sets the index group);
                        MANUAL_*.md = user manual, `<!-- screen: x.html -->` = the ⓘ help of that screen;
                        docs/devref/ = human notes for the generated reference
deployment/ scripts/    systemd units (forge, forge-updater.path/.service), nginx; install/redeploy/test/backup/restore/build-update
```

## Configuration (`/etc/forge/forge.toml`)

Path: the `FORGE_CONFIG` environment variable, otherwise `/etc/forge/forge.toml` (`crates/forge-server/src/state.rs:44-49`). Keys come from `state::Config` (`crates/forge-server/src/state.rs:18-42`):

| Key | Required | Default | Meaning |
|---|---|---|---|
| `bind` | yes | — | Listen address (`127.0.0.1:8090` from the installer). The update runner health-checks `http://<bind>/healthz`. |
| `database_url` | yes | — | PostgreSQL URL. The tests refuse any URL without `forge_test`. |
| `data_dir` | yes | — | `/var/lib/forge`: lab run dirs, test results, backups, update staging/requests/status |
| `secret_key_file` | yes | — | 32-byte SecretBox key |
| `templates_dir`, `static_dir`, `docs_dir` | yes | — | `/opt/forge/{templates,static,docs}` |
| `repo_dir` | yes | — | `/opt/forge`: generated references, `scripts/backup.sh` for the runner, `scripts/` and `deployment/` install targets |
| `cookie_secure` | no | `true` | Secure flag on the session cookie |
| `base_url` | no | `https://forge.example.com` | Parsed but not read by any code path in this version |
| `lab_modsec_image` | no | `owasp/modsecurity:nginx-alpine` | ModSecurity lab image |
| `lab_coraza_image` | no | `forge/coraza-caddy:local` | Coraza lab image |
| `workers` | no | `true` | Start the job workers and scheduler in `serve` |

Unknown keys are ignored by serde, and a missing required key aborts startup.

## Environment variables actually read

| Variable | Read by | Purpose |
|---|---|---|
| `FORGE_CONFIG` | `Config::load` | Config path (`crates/forge-server/src/state.rs:45`) |
| `RUST_LOG` | `tracing_subscriber::EnvFilter::try_from_default_env` | Log filter. Default `info,sqlx=warn`; the unit sets `info,sqlx=warn,tower_http=warn` (`crates/forge-server/src/main.rs:74`; `deployment/forge.service:12`). |
| `FORGE_PASSWORD` | `user-add` | New user's password (`crates/forge-server/src/main.rs:128`) |
| `FORGE_ALLOW_WEAK_PASSWORD` | `user-add` | `1` skips the 12-character policy; the bypass is audited (`crates/forge-server/src/main.rs:130`) |
| `FORGE_LAB_PASSWORD` | `lab-fortiweb` | Lab FortiWeb password (`crates/forge-server/src/main.rs:139`) |
| `FORGE_AI_KEY` | `provider-add` | Provider API key, sealed before storage (`crates/forge-server/src/main.rs:146`) |
| `FORGE_UPDATE_COMMIT`, `FORGE_UPDATE_MIN_FROM`, `FORGE_UPDATE_NOTES` | `update-sign` | Manifest fields (`crates/forge-server/src/main.rs:100-101`; `scripts/build-update.sh:6`, `:24`) |
| `FORGE_TEST_CONFIG` | `http_tests::setup` | Test config. Without it the HTTP tests return early (`crates/forge-server/src/http_tests.rs:15`). |
| `REPO`, `CARGO` | `install.sh`, `build-update.sh`, `run-tests.sh` | Repository path and cargo binary (`scripts/install.sh:6-7`; `scripts/run-tests.sh:5`) |

## Start / stop

```bash
systemctl start|stop|restart forge        # web + workers (user forge)
systemctl status forge-updater.path       # must be active for Settings › Software update
curl -s http://127.0.0.1:8090/healthz     # {"status":"ok","version":…,"database":true}
```

Stopping sends SIGTERM. The process has no SIGTERM handler, so running jobs are re-queued at the next start ([FORGE_EXECUTION_FLOW](FORGE_EXECUTION_FLOW.md) §5). Other subcommands: `forge migrate | job <kind> [json] | provider-add … | lab-fortiweb <host> <user> | update-keygen <file> | update-sign <dir> <key> | docs-inventory | docs-snapshot` (`crates/forge-server/src/main.rs:159`).

## Development workflow

With Docker, see [Development](FORGE_DOCKER.md#development). On a native install:

1. Edit the checkout.
2. Copy it to the server, in `/opt/forge`.
3. There: `bash /opt/forge/scripts/redeploy.sh`. It runs `cargo build --release`, installs the binary only if it is newer, restarts `forge` and waits for `/healthz` (`scripts/redeploy.sh:4-10`).
   - Templates, static files and docs are read from `/opt/forge` at runtime (`templates_dir`, `docs_dir`), so a sync is enough for those. minijinja's path loader may cache loaded templates for the life of the process; restart if a template change does not show.
4. Run the tests (next section).
5. For a release: bump `[workspace.package] version`, update `CHANGELOG.md`, then `scripts/build-update.sh` → upload the package in Settings › Software update ([FORGE_SOFTWARE_UPDATE](FORGE_SOFTWARE_UPDATE.md)).

## Tests

```bash
bash scripts/run-tests.sh
# = FORGE_TEST_CONFIG=/etc/forge/forge-test.toml FORGE_CONFIG=/etc/forge/forge-test.toml \
#   cargo test --workspace --release -- --test-threads=1
# writes /var/lib/forge/test-results/test-<ts>.log and summary.json (shown on /docs)
```

Single test:

```bash
cd /opt/forge
FORGE_TEST_CONFIG=/etc/forge/forge-test.toml cargo test --release -p forge-server settings_users_and_permissions -- --test-threads=1
cargo test --release -p forge-core levels_and_grants
```

- `--test-threads=1` is required for the HTTP tests: both truncate the same `forge_test` database (`crates/forge-server/src/http_tests.rs:19`).
- Without `FORGE_TEST_CONFIG` the HTTP tests print "skipped" and **count as passed**.

## Migrations

- Add `migrations/NNNN_name.sql`. `sqlx::migrate!` embeds the files at compile time and applies them at startup (`crates/forge-server/src/main.rs:33-36`). `forge migrate` just builds the state, which applies them.
- **Additive only.** Add tables, columns with defaults, indexes and data backfills. Never drop or rename something an older binary uses. The update rollback restores the previous binary but not the database, and the migrator runs with `set_ignore_missing(true)` so the older binary accepts the newer schema (`crates/forge-server/src/update.rs:15-17`).
- Never edit an applied migration: sqlx stores its checksum in `_sqlx_migrations`.
- Example: `0003_access_levels.sql` adds `users.permissions` / `users.last_login_at` and replaces the role CHECK.

## Conventions

- Read models: SQL `json_agg`/`row_to_json` (`state::list`, `list_sql`, `one_sql`) → `serde_json::Value` → template. Writes: explicit SQL with `$n` binds, in a transaction when several rows must change together. Never interpolate user input into SQL; `ORDER BY` choices go through a `match` of literals (`crates/forge-server/src/web/pages.rs:99`).
- Every state-changing HTML handler: `post_guard` (session + CSRF) or `admin_post` → `u.need("<permission>")` or `u.need_admin()` → validate → change → `audit::log`.
- New router entries: **one `.route(` per line** (the endpoint inventory parses it).
- Background work: `jobs::enqueue(kind, payload)` plus a match arm in `jobs::dispatch`. Prefix non-retryable errors with `fatal:`. Make handlers safe to repeat (restarts re-run interrupted jobs).
- New adapter: add a function in `forge-core/src/adapters.rs` that returns `Rendered` with honest `unsupported`/`warnings`, plus unit tests, plus a built-in profile with provenance.
- New agent: add it to `agents.rs`. The prompt hash changes automatically and is recorded per task.

## Adding an endpoint

1. Write the handler in `web/pages.rs`, `web/sig.rs`, `web/settings.rs` (admin), or `api.rs` (JSON).
2. Add one `.route("/path", get(h).post(h2))` line in `web/mod.rs` (or in `api::router`).
3. Guard it: `auth::require` for reads, `post_guard`/`admin_post` for writes, then `need(...)`/`need_admin()`. In the API use `who(&st, &jar, &h, Some("perm"))` for writes.
4. Return `render(&st, Some(&u), "x.html", json!({...}))`, `flash(path, msg)` or JSON.
5. Add an HTTP test in `http_tests.rs` (CSRF refusal, permission refusal, success).

## Adding a permission

1. Append `p("area.action", "Area", "Label", admin_only, operator_default)` to `PERMISSIONS` (`crates/forge-core/src/access.rs:43-56`).
2. Enforce it with `u.need("area.action")` in the handler(s). Hide UI controls with `{% if 'area.action' in me.perms %}`.
3. Nothing else is needed. The Settings › Users form and the permissions page render from the catalogue (`crates/forge-server/src/web/settings.rs:30-37`), and `users.permissions` is a `text[]` (no migration). Existing operators do not receive the new key until an admin grants it. Admins hold it automatically (`access::effective`).
4. Extend `levels_and_grants` if the grantability rules change.

## Adding a page

1. Template in `templates/` with `{% extends "base.html" %}` (Settings pages: `{% extends "settings/_base.html" %}`, set `section`, and add an entry to `templates/settings/_nav.html`).
2. Handler + route as above. `render` injects `me`, `csrf`, `version` and `year`.
3. Every form: `<input type="hidden" name="csrf" value="{{ csrf }}">`. Do not use `|safe` on data.
4. Settings pages are covered by the loop in `settings_users_and_permissions` (admin 200, operator 403); add the new path there.

## Debugging and logs

```bash
journalctl -u forge -f                       # JSON logs (tracing)
journalctl -u forge-updater -n 100           # root runner
RUST_LOG=debug,sqlx=info forge serve         # foreground, with FORGE_CONFIG set
cat /var/lib/forge/update-status/<id>.json   # update step log
```

- Internal errors show "internal error (see server log)". The full chain is in the journal as `"internal error"` with `error=…` (`crates/forge-server/src/state.rs:77-83`).
- Job failures: the `/jobs` page (`last_error`, redacted) and `job failed` warnings in the journal (`crates/forge-server/src/jobs.rs:64-70`).
- Lab runs: `/runs/{id}` shows the per-case evidence, or the error with the last 40 engine log lines.
- Integrations: `last_error` on Settings › Integrations / AI providers.

## Troubleshooting

| Symptom | Likely cause (from the code) | Check |
|---|---|---|
| Service exits at start: `reading /etc/forge/forge.toml` | Missing or unreadable config | `ls -l /etc/forge`; the service runs as `forge` (group read needed) |
| `connecting to PostgreSQL` / `running migrations` | DB down, or a migration error | `systemctl status postgresql`; journal |
| `secret key must be 32 bytes` | Wrong `secret_key_file` | `stat -c %s /etc/forge/secret.key` = 32 |
| Login always "too many failed attempts" | 5 failures in 5 min for that username (in memory) | Wait 5 min or restart `forge` |
| Lab run `error`: "engine did not become ready" | Rule failed to load, or the image is missing | Run log section in `/runs/{id}`; `docker images` |
| Orphan containers after a restart | Process killed mid-run | `docker ps --filter label=forge.lab=1`; remove by hand |
| Update stays "queued" | `forge-updater.path` inactive, or `data_dir` ≠ `/var/lib/forge` | `systemctl status forge-updater.path`; Settings › Software update shows the unit state |
| Preflight "trust anchor" fails | `/etc/forge/update-keys` empty, not root-owned, or group/world-writable | `ls -l /etc/forge/update-keys` |
| HTTP tests "pass" instantly | `FORGE_TEST_CONFIG` unset | Use `scripts/run-tests.sh` |
| Lab FortiWeb jobs fail with "TLS fingerprint changed" | Lab certificate rotated | Settings › Lab device: save again to re-pin |
