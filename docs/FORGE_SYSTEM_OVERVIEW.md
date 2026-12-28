<!-- group: 1 · Architecture -->
# System overview

FORGE (Firewall Optimization, Research & Generation Engine, version 0.2.0) is a single Rust binary, `forge`. It turns public vulnerability intelligence into tested, human-approved, signed WAF signatures. This page covers the big picture: what the parts are, how they talk to each other, where data comes from and goes, and how the system is deployed. Per-function, per-endpoint, per-table and per-test detail lives in the generated reference: [modules](/docs/dev/modules), [functions](/docs/dev/functions), [endpoints](/docs/dev/endpoints), [tables](/docs/dev/tables), [tests](/docs/dev/tests).

> Evidence convention: `file:line` points into this repository. Statements marked **Hypothesis** cannot be confirmed from the repository alone.

## What the application does

| Capability | Where it lives | Evidence |
|---|---|---|
| CVE intelligence: full CISA KEV catalogue, FIRST EPSS scores, NVD 2.0 records one CVE at a time; heuristic mitigation classification that a human can override | `cve.rs`, `forge-core/mitigation.rs` | `crates/forge-server/src/cve.rs:12-14`, `:31-69`, `:145-183`; `crates/forge-core/src/mitigation.rs:52` |
| Research cases linked to CVEs, with notes written by humans or accepted from AI | `web/pages.rs` | `crates/forge-server/src/web/pages.rs:168-230` |
| Canonical signature model `forge.signature/1` with strict validation (PCRE2 compile, limits, references) | `forge-core/signature.rs` | `crates/forge-core/src/signature.rs:135-203` |
| Signature lifecycle (11 states), separation of duties, release gate | `forge-core/lifecycle.rs`, `web/sig.rs` | `crates/forge-core/src/lifecycle.rs:72-102`; `crates/forge-server/src/web/sig.rs:168-171` |
| Rendering to SecLang (ModSecurity v3, Coraza) and to FortiWeb custom-protection-rule payloads, checked against capability profiles | `forge-core/adapters.rs`, `forge-core/capability.rs` | `crates/forge-core/src/adapters.rs:74`, `:180` |
| Validation lab: each version runs against its test corpus plus the benign baseline inside a throwaway, network-less Docker container | `lab.rs` | `crates/forge-server/src/lab.rs:110-154` |
| FortiWeb lab device: per-build capability probe and device-acceptance (push) test over REST | `fortiweb.rs` | `crates/forge-server/src/fortiweb.rs:125-235` |
| AI agents (11, registered in code) that only propose; a human accepts or rejects | `ai.rs`, `agents.rs` | `crates/forge-server/src/agents.rs:43`; `crates/forge-server/src/web/pages.rs:377-441` |
| Ed25519-signed, immutable signature packages; verification and revocation | `packages.rs`, `forge-core/package.rs` | `crates/forge-server/src/packages.rs:36-88`; `migrations/0001_init.sql:295-296` |
| Optional read-only SATOM integration: pairing, then a device and firmware inventory | `satom.rs` | `crates/forge-server/src/satom.rs:43-116` |
| Coverage records (8 states, evidence required) | `web/pages.rs` | `crates/forge-server/src/web/pages.rs:234-263` |
| Access control: `admin` / `operator` levels plus per-user permissions | `auth.rs`, `forge-core/access.rs` | `crates/forge-core/src/access.rs:43-78`; `crates/forge-server/src/auth.rs:143-166` |
| Web-console software update with a root runner and automatic rollback | `update.rs`, `web/settings.rs`, `deployment/forge-updater.*` | `crates/forge-server/src/update.rs:332-453` |
| Documentation Center: Markdown docs plus generated references | `docs.rs`, `devref.rs` | `crates/forge-server/src/docs.rs:28-48` |
| Versioned JSON API `/api/v1` | `api.rs` | `crates/forge-server/src/api.rs:43-56` |

## Components

One process (`forge serve`) holds the HTTP server, the job workers and the scheduler (`crates/forge-server/src/main.rs:109-116`). A second, short-lived process (`forge update-run`, running as root) is started by systemd only when an update has been requested (`deployment/forge-updater.path:6-7`, `deployment/forge-updater.service:7-10`).

| Component | Responsibility | Talks to |
|---|---|---|
| `forge-core` crate | Pure domain logic: signature model, adapters, capability profiles, lifecycle, access catalogue, metrics, mitigation heuristic, package sealing/verification, redaction, secret box. It does no I/O (`crates/forge-core/src/lib.rs:1-2`). | Called by forge-server |
| HTML routes (`web/mod.rs`, `web/pages.rs`, `web/sig.rs`, `web/settings.rs`) | Session-authenticated UI: forms, CSRF, permission checks, minijinja rendering | PostgreSQL, job queue, `forge-core`, update staging files |
| JSON API (`api.rs`) | Bearer-token or session reads; one write endpoint (`POST /api/v1/findings`) | PostgreSQL |
| Job workers and scheduler (`jobs.rs`) | 3 workers claim jobs from the `jobs` table; a scheduler enqueues periodic work every 600 s | CVE feeds, Docker, FortiWeb, AI providers, SATOM |
| Integrations (`cve.rs`, `lab.rs`, `fortiweb.rs`, `ai.rs`, `satom.rs`) | Outbound I/O | External systems (below) |
| Update runner (`update.rs::run_pending`) | Verifies a staged package as root, backs up the DB, installs, restarts, health-checks, rolls back if anything fails | Filesystem, `systemctl`, `scripts/backup.sh`, `/healthz` |
| PostgreSQL | All persistent state. Migrations run at startup. | — |

The module map with dependencies is generated at [/docs/dev/modules](/docs/dev/modules).

## Diagram A: system architecture and authentication boundaries

```mermaid
flowchart LR
  subgraph Clients
    B((Browser user))
    T((API client / Pentest))
  end
  subgraph Edge
    P[Reverse proxy<br/>TLS termination]
    N[nginx :8080<br/>deployment/nginx-forge.conf]
  end
  subgraph Proc["forge serve, user forge, 127.0.0.1:8090"]
    MW[Router layers<br/>body limit · security headers · trace]
    WEB[HTML routes<br/>session cookie + CSRF + permission]
    API["/api/v1<br/>Bearer token or session"]
    JOBS[Job workers x3 + scheduler]
    CORE[forge-core<br/>pure logic]
  end
  DB[(PostgreSQL forge)]
  FS[("/var/lib/forge<br/>update-staging · update-requests · update-status · lab · backups")]
  KEY["/etc/forge<br/>forge.toml · secret.key · update-keys"]
  RUN[forge update-run<br/>root, oneshot]
  DOCK[Docker daemon<br/>lab containers --network none]
  KEV[CISA KEV]
  EPSS[FIRST EPSS]
  NVD[NVD API 2.0]
  FWB[Lab FortiWeb<br/>REST, pinned fingerprint]
  AIP[AI providers<br/>ollama · openai-compatible · anthropic]
  SAT[SATOM /api/v1<br/>read token, pinned fingerprint]

  B -->|HTTPS| P --> N --> MW
  T -->|HTTPS Bearer forge_id_secret| P
  MW --> WEB
  MW --> API
  WEB --> CORE
  API --> CORE
  WEB --> DB
  API --> DB
  WEB -->|stage package, write request JSON| FS
  JOBS --> DB
  JOBS --> CORE
  JOBS -->|docker CLI| DOCK
  JOBS -->|HTTPS| KEV
  JOBS -->|HTTPS| EPSS
  JOBS -->|HTTPS, ~6.5 s gap| NVD
  JOBS -->|HTTPS, invalid certs accepted after pin check| FWB
  JOBS -->|HTTP or HTTPS| AIP
  JOBS -->|HTTPS WebPKI + pin check| SAT
  Proc -->|reads| KEY
  FS -->|forge-updater.path| RUN
  RUN -->|systemctl restart forge, GET /healthz| Proc
  RUN -->|reads update-keys| KEY
```

Authentication boundaries, as the code implements them:

| Boundary | Control | Evidence |
|---|---|---|
| Internet → FORGE | TLS ends at your reverse proxy. nginx listens on :8080 without TLS: allow only the proxy to reach it. | `deployment/nginx-forge.conf:1-4` |
| Browser → HTML routes | Cookie `forge_session` (random 32 bytes, only its SHA-256 is stored, 12 h expiry, HttpOnly, SameSite=Lax, Secure by default). Every POST checks the per-session CSRF token in constant time. | `crates/forge-server/src/auth.rs:17-18`, `:88-105`, `:163-165` |
| API client → `/api/v1` | `Authorization: Bearer forge_<id>_<secret>`. The secret's SHA-256 is compared in constant time. A read-scoped token holds no permission. A session can also be used, but then writes need `X-CSRF-Token`. | `crates/forge-server/src/auth.rs:124-137`, `:145-147`; `crates/forge-server/src/api.rs:27-41` |
| Admin-only areas | `need_admin()` = level admin **and** a browser session (API tokens are refused) | `crates/forge-server/src/auth.rs:157-159` |
| forge (user) → root | The only channel is a JSON request file. The root runner re-verifies the Ed25519 signature against the root-owned `/etc/forge/update-keys`. **Caveat:** the `forge` user is in the `docker` group, which is root-equivalent. | `crates/forge-server/src/update.rs:127-150`, `:332-345`; `deployment/forge.service:10` |
| FORGE → lab FortiWeb / SATOM | TLS leaf fingerprint pinned (SHA-256 via `openssl s_client`) | `crates/forge-server/src/fortiweb.rs:29-37`, `:46-49`; `crates/forge-server/src/satom.rs:87-91` |

## How components communicate

- **In-process calls.** Handlers call `forge-core` directly and enqueue background work through `jobs::enqueue`/`enqueue_once`. Those functions only INSERT rows into `jobs` (`crates/forge-server/src/jobs.rs:10-23`). Nothing waits for a job to finish. The UI shows progress by reading the tables (`/jobs`, `/runs/{id}`, `/ai/tasks/{id}`).
- **Database as the work queue.** Workers claim rows with `UPDATE … WHERE id = (SELECT … FOR UPDATE SKIP LOCKED LIMIT 1)` (`crates/forge-server/src/jobs.rs:47-51`).
- **Filesystem as the channel between the web process and root.** The web process writes `update-requests/<id>.json` and `update-status/<id>.json`. The root runner consumes the request and rewrites the status file. The browser polls `GET /settings/update/status/{id}` (`crates/forge-server/src/update.rs:248-259`; `static/forge.js:55-74`).
- **Child processes.** `docker` (lab), `openssl` through `bash -c` (TLS fingerprints, host validated first), `tar` (update packages), `systemctl` (runner and update page), `bash scripts/backup.sh` (runner) (`crates/forge-server/src/lab.rs:43-47`; `crates/forge-server/src/fortiweb.rs:29-32`; `crates/forge-server/src/update.rs:189-207`, `:325-329`, `:419-423`).
- **Outbound HTTP.** Uses one shared `reqwest` client with rustls, a 120 s default timeout and User-Agent `FORGE/<version>` (`crates/forge-server/src/main.rs:45`). The lab FortiWeb client is a separate client that accepts invalid certificates (`crates/forge-server/src/fortiweb.rs:52`).

## Data movement (summary)

Details per flow, including tables and validation points, are in [FORGE_DATA_FLOW](FORGE_DATA_FLOW.md).

1. Feeds → `cves`, `cve_raw`, `cve_history` (trigger), `source_syncs`.
2. Humans and AI → `research_cases`, `research_notes`, `signatures`, `signature_versions`, `test_cases`.
3. Lab → `validation_runs` (evidence per case) → system lifecycle transitions in `signature_transitions`.
4. FortiWeb probe → `capability_profiles` (`source_kind='probe'`). Push test → `compat_results`.
5. Review → `reviews`. Package build → `packages` (immutable) → signatures move to `published`.
6. SATOM → `integrations`, `devices`.
7. Every state-changing action → `audit_log`.

## External systems

| System | Direction | Protocol / auth | Failure behaviour | Evidence |
|---|---|---|---|---|
| CISA KEV | in | HTTPS GET of the full JSON catalogue, 60 s timeout | Sync row marked failed; job retried | `crates/forge-server/src/cve.rs:12`, `:31-69` |
| FIRST EPSS | in | HTTPS GET in batches of 100 CVEs, 1.1 s pause per batch | Sync row marked failed; job retried | `crates/forge-server/src/cve.rs:84-105` |
| NVD API 2.0 | in | HTTPS, no API key, process-wide 6.5 s gap | 403/429 → "rate-limited" (retryable). An unknown CVE is a `fatal:` error and the CVE is marked as fetched. | `crates/forge-server/src/cve.rs:16-17`, `:145-155` |
| SATOM | in (read only) | HTTPS, Bearer `fmk_…` token (tokens with the `admin` scope are refused), fingerprint pin | Integration state `degraded` / `auth_failed` / `trust_error` | `crates/forge-server/src/satom.rs:43-59`, `:80-116` |
| Lab FortiWeb | out (writes `forge-probe-*` / `forge-pt-*` objects, then deletes them) | HTTPS REST `/api/v2.0`, Authorization = base64 JSON of the credentials, fingerprint pin | Job fails; a changed fingerprint is `fatal:` | `crates/forge-server/src/fortiweb.rs:40-65` |
| Docker (local) | out | `docker` CLI as user `forge` (member of the `docker` group) | Run stored with status `error` | `crates/forge-server/src/lab.rs:43-47`; `scripts/install.sh:12` |
| AI providers | out | Ollama `/api/chat`, OpenAI-compatible chat API (`/v1/chat/completions` or the gateway's own path; API key or OAuth 2.0 client credentials), Anthropic `/v1/messages`. Keys are decrypted from `ai_providers.api_key_enc`. Hosted providers are refused unless `ai.allow_hosted` is set. | Task re-queued, or failed on `fatal:` | `crates/forge-server/src/ai.rs:45-72`, `:181-182` |
| Pentest (optional) | in | `POST /api/v1/findings` with a write-scoped token and `research.edit` | 4xx JSON errors | `crates/forge-server/src/api.rs:151-173` |

## Deployment and execution

- Configuration: `/etc/forge/forge.toml` (overridden by `FORGE_CONFIG`), parsed into `state::Config` (`crates/forge-server/src/state.rs:18-49`). `scripts/install.sh` writes it with mode 0640 root:forge, together with `forge-test.toml` for the disposable `forge_test` database (`scripts/install.sh:35-52`).
- Secrets on disk: `/etc/forge/secret.key` (32 random bytes, 0640 root:forge) is the XChaCha20-Poly1305 key for every secret stored in the DB. `/etc/forge/db.password` is 0640 root:forge. `/etc/forge/update-keys` holds the update trust anchor and must be root-owned and not group/world-writable (`scripts/install.sh:17-26`, `:61-62`; `crates/forge-server/src/update.rs:129`).
- Database: local PostgreSQL. The role `forge` owns the databases `forge` and `forge_test` (`scripts/install.sh:28-33`).
- Startup and runtime behaviour: see [FORGE_EXECUTION_FLOW](FORGE_EXECUTION_FLOW.md).

### Diagram G: deployment

```mermaid
flowchart TB
  U((Users / API clients)) -->|HTTPS| PX[Reverse proxy<br/>TLS termination]
  subgraph HOST[Server]
    NG[nginx :8080<br/>client_max_body_size 8m<br/>128m for /settings/update/upload<br/>/static/ served from /opt/forge/static]
    subgraph SD[systemd]
      FS1[forge.service<br/>User=forge, SupplementaryGroups=docker<br/>ExecStart=/usr/local/bin/forge serve<br/>NoNewPrivileges, PrivateTmp, UMask=0027]
      UP[forge-updater.path<br/>PathExistsGlob=/var/lib/forge/update-requests/*.json]
      US[forge-updater.service<br/>Type=oneshot, User=root<br/>ExecStart=/usr/local/bin/forge update-run]
    end
    APP[forge serve<br/>127.0.0.1:8090]
    PG[(PostgreSQL 127.0.0.1:5432<br/>DBs forge, forge_test)]
    DK[Docker daemon<br/>lab containers]
    DATA["/var/lib/forge 0750 forge<br/>lab · test-results · backups<br/>update-staging · update-requests · update-status"]
    WORK["/var/lib/forge-update 0700 root"]
    ETC["/etc/forge 0750 root:forge"]
    OPT["/opt/forge<br/>templates · static · docs · scripts · deployment"]
  end
  PX -->|HTTP| NG -->|proxy_pass| APP
  FS1 --> APP
  APP --> PG
  APP -->|docker CLI| DK
  APP --> DATA
  APP -->|reads| ETC
  APP -->|reads templates, docs| OPT
  DATA -. request file .-> UP --> US
  US --> WORK
  US -->|backup.sh, install trees, systemctl restart forge| OPT
  US --> FS1
```

Evidence: `deployment/forge.service:7-19`, `deployment/forge-updater.path:5-7`, `deployment/forge-updater.service:5-11`, `deployment/nginx-forge.conf:2-30`, `scripts/install.sh:11-15`, `:35-73`. The hostname `forge.example.com` is the default `base_url` (`crates/forge-server/src/state.rs:39`).

Operational entry points:

| Action | Command | Evidence |
|---|---|---|
| Install / upgrade from source on the CT | `bash scripts/install.sh` | `scripts/install.sh` |
| Rebuild and restart after a code change | `bash scripts/redeploy.sh` | `scripts/redeploy.sh:4-10` |
| Full test run, result recorded for the Documentation Center | `bash scripts/run-tests.sh` | `scripts/run-tests.sh:11-23` |
| Backup / dry-run restore | `scripts/backup.sh [dest]`, `scripts/restore.sh <archive> [db] [--i-mean-it]` | `scripts/backup.sh`, `scripts/restore.sh:10` |
| Signed update package | `scripts/build-update.sh [key] [out]` → upload in Settings › Software update | `scripts/build-update.sh`; [FORGE_SOFTWARE_UPDATE](FORGE_SOFTWARE_UPDATE.md) |
| CLI subcommands | `serve · migrate · user-add · lab-fortiweb · provider-add · job · update-run · update-keygen · update-sign · docs-inventory · docs-snapshot` | `crates/forge-server/src/main.rs:159` |

## Related documents

[FORGE_EXECUTION_FLOW](FORGE_EXECUTION_FLOW.md) · [FORGE_DATA_FLOW](FORGE_DATA_FLOW.md) · [FORGE_DATABASE_DESIGN](FORGE_DATABASE_DESIGN.md) · [FORGE_DEVELOPER_GUIDE](FORGE_DEVELOPER_GUIDE.md) · [processes](/docs/dev/processes)
