<!-- group: 2 · API & data -->
# Database design

PostgreSQL 15, database `forge`, migrations in `migrations/` (applied automatically at start, tracked in `_sqlx_migrations`). Live column list: Documentation → **Schema** (generated from `information_schema`).

```mermaid
erDiagram
  direction LR
  cves ||--o{ cve_history : "changes"
  cves ||--o{ cve_raw : "NVD, verbatim"
  cves ||--o{ coverage : covered
  cves ||--o{ research_case_cves : in
  research_cases ||--o{ research_case_cves : links
  research_cases ||--o{ research_notes : notes
  research_cases ||--o{ signatures : origin
  signatures ||--o{ signature_versions : versions
  signatures ||--o{ signature_transitions : lifecycle
  signatures ||--o{ reviews : approvals
  signatures ||--o{ test_cases : corpus
  signatures ||--o{ validation_runs : runs
  signatures ||--o{ compat_results : "device accepts"
```

Access, AI, packages and integrations:

```mermaid
erDiagram
  direction LR
  users ||--o{ sessions : has
  users ||--o{ api_tokens : owns
  ai_providers ||--o{ ai_tasks : runs
  ai_agents ||--o{ ai_tasks : does
  ai_tasks ||--o{ ai_tasks : delegates
  signing_keys ||--o{ packages : signs
  integrations ||--o{ devices : inventory
```

## Users and access (migration 0003)

`migrations/0003_access_levels.sql` replaces the old roles with two levels and per-user permissions:

| Column | Type | Meaning |
|---|---|---|
| `users.role` | text, CHECK `role IN ('admin','operator')` | Access level. The old `researcher`, `reviewer` and `viewer` users were converted to `operator`. |
| `users.permissions` | `text[] NOT NULL DEFAULT '{}'` | Operator permission keys (`area.action`, catalogue in `forge_core::access`). Ignored for admins, who hold all keys. Unknown or admin-only keys grant nothing (`access::effective`). Migration mapping: researcher → `cves.manage, research.edit, signatures.edit, signatures.validate, lab.probe, coverage.edit, ai.run`; reviewer → `signatures.review, packages.manage`; viewer → none. |
| `users.last_login_at` | `timestamptz` (nullable) | Set on every successful login (`auth::login`). Shown in Settings › Users. |

Migrations in this release: `0001_init.sql`, `0002_benign_baseline.sql` (24 seeded benign test cases, corpus `benign-baseline`), `0003_access_levels.sql`. All migrations must be additive: a rolled-back binary runs on the newer schema because the migrator ignores unknown migrations (`set_ignore_missing(true)`).

## Accountability (migration 0024)

- `engagements.authorised_until`: the end of the authorisation. A missing value counts as expired.
- `audit_log.prev_hash`, `audit_log.hash`: SHA-256 of the row together with the hash of the row before. The trigger `audit_chain` fills them, one writer at a time. `audit_append_only` refuses UPDATE, DELETE and TRUNCATE. `audit::verify` recomputes the chain.
- A row removed from the end leaves the chain intact: compare the last hash with the service log or a backup.

## Knowledge base (migration 0023)

`knowledge`: one row per passage (`source`, `ref`, `title`, `href`, redacted `body`, `hash`, `embedding real[]` with its `model`, generated `tsv`). It is derived data: emptying it only costs a re-index. `ai_chat_messages.sources` keeps the title and link of the passages given to ATLAS for each answer.

## Integrity rules enforced by the database

- `packages_immutable` rule: envelope and sha256 can never be updated (verified by the end-to-end test).
- `cve_track_changes` trigger: every change of KEV status, CVSS, description, CWE, classification or due date is stored in `cve_history`.
- CHECK constraints on most state columns (user level `admin|operator`, research status/confidence, job/run/task status, review decisions, coverage states, test-case kind/method/path, CVE id format, slugs, usernames). Exception: `signatures.state` and `signature_transitions.from_state/to_state` have **no** CHECK; lifecycle states are validated in code (`forge_core::lifecycle::State::parse`).
- `signature_rule_ids` sequence (from 9 200 001) gives each signature a stable SecLang rule id.
- Secrets are only ever stored as XChaCha20-Poly1305 ciphertext (`api_key_enc`, `token_enc`, `private_key_enc`, lab password in `settings`); sessions and API tokens store SHA-256 hashes.

## Backup / restore

`scripts/backup.sh` (pg_dump -Fc + secret key + config, 0600 tarball) · `scripts/restore.sh <archive>` restores into `forge_restore_check` by default (dry run); production restore needs `restore.sh <archive> forge --i-mean-it`. Verified 2026-12-20: restore row counts matched production (1861 CVEs, 1 signature, 1 package, 74 audit rows).
