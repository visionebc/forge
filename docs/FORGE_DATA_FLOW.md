<!-- group: 1 · Architecture -->
# Data flow

This page traces how data enters FORGE, where it is validated, how it is transformed, which tables it touches, and what leaves the system. Column-level detail: [tables](/docs/dev/tables). Per-function SQL: [functions](/docs/dev/functions).

## Diagram D: major flows

```mermaid
flowchart LR
  subgraph IN[Inputs]
    KEV[CISA KEV JSON]
    EPSS[FIRST EPSS API]
    NVD[NVD API 2.0]
    HUM[Human forms]
    PEN[POST /api/v1/findings]
    AIR[AI provider reply]
    FWB[Lab FortiWeb REST]
    SAT[SATOM /api/v1]
  end
  subgraph CORE[forge-core]
    MIT[mitigation::classify]
    SIG[Signature::from_json<br/>validate]
    ADP[adapters::seclang / fortiweb]
    MET[metrics::summarize<br/>Summary::passes]
    LC[lifecycle::check]
    PKG[package::seal / verify]
    RED[redact]
  end
  subgraph DB["PostgreSQL"]
    T1[cves · cve_raw · cve_history · source_syncs]
    T2[research_cases · research_case_cves · research_notes]
    T3[signatures · signature_versions · signature_transitions · reviews · test_cases]
    T4[validation_runs]
    T5[capability_profiles · compat_results]
    T6[ai_tasks · ai_agents · ai_providers]
    T7[packages · signing_keys]
    T8[integrations · devices]
    T9[coverage]
    AUD[audit_log]
  end
  KEV --> T1
  EPSS --> T1
  NVD --> T1
  T1 --> MIT --> T1
  HUM --> T2
  PEN --> T2
  HUM --> SIG --> T3
  T3 --> ADP --> LAB[Docker lab] --> MET --> T4
  T4 --> LC --> T3
  FWB --> T5
  T5 --> ADP
  T1 --> RED
  T2 --> RED
  T3 --> RED
  RED --> AIP[AI provider]
  AIP --> AIR --> T6
  T6 -->|human accept| SIG
  T6 -->|human accept| T2
  T3 -->|approved only| PKG --> T7
  T7 -->|download / API| OUT[Envelope JSON<br/>manual import to WAF]
  SAT --> T8
  HUM --> T9
  T3 -. every change .-> AUD
  T7 -. every change .-> AUD
  T8 -. sync .-> AUD
```

## Flow 1: CVE feed ingest → classification

| Stage | What happens | Validation point | Tables | Evidence |
|---|---|---|---|---|
| Start sync | INSERT a provenance row with source and URL | — | `source_syncs` | `crates/forge-server/src/cve.rs:23-25` |
| KEV fetch | GET the full catalogue (60 s timeout, `error_for_status`). The `vulnerabilities` array must exist. | Each `cveID` must match `^CVE-\d{4}-\d{4,}$`, otherwise it is skipped. The DB enforces the same regex as a CHECK. | `cves` upsert in **one transaction**. The description and CWEs from KEV are kept only until NVD data exists. `sources` gets `kev` added. | `crates/forge-server/src/cve.rs:31-61`; `migrations/0001_init.sql:53` |
| History | A `BEFORE UPDATE` trigger stores old and new values of kev, cvss_score, cvss_vector, description, mitigation_class, cwes and kev_due_date whenever any of them changes | — | `cve_history` | `migrations/0001_init.sql:93-107` |
| Classification | `reclassify` reruns `mitigation::classify(cwes, description)` for every CVE with `mitigation_source='heuristic'` and writes only real changes. Human classifications are never overwritten. | Class enum, confidence at most `medium` | `cves` | `crates/forge-server/src/cve.rs:72-82`; `crates/forge-core/src/mitigation.rs:52-91` |
| EPSS | Chained after KEV. Batches of 100 IDs. Values are parsed as f64 and left NULL when unparseable. | — | `cves` (epss, epss_percentile, epss_date, sources) | `crates/forge-server/src/cve.rs:66`, `:84-105` |
| NVD | One CVE per call with a process-wide 6.5 s spacing. Picks the CVSS metric v4.0 > v3.1 > v3.0 > v2 (Primary first). CWEs are deduplicated. Vulnerable CPE ranges are reduced to `affected`. The raw `cve` object is stored verbatim. | `valid_cve_id`, otherwise `fatal:`. 403/429 → retryable "rate-limited". An empty result marks the CVE as fetched and fails with `fatal:`. | `cves`, `cve_raw`, then classification if heuristic | `crates/forge-server/src/cve.rs:107-183` |
| Human override | `POST /cves/{id}/classify` with a whitelisted class and at least 10 characters of evidence; the username is appended. Choosing `heuristic` hands the CVE back to the heuristic and reruns `reclassify`. | Whitelist, evidence length; `cves.manage` | `cves`, `audit_log` | `crates/forge-server/src/web/pages.rs:149-164` |
| Finish | `source_syncs.finished_at`, `ok`, `summary` (or the error text) | — | `source_syncs` | `crates/forge-server/src/cve.rs:26-29`, `:65-68` |

Outputs: the CVE list and detail pages, `GET /api/v1/cves[/{id}]`, AI context. Error handling: a failed KEV/EPSS sync records `ok=false` with the error and returns `Err`, so the job retries (`crates/forge-server/src/cve.rs:65-68`, `:103-104`). `nvd_enrich` stops at the first rate-limit error and records `ok = (failed == 0)` (`:185-197`).

## Flow 2: Signature document → validation → rendering → lab run → metrics → lifecycle

```mermaid
stateDiagram-v2
  [*] --> draft : create (human) / generated (AI accepted)
  draft --> research
  research --> generated
  generated --> draft
  draft --> testing : system (run starts)
  research --> testing : system
  generated --> testing : system
  failed --> testing : system
  validated --> testing : system
  testing --> validated : system (Summary::passes)
  testing --> failed : system
  failed --> draft : signatures.edit
  validated --> pending_approval : signatures.edit + passed run (release gate)
  validated --> draft : signatures.edit
  pending_approval --> approved : signatures.review, not author
  pending_approval --> draft : signatures.review (reject)
  approved --> published : system (package build)
  published --> deprecated : signatures.review
  approved --> revoked : signatures.review
  published --> revoked : signatures.review
  deprecated --> revoked : signatures.review
```

(`crates/forge-core/src/lifecycle.rs:72-102`. Every gated transition among draft/research/generated is allowed with `signatures.edit`. Any edit creates a new version in `draft`, `crates/forge-server/src/web/sig.rs:55-70`.)

| Stage | What happens | Validation point | Tables | Evidence |
|---|---|---|---|---|
| Input | The JSON document comes from the form (`doc`), an accepted AI artifact, or `EXAMPLE` | `serde_json::from_str` (flash on error) → `Signature::from_json`: unknown fields rejected, schema `forge.signature/1`, name 3–120 printable chars, 1–16 conditions, no mix of request and response targets, `header_name` only with `target=header` (`[A-Za-z0-9-]{1,64}`), value 1–8192 bytes without control characters, PCRE2 compile for `rx`, integers for gt/lt, no duplicate transforms, references must be CVE/CWE/http(s) URLs. Slug `^[a-z0-9-]{3,40}$` (code and DB CHECK). | — | `crates/forge-core/src/signature.rs:135-203`; `crates/forge-server/src/web/sig.rs:36-38`, `:90-99` |
| Persist | `signatures` and version 1 in one transaction. New versions: `current_version+1`, state → `draft`, plus a transition row. Revoked signatures are frozen. | `lifecycle::can_edit` | `signatures`, `signature_versions`, `signature_transitions`, `audit_log` | `crates/forge-server/src/web/sig.rs:40-70` |
| Test corpus | Test cases are added per signature. The `benign-baseline` corpus (seeded by migration 0002) is included in every run. | kind whitelist, path starts with `/`, method length ≥ 3 (DB CHECK `^[A-Z]{3,10}$`), headers must be a JSON object | `test_cases` | `crates/forge-server/src/web/sig.rs:220-240`; `migrations/0001_init.sql:243-244`; `migrations/0002_benign_baseline.sql` |
| Rendering | `adapters::seclang` builds one SecRule, or a chain of SecRules for several conditions, at phase 2 or 4. Coraza rejects PCRE-only constructs. FortiWeb renderings run against each stored profile. `unsupported` non-empty ⇒ not exportable. | Odd trailing backslash → unsupported | (computed on demand) | `crates/forge-core/src/adapters.rs:74-147`, `:180` |
| Run request | `POST /signatures/{id}/validate` (engine modsecurity or coraza) → `validation_runs` row with the image from config → `validate` job | `signatures.validate` | `validation_runs`, `jobs`, `audit_log` | `crates/forge-server/src/web/sig.rs:201-209`; `crates/forge-server/src/lab.rs:54-62` |
| Lab execution | The current version goes to `testing`. Response-direction signatures are refused (`fatal:`). The corpus needs at least one positive and one negative case. `rules.conf` = preamble + rendered text. The container runs with `--network none --read-only`, tmpfs, 256 MB, 1 CPU, 64 pids, `no-new-privileges`, rules mounted read-only. Every case is sent by `curl` inside the container. | Any case with HTTP 0 or ≥ 500 aborts the run (untrustworthy). 400 = `PARSER_REJECTED`, excluded from the metrics. 403 = blocked. | `validation_runs` (status, summary, evidence, error, rule_text, image_id, corpus_size) | `crates/forge-server/src/lab.rs:77-198` |
| Metrics | TP/TN/FP/FN, precision, recall, F1, p50/p95/max latency | `Summary::passes` = fp = 0 ∧ fn = 0 ∧ tp > 0 ∧ tn > 0 | — | `crates/forge-core/src/metrics.rs:27-67` |
| Lifecycle | passes → `validated`, otherwise `failed` (system transition), only if the run's version is still current | `transition_system` skips transitions `lifecycle::check` would refuse | `signatures`, `signature_transitions`, `audit_log` | `crates/forge-server/src/lab.rs:64-75`, `:102-105` |
| Release gate | Asking for `pending_approval` needs a `passed` run for the current version | SQL EXISTS check | — | `crates/forge-server/src/web/sig.rs:168-171` |
| Review | approve → `approved` (reviewer must not be the version's author); reject → `draft`, comment of at least 5 characters | `signatures.review`, `lifecycle::check(... is_author)` | `reviews`, `signatures`, `signature_transitions` (one transaction) | `crates/forge-server/src/web/sig.rs:179-199` |

Error handling: errors inside `execute` become run status `error`, with the redacted message and the last 40 lines of the engine log. The container is removed and the directory deleted on every normal path (`crates/forge-server/src/lab.rs:97-98`, `:147-152`).

## Flow 3: FortiWeb probe → capability profile (and push test)

| Stage | What happens | Validation point | Tables | Evidence |
|---|---|---|---|---|
| Lab configuration | Admin enters host, user, password and VDOM. The TLS fingerprint is read and pinned, the password sealed with SecretBox, and `GET system/status` confirms the credentials. | `safe_host` (alnum . - :), non-empty credentials, `need_admin` | `settings['lab.fortiweb']`, `audit_log` | `crates/forge-server/src/web/sig.rs:304-328`; `crates/forge-server/src/fortiweb.rs:24-37` |
| Connect | Each job reloads the settings, decrypts the password, and compares the live fingerprint with the pin. A mismatch is `fatal:`. | Fingerprint equality | — | `crates/forge-server/src/fortiweb.rs:40-54` |
| Probe | Reads the firmware string. Deletes leftover `forge-probe-*` rules. Finds the regex length limit with exponential then binary search (64 … 65536). Tests every construct in `CONSTRUCTS`, every documented request target, and the maximum number of conditions (cap 64). Every write is verified by readback; a 200 alone is not trusted. | `add_condition` readback must contain the exact expression | — | `crates/forge-server/src/fortiweb.rs:98-169` |
| Store | Profile = built-in FortiWeb profile overridden with the measured values, keyed by the exact firmware string, `source_kind='probe'`. The step log is kept as `evidence`. | — | `capability_profiles`, `audit_log` | `crates/forge-server/src/fortiweb.rs:171-183` |
| Push test | Renders the current version with the measured profile for the lab's firmware. If exportable, creates `forge-pt-<slug>`, adds each condition with readback, then deletes it. | No measured profile → recorded as not ok | `compat_results` (`check_kind='device_accept'`), `audit_log` | `crates/forge-server/src/fortiweb.rs:194-235` |

Outputs: the capability pages; FortiWeb renderings in the signature view, in packages and in SATOM device matching (`EXISTS … capability_profiles … source_kind IN ('probe','pack','manual')`, `crates/forge-server/src/web/pages.rs:449-451`).

## Flow 4: AI task → proposal → human accept → artifact

| Stage | What happens | Validation point | Tables | Evidence |
|---|---|---|---|---|
| Request | `POST /ai/run`: agent, subject (cve / research / signature), optional instruction, optional provider | `ai.run`; subject type whitelist; `agents::get` must know the agent (`fatal:` otherwise) | `ai_tasks` (prompt_hash), `jobs`, `audit_log` | `crates/forge-server/src/web/pages.rs:343-353`; `crates/forge-server/src/ai.rs:148-157` |
| Policy | Load the provider (enabled, default first). A hosted provider is refused unless `settings['ai.allow_hosted']` is true (`fatal:`). | — | `ai_providers`, `settings` | `crates/forge-server/src/ai.rs:35-43`, `:180-182` |
| Context | A fixed SQL projection per subject type (no secret columns). Serialised, then passed through `redact`. The instruction is redacted too. Context is wrapped in `<untrusted>…</untrusted>`. The system prompt is `POLICY` + the agent prompt. | `redact` patterns: private keys, Bearer, `password=`-style pairs, `fmk_`, `forge_` tokens, `sk-` keys, AWS keys | — | `crates/forge-server/src/ai.rs:120-146`, `:185-189`; `crates/forge-core/src/redact.rs:7-33` |
| Model call | Ollama / OpenAI-compatible / Anthropic, temperature 0.2 (Anthropic: `max_tokens` 4096) | HTTP status checked | — | `crates/forge-server/src/ai.rs:45-72` |
| Parse | `signature` → first JSON object, then `Signature::from_json`. `tests` → JSON array, then `validate_tests`. `plan` → JSON object, then `validate_plan` (1–5 tasks, known agents, no ATLAS self-delegation). `note` → text only. | Problems are stored in `artifact_issues` | `ai_tasks` (output, artifact, artifact_issues, tokens, duration, redaction count) | `crates/forge-server/src/ai.rs:193-213`, `:227-256` |
| Review | `POST /ai/tasks/{id}/review`. Only `succeeded` + `pending` tasks qualify. Reject → `rejected`. Accept is refused when `artifact_issues` is non-empty. | `ai.run`; status and issue checks | — | `crates/forge-server/src/web/pages.rs:377-391` |
| Apply | note + research → `research_notes` (`ai-accepted`). signature + signature subject → `new_version` authored by the accepting human (draft). signature + other subject → `create_signature` in state `generated` with the slug from the form. tests → `test_cases` (`ai-accepted`). plan → child `ai_tasks` for each delegated agent. | `Signature::from_json` again inside `new_version` / `create_signature`; DB CHECKs on test cases | `research_notes`, `signatures`, `signature_versions`, `test_cases`, `ai_tasks`, `audit_log` | `crates/forge-server/src/web/pages.rs:393-440` |

The accepting human becomes the author of the version, so separation of duties prevents that person from approving it (`crates/forge-server/src/web/pages.rs:404`; `crates/forge-core/src/lifecycle.rs:98-99`). Error handling: retryable errors set `ai_tasks.status='queued'` and the job retries; `fatal:` errors set `failed` (`crates/forge-server/src/ai.rs:218-223`).

## Flow 5: Package build → signature → verify

| Stage | What happens | Validation point | Tables | Evidence |
|---|---|---|---|---|
| Request | `POST /packages`: name, version, repeated `sig` IDs (the urlencoded body is parsed by hand) | CSRF, `packages.manage`, name and version non-empty, IDs must parse as UUIDs | — | `crates/forge-server/src/web/sig.rs:339-353` |
| Entries | For each signature: state must be `approved` or `published`. Stores the canonical doc, SecLang renderings for ModSecurity and Coraza, FortiWeb renderings for every measured profile, finished validation runs, compatibility results and approvals for that version. | `Signature::from_json` | reads `signatures`, `signature_versions`, `capability_profiles`, `validation_runs`, `compat_results`, `reviews` | `crates/forge-server/src/packages.rs:36-63` |
| Seal | Manifest `forge.package/1` with `expires_at` = now + 365 days. Canonical bytes = `serde_json::to_vec` (sorted keys). Ed25519 signature with the active key. An administrator creates the key; its private half is a file sealed with SecretBox (`<data_dir>/signing/`), never a database value. | — | `signing_keys`, `packages` (immutable rule on envelope/sha256) | `crates/forge-server/src/packages.rs:16-29`, `:64-80`; `crates/forge-core/src/package.rs:14-42`; `migrations/0001_init.sql:295-296` |
| Publish | Each packaged signature moves `approved → published` (system transition) | `transition_system` | `signatures`, `signature_transitions`, `audit_log` | `crates/forge-server/src/packages.rs:82-86` |
| Verify | Schema, sha256 of the canonical manifest, key ID must be in `signing_keys` and not revoked (never the embedded public key alone), Ed25519 verification, expiry. A revoked package (by sha256) is always invalid. | — | reads `signing_keys`, `packages` | `crates/forge-core/src/package.rs:52-83`; `crates/forge-server/src/packages.rs:90-100` |

Outputs: `GET /packages/{id}/download` (audited), `GET /api/v1/packages/{id}`, `POST /api/v1/packages/verify`, `POST /packages/verify` (`crates/forge-server/src/web/sig.rs:383-410`; `crates/forge-server/src/api.rs:130-141`).

## Flow 6: SATOM sync → devices

| Stage | What happens | Validation point | Tables | Evidence |
|---|---|---|---|---|
| Inspect | Admin submits the base URL and a token. `https://` and a base URL without a path are required. The token must start with `fmk_`. The fingerprint of `host:443` is read. `GET /api/v1/ping` must return 200 and `ok=true`. Tokens with the `admin` scope are refused. | `need_admin`, CSRF | `settings['pairing.<user id>']` (token sealed, 10-min expiry), `audit_log` | `crates/forge-server/src/web/pages.rs:456-469`; `crates/forge-server/src/satom.rs:26-59` |
| Confirm | The pending entry is deleted first. The decision must be `confirm` and not expired. The fingerprint is read again and must be unchanged. | Fingerprint equality | `integrations` (token sealed, fingerprint pinned), `audit_log`, `jobs` | `crates/forge-server/src/web/pages.rs:471-487`; `crates/forge-server/src/satom.rs:61-73` |
| Sync | Skip when disabled or the token is erased. Decrypt the token. Check the pin: on change set `trust_error` and fail with `fatal:`; on a connection error set `degraded`. `GET /api/v1/appliances`: 401/403 → `auth_failed` (`fatal:`), other non-200 → `degraded`. | Pin, HTTP status | `devices` (all marked `present=false`, then each appliance upserted `present=true` with its raw JSON), `integrations` state/latency, all in one transaction; `audit_log` | `crates/forge-server/src/satom.rs:80-116` |
| Revoke | Token erased, integration disabled, state `disconnected` | `need_admin` | `integrations`, `audit_log` | `crates/forge-server/src/web/pages.rs:497-504` |

Outputs: the device list in Settings › Integrations, with a "measured" flag when a probe/pack/manual profile exists for the device's exact firmware (`crates/forge-server/src/web/pages.rs:445-454`). No data is sent to SATOM apart from the GET requests (`crates/forge-server/src/satom.rs:1-11`).

## Cross-cutting data rules

- **Secrets at rest**: AI keys (`ai_providers.api_key_enc`), SATOM tokens (`integrations.token_enc`), the lab password (`settings['lab.fortiweb'].password_enc`), pending pairing tokens and package signing keys (files in `<data_dir>/signing/`, not in the database since 0.23.2) are XChaCha20-Poly1305 ciphertext with a random nonce (`crates/forge-core/src/secretbox.rs:18-31`). Session IDs and API token secrets are stored as SHA-256 (`crates/forge-server/src/auth.rs:90-91`, `:173-174`).
- **Redaction** runs before data reaches an AI provider and before job/run/task error text is stored (`crates/forge-server/src/jobs.rs:64`; `crates/forge-server/src/lab.rs:97`; `crates/forge-server/src/ai.rs:219`).
- **Audit**: one `audit_log` row per state-changing action through `audit::log` (`crates/forge-server/src/audit.rs:7-12`).
- **Generic settings store**: `settings` (key/JSONB) holds `ai.allow_hosted`, `lab.fortiweb`, `pairing.<user>` and `idem.<key>` (API idempotency keys, honoured for 24 h) (`crates/forge-server/src/api.rs:155-170`).
