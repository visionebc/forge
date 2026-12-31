<!-- group: P · Product -->
# FORGE feature catalogue

One section per page or feature of FORGE 0.2.0. URLs, labels and permission keys are taken from `templates/**`, `crates/forge-server/src/web/*.rs`, `api.rs` and `crates/forge-core/src/access.rs`.

How to read the **Permission** lines:

- **Any user** means any signed-in user, including a read-only operator.
- A key such as `signatures.edit` means the action needs that permission. Admins hold every key.
- **admin** means the admin level *in a browser session*. API tokens are refused.

Buttons and forms for actions you are not allowed to perform are hidden, and the server enforces the same rule. A refused request shows an error page such as "requires the permission signatures.review (…)" or "requires the admin level".

## Global chrome

- **Top bar**:
  - navigation toggle (`☰`, "Toggle navigation")
  - FORGE brand (link to `/`)
  - search box "Search docs, functions, endpoints…" (goes to `/docs/search`)
  - user menu with your username, your level badge, **Profile**, **Documentation**, **Theme** (System / Dark / Light) and **Sign out**
- **Sidebar**: Dashboard · *Research*: CVE intelligence, Research cases · *Engineering*: Signatures, Test corpus, Capabilities & lab · *Release*: Packages, Coverage · *Platform*: AI & agents, Jobs, Audit trail · **Settings** at the bottom (admins only).
- **Footer**: `FORGE v<version> — © <year> Firewall Optimization, Research & Generation Engine · Documentation`.
- **Flash messages**: the result of each action appears at the top of the page that follows.
- **Sign-in** (`/login`):
  - Fields "Username" and "Password", a "Show password" checkbox, and the button "Sign in".
  - After five failed attempts the username is locked for 5 minutes.
  - Sessions expire after 12 hours.
  - **Sign out** ends the session.
- **Legacy redirects**: `/admin` → `/account`, `/integrations` → `/settings/integrations`, `/settings` → `/settings/update`.

## Dashboard

- **Where**: `/` · sidebar **Dashboard** · page title "Executive dashboard".
- **Purpose**: a live overview. Every number is computed from the database on each request, and definitions are in [FORGE_DASHBOARD_METRICS](FORGE_DASHBOARD_METRICS.md).
- **Shows**:
  - Ten KPI tiles: CVEs tracked (with KEV and NVD-enriched counts), New KEV (7 days), Open research cases, Signatures (with pending approval), Validation runs (passed / failed / errored), Signed packages (with revoked), AI proposals awaiting review (with queued/running), Measured firmware profiles (with devices from integrations), Coverage verified by test, Jobs (active, failed in 24 h).
  - Bar lists: "CVEs by mitigation applicability", "Signatures by lifecycle state", "Top vendors in KEV" (top 8).
  - Tables: "Highest-EPSS known-exploited CVEs" (top 8), "False positives / negatives per day (lab runs)" (last 14 days with completed runs, plus a 7-day run count and mean p95 latency), "Data sources" (last KEV/EPSS/NVD sync with ok/failed), "Integrations" (state badge, last OK), "Recent audit events" (10, with a link to "Full audit trail →").
- **Actions**: none (read-only).
- **Permission**: any user.
- **Related**: every module the tiles summarise.

## CVE intelligence

- **Where**: `/cves` · sidebar **Research › CVE intelligence**. Detail page: `/cves/{id}`.
- **Purpose**: the vulnerability catalogue, built from CISA KEV (full catalogue), FIRST EPSS (batched) and NVD API 2.0 (per CVE), with provenance and history.

**Actions on the list:**

| Action | UI | Permission |
|---|---|---|
| Refresh a source | **Sync KEV**, **Sync EPSS**, **Enrich 40 from NVD** ("Sources" card) | `cves.manage` |
| Track one CVE | "Track a specific CVE" → "CVE id" → **Fetch from NVD** | `cves.manage` |
| Search, filter, sort | "Search" (id, vendor, product, text), "KEV" (any / in KEV / not in KEV), "Applicability", "Sort" (EPSS, CVSS, KEV date, CVE id) → **Filter**; 50 per page, **← Prev** / **Next →** | any user |

**Actions on a CVE page:**

| Action | UI | Permission |
|---|---|---|
| Re-fetch NVD | **Refresh from NVD** | `cves.manage` |
| Start research | **Open research case** (opens `/research?cve=<id>#new` with the CVE pre-filled) | shown with `cves.manage`; creating the case needs `research.edit` |
| Override the applicability class | "Override class", "Confidence" (low/medium/high), "Evidence (required for an override)" → **Save classification**; "— back to heuristic —" restores the heuristic | `cves.manage` |
| Record coverage | "Record coverage" link (only when no coverage exists) | the coverage form needs `coverage.edit` |
| Ask an AI agent | "AI assistance" panel (default agent CVE Researcher) | `ai.run` |

**What the CVE page shows**: Description (vendor/product, CVSS with vector, EPSS and percentile, CWE, published/modified, KEV required action, ransomware use, whether the NVD payload is stored verbatim), Mitigation applicability (class, confidence, source, evidence), Affected configurations (NVD CPE ranges), References, Research & coverage, Change history (old/new JSON per change).

**States and badges**:
- KEV badge "KEV <date>", or "Known exploited (KEV, added …, due …)".
- Applicability class badges: `waf mitigable` (green), `ips mitigable` (blue), `application layer` (amber), `vendor patch` (grey), `configuration` (blue), `not network mitigable` (red), `research required` (amber).
- NVD enrichment yes/no. Source result ok/failed/running.

**Business rules**:
- A refresh of a source that is already queued or running is not queued again ("a refresh of that source is already running"). Queued refreshes appear on Jobs.
- CVE ids must match `CVE-YYYY-NNNN…`. Otherwise: "invalid CVE id (CVE-YYYY-NNNN)".
- The NVD public API is rate-limited. After "Fetch from NVD" the message says "~7 s per CVE".
- A manual class override needs a valid class and at least 10 characters of evidence. The evidence is stored with "(by <username>)" appended, and the source becomes `human`.
- The scheduler (every 10 minutes) queues a KEV sync when the last successful one is older than 24 hours. It also queues NVD enrichment, 40 at a time, while any KEV CVE lacks NVD data.
- The page reminds users: "A WAF/IPS rule is a compensating control: it never replaces the vendor patch."

**Related**: Research cases, Coverage, AI & agents, Dashboard.

## Research cases

- **Where**: `/research` · sidebar **Research › Research cases**. Detail page: `/research/{id}`.
- **Purpose**: track one vulnerability investigation.

| Action | UI | Permission |
|---|---|---|
| Create a case | "New research case": "Title", "CVE ids (comma or space separated)", "Summary" → **Create case** | `research.edit` |
| Edit the analysis | "Analysis": "Status", "Confidence", "Summary", "Affected / fixed versions", "Root cause", "Attack preconditions", "Mitigation feasibility (WAF / IPS / patch / config)", "Link more CVEs" → **Save** | `research.edit` |
| Add a note | "Notes" → **Add note** | `research.edit` |
| Start a signature | **New signature for this case** (opens `/signatures/new?case=<id>`) | shown with `research.edit`; creating needs `signatures.edit` |
| Ask an AI agent | "AI assistance" (default agent ATLAS) | `ai.run` |
| Run the PoC on a FortiWeb | "PoC on a FortiWeb": "Where (SATOM deployment)", "Target URL", "Request to prove" → **Run the PoC** / **Run the PoC again** | `research.edit` + `signatures.validate` |
| Approve and close | **Approve & close** (only a *checked* case), optional approval note | `research.close` |

**What the case page shows**: Linked CVEs (with KEV and applicability badges), Signatures from this case (state badge, version), and notes. Notes accepted from AI carry the badge "AI proposal accepted by <user>" and link to the task.

**States**: case status `open`, `analysis`, `mitigation`, `poc` (amber, a PoC is running), `checked` (green, PoC passed on a FortiWeb), `closed` (grey); `reproduction` stays readable for older cases. `poc`/`checked` are only set by the PoC; `closed` = **Approve & close** on a checked case (or an admin, audited `research.closed_without_poc`). A failed PoC returns the case to `analysis`; an unreadable attack log returns it to where it was. Confidence: `unknown`, `low`, `medium`, `high`.

**What the PoC panel shows**: every attempt (#n, status, signature, FortiWeb, target, who, when, reason) with a per-request table: kind, expected (block/pass), client HTTP code, the attack-log entry of this rule (action, msg id; *+n other rules* when other signatures also fired) and TP/TN/FN/FP, or *not blocked* when the rule only alerted or the policy is in monitor mode (the PoC fails).

**Business rules**:
- The title must be at least 4 characters.
- Invalid CVE ids are ignored. Valid ids that FORGE does not know yet are created as manual CVE entries and linked.
- The list shows owner, source (`pentest-finding` for API intake), linked CVEs and signature count.

**Related**: CVE intelligence, Signatures, AI & agents, REST API (`POST /api/v1/findings`).

## Signatures and lifecycle

- **Where**: `/signatures` · sidebar **Engineering › Signatures** · page title "Signature repository".
- **Sub-pages**: `/signatures/new` (create), `/signatures/{id}` (detail), `/runs/{id}` (validation run).
- **Purpose**: the versioned repository of canonical `forge.signature/1` rules ([FORGE_SIGNATURE_FORMAT](FORGE_SIGNATURE_FORMAT.md)).

| Action | UI | Permission |
|---|---|---|
| Create | **New signature** → "Slug (a-z 0-9 -, 3-40)", "Research case (optional)", "Canonical document (JSON…)" pre-filled with an example → **Create draft** | `signatures.edit` |
| Edit (creates a new version) | "Edit → new version (resets to draft)" → JSON + "Change note" → **Save as v<N+1>** | `signatures.edit` (not on revoked signatures) |
| Move along the lifecycle | buttons "→ <state>" next to the title (only the transitions you are allowed to make) | `signatures.edit` or `signatures.review`, depending on the transition |
| Validate in the lab | **Validate on modsecurity**, **Validate on coraza** | `signatures.validate` |
| FortiWeb acceptance test | **Lab FortiWeb acceptance test** | `signatures.validate` |
| Add or delete test cases | "Add test case" (see Test corpus); trash button per case | `signatures.edit` |
| Approve or reject | "Human review": "Comment (required to reject)" → **Approve v<N>** / **Reject** | `signatures.review`, not the version author, state `pending_approval` |
| Download a SecLang rule | **Download .conf** on an exportable ModSecurity/Coraza rendering | any user |
| Ask an AI agent | "AI assistance" (default agent QA Security Engineer) | `ai.run` |

**Detail page tabs (anchor links)**: Canonical · Adapters · Validation · Test corpus · Review · History · AI.

**Adapter renderings**:
- Always: ModSecurity and Coraza (SecLang text).
- FortiWeb: one rendering per stored FortiWeb capability profile.
- FortiGate IPS: always "not exportable".
- Each rendering is badged **exportable** or **not exportable**. Unsupported elements appear in red boxes and translation warnings in amber boxes.

**Lifecycle** (`crates/forge-core/src/lifecycle.rs`). States: `draft`, `research`, `generated`, `testing`, `failed`, `validated`, `pending_approval`, `approved`, `published`, `deprecated`, `revoked`.

| From → to | Who |
|---|---|
| draft ↔ research ↔ generated | `signatures.edit` |
| failed → draft | `signatures.edit` |
| draft / research / generated / failed / validated → testing | FORGE only (when a validation run starts) |
| testing → validated or failed | FORGE only (run passed / failed or errored) |
| validated → pending_approval | `signatures.edit`, and the current version must have a passed validation run ("release gate: the current version needs a passed validation run first") |
| validated → draft | `signatures.edit` |
| pending_approval → approved | `signatures.review` and not the version author; only through the review form |
| pending_approval → draft | `signatures.review` (review **Reject**, comment of at least 5 characters) |
| approved → published | FORGE only (package build) |
| published → deprecated | `signatures.review` |
| approved / published / deprecated → revoked | `signatures.review` |

**Business rules**:
- The slug must be 3–40 characters of `a-z`, `0-9`, `-` and unique.
- The document is validated on every save. On failure the flash message lists each issue (`path: message`).
- Any edit creates version N+1 and resets the state to `draft`. Validation and approvals stay attached to the old version.
- Revoked signatures are frozen ("revoked signatures are frozen").
- A validation run only moves the state if it ran on the current version.
- The **Download .conf** file begins with a comment stating that only APPROVED/PUBLISHED versions are for production.
- Badge colours for signature states come from `templates/macros.html` (see [FORGE_DESIGN_SYSTEM](FORGE_DESIGN_SYSTEM.md)).

**Related**: Test corpus, Validation lab, Capabilities, Packages, AI & agents.

## Device controls and threat feeds

- **Where**: `/controls` (the catalogue) and `/feeds` · sidebar **Engineering**.
- **Purpose**: every protection of FortiGate, FortiWeb and FortiADC that is not a canonical HTTP signature ([FORGE_CONTROL_FORMAT](FORGE_CONTROL_FORMAT.md)).
- **Actions**: **New control** per kind (`signatures.edit`); add and remove feed entries (`signatures.edit`).
- **Business rules**: a control has the lifecycle of a signature and can only hold the objects its kind uses. `/feeds/<kind>.txt` needs a FORGE API key.

## Test corpus

- **Where**: `/corpus` · sidebar **Engineering › Test corpus**. Per-signature cases are in the "Signature test corpus" section of each signature page.
- **Purpose**: the requests used by validation runs. The **benign-baseline** corpus (FORGE-provided, author "seed") runs against every signature to catch false positives.
- **Actions**:
  - `/corpus` is read-only for everyone.
  - On a signature page, users with `signatures.edit` can **Add test case**: "Name", "Kind" (positive / evasion / negative / regression), "Expected" (from kind / block / allow), "Method", "Path", "Query (URL-encoded, without ?)", "Headers (JSON object)", "Body" → **Add**.
  - The same users can delete a case with the trash button. A confirmation asks "Delete this test case?".
- **Badges**: expectation **block** (red) or **allow** (green). Author kind is `human`, `ai-accepted` or `seed`.
- **Business rules**:
  - The name is required, the path must start with `/`, and the method must be at least 3 characters.
  - Headers must be a JSON object.
  - "From kind" means block for every kind except `negative`.
  - Benign-baseline cases cannot be deleted.
- **Related**: Validation lab, AI (the QA Security Engineer proposes test cases).

## Validation lab

- **Where**: started from a signature page ("Validation lab" card). Results are at `/runs/{id}`.
- **Purpose**: run the exact rendered rule in an isolated, network-less container (ModSecurity v3 or Coraza) against the signature's cases plus the benign baseline.
- **Actions**: **Validate on modsecurity** or **Validate on coraza** (`signatures.validate`). The run page reloads itself every 3 s while the run is queued or running.
- **What the run page shows**:
  - Status badge (`queued`, `running`, `passed`, `failed`, `error`) and engine image id.
  - KPI tiles: True positives, True negatives, False positives, False negatives, Precision, Recall, F1, and Latency p50 / p95 / max (curl timing inside the container).
  - "Per-case evidence" (HTTP code, outcome TP/TN/FP/FN, ms) and "Exact rule under test".
- **Business rules**:
  - Pass means every positive is blocked and no negative is blocked.
  - Cases rejected by the lab's front HTTP parser (HTTP 400) are marked "not evaluated (parser 400)" and excluded from the metrics.
  - Small corpora are flagged as regression checks, not statistical estimates.
  - A run on the current version moves the signature to `testing`, then to `validated` or `failed`.
- **Related**: Signatures lifecycle (release gate), Dashboard (FP/FN trend), Packages (validation evidence is embedded).

## Capabilities and lab probe

- **Where**: `/capabilities` · sidebar **Engineering › Capabilities & lab** · page title "Adapter capabilities & lab". Profile detail: `/capabilities/{id}`.
- **Purpose**: what each engine and *exact firmware build* can express. Built-in profiles contain only documented or wire-confirmed facts. FortiWeb per-build limits are **measured** on a lab device. "Without a measured profile FORGE refuses to export FortiWeb rules for that build."
- **Actions**:
  - **Run per-build probe** (`lab.probe`). Shown only when a lab device is configured.
  - Admins also see the link "Configure the lab device in Settings › Lab device".
  - The page reloads every 8 s while a probe is queued or running.
- **Shows**:
  - "Profiles": engine, firmware/build, source (**measured** badge for probe results, otherwise the source kind), regex max, max conditions, date.
  - "Lab FortiWeb": host, user/VDOM, pinned TLS SHA-256, configured date.
  - The last 5 probe jobs with status.
  - The profile detail page shows the full profile JSON and the evidence of every probe step (target, expression length, accepted yes/no, detail).
- **Business rules**:
  - Only one probe runs at a time ("a probe is already running").
  - The probe takes about 2–4 minutes. It writes `forge-probe-*` objects on the LAB device and deletes them.
  - Limits that were not measured mean "refuse to export".
- **Related**: Settings › Lab device, Signatures (FortiWeb renderings), Settings › SATOM & devices ("Measured profile" per device).

## Packages

- **Where**: `/packages` · sidebar **Release › Packages** · page title "Signed protection packages". Detail page: `/packages/{id}`.
- **Purpose**: immutable, Ed25519-signed bundles of approved signature versions with their full evidence.

| Action | UI | Permission |
|---|---|---|
| Build | "Build package": tick approved or published signatures, "Name", "Version" → **Build & sign** | `packages.manage` |
| Verify a file | "Verify a package file": "Paste the .forgepkg.json content" → **Verify integrity & signature** | any user |
| Download | **Download signed package** (file `<name>-<version>.forgepkg.json`) | any user (the download is audited) |
| Revoke | "Revocation reason" → **Revoke** (confirmation: "Revoke this package? This cannot be undone.") | `packages.manage` |

**The detail page shows**:
- Verification verdict: a badge "signature valid · key <id>", or the reason it failed.
- SHA-256, and a revocation box if the package is revoked.
- Contents per signature (renderings with exportable/not exportable, validation runs with TP/TN/FP/FN, approvals), "Known limitations", and the full manifest.

**List badges**: `published` for active packages, `revoked` for revoked ones.

**Business rules**:
- At least one signature is required, and every selected signature must be `approved` or `published` (its current version was approved before). Otherwise: "<slug> is '<state>': only approved or published signatures can be packaged".
- Building moves every included signature to `published`.
- The manifest expires after 365 days.
- An administrator creates the signing key first (Settings › Package signing keys); without one, building stops with that message.
- Revocation needs a reason of at least 5 characters. A revoked package fails verification ("package <name> is REVOKED: …").
- Verification checks the schema, the SHA-256 of the manifest, the Ed25519 signature against keys trusted by this FORGE, expiry and revocation.

**Related**: Signatures, Settings › Package signing keys, Coverage, REST API.

## Coverage

- **Where**: `/coverage` · sidebar **Release › Coverage** · page title "Protection coverage".
- **Purpose**: record what protects each CVE, per scope (device/asset or `global`), with evidence.
- **Actions**:
  - "Record coverage": "CVE", "Scope (device/asset or global)", "State", "Signature", "Package", "Evidence (required; for verified_by_test cite the run)" → **Save** (`coverage.edit`).
  - Opening `/coverage?cve=<id>` pre-fills the CVE.
- **States** (in order): `unknown`, `patched`, `mitigated_compensating`, `signature_installed`, `signature_enabled`, `attached_to_policy`, `traffic_covered`, `verified_by_test`.
  - One KPI tile per state.
  - Table badges: green for `verified_by_test` and `patched`, grey for `unknown`, blue for the others.
- **Business rules**:
  - One record per CVE and scope. Saving again overwrites it and keeps the editor and timestamp.
  - Evidence of at least 10 characters is required for any state except `unknown`.
  - `verified_by_test` evidence must contain a run reference (the text must include "run").
  - An empty scope becomes `global`.
  - Revoked packages are not offered.
- **Related**: CVE pages (Research & coverage), Packages, Dashboard, REST API `GET /api/v1/coverage`.

## ARES

Tests that prove the protection: web attacks and false positives, bots, API contract, rate limit, TLS, load, capacity, TCP, UDP, DNS and the failure of a server. With a dashboard, comparison before and after, campaigns, signed reports and an API. See [ARES](FORGE_ARES.md).

## AI and agents

- **Where**: `/ai` · sidebar **Platform › AI & agents** · page title "AI providers & agents". Task page: `/ai/tasks/{id}`. The "AI assistance" panel appears on CVE, research case and signature pages.
- **Purpose**: specialist AI agents that produce *untrusted proposals*. "A human accepts or rejects every output."

| Action | UI | Permission |
|---|---|---|
| Run an agent | "AI assistance": "Agent", "Instruction (optional)" → **Run** | `ai.run` |
| Cancel | **Cancel** on a queued or running task | `ai.run` |
| Accept / reject | "Reason (for a rejection)", "Slug for the new signature" (when a signature proposal targets a CVE or case) → **Accept** (**Accept & delegate** for plans) / **Reject** | `ai.run` |
| View agents, their skills, usage, tasks | Settings › AI › Agents & skills | admin |
| View and set up the knowledge base (RAG) | Settings › AI › Knowledge base (RAG) | admin |
| Manage providers and data policy | Settings › Providers & data policy | admin |

**Agents** (12):

| Agent | Output |
|---|---|
| ATLAS — Principal Forge Intelligence Agent | plan |
| CVE Researcher | note |
| Vulnerability Analyst | note |
| PoC Engineer | note |
| Attack Pattern Analyst | note |
| Signature Engineer | signature |
| WAF Compatibility Engineer | note |
| QA Security Engineer | tests |
| Security Reviewer | note |
| Documentation Engineer | note |
| Workflow Orchestrator | note |
| Manual Lab Operator | note |

Settings › AI › **Agents & skills** (admin) documents each agent: role, skills, output, what accepting does, permissions and exact instructions. Settings › AI › **Knowledge base (RAG)** documents what ATLAS consults before it answers.

**What accepting does**:

| Output | Subject | Effect |
|---|---|---|
| note | research case | adds a research note "[Agent] …" authored by the accepting user, badge "AI proposal accepted by …" |
| note | CVE or signature | marks the proposal accepted (nothing is written) |
| signature | signature | new version, state `draft` |
| signature | CVE or research case | new signature in state `generated` (linked to the case when the subject is a case); a slug is required |
| tests | signature | adds the proposed test cases (author `ai-accepted`) |
| plan (ATLAS) | any | creates one delegated child task per plan item; each child needs its own review |

**States**:
- Task status: `queued`, `running`, `succeeded`, `failed`, `cancelled`.
- Review: `pending`, `accepted`, `rejected`.
- Providers carry badges **default**, **hosted** (amber) or **self-hosted** (green).

**Business rules**:
- Only succeeded, unreviewed tasks can be reviewed.
- Artifacts with validation issues cannot be accepted. The Accept button is disabled.
- The task uses the enabled default provider (the panel offers no provider choice).
- Hosted providers are refused unless the data policy allows them.
- Context is redacted, and the task page shows how many secrets were redacted.
- The task page reloads every 4 s while the task is queued or running.
- Usage shows provider-reported tokens and accepted/rejected counts. No cost is estimated.

**Related**: [FORGE_AI_WORKFLOW_REFERENCE](FORGE_AI_WORKFLOW_REFERENCE.md), [FORGE_AI_AGENT_REFERENCE](FORGE_AI_AGENT_REFERENCE.md), Settings › Providers & data policy.

## Jobs

- **Where**: `/jobs` · sidebar **Platform › Jobs** · page title "Background jobs".
- **Purpose**: visibility into the persisted job queue (PostgreSQL, 3 workers, exponential back-off, maximum attempts). Jobs left running by a restart are re-queued, except the ones that send test traffic (`fuzz_run`, `poc_send`): those end as `cancelled`.
- **Shows**: the latest 200 jobs. Columns: id, kind, status badge, attempts/max, payload, next run, last error, updated. The page refreshes every 10 s.
- **Job kinds**: `kev_sync`, `epss_sync`, `nvd_fetch`, `nvd_enrich`, `validate`, `ai_task`, `fortiweb_probe`, `fortiweb_push_test`, `satom_sync`.
- **Actions**: none.
- **Permission**: any user.
- **Related**: every feature that queues work.

## Audit trail

- **Where**: `/audit` · sidebar **Platform › Audit trail**.
- **Purpose**: an append-only record of every state-changing action by users, AI agents, the system and integrations.
- **Actions**: "Filter (action, target, user)" → **Filter**. Shows the latest 300 matching events.
- **Integrity**: the database refuses to change or delete rows, and each row carries the hash of the one before. The page says whether the chain is intact, or the first row where it breaks.
- **Shows**: id, time, actor (username and an actor-kind badge: `user`, `system`, `api`, …), action (for example `signature.review`, `package.build`, `auth.login_failed`), target, and detail JSON.
- **Permission**: any user.
- **Related**: Dashboard "Recent audit events".

## Documentation Center

- **Where**: `/docs` (user menu **Documentation**, footer link). Document pages: `/docs/{slug}`. Search: `/docs/search` (top-bar search). Generated references: `/docs/ref/{code|endpoints|tests|schema}`.
- **Purpose**: hand-written documents from `docs/`, grouped by their `<!-- group: … -->` header, plus references generated from the live source tree and database on every request.
- **Shows**:
  - Tiles: Code reference, Endpoints, DB schema, Test inventory, OpenAPI.
  - "Latest recorded test run" (when `data/test-results/summary.json` exists).
  - The document list by group.
  - Document pages have "On this page" (H2 headings), "All documents", and Mermaid diagrams.
- **Actions**:
  - Search needs at least 2 characters and covers documents, functions, structs and endpoints.
  - Reference pages have a "Filter" box and tabs Code / Endpoints / Tests / Schema.
- **Permission**: any user.

## Profile and API tokens

- **Where**: `/account` · user menu **Profile**.
- **Purpose**: each user's own password, permissions and API tokens.

| Action | UI | Permission |
|---|---|---|
| Change password | "Change my password": "Current password", "New password (≥ 12 characters)" → **Change (signs out all my sessions)** | any user |
| See own permissions | "My permissions" (read-only users see "Read-only: you can see everything but change nothing…") | any user |
| Create token | "My API tokens": "Name", "write scope" (only shown if you hold any permission) → **Create** | any user |
| Revoke token | **Revoke** | any user (own tokens) |

**Business rules**:
- Passwords need at least 12 characters. Changing yours ends all your sessions and returns you to sign-in.
- A new token (`forge_<id>_<secret>`) is shown once ("New API token — shown once."), with a **Copy** button. FORGE keeps only its hash.
- A write-scoped token carries your permissions. A read token carries none.

## Settings

- **Who**: admin only.
- **Where**: sidebar **Settings** (bottom). `/settings` opens Software update.
- **Layout**: a left menu with the groups *System*, *Access & Identity*, *Integrations*, *Lab & engines*, *AI* and *Release*.
- **Permission**: every Settings page and action needs the admin level in a browser session.

### Settings › Software update

- **Where**: `/settings/update`.
- **Purpose**: apply signed FORGE updates from the browser ([FORGE_SOFTWARE_UPDATE](FORGE_SOFTWARE_UPDATE.md)).
- **Shows**:
  - "This node": host, running version, update runner (`forge-updater.path active` or the command to enable it), and trust anchor (key count and ids, or `missing`).
  - The live panel "Update in progress" (step list, polls every 2 s, survives the restart).
  - "Staged on this node" (preflight checks per package).
  - "Recent updates" (when, by, package, kind, version from → to, result, step log).
- **Actions**:
  - Choose a file under "Update package (forge-update-<version>.tar.gz)" → **Upload & check**.
  - Per staged package: "allow reinstall / downgrade" and **Apply** (confirmation dialog). Apply additionally checks `system.update`, which every admin holds.
  - Trash button to remove a staged package.
- **Preflight checks**: package name, archive layout, trust anchor, signature, file hashes, version rules.
- **Runner steps**: locate package, copy to root-only work directory, extract, verify signature, verify file hashes, version rules, database backup, snapshot current install, install application tree, install binary, restart forge, health check, and `rollback` when a later step fails.
- **Result badges**: `success`, `failed`, `failed · rolled back (recovered)`, `failed · rolled back (NOT recovered)`.
- **Business rules**:
  - The file name must be `forge-update-<version>.tar.gz`. The upload limit is 128 MB.
  - Only one update can be queued or running at a time. Apply is disabled while an update is being watched.
  - A newer version is an upgrade, respecting `min_from_version`. The same version (reinstall) or an older one (downgrade) is applied only with "allow reinstall / downgrade" ticked.
  - Apply repeats every check on the server, and the root runner repeats them again.

### Settings › Users

- **Where**: `/settings/users`.
- **Actions**:
  - "Add user": "Username", "Display name", "Level", "Initial password (≥ 12)", "Confirm password", "Operator permissions" (defaults pre-ticked) → **Create user**.
  - Per user, **Edit**: "Display name", "Level", permission checkboxes → **Save**; "New password (≥ 12)" → **Reset password**; **Deactivate (ends sessions)** / **Activate**.
- **Badges**: level **admin** / **operator**, a **you** marker, `active` / `disabled`, permissions (`all`, the list, or `read-only`), last sign-in, token count.
- **Business rules**:
  - Usernames are 3–40 characters of `a-z 0-9 . _ -` and are lower-cased.
  - Passwords need at least 12 characters and must match the confirmation.
  - Admins hold every permission, so their ticked list is ignored.
  - Admin-only keys can never be granted to an operator.
  - You cannot change your own level ("anti-lockout") or deactivate yourself.
  - A password reset or deactivation ends that user's sessions.
  - Changes apply on the user's next request.

### Settings › Permissions

- **Where**: `/settings/permissions`. Read-only.
- **Shows**: the catalog (area, key, what it allows). Admin: **always**. Operator: **admin only**, **grantable · default** or **grantable**. Also the count of active operators holding each key and the active users per level.

### Settings › API tokens

- **Where**: `/settings/tokens`.
- **Shows**: every token of every user (id, name, owner, scopes, created, last used).
- **Action**: **Revoke** (with confirmation).

### Settings › SATOM & devices

- **Where**: `/settings/integrations`.
- **Purpose**: optional read-only pairing with SATOM to import the Fortinet device inventory with verbatim firmware strings.
- **Actions**:
  - "Connect to SATOM": "Name", "SATOM base URL", "API token (fmk_…)" → **Inspect**. Then review URL, TLS leaf SHA-256, token, token owner, scopes, capabilities, product/ADOM and "FORGE will use" → **Confirm & connect** or **Cancel**.
  - Per connection: **Sync now**, and **Disconnect** (confirmation: "Disconnect and erase the token?").
- **Shows**:
  - Connection state badges: `connected`, `degraded`, `auth_failed`, `trust_error`, `disconnected`.
  - "Fortinet devices from SATOM": device, kind, host, model, verbatim firmware, firmware confirmed, status, **measured** / **not measured** profile, synced. Devices that are gone are dimmed with the badge **gone**.
- **Business rules**:
  - A pending inspection expires after 10 minutes.
  - The certificate is re-checked at confirmation ("certificate changed since inspection — aborted").
  - The scheduler syncs connected integrations every 10 minutes.
  - Disconnect erases the token in FORGE only. The message reminds you to revoke it in SATOM too.

### Settings › Lab devices

- **Where**: `/settings/lab`.
- **Purpose**: the lab FortiWeb used for capability probes and acceptance tests.
- **Action**: "Host / IP", "VDOM" (default `root`), "REST admin user", "Password" → **Save & verify**. The card title is "Configure lab device", or "Replace lab device" when one exists.
- **Business rules**:
  - FORGE reads and pins the TLS certificate fingerprint and stores the password encrypted.
  - It then reads the firmware through the REST API. Failure shows "credentials rejected or REST API unreachable".
  - The page warns: "LAB devices only."

### Settings › Providers & data policy

- **Where**: `/settings/ai` · page title "AI providers & data policy".
- **Actions**:
  - Per provider: **Test**, **Make default**, delete (trash button, with confirmation).
  - "Add provider": "Name", "Kind" (Ollama (native) / OpenAI-compatible (OpenAI, vLLM, LocalAI…) / Anthropic), "Base URL", "Model", "API key (optional, encrypted at rest)", "Timeout (s)", "hosted (data leaves your network)" → **Add**.
  - "Data policy": "Allow sending (redacted) records to hosted providers" → **Save policy**.
- **Business rules**:
  - Name, kind, an http(s) base URL and a model are required.
  - The timeout is clamped to 5–900 s (default 180).
  - The first provider added becomes the default.
  - Test reports "connection OK (<n> models, <ms> ms)" or the redacted error.
  - Deleting a provider deletes its secret.
  - Hosted providers are off by default.

### Settings › Package signing keys

- **Where**: `/settings/signing`, admin only.
- **Shows**: Ed25519 key id, **active** / **retired** / **revoked**, creation date, base64 public key and the number of valid packages it signed. These keys are distinct from the software-update trust anchor.
- **Create / replace**: makes a new key and retires the active one. A retired key is still trusted: its packages stay valid, and so would anything signed with a stolen copy of it.
- **Revoke** (reason of at least 5 characters): FORGE stops trusting the key and stops publishing it. With **Sign … again with the active key** ticked, its packages get a new signature (same content and sha256); without it, they are revoked.
- **If a key leaked**: replace it, revoke the old one with the box ticked, then pin the keys in SATOM.
- After any of the two, pin the keys again in SATOM (Connected products — FORGE packages › Save and pin signing keys). Until then SATOM treats nothing as released.
- **Custody**: the private half is a file on the server (`<data_dir>/signing/<key id>.key`, 0600, sealed with the instance key). It is not in the database or in FORGE backups. FORGE still signs online, so whoever controls the server can sign.

## REST API (/api/v1)

- **Where**: `/api/v1/*`. The OpenAPI description is at `/api/v1/openapi.json`, linked from Profile, Settings › API tokens and the Documentation Center.
- **Authentication**:
  - Header `Authorization: Bearer forge_<id>_<secret>`, or a browser session.
  - Session-authenticated writes need the header `X-CSRF-Token`.
  - Errors are returned as `{"error": "…"}`.

| Method and path | Purpose | Requirement |
|---|---|---|
| `GET /api/v1/health` | liveness, database, job queue counts | none |
| `GET /api/v1/openapi.json` | API description | none |
| `GET /api/v1/cves` | list (`q`, `kev=1/0`, `class`, `limit` ≤ 500, `offset`) | any token or session |
| `GET /api/v1/cves/{id}` | CVE with history (50) and coverage | any token or session |
| `GET /api/v1/signatures` / `{id}` | current versions; detail with versions, validation runs, reviews, compatibility | any token or session |
| `GET /api/v1/packages` / `{id}` | package list; signed envelope | any token or session |
| `POST /api/v1/packages/verify` | verify an envelope (body = envelope JSON) | any token or session |
| `GET /api/v1/coverage` | coverage records and the list of states | any token or session |
| `POST /api/v1/findings` | pentest intake: `{title, summary, cves[], evidence, source_ref}` → creates a research case with source `pentest-finding` | write-scoped token (or session plus CSRF) and `research.edit` |

**Findings rules**:
- The title must be 4–300 characters (otherwise 422).
- Evidence is truncated to 20 000 characters and stored as "evidence (untrusted, from <source_ref>)".
- The `Idempotency-Key` header is honoured for 24 h. A replay returns 200 with `idempotent_replay`. A new case returns 201 with `research_case_id`.

## Feature × permission matrix

● = required for the action. "any" = any signed-in user. "admin" = admin level in a browser session. Admins hold every key.

| Feature / action | any | cves.manage | research.edit | signatures.edit | signatures.validate | signatures.review | lab.probe | packages.manage | coverage.edit | ai.run | admin |
|---|---|---|---|---|---|---|---|---|---|---|---|
| View every page outside Settings | ● | | | | | | | | | | |
| CVE: sync sources, track/import, refresh NVD, override class | | ● | | | | | | | | | |
| Research: create case, edit analysis, add note | | | ● | | | | | | | | |
| Signature: create, edit (new version), add/delete test case | | | | ● | | | | | | | |
| Lifecycle: draft↔research↔generated, failed→draft, validated→pending_approval/draft | | | | ● | | | | | | | |
| Validate on ModSecurity/Coraza, lab FortiWeb acceptance test | | | | | ● | | | | | | |
| Approve / reject a version (not your own) | | | | | | ● | | | | | |
| Deprecate / revoke a signature | | | | | | ● | | | | | |
| Run per-build FortiWeb probe | | | | | | | ● | | | | |
| Build / revoke a package | | | | | | | | ● | | | |
| Download a package or .conf, verify a package | ● | | | | | | | | | | |
| Record coverage | | | | | | | | | ● | | |
| Run AI agent, cancel task, accept/reject proposal | | | | | | | | | | ● | |
| Profile: own password, own tokens | ● | | | | | | | | | | |
| API: read endpoints, verify | ● (read token) | | | | | | | | | | |
| API: `POST /findings` | | | ● (write token) | | | | | | | | |
| Settings: users, permissions, API tokens (all users) | | | | | | | | | | | ● |
| Settings: SATOM & devices, lab device, AI providers & data policy, signing keys | | | | | | | | | | | ● |
| Settings: software update (upload, apply, delete staged) | | | | | | | | | | | ● |

The catalog also defines `settings.manage`, `users.manage` and `system.update` as admin-only keys. In 0.2.0 the Settings handlers check the admin level itself. Only `system.update` is checked explicitly, on **Apply**.
