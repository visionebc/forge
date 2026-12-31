<!-- group: P · Product -->
# FORGE product overview

FORGE (Firewall Optimization, Research & Generation Engine) is a self-hosted web application. It takes a security team from "a CVE is known to be exploited" to "a validated, peer-approved, cryptographically signed WAF protection package, with recorded evidence of what is actually covered". Release 0.2.0 is described here. Every statement comes from the running code, templates and the existing documents in this Documentation Center.

## The problem it solves

WAF/IPS custom signatures are usually written by hand, tested informally and pushed to devices without a record. Three failure modes recur:

- **Rules that silently do not work.** FortiWeb accepts some REST writes with HTTP 200 but ignores or truncates the gated fields (see [FORGE_FORTINET_DEVICE_CAPABILITY_MODEL](FORGE_FORTINET_DEVICE_CAPABILITY_MODEL.md)). One example: a 4096-character expression is accepted and silently cut to 2071 characters on one measured build.
- **No evidence.** Nobody can say which requests a rule blocks, which benign requests it also blocks (false positives), or which attack variants it misses (false negatives).
- **No accountability.** Nothing records who wrote a rule, who approved it, what was shipped, or whether "we have a signature" means installed, enabled, attached to a policy or verified.

FORGE adds a measured, evidence-based and audited workflow around each of these steps.

## Who uses it

FORGE has local accounts and two access levels, defined in `crates/forge-core/src/access.rs`:

| Level | What it holds | Typical person |
|---|---|---|
| **admin** | Every permission, including the admin-only area: Settings (users, permissions, API tokens, SATOM pairing, lab device, AI providers and data policy, package signing keys) and software update. Only admins see **Settings** in the sidebar. | Platform owner, security engineering lead |
| **operator** | Only the permissions an admin ticks. An operator with no permission is read-only: they can see every page but change nothing. | Vulnerability researcher, signature engineer, reviewer, release manager, auditor |

Operator permissions (`area.action`). The ones marked "default" are pre-ticked when an admin creates an operator.

| Key | Allows | Default |
|---|---|---|
| `cves.manage` | Refresh CVE sources, import CVEs, re-fetch NVD, classify mitigation | yes |
| `research.edit` | Create and edit research cases, add notes | yes |
| `signatures.edit` | Create and edit signatures and test cases; move drafts through the lifecycle | yes |
| `signatures.validate` | Run lab validation and the lab FortiWeb acceptance test | yes |
| `signatures.review` | Approve or reject versions (never your own), deprecate and revoke signatures | no |
| `lab.probe` | Run the per-build capability probe on the lab FortiWeb | yes |
| `packages.manage` | Build and revoke signed packages | no |
| `coverage.edit` | Record CVE coverage with evidence | yes |
| `ai.run` | Run AI agents, cancel tasks, accept or reject AI proposals | yes |

Under the defaults, `signatures.review` and `packages.manage` are left out. The person who writes signatures is therefore not, by default, the person who approves and ships them.

## The value chain

```mermaid
flowchart TB
  subgraph P1[1 · Research]
    direction LR
    A[CVE intelligence<br/>KEV · EPSS · NVD] --> B[Research case] --> C[Signature<br/>forge.signature/1]
  end
  subgraph P2[2 · Prove]
    direction LR
    D[Lab validation<br/>ModSecurity · Coraza] ~~~ E[FortiWeb profile<br/>measured per build] --> F[Rendering<br/>for that build]
  end
  subgraph P3[3 · Release]
    direction LR
    G[Human review<br/>not the author] --> H[Signed package<br/>Ed25519] --> I[Coverage<br/>with evidence]
  end
  P1 --> P2 --> P3
  class P1,A,B,C ext
  class P2,D,E,F lab
  class P3,G,H,I human
```

1. **CVE intelligence.** FORGE imports the full CISA KEV catalogue, FIRST EPSS scores and NVD API 2.0 details (description, CVSS, CWE, affected CPE ranges, references). Each sync is logged with its URL and result, and changes are kept as CVE history. A heuristic sorts each CVE into a *mitigation applicability* class (WAF-mitigable, IPS-mitigable, vendor patch, and so on). A human can override the class, but only with written evidence. The page says: "The heuristic only triages; a human decides."
2. **Research.** A research case tracks one investigation: linked CVEs, affected/fixed versions, root cause, attack preconditions, mitigation feasibility, confidence, and a timeline of notes (human or accepted AI notes). An external pentest tool can open cases through the API (`POST /api/v1/findings`).
3. **Signature.** Rules are written once in a vendor-neutral canonical JSON format (`forge.signature/1`). The server validates the strict schema, PCRE2-compiles every regex and rejects request/response target mixing. Every edit creates a new version and resets the signature to draft.
4. **Lab validation.** One click runs the rule in a disposable, network-less container (ModSecurity v3 or Coraza). The container is fed the signature's own test cases plus a shared benign-baseline corpus. The result is TP/TN/FP/FN, precision, recall, F1, latency, and per-case evidence. A run passes only when every positive is blocked and no negative is blocked.
5. **Per-build FortiWeb capability.** FORGE measures each *exact* FortiWeb firmware build by write and readback on a lab device: maximum regex length, accepted PCRE constructs, accepted targets and maximum conditions. Without a measured profile for a build, FORGE refuses to produce a FortiWeb rendering for it. A rendering can also be written to the lab FortiWeb and checked by readback ("Lab FortiWeb acceptance test").
6. **Review.** A signature can only be submitted for approval once its current version has a passed validation run. A reviewer approves or rejects it, and a rejection needs a comment. The author of a version can never approve it, not even an admin.
7. **Signed package.** Approved signatures are bundled with their canonical source, every exportable rendering, validation evidence, compatibility results and approvals. The bundle is signed with Ed25519 and downloaded as `<name>-<version>.forgepkg.json`. Building a package moves the included signatures to *published*. Packages are immutable and can be revoked. Verification checks the schema, the hash, the signature, expiry and revocation.
8. **Coverage.** Coverage is recorded per CVE and scope as one of eight deliberately distinct states, from `unknown` to `verified_by_test`, and every state except `unknown` needs evidence. The page says: "A compensating WAF/IPS control never equals 'patched'."

AI agents can help at stages 1–6. They only ever produce proposals (see Principles).

## What FORGE deliberately does not do

- **No production deployment.** FORGE never pushes rules to production devices. The lab pages say: "LAB devices only… Production changes go through SATOM, never from FORGE." Packages are files for a downstream process.
- **SATOM integration is read-only.** Pairing uses a SATOM-issued, read-scoped token, and FORGE refuses admin-scoped tokens. FORGE calls only `GET /api/v1/appliances` (inventory and verbatim firmware) and, since 0.8.0, `GET /api/v1/forge/deployments` (what SATOM imported or deployed). **Deployment goes the other way (0.8.0):** SATOM pulls signed packages from FORGE with a FORGE read-only key, pins FORGE's signing keys (`GET /api/v1/packages/keys`), verifies every package, imports a signature only for a FortiWeb whose exact firmware has a measured profile, and pushes it through its own dry-run-first write path.
- **No PoC execution.** The PoC Engineer agent designs lab-only experiments and never executes anything.
- **No FortiWeb traffic-level validation.** FortiWeb checks confirm the configuration is accepted (write and readback). They do not confirm the rule matches the same requests as on ModSecurity. Package manifests state this under "Known limitations".
- **No FortiADC adapter and no FortiGate IPS mapping.** The FortiGate IPS rendering is always "not exportable" with the reason "FortiGate IPS is not a WAF; no validated WAF->IPS semantic mapping in this release".
- **A signature in a package is not enabled.** The package says: "Installing a FortiWeb custom signature does not enable it: it must be bound through a custom-protection-group and signature policy."
- **No AI cost estimation.** Only provider-reported tokens are shown.
- **No external identity provider.** Accounts are local (sign-in page: "Local accounts.").

## Deployment model

- One self-hosted node. A single Rust binary (`forge serve`) sits behind nginx (`deployment/nginx-forge.conf`), with PostgreSQL as the only datastore. The local Docker daemon runs the disposable validation-lab containers.
- systemd units: `forge.service` (the application, user `forge`), and `forge-updater.path` with `forge-updater.service` (the root runner for web-initiated software updates).
- Configuration is in `/etc/forge/forge.toml`. Stored secrets (lab password, AI keys, SATOM token, package signing key) are encrypted with the instance key `/etc/forge/secret.key`. The software-update trust anchor is in `/etc/forge/update-keys`.
- Database migrations run automatically at start. Templates, static files and docs are read live.
- Health endpoints: `/healthz` and `/api/v1/health`.
- Updates are uploaded as signed packages in **Settings › Software update** and applied by the root runner, with database backup, health check and automatic rollback ([FORGE_SOFTWARE_UPDATE](FORGE_SOFTWARE_UPDATE.md)).
- Install, backup and restore: [FORGE_DOCKER](FORGE_DOCKER.md).
- Optional integrations: SATOM (Fortinet device inventory), a lab FortiWeb (capability probe and acceptance tests), and AI providers (self-hosted Ollama, OpenAI-compatible endpoints, Anthropic). FORGE works without any of them.

## Product principles visible in the code

| Principle | How the product enforces it |
|---|---|
| **Humans approve AI output** | Every AI result is stored as a proposal with review state `pending`. Accepting is a human action (`ai.run`, CSRF-protected). Structured artifacts with validation issues cannot be accepted. An accepted artifact becomes a *draft* (or a *generated* signature) authored by the accepting human, so lifecycle gates still apply. No agent can approve, sign, publish, deploy, change permissions or read secrets. Context is redacted before it leaves FORGE. Hosted providers are blocked unless an admin allows them. |
| **Separation of duties** | The approver of a version can never be its author, even an admin. The review form is hidden from the author, who sees "You authored this version: separation of duties prevents you from approving it." The system alone performs `→ testing`, `→ validated/failed` (validation runs) and `→ published` (package build). Admins cannot remove their own admin level or deactivate themselves. |
| **Measured limits before export** | FortiWeb renderings exist only for builds with a measured profile. An unmeasured limit means "refuse to export", never "unlimited". Unsupported semantics block export, and warnings explain each translation. |
| **Evidence over assertions** | Classification overrides and coverage states need written evidence. `verified_by_test` needs a run reference. Validation runs keep per-case evidence and the exact rule under test. Packages embed validation, compatibility and approval records. |
| **Release gate** | `pending_approval` requires a passed validation run of the *current* version. Only `approved` signatures can be packaged. Editing a signature voids earlier validation and approval by creating a new draft version. |
| **Audit trail** | Every state-changing action by users, AI agents, the system and integrations is written to an append-only audit log, including failed sign-ins, downloads and package verifications. It is visible on **Audit trail** and in the dashboard's "Recent audit events". |
| **Least privilege for automation** | API tokens never exceed their owner's permissions. A read-scoped token holds none. Settings and software update need an admin *browser session*, never a token. |
| **Status is never colour-only** | Every badge carries text, and usually an icon (see [FORGE_DESIGN_SYSTEM](FORGE_DESIGN_SYSTEM.md)). |

## Related documents

[FORGE_PRODUCT_FEATURES](FORGE_PRODUCT_FEATURES.md) · [User manual](MANUAL_START.md) · [FORGE_DESIGN_SYSTEM](FORGE_DESIGN_SYSTEM.md) · [FORGE_SIGNATURE_FORMAT](FORGE_SIGNATURE_FORMAT.md) · [FORGE_FORTINET_DEVICE_CAPABILITY_MODEL](FORGE_FORTINET_DEVICE_CAPABILITY_MODEL.md) · [FORGE_AI_WORKFLOW_REFERENCE](FORGE_AI_WORKFLOW_REFERENCE.md) · [FORGE_SOFTWARE_UPDATE](FORGE_SOFTWARE_UPDATE.md)
