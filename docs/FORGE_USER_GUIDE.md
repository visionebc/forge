<!-- group: P · Product -->
# FORGE user guide

Task-oriented instructions for FORGE 0.2.0. **Bold** text is a button or link label exactly as it appears on screen. "Quoted" text is a field label or a message. Each workflow names the permission it needs. If a button is missing, you do not hold that permission: check **Profile › My permissions** and ask an admin.

## 1. Getting started

### Sign in and out

1. Open FORGE. Unauthenticated requests are redirected to the sign-in page.
2. Enter "Username" and "Password" ("Show password" reveals what you typed), then **Sign in**.
3. If you see "invalid username or password", check both fields. After five failures the username is locked for 5 minutes ("too many failed attempts; wait 5 minutes").
4. Sessions last 12 hours. To leave, open the user menu (your name, top right) and choose **Sign out**.

### Navigate

- The **sidebar** groups the work: Dashboard · Research (CVE intelligence, Research cases) · Engineering (Signatures, Test corpus, Capabilities & lab) · Release (Packages, Coverage) · Platform (AI & agents, Jobs, Audit trail). Admins also see **Settings** at the bottom.
- **☰** collapses the sidebar on a wide screen (FORGE remembers the choice) and opens it as a drawer on a narrow screen.
- The **search box** in the top bar ("Search docs, functions, endpoints…") searches the Documentation Center. Enter at least 2 characters.
- After every action FORGE returns to a page with a message at the top that tells you what happened.

### Choose a theme

User menu › **Theme** › System, Dark or Light. The choice applies immediately and is remembered in this browser.

### Profile, password and API tokens

Open the user menu › **Profile** (`/account`).

- **Change your password**:
  1. Fill "Current password" and "New password (≥ 12 characters)".
  2. Click **Change (signs out all my sessions)**. You are returned to sign-in.
- **See what you may do**: "My permissions" lists your keys. "Read-only: you can see everything but change nothing" means you have none.
- **Create an API token**:
  1. Under "My API tokens", enter a "Name".
  2. Tick "write scope" only if the token must change data. The box appears only if you hold permissions.
  3. Click **Create**.
  4. Copy the token from the green box "New API token — shown once." using **Copy**. It is never shown again.
  5. A read token can read the API but cannot change anything. A write token carries your permissions.
- **Revoke a token**: click **Revoke** on its row.

## 2. Operator workflows

The typical path is: CVE → research case → signature → test cases → lab validation → submit → review by someone else → package → coverage.

### 2.1 Triage a CVE (permission `cves.manage` for changes)

1. Go to **CVE intelligence**.
2. On a fresh install, click **Sync KEV**, then **Sync EPSS**. Use **Enrich 40 from NVD** to fetch NVD details in batches. Each click queues a job: follow it on **Jobs**, or check the "Sources" table.
3. To track a CVE that is not in KEV, enter it in "Track a specific CVE" › "CVE id" (format `CVE-2024-12345`) and click **Fetch from NVD**. NVD answers at about 7 s per CVE.
4. Narrow the list with "Search", "KEV", "Applicability" and "Sort", then **Filter**.
5. Open a CVE id. Read Description, Mitigation applicability, Affected configurations (NVD CPE) and References. Click **Refresh from NVD** if data is missing.
6. If the heuristic class is wrong, go to "Mitigation applicability":
   1. Pick "Override class" and "Confidence".
   2. Write at least 10 characters in "Evidence (required for an override)".
   3. Click **Save classification**.
   Choose "— back to heuristic —" to undo an override.

### 2.2 Open a research case (permission `research.edit`)

1. From a CVE page, click **Open research case**. The CVE is pre-filled. Alternatively, go to **Research cases** and scroll to "New research case".
2. Enter a "Title" (at least 4 characters), the "CVE ids (comma or space separated)" and a "Summary".
3. Click **Create case**.
4. On the case page, fill "Analysis":
   1. "Status" (open → analysis → mitigation; *poc* and *checked* are set by the PoC, *closed* by the approval, see 2.3) and "Confidence".
   2. "Affected / fixed versions", "Root cause", "Attack preconditions" and "Mitigation feasibility (WAF / IPS / patch / config)".
   3. Optionally "Link more CVEs".
   4. Click **Save**.
5. Record findings under "Notes" with **Add note**.

### 2.3 Prove it on a FortiWeb: PoC → checked → closed

Once SATOM has deployed the case's signature on a FortiWeb (SATOM › WAF › FORGE › Signatures), the case page shows **PoC on a FortiWeb** (permissions `research.edit` and `signatures.validate`):

1. "Where (SATOM deployment)": the signature on the FortiWeb SATOM deployed it to.
2. "Target URL": the site behind that FortiWeb's server policy, base only (e.g. `http://192.0.2.20:8080`).
3. "Request to prove" (optional): the real exploit as `METHOD /path?query`. It is sent byte for byte, so `.%2e/` reaches the WAF unchanged.
4. Click **Run the PoC**. The case moves to **poc**. FORGE sends the request to prove, the signature's test cases and the benign baseline. Each request is tagged `FORGE-PoC/<marker>.<n>` (User-Agent) and `forge_poc=<marker>.<n>` (query).
5. FORGE reads that FortiWeb's attack log through SATOM, every 15 s, up to 6 times:
   - **checked**: every attack request was *blocked* by *this* signature's rule, and no benign request was caught. Another rule firing doesn't count.
   - **back to analysis**: an attack request is missing, was detected but not blocked (the rule only alerts, or the policy is in monitor mode), or a benign one was caught. The run keeps the per-request evidence (HTTP code, action, attack-log msg id). Fix the signature and run the PoC again.
   - **error**: SATOM or the device could not be read. Nothing is concluded and the case returns to its previous status.
6. Someone with **`research.close`** reviews the evidence and clicks **Approve & close**. Only a *checked* case can be approved. An admin can still close a case without a PoC from the status field, and that is audited.
7. **Full trace** (link in the PoC header, `/research/<id>/trace`) shows everything FORGE did for the case, step by step, each with request, response, status, time and job:
   - every PoC request: exact URL, curl command, and what came back through the FortiWeb (status line, headers, body);
   - every attack-log read from SATOM, with its full answer (every field the FortiWeb logged per request);
   - every call SATOM made to the FortiWeb for that read (login, log pages, config reads), each with status and time;
   - where the FortiWeb forwards the request: VIP → policy → protection profile → server pool → back-end servers. It is marked *derived* because it is read from the configuration, not observed;
   - every verdict;
   - every AI agent call: full prompt as sent, reply, tokens.

   Below that are the jobs, AI tasks, lab validations and audit trail of the case. **Download JSON** saves all of it.

### 2.3 Write a signature (permission `signatures.edit`)

1. On the research case, click **New signature for this case**. Alternatively, go to **Signatures** › **New signature**.
2. Enter a "Slug (a-z 0-9 -, 3-40)" and choose the "Research case (optional)".
3. Replace the example in "Canonical document (JSON, schema forge.signature/1)" with your rule. See [FORGE_SIGNATURE_FORMAT](FORGE_SIGNATURE_FORMAT.md) for the fields.
4. Click **Create draft**. If the document is invalid, the message lists each problem as `path: message`. Fix it and retry.
5. On the signature page, open **Adapters** to see the ModSecurity, Coraza, FortiWeb and FortiGate IPS renderings. Each is marked **exportable** or **not exportable**. Red boxes explain what blocks export and amber boxes explain translations.
6. **To change the rule**:
   1. Open "Edit → new version (resets to draft)".
   2. Edit the JSON and enter a "Change note".
   3. Click **Save as v<N>**.
   Earlier validation and approval stay with the old version.

### 2.3b Write a device control (permission `signatures.edit`)

Use a control when the protection is not an HTTP pattern: a limit, an IPS signature, a file list, a DLP sensor, a WebSocket policy.

1. Open the CVE. "Controls that answer it" proposes the kinds that fit its weakness. Or go to **Device controls** and pick one from the list.
2. Click **New control**. The document opens with a template that was tested or checked against the device schema. "Fields each object accepts" lists every field and its values.
3. Change the values to your case, enter a "Slug" and click **Create draft**. FORGE checks every field against each version it knows and says what is wrong.
4. Go on as with a signature: test cases, validation, approval by another person, package.

A FortiWeb control with a lab bench is written on the lab device, read back, tested with the attack and normal requests of its corpus, and removed. A FortiGate or FortiADC control is checked against the schema only: it is a candidate until you test it on your device.

**Threat feeds** (page **Threat feeds**): add addresses, domains, URLs or file hashes with a reason and, if you want, an end date. The FortiGate reads the address shown there with a FORGE API key as password.

See [Device controls](FORGE_CONTROL_FORMAT.md) for every kind and what was measured.

### 2.4 Add test cases (permission `signatures.edit`)

1. On the signature page, open the **Test corpus** tab, then "Add test case".
2. Enter a "Name" and choose a "Kind":
   - **positive**: an attack that must be blocked.
   - **evasion**: an attack variant that must be blocked.
   - **negative**: benign traffic that must be allowed.
   - **regression**: a case that guards against a past bug.
3. Leave "Expected" on "from kind" (block for everything except negative), or force block/allow.
4. Fill "Method", "Path" (must start with `/`), "Query (URL-encoded, without ?)", optionally "Headers (JSON object)" and "Body". "Times" repeats the request, for controls that count; `{n}` in the path, query or body is the number of each one (00, 01…), for an attack that tries values. For a FortiGate signature of another protocol use the method `RAW`: the body is one packet in hexadecimal, and only the simulator reads it.
5. Click **Add**.
6. To delete a case, click its trash button and confirm "Delete this test case?".

Every run also uses the shared **benign-baseline** corpus (see **Test corpus** in the sidebar), so you do not need to re-create common benign requests.

### 2.5 Validate in the lab (permission `signatures.validate`)

1. On the signature page, in "Validation lab", click **Validate on modsecurity** or **Validate on coraza**.
2. The run page opens and refreshes itself while the run is in progress ("Running in an isolated container…").
3. Read the result:
   - The status badge: `passed`, `failed` or `error`.
   - True/false positives and negatives, Precision, Recall, F1 and latency.
   - "Per-case evidence" (outcome per case) and "Exact rule under test".
   A run passes only if every positive is blocked and no negative is blocked.
4. If cases are marked "not evaluated (parser 400)", rewrite them so the request reaches the WAF. For example, use a path that does not climb above the document root.
5. A failed or errored run moves the signature to `failed`. Fix the rule (new version) or the cases, click **→ draft** if needed, and validate again.
6. Optionally, click **Lab FortiWeb acceptance test**. It writes the FortiWeb rendering to the lab device and verifies it by readback. The result appears under "Compatibility checks" as **accepted** or **rejected**. This needs a configured lab device and a measured profile for its build. Without one, the check is recorded as rejected with "no measured profile for <firmware>; run the probe first".

### 2.6 Submit for approval (permission `signatures.edit`)

1. Once the current version is `validated`, click **→ pending approval** at the top of the signature page.
2. If the current version has no passed run, FORGE refuses with "release gate: the current version needs a passed validation run first".

### 2.7 Review as another user (permission `signatures.review`)

The author of a version cannot approve it. They see "You authored this version: separation of duties prevents you from approving it." A different reviewer:

1. Opens the signature (state `pending approval`) and goes to the **Review** tab.
2. Checks the canonical document, adapter renderings, validation runs and test cases.
3. Either clicks **Approve v<N>**, or writes a "Comment (required to reject)" of at least 5 characters and clicks **Reject**. A rejection returns the signature to `draft`.
4. Later lifecycle actions (also `signatures.review`): **→ deprecated** for a published signature, and **→ revoked** for an approved, published or deprecated one. A revoked signature can no longer be edited.

### 2.8 Build a package (permission `packages.manage`)

1. Go to **Packages**. "Build package" lists the `approved` and `published` signatures and controls.
2. Tick the signatures, enter a "Name" (letters, digits, `.`, `_`, `-`) and a "Version" (for example `1.0.0`).
3. Click **Build & sign**. FORGE signs the package with Ed25519, opens its page, and moves the included signatures to `published`.
4. Click **Download signed package** to get `<name>-<version>.forgepkg.json`.
5. **To check a package file later** (any user):
   1. Paste its content into "Verify a package file".
   2. Click **Verify integrity & signature**.
   The result is "VALID — signed by trusted key …" or "INVALID — <reason>".
6. **To withdraw a package**:
   1. On its page, enter a "Revocation reason" (at least 5 characters).
   2. Click **Revoke** and confirm "Revoke this package? This cannot be undone.".
   Revoked packages fail verification from then on.

**One general package that grows.** Keep the same "Name" and raise the "Version": tick everything the package had, plus what is new. A `published` entry can be packaged again without a new approval; one you edited needs its approval first. In SATOM the operator imports the newer version and deploys it over the old one.

- SATOM names the version it replaces, installs the new one in the same place and puts the old one back if that fails.
- A release belongs to one package version and one firmware build: each entry of the new version counts as released after SATOM deploys it on that build and reads it back.
- A package can carry FortiWeb, FortiGate and FortiADC controls together with signatures. Each device only takes what has a rendering for its product.

### 2.9 Record coverage (permission `coverage.edit`)

1. Go to **Coverage**, or click "Record coverage" on a CVE page.
2. Fill "CVE" and "Scope (device/asset or global)" (empty means `global`), then choose a "State":
   - `patched`
   - `mitigated_compensating`
   - `signature_installed`
   - `signature_enabled`
   - `attached_to_policy`
   - `traffic_covered`
   - `verified_by_test`
3. Optionally link a "Signature" and a "Package".
4. Write the "Evidence" (at least 10 characters). For `verified_by_test`, cite the validation run: the text must contain "run".
5. Click **Save**. A second save for the same CVE and scope replaces the earlier record.

Choose the state that matches what you can prove. The page reminds you that an installed signature is not enabled, enabled is not attached to the policy, and a compensating control never equals "patched".

### 2.10 Use AI agents (permission `ai.run`)

1. On a CVE, research case or signature page, find "AI assistance".
2. Choose an "Agent" (the list shows `name → output`). Optionally add an "Instruction (optional)", such as "focus on evasion via double URL encoding". Click **Run**.
3. The task page refreshes while the model works. **Cancel** stops a queued or running task.
4. When the task has succeeded, read "Model output" and "Structured artifact" against the source records. The page warns: "Untrusted AI output… Accepting creates a DRAFT authored by you — you then cannot approve it yourself."
5. Decide:
   - **Accept** applies the proposal:
     - A note on a research case becomes a research note.
     - Proposed tests are added to the signature.
     - A signature proposal becomes a new draft version or a new `generated` signature. For a CVE or research case subject, fill "Slug for the new signature".
     - An ATLAS plan becomes delegated specialist tasks (**Accept & delegate**), and each of them needs its own review.
   - **Reject** with an optional "Reason (for a rejection)".
   - If the artifact shows red validation issues, **Accept** is disabled. Reject it or run the agent again.
6. Settings › AI › **Agents & skills** (admin) documents the 12 agents: skills, what each returns, what accepting does and its exact instructions. Usage and recent tasks are below them.

### 2.11 Talk to ATLAS (permission `ai.run`)

1. Sidebar › Research › **ATLAS chat**. Write a message and click **Send**. For example: "Open a research case for CVE-2021-41773 and have the CVE researcher summarise it."
2. The page refreshes by itself while "ATLAS is thinking…". Naming a CVE id, case id or signature id in the chat gives ATLAS that full record.
   Before it answers, FORGE looks up your message in its knowledge base (documentation, device controls, device capabilities, cases, signatures, CVEs). **Knowledge base consulted first** under the answer opens the list of passages; `[2]` in the text is the second one.
3. ATLAS answers and may add action cards: **Open research case** or **Escalate to <agent>**. The badge shows the state:
   - `proposed`: click **Run** to run it with your own permissions, or **Dismiss**.
   - `done · by ATLAS`: it already ran by itself, because of the autonomy an admin chose. The link opens the case or the task.
   - `failed`, `invalid` (an action that does not exist, such as approve), `dropped` (more than 3 in one answer).
4. Escalated tasks behave like any agent task: their output waits in **AI review** (2.10, step 5).
5. Your chats are visible only to you, not even to admins. They are part of the record: nobody can delete them from the web.

## 3. Admin workflows

Everything in this section is under **Settings** (sidebar bottom), which only admins see. All of it needs a browser session at the admin level.

### 3.1 Users and permissions

- **Add a user** (Settings › **Users** › "Add user"):
  1. Enter a "Username" (3–40 characters: a-z 0-9 . _ -) and a "Display name".
  2. Choose a "Level": operator or admin.
  3. Enter "Initial password (≥ 12)" and "Confirm password".
  4. For operators, adjust "Operator permissions". The defaults are pre-ticked: everything except `signatures.review` and `packages.manage`.
  5. Click **Create user**.
- **Change a user**:
  1. Click **Edit** on the row.
  2. Change "Display name", "Level" or the permission boxes, then click **Save**. The change applies on the user's next click.
  3. **Reset password** (after "New password (≥ 12)") and **Deactivate (ends sessions)** / **Activate** are in the same panel.
- **Protection against lock-out**: you cannot change your own level or deactivate yourself.
- **Separation of duties**: give `signatures.review` and `packages.manage` to people who do not author the signatures they will approve.
- **Reference**: Settings › **Permissions** shows the catalog and how many operators hold each key. Settings › **API tokens** lists every user's tokens, each with a **Revoke** button.

### 3.2 Pair SATOM (optional, read-only)

1. In SATOM: Settings → API tokens → create a token with scope **read** (product: global or fortiweb).
2. In FORGE: Settings › **SATOM & devices** › "Connect to SATOM". Fill "Name", "SATOM base URL" and "API token (fmk_…)", then click **Inspect**.
3. Check the review table: URL, TLS leaf SHA-256, token, token owner, scopes, capabilities and product/ADOM. "FORGE will use" states that only `GET /api/v1/appliances` is called.
4. Click **Confirm & connect** within 10 minutes (or **Cancel**). If the certificate changed in between, FORGE aborts.
5. The first inventory sync is queued, and the scheduler re-syncs every 10 minutes. **Sync now** forces one.
6. "Fortinet devices from SATOM" shows each device's verbatim firmware and whether a **measured** profile exists for that exact build.
7. To end the pairing, click **Disconnect** (this erases the token in FORGE). Also revoke the token in SATOM, which has no revocation API.

### 3.3 Configure the lab devices

1. Settings › **Lab devices**, one per build. Fill "Host / IP", "VDOM" (default `root`), "REST admin user" and "Password", then click **Save & verify**.
2. FORGE pins the TLS certificate ("lab device saved; TLS fingerprint pinned: …") and reads the firmware. "credentials rejected or REST API unreachable" means the login or the REST API failed.
3. "Bench address" and "Bench policy name" are optional: a server policy on that FortiWeb, with its own signature policy and web protection profile, all three with that name, in front of a web server that answers 200. With it FORGE also sends the traffic of the test cases.
4. Use a LAB device only. Then, as a user with `lab.probe`, go to **Capabilities & lab** and click **Run per-build probe**. The probe takes about 2–4 minutes, creates and deletes `forge-probe-*` objects, and stores a **measured** profile for that build.

### 3.4 AI providers and data policy

1. Settings › **Providers & data policy** › "Add provider":
   1. Fill "Name" and choose a "Kind": Ollama (native), OpenAI-compatible, or Anthropic.
   2. Fill "Base URL", "Model", optionally "API key (optional, encrypted at rest)", and "Timeout (s)".
   3. Tick "hosted (data leaves your network)" for cloud services.
   4. Click **Add**. The first provider becomes the default.
2. Click **Test** on the provider ("connection OK (<n> models, <ms> ms)" or "test failed: …"). Use **Make default** to choose which provider agents use. The trash button deletes a provider together with its stored key.
3. Under "Data policy", tick "Allow sending (redacted) records to hosted providers" and click **Save policy**, but only if hosted providers are acceptable. It is off by default, and tasks on hosted providers are then refused.
4. Settings › AI › **ATLAS chat** › "Autonomy" picks how much ATLAS does by itself in every user's chat. Click **Save** (audited):
   - **Propose (recommended)**: every action waits for the person's click.
   - **Run reversible actions**: escalations to agents run at once, and opening a research case waits for a click.
   - **Run everything allowed**: both run at once.

   In every mode actions run with the chatting person's permissions, at most 3 per answer and 20 automatic per user and hour. No mode can approve, sign, publish, deploy or close a case.
5. Settings › AI › **Knowledge base (RAG)** documents what ATLAS consults and how, and shows how many passages of each source are indexed and how many have a vector. It updates every 10 minutes by itself.
   - "Embedding provider" and "Embedding model" (default: the default provider and `bge-m3`) turn text into vectors, which is what lets a Spanish question find an English document. On Ollama, run `ollama pull bge-m3` first. Anthropic has no embeddings: choose another provider here.
   - A yellow box means the embedding model did not answer: ATLAS then searches by words only.
   - **Save and re-index** applies the change and starts indexing at once.

### 3.5 Software update, including rollback

1. Settings › **Software update**. Check "This node":
   - "Update runner" must read `forge-updater.path active`. Otherwise run `systemctl enable --now forge-updater.path` as root.
   - "Trust anchor" must list at least one key.
2. Under "Signed packages", choose the file in "Update package (forge-update-<version>.tar.gz)" and click **Upload & check**. The progress line shows the upload percentage, then the page reloads.
3. Read the checks under "Staged on this node". Each of package name, archive layout, trust anchor, signature, file hashes and version rules must show a green check.
4. To reinstall the same version or go back to an older one, tick "allow reinstall / downgrade".
5. Click **Apply** and confirm. The "Update in progress" panel lists the steps live. FORGE restarts mid-way, and the panel keeps polling ("FORGE is restarting… still polling.").
6. **Reading the result** in "Recent updates":
   - **success**: the line ends with "Done: FORGE <version> is running."
   - **failed** with no rollback: the failure happened before the install snapshot, for example a signature, hash, version-rule or database-backup step. The installed application was not touched.
   - **failed · rolled back (recovered)**: a step after the snapshot failed (install application tree, install binary, restart forge or health check). The previous binary and files were restored and FORGE restarted.
   - **failed · rolled back (NOT recovered)**: the restore also failed. Check the server immediately.
   - Open **log (N)** on the row to see each step with its detail. Failed steps are shown in red. The final `rollback` step reports what was restored.
7. The trash button next to a staged package removes it. A successful update removes it automatically.

## 4. Where to look when something does not happen

| Symptom | Look at |
|---|---|
| A sync, probe, validation or AI task seems stuck | **Jobs** (status, attempts, last error) |
| Who changed something, and when | **Audit trail** (filter by action, target or user) |
| A button is missing | **Profile › My permissions**; Settings is admin-only |
| A FortiWeb rendering is missing or not exportable | **Capabilities & lab** (is there a **measured** profile for that exact build?) |
| An AI task failed with "policy: hosted AI providers are disabled" | Settings › **Providers & data policy** (admin) |
