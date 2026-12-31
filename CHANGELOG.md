# Changelog

## 0.37.1 — 2026-12-30 — The manual of the updates
- **Manual, Software update**: new picture and steps for updating from the web.

## 0.37.0 — 2026-12-30 — Updates from the web, also in Docker
- **Settings › Software update works in Docker**: upload `forge-docker-<version>.tar`, read the checks, click *Apply*. FORGE backs up its database, updates and restarts. If the new version does not start, it goes back to the previous one by itself.
- **The Docker package is signed.** It is the same file FORGE is installed with, and only a file signed with a key your installation already trusts is accepted.
- **This version is still installed by hand**, as before: run the install command, or `sudo ./setup.sh`. That also installs the update service, and from here on you update from the page.
- **Behind your own proxy**, let it accept 512 MB on `/settings/update/upload`.

## 0.36.0 — 2026-12-30 — Every Fortinet signature, in FORGE
- **Fortinet signatures** (new, *Release › Fortinet signatures*): every attack signature your FortiWebs, FortiGates and FortiADCs already have, with filters by device, CVE, name, severity and type. SATOM reads the devices and FORGE keeps a copy.
- **On the page of each CVE**: the FortiWeb and FortiADC signatures that name it, and which devices have them. Look there before you write a new one.
- Needs a SATOM that hands over the signatures. With an older one the page says so, and everything else works as before.

## 0.35.0 — 2026-12-30 — The IPS of the FortiGates, for each CVE
- **FortiGate IPS** (new, *Release › FortiGate IPS*, and on the page of each CVE): what each FortiGate does with it today. *Blocks*, *only detects*, *not in use* or *no signature*, the networks it protects, what still gets past, and the next step. SATOM reads the FortiGates every hour and FORGE copies the answer.
- **The next step is one click**: if the FortiGate has the signature, FORGE prepares the change and SATOM applies it. If its database is old, it says to update FortiGuard. If the database is current and has nothing, it offers to write a signature.
- **A CVE no longer suggests the IPS signature of Fortinet** when no FortiGate has one.
- **API**: `GET /api/v1/ips/coverage` lists what each FortiGate blocks and for which networks. VEYRS reads it. A reading over 26 hours old lists nothing.

## 0.34.0 — 2026-12-29 — A manual for everybody, and help on every screen
- **Help on every screen**: the ⓘ icon beside the title says what the screen is for, and opens its page of the manual.
- **User manual**: 68 pages in plain words, one for each screen, with numbered pictures and step-by-step instructions. It begins with a complete example, from a security hole to the proof that the protection works. It opens when you click *Documentation*, works without Internet, and takes the place of the old user guide.
- **Menus of the documentation and of Settings**: the letters before the names are gone, and the documentation shows the manual first and the developer reference below.
- **Documentation**: click a picture to see it in full size.

## 0.33.2 — 2026-12-29 — ARES: short reasons, readable tables
- **ARES, proven protection**: the reason names five attacks at most and counts the rest (*and 6 more*). VEYRS cut the longer ones in the middle of a word.
- **ARES, lists of tests**: the name of the author stays on one line, and on phones the reason has room, so the rows are no longer tall and empty.

## 0.33.1 — 2026-12-29 — ARES: each proof with its own reason
- **ARES, proven protection**: each attack technique now says its own result (*7 of 16 blocked; not detected: …*). It repeated the reason of the whole test, so a protection that had passed could read *2 not detected*. SATOM and VEYRS show the new text without an update.
- **ARES, overview**: with many checks, the table no longer squeezes the names of the assets.

## 0.33.0 — 2026-12-29 — ARES checked on real FortiWeb and FortiADC, with their logs
- **ARES, proven protection** shows a name beside each ATT&CK number (*Web attacks (T1190)*), here, in SATOM and in VEYRS.
- **ARES, API contract**: the requests no longer carry an extra `ares` parameter. A FortiWeb with OpenAPI validation refused every request because of it, so correct calls looked like false alarms. **Repeat the contract tests made before.** Update the runner too.
- **ARES, bots**: when the device recognises that the browser of the runner is automated, the result now also says what happened to the bots, instead of only *inconclusive*.
- **Documentation**: what was checked on real devices, with the results, and what was not.

## 0.32.1 — 2026-12-29 — ARES: more than one runner, and ModSecurity judged fairly
- **ARES, runners**: with two or more runners, FORGE chose the one that had called last, even when it was not allowed to reach the asset, and the test was refused. It now chooses one that is online and may send there.
- **ARES, ModSecurity**: when the asset is addressed by number, the Core Rule Set writes "Host header is a numeric IP address" for every request. ARES counted it as a detection: attacks that got through looked detected, and normal requests looked like false alarms. That line is now ignored. **Repeat the ModSecurity tests made with 0.31.0 or 0.32.0.**
- **Phone view**: the wide tables no longer break words in the middle.

## 0.32.0 — 2026-12-29 — ARES measured on FortiWeb and FortiADC, and a licence to use FORGE
- **Licence**: FORGE is now under the Elastic License 2.0, like SATOM. You may use it, change it and run it in your own organisation, also in production. You may not offer it to others as a hosted or managed service.
- **ARES, bots**: the runner's Chromium now browses like a person (it moves, clicks, scrolls and types) and like a page nobody looks at, and the crawler follows hidden links too, which is how a WAF sets its trap. The person, the idle browser and the scripts each leave from their own address: give the runner three in `ARES_SOURCES`.
- **ARES, proven protection** now also counts bots, rate limit, failure of a server, TLS and API contract, not only the attack techniques, on the dashboard, in the report and in `GET /api/v1/range/coverage`. That is what SATOM and VEYRS show.
- **ARES, failure of a server**: the result says for how many seconds in a row requests were lost.
- **API**: a contract test created through the API takes the operations from the OpenAPI document of the asset, like the form.
- **Fixed**: with the nginx of a classic installation, or the one FORGE writes for its own certificate, a capture or a long result over 8 MB was refused.
- **Documentation**: a document for ARES, from the first runner to the API.

## 0.31.0 — 2026-12-29 — ARES: prove that the protection you configured really acts
- **ARES** (new, *Validation › ARES*): sends bounded, signed tests to a device you are authorised to test and compares three records: what was sent, what reached the server behind it, and what the device wrote in its log. The verdict comes from a fixed rule, never from an AI.
- **What it tests**: web attacks and false positives, bots (with a real Chromium as the ordinary visitor), API schema, limits by address, TLS, load and latency with and without the device, long runs, TCP, UDP and DNS, and the failure of a server behind a balancer.
- **Safety**: only registered assets inside an authorised engagement; every test shows its plan and its risk before it runs, and the ones with risk need a second person; ceilings of rate, connections, time and traffic that cannot be raised from the console; one button stops everything; a runner that loses FORGE stops by itself within 5 seconds.
- **Runner**: a separate image, `forge-runner`, for the machine that sends the traffic. It collects its orders, so it opens no port, and it only reaches the networks written on that machine.
- **Dashboard, comparison before and after, campaigns and schedules, demonstrated coverage by technique, signed reports** (PDF, CSV, JSON), captures (PCAP) summarised without keeping addresses or content, and an API.
- **Research PoC**: it only sends to an asset registered in ARES whose engagement is authorised and in scope. It is checked when it starts and again when it sends.
- **Security**: the certificate of a lab FortiWeb is checked on the connection that carries the password; forms sent from another site are refused, sign-in included; messages in a link are shown only if FORGE wrote them; wrong passwords also count by address; a password change can revoke your API keys; what a job carries is shown to administrators only; two people cannot move a signature at the same time.
- **Upgrade**: ARES is off until an administrator turns it on. Research cases need their target registered in *ARES › Assets*.

## 0.30.0 — 2026-12-29 — Three correctness fixes found while designing ARES
- **AI tasks**: a task cancelled while the model was still answering now stays cancelled; before, the final write could overwrite it as *succeeded*.
- **AI tasks**: a task whose last retry fails ends *failed* together with its job, instead of staying *queued* for good.
- **Signatures**: saving a new version now holds the row lock for the whole write, so two concurrent saves can no longer both pass the state check (SEC-016).

## 0.29.0 — 2026-12-29 — Authorisations end, tests never restart, and the audit trail shows tampering
- **Engagements**: an authorisation has a last day, chosen when it is recorded (366 days at most). After it, testing stops on its own.
- **Engagements**: two people. Whoever created the engagement or wrote part of its scope cannot authorise it. Widening the scope (a new include rule, an exclusion removed, or names without address check) withdraws the authorisation; narrowing it does not.
- **Fuzzer and PoC**: a restart of FORGE, or a failure, ends the run and says why. It never sends the requests again by itself.
- **Audit trail**: the database refuses to change or delete rows, and each row carries the hash of the one before. **Settings › System › Audit trail** says whether the chain is intact, or at which row it breaks. The service log has a copy of every hash.
- **Upgrade**: authorisations already recorded keep working for 30 days, then need a new one. An installation with a single user needs a second one to authorise. Audit rows from before are chained as they are now.

## 0.28.4 — 2026-12-29 — Diagrams you can see whole, and zoom
- **Documentation**: every diagram now fits the page complete. **Expand**, or a click on the drawing, opens it full screen: scroll or pinch to zoom, drag or use the arrow keys to move, **Fit** to see it whole again.
- The diagrams of the documents were redrawn: groups, one colour for each kind of part, the light or dark theme of FORGE and shorter texts.
- **Fixed**: two diagrams showed *Syntax error* instead of the drawing (signature states in *Data flow*, software update in *Execution flow*).
- **Modules**, **Tables** and **Function call graph** draw less, so they can be read; what is left out is named under the drawing.

## 0.28.3 — 2026-12-28 — The documentation covers the general package and what was measured
- **Device controls** (document): how an update replaces the version on the device, and what was measured for OpenAPI, signature exceptions, gRPC, extended signatures, MCP and thresholds. ATLAS answers from it.
- **User guide**: how to grow one package version after version.

## 0.28.2 — 2026-12-28 — The OpenAPI control says what it really checks
- **Device controls**: the OpenAPI control was called "only what the contract allows". FortiWeb checks the data of the paths in the contract (types, required parameters, JSON fields) and lets a path or a method outside it pass. The title now says so, and a warning names the two controls that close the rest: URL access and Allowed HTTP methods.

## 0.28.1 — 2026-12-28 — A published signature goes into the next package
- **Packages**: a published signature can be packaged again, so one general package can grow version after version. Before, only signatures approved and never packaged could be chosen. Editing a signature still voids its approval.

## 0.28.0 — 2026-12-28 — One command installs FORGE
- **Installer**: `install.sh` checks the server, downloads the package, compares its checksum and starts the Docker stack. Running it again updates. Options for the address, the ports, the directory, a given version and a server without Internet: see the document *Docker deployment*.
- The port of the Manual Lab proxy and the name of the stack can be chosen at the first install, so two stacks fit on one server.
- The first administrator is created when there are no users. Deleting `secrets/admin_password` no longer breaks the next update.
- A certificate for an IP address is now valid for that address.
- The documentation menu hides documents that are not on the server.

## 0.27.1 — 2026-12-28 — Tighter side menus
- The left menu, the Settings menu and the Documentation menu leave less space between entries. Each entry of the left menu took 50 px; now it takes 30 px (40 px on a phone).

## 0.27.0 — 2026-12-28 — Settings documents the RAG, the agents and their skills
- **Settings › AI › Agents & skills**: one card for each of the 12 agents, with its skills, what it returns, what happens when you accept it, its permissions and its exact instructions. The page also says what agents can read and the rules they all follow.
- **Settings › AI › Knowledge base (RAG)**: its own page, moved out of *ATLAS chat*. It explains what is in it, how a question is answered, who uses it and its limits, next to the live passage counts and the embedding model.
- The agent reference lists every skill, so ATLAS can answer "which agents are there?". The *Manual Lab Operator* was missing from it.
- No instruction given to an agent changed.
- **Fixed — on a phone, two-column cards ran off the right edge**, on every page that uses them.

## 0.26.1 — 2026-12-28 — The PoC only passes when the FortiWeb blocks
- **Fixed — a PoC passed when the signature detected the attack without blocking it.** Every attack request must now be blocked by the signature's own rule. If the rule only alerts, or the server policy is in monitor mode, the PoC fails, the request shows *not blocked* and the case goes back to analysis.
- A signature meant to alert only can no longer pass a PoC. Past runs keep their verdict.

## 0.26.0 — 2026-12-28 — ATLAS looks in FORGE's knowledge base before it answers
- **Knowledge base (RAG)**: the documentation, this changelog, the device controls, the measured capabilities, the research cases, the signatures and the CVEs, cut into passages in FORGE's own PostgreSQL. For every chat message FORGE looks up the question first, gives ATLAS the 8 best passages ahead of the records, and tells it to answer from them, cite them as [n] and say when they do not hold the answer.
- Each answer lists the passages it was given, with links.
- The search joins meaning and words, so a question in Spanish finds the English documentation. Meaning needs an embedding model (`bge-m3` on the default provider); without it ATLAS searches by words only and Settings › AI › ATLAS chat says why.
- It updates by itself every 10 minutes and only processes what changed. Chats, pentest traffic and findings are never in it.
- ATLAS answers in the language of the question. Only the chat uses the knowledge base; the agent tasks still work from the record they are run on. Migration 0023.

## 0.25.0 — 2026-12-28 — Every protection of FortiGate, FortiWeb and FortiADC, not only the HTTP signature
- **Controls** (`forge.control/1`, page Device controls): 63 kinds, 55 of them with a template and 8 as advice of what to turn on. FortiGate: IPS signatures for web, 18 other protocols, industrial, binary, sizes, rates, multi-step, IP headers, files and TLS; sensor, sniffer, WAF profile, application control, DNS, web and file filters, DLP. FortiWeb: custom policy, HTTP limits, parameters, URL, methods, rewriting, files, DLP, JSON, XML, GraphQL, OpenAPI, WebSocket, gRPC, MCP, bots, scripts, exceptions. FortiADC: URL, parameters, limits, DLP, JSON, XML, OpenAPI, rewriting, scripts. See Device controls in the documentation.
- The CVE page proposes the kinds that answer its weakness. Fortinet's own signature comes first when it exists.
- **Threat feeds**: addresses, domains, URLs and file hashes that a FortiGate reads from FORGE with an API key.
- **Several lab FortiWebs**, one per build, each with an optional traffic bench: a control is written, read back, attacked, tested with normal traffic and removed.
- Signatures: numeric targets (`body_length`, `headers_length`, `content_length`, `args_count`, `cookies_count`, `response_status`), and renderings for FortiGate (IPS and WAF profile) and FortiADC.
- **Attack signatures inside JSON, XML, GraphQL and MCP** (FortiWeb 8.0): one setting of the profile. With Standard Protection alone an SQL injection in those bodies passes on 8.0.8; with it, it is blocked.
- Test cases: `{n}` is the number of a repeated request, `RAW` is one packet in hexadecimal for FortiGate signatures of other protocols. A rewrite, and an application that answers errors, are judged by the body of the answer. A body no longer goes out as a form unless the case says so.
- Measured on 7.6.8 and 8.0.8: 21 FortiWeb controls stop their attack and let normal traffic pass (File list, MCP and Attack signatures inside JSON only exist in 8.0). OpenAPI, gRPC and the signature exception need something of yours and were only checked against the schema.
- **Fixed — a FortiWeb signature that joined the URL or a header with the body could never block.** FortiWeb joins them only when both arrive in the same packet (measured on 7.6.8 and 8.0.8). They are now rendered as a custom policy. Render, test and deploy again any published signature of that shape.
- **Fixed — the install bundle kept the file permissions of whoever built it**, and the lab proxy could not read its own script.
- FortiGate and FortiADC renderings were checked against the captured schema and in a simulator, not on a device. Migration 0022.

## 0.24.1 — 2026-12-27 — Repeater and Fuzzer show the real headers of an HTTPS target
- **Fixed:** for an `https://` target the Repeater and the Fuzzer showed the proxy's own `200 Connection established` as the response headers, and the real headers inside the body. Since 0.16.0.

## 0.24.0 — 2026-12-27 — A leaked signing key can be withdrawn without losing its packages; password on the lab proxy
- **Security — replacing the signing key was not enough.** A replaced key is retired but still trusted, so the copy in backups made before 0.23.2 could keep signing. The key page now says it, and **Revoke** can sign the key's packages again with the active key: same content and sha256, so their releases and deployments stand. A package that no longer verifies is revoked instead. Migration 0021 (the signature may change, the content still may not).
- **Security — anyone on the LAN could use the lab proxy.** It now asks for a user and password, shown on Manual Lab › Proxy to those who can run the lab. They derive from the existing proxy token: nothing to configure. Clients that already use the proxy must enter them once; the Repeater, the Fuzzer, and ZAP and Burp from Tool Manager need nothing. The page also shows the real port of the server.
- **Security — another container could forge the client address** that trusted hosts and the sign-in throttle rely on. `X-Real-IP` now counts only from the web server in front of FORGE (`trusted_proxies` in `forge.toml`; loopback always counts; the container stack sets `nginx`).
- **New directory users wait for approval by default.** A choice already saved is kept.
- An include rule for `*` or a network larger than a /8 needs an explicit confirmation.
- Database errors are no longer shown to operators: they go to the log.
- Backups derive their key with 64 MiB and 3 passes of Argon2id (before: 19 MiB, 2 passes). Older backups still open; a backup made now needs FORGE 0.24.0 or later to be restored.
- Sign-in sources warns when a directory is used without TLS or without verifying its certificate.

## 0.23.2 — 2026-12-27 — Package-signing key: out of the database and out of backups, and revocable
- **Security — a FORGE backup could sign packages.** The key SATOM trusts was a database column sealed with `secret.key`, and the backup carries both. Its private half is now a file on the server (`<data_dir>/signing/`, 0600, sealed), moved there at the first start. Backups made before this version still hold the old key: replace it.
- **Security — a signing key could not be withdrawn**: every key ever created stayed trusted. Settings › Package signing keys can now replace the key (the old one is retired, its packages stay valid) or revoke it, which also revokes every package it signed. `GET /api/v1/packages/keys` no longer lists revoked keys.
- The key is created by an administrator, no longer by the first package. After creating, replacing or revoking, pin the keys again in SATOM. A restored FORGE needs a new key.
- FORGE still signs online: this does not protect against someone who controls the server. Migration 0020.

## 0.23.1 — 2026-12-23 — AI in Burp: from a request to a signature draft
- **The lab Burp loads the Custom AI Agent extension** (1.1.0, MIT, full build), set up to use the local Ollama model with privacy mode STRICT. Its requests to a target leave through FORGE's proxy, so the engagement scope applies and they are in the HTTP history as `burp`.
- **Draft WAF signature for FORGE**: a right-click action in Burp that writes a `forge.signature/1` document from the selected request, to paste into Signatures › New signature.
- The tools network gets one new way out, for Burp only: `http://ollama:11434` on the lab nginx, limited to listing models, reading one and chatting. Listed in Tool Manager and in the SBOM.
- **Fixed: after a deployment, Burp could lose its way out until it was restarted.** The proxy and nginx were recreated with each other's address and Burp keeps the old one. Both now have a fixed address on the tools network.

## 0.23.0 — 2026-12-23 — Scope by name and IP address, or by name alone
- **Each engagement chooses** (Engagement › Scope) whether the IP address behind a host name must be in scope too (default, as before) or the name is enough, for targets behind a CDN. By name, an excluded address is still refused, and a private or loopback one needs its own rule. The change is audited and shown in the report. Migration 0019 (`engagements.scope_by_name`).
- **Fixed: closing an engagement or withdrawing its authorisation did not stop the proxy.** It was checked only when the proxy started; now it is read on every request.
- **Fixed: plain HTTP by name skipped the address check.** The proxy now resolves the name first, checks every address and connects to the one it checked. An engagement that listed only the name for an `http://` target must add the address or choose "the name is enough".

## 0.22.0 — 2026-12-23 — ZAP and Burp in the browser, and two scope bypasses closed in the proxy
- **Security — the proxy let any `CONNECT` through.** Scope was checked on HTTP requests only, so a tunnel reached any host and port (measured: the sshd of the host with no engagement started) and left nothing in the history. Since 0.15.0; the proxy port is open on the LAN. `CONNECT` is now checked and recorded, and tunnels may only carry HTTP(S) (`rawtcp=false`).
- **Security — the check trusted the `Host` header.** A request to one address with an in-scope `Host` was approved. The address the proxy really connects to is now checked, and the `Host` header as well. The history records the real destination.
- Both covered by `scripts/test-proxy-addon.py`, which runs the real mitmdump with the command line of `compose.yaml`.
- **OWASP ZAP 2.17.1 and Burp Suite Community 2026.12.4** open in the browser from Manual Lab › Tool Manager, on hosts that run them (`FORGE_LABTOOLS_URL`). They need a FORGE session with `engagements.edit` (`/manual/tools/access`). Their traffic is tagged `zap` and `burp` in the history. The containers are not part of the bundle.

## 0.21.1 — 2026-12-23 — Fuzzer limits form checks its CSRF token
- **Security:** `POST /manual/fuzzer-limits` (added in 0.21.0) did not verify the CSRF token. It does now, like every other form. The session cookie is `SameSite=Lax`, so another site could not use the gap from a browser. Covered by a test.
- **CPU caps** go in a local `compose.override.yaml`, not in the shipped `compose.yaml`: Docker refuses to start a container whose cap exceeds the host's CPUs.

## 0.21.0 — 2026-12-23 — Manual Lab: configurable fuzzer limits

- **Per-container memory and PID limits** (compose): each service has a memory cap and a PID limit (forge 3g/1024, postgres 2g/512, lab 3g/2048, proxy 1g/512, nginx 256m/256). A runaway fuzzing or lab job can no longer exhaust the host's memory or fork-bomb it. Applied at the Docker runtime layer, so it also bounds the dind lab daemon. (CPU caps: see 0.21.1.)
- **Fuzzer resource limits are now an admin setting** (Manual Lab › Fuzzer, admin only). An administrator sets the ceiling every fuzz run is held to: the maximum requests and the minimum delay between them. The code's hard caps (`MAX_REQUESTS` = 1000, `MIN_DELAY_MS` = 50 ms) remain an absolute ceiling — a stored value can only make fuzzing *safer*, never more aggressive. Both the start form and the running job clamp to the effective limits, so lowering the ceiling also bounds runs already queued. Stored in `settings` (`fuzz.max_cap`, `fuzz.min_delay_ms`); every change is audited (`manual.fuzz_limits`).
- **Developer reference complete for the Manual Lab** (`docs/devref`): notes for all 98 previously undocumented functions (engagement/scope/proxy/repeater/fuzzer/evidence/findings/report handlers, `forge_core::scope` and `diff`, the egress proxy, the AI gateway route discovery) and the 7 stale notes refreshed. `docs-inventory` is clean (0 extracted, 0 stale).

## 0.20.1 — 2026-12-23 — Findings: a reviewed finding cannot be edited in place
- A **validated**, **rejected** or **archived** finding is read-only: move it back to `ready` (which clears the validation) or, from archived, to `draft` before editing. Before, its text and severity could change while it stayed validated.
- **Print** on the engagement report works: the page's Content-Security-Policy blocked the inline handler.

## 0.20.0 — 2026-12-23 — Manual Lab: Tool Manager, Findings & engagement report (increment 6)
- **Tool Manager** (`/manual/tools`): the approved Manual-Lab toolchain as a fixed, build-versioned inventory — edition, version, licence + licence reference, purpose and real integration status (mitmproxy, curl, ModSecurity/Coraza integrated; OWASP ZAP and Burp Community Edition approved and planned). Downloadable SBOM (`/manual/tools/sbom`). Read-only by design: no package installation from the UI. Licence policy is open-source/free-Community only; Burp is Community (never Professional), internal operators, not redistributed; no paid licence for any core function.
- **Findings** (`/manual/findings`): vulnerability management reusing the existing engagement/evidence model (no parallel store). A finding records title, category, severity, impact, recommendation and an explicit **source** (manual / AI hypothesis / tool). Lifecycle draft → ready → validated | rejected → archived; the confirm/reject step is a human gate behind the new `findings.validate` permission (operator default OFF) — a tool alert or an AI hypothesis never becomes a confirmed vulnerability on its own. Evidence items are attached from the same engagement; Ask ATLAS is seeded with the finding context.
- **Engagement report** (`/engagements/{id}/report`): printable read-only render — scope & recorded authorisation, methodology (tools that recorded traffic), and findings by severity with their sha256-identified evidence, keeping the source/validated distinction visible.
- Migration 0018 (`findings`, `evidence.finding_id`). New permission `findings.validate`.

## 0.19.0 — 2026-12-22 — AI gateways with their own path and with client ID + secret
- **OAuth 2.0 client credentials** for an OpenAI-compatible provider (Settings › AI › Add provider): token URL, client ID, client secret and scope. FORGE signs in, renews the token before it expires and retries once on a 401. The secret is encrypted at rest; the token is never stored.
- **Base URL** also takes the full endpoint URL a gateway lists (`…/chat/completions`), or an address that already ends in `/v1`. FORGE always added `/v1/chat/completions`, so a gateway with another path could not be used. Existing providers are unchanged.
- **Test** asks the model one word instead of only listing models. After a 404 it looks for the right path on the same host and saves it, or says what it found: other model IDs, a refusal, or the addresses it asked.
- An HTTP error of an OpenAI-compatible provider shows the called URL and the gateway's answer.
- Migration 0017 (`ai_providers.token_url`, `client_id`, `scope`).

## 0.18.0 — 2026-12-22 — Manual Lab: controlled fuzzing & evidence (increment 5)
- **Fuzzer** (`/manual/fuzzer`): put the marker `FUZZ` in the URL, a header or the body, give a payload list (one per line), and FORGE sends the request once per payload through the interception proxy — the same single egress — so every send is scope-checked and recorded in the HTTP history tagged `fuzzer`. Sends are sequential and rate-limited (`delay_ms`, default 200; min 50) and bounded (`max_requests`, default 200; hard cap `MAX_REQUESTS`); high-volume fuzzing is not on by default. Runs on the jobs queue (`fuzz_run`), with a live run page (status, by-status-code and distinct-length anomaly summary, results table) and a **Stop** button. **Send to Fuzzer** from any recorded flow prefills the editor.
- **Evidence** (`/manual/evidence`): capture artifacts verbatim with a sha256 so a finding traces to exactly what was observed. Save a recorded flow (request + response) as evidence, or add a free-text note. Originals are never edited — **Sanitize** produces a redacted copy as a new row (`forge_core::redact`) referencing the original; downloads serve the stored bytes. Gated by `engagements.edit`; every action is audited.
- Migration 0016 (`fuzz_runs`, `evidence`).

## 0.17.0 — 2026-12-22 — Manual Lab: ask ATLAS at every step (increment 4)
- **Ask ATLAS** disclosure on the Manual Lab overview, any HTTP flow, and the Repeater — seeds a new ATLAS chat with that step's context (engagement, request, response) so the operator can ask for help without leaving the task. ATLAS leans on the lab-operator agent; it proposes, the operator decides. Reuses the existing `/ai/chat`, gated by `ai.run`.
- Manual Lab overview now links the live tools (Proxy, Repeater, HTTP history, Compare) instead of describing them as pending.

## 0.16.0 — 2026-12-22 — Manual Lab: Request Editor & Repeater (increment 3)
- **Repeater** (`/manual/repeater`): edit a request (method, URL, headers, body) and send it again as often as you like. Every send goes through the interception proxy — the one egress — so it is scope-checked exactly like browser traffic and recorded in the HTTP history tagged `repeater`; an out-of-scope destination comes back as the proxy's 403. Tools label themselves to the proxy with an `X-Forge-Tool` header that the addon reads and strips (never forwarded or recorded).
- **Send to Repeater** from any recorded flow (`?from=<flow>`), which prefills the editor from that request.
- **Compare responses** (`/manual/compare`): pick two flows and diff their response bodies (`forge_core::diff`, unit-tested LCS line diff) — e.g. two Repeater sends with one thing changed.
- Proxy now reaches targets with self-signed/expired certificates (`ssl_insecure`): the engagement scope, not certificate validity, is the authorisation boundary.

## 0.15.0 — 2026-12-22 — Manual Lab: interception proxy & single HTTP history (increment 2)
- **Interception proxy** (`mitmdump` service in the stack) as the Manual Lab's single egress. Its addon (`deployment/docker/proxy/forge_addon.py`, stdlib only) asks FORGE to authorise each destination (`POST /api/v1/proxy/authorize`) against the active engagement's scope — `forge_core::scope` runs on both the request host and the resolved IP, either out of scope ⇒ the request is refused before it is sent — and posts every flow (`POST /api/v1/proxy/flow`). Both endpoints authenticate with the `proxy_token` Docker secret (`setup.sh` generates it).
- **Proxy page** (`/manual/proxy`): start/stop a session on an authorised engagement, CA-certificate download, connect instructions; scope in force shown.
- **HTTP history** (`/manual/history`, `/manual/flow/{id}`): one history for all tools; filters (method/host/status/scope); out-of-scope requests kept and marked blocked; request/response headers and (truncated) bodies.
- Compose: `proxy` service (published on 8081 by default, `FORGE_PROXY_BIND`), `proxy-ca` volume (CA shared read-only with FORGE), `proxy_token` secret; migration 0015 (`http_flows`).

## 0.14.0 — 2026-12-22 — Manual Lab: engagements & authorised scope (increment 1)
- **Engagements** (`/engagements`): group authorised testing per client/system; status active/paused/closed; an admin records written authorisation, which gates all testing.
- **Scope** as the authorisation boundary, enforced in code (`forge_core::scope`, unit-tested): include/exclude rules over host (exact, `.domain.com` suffix, IPv4 CIDR, `*`) × ports (`*` or lists/ranges); excludes win, default deny. The execution layer (proxy, tools, PoC) resolves a destination and calls `scope::decide` before any request leaves FORGE.
- **Manual Lab** (`/manual`): overview that pins the current engagement, shows its scope and recent activity.
- **lab-operator** AI agent: FORGE's manual-pentest tooling specialist; ATLAS delegates Manual Lab questions to it. Operators can ask the AI for help at each step.
- Permissions `engagements.edit` (operator default) and `engagements.authorise`; migration 0014 (engagements, scope_rules, research_cases.engagement_id).

## 0.13.1 — 2026-12-22
- **Docker is now the main deployment**. The guide gains: moving a native install to Docker, running behind a reverse proxy, choosing the Docker subnets, and the SATOM host-guard limit.
- `scripts/dev-docker.sh`: tests, `docs-snapshot` and any cargo command run in a container (stage `dev` of the Dockerfile) against a throwaway PostgreSQL, so the host needs only Docker.

## 0.13.0 — 2026-12-21
- **Docker version of FORGE**. `deployment/docker/`: Compose stack `nginx` (HTTPS) + `forge` + `postgres` + `lab`, installed and updated with `setup.sh`; `scripts/build-docker.sh` builds the image and the bundle `dist/forge-docker-<version>.tar`. Guide: `/docs/FORGE_DOCKER`.
  - The validation lab gets **its own Docker daemon** (privileged, no network) instead of the host's `docker.sock`, so FORGE cannot touch the other containers of a shared host.
  - In a container, Settings › **Software update** and **Web certificate** explain the Docker procedure and refuse requests (there is no systemd runner: they would stay queued forever); Diagnostics reports both runners as "not used in Docker" instead of failed.
  - The Coraza lab image now has its Dockerfile in the repository (`deployment/docker/coraza/`).

## 0.12.3 — 2026-12-21
- **ATLAS chats can no longer be deleted**. The trash button and `POST /ai/chat/{id}/delete` are gone. Chats stay visible only to their owner, admins included (every read is filtered by the owner).
- ATLAS chat: **New chat** is now a "+" icon button in FORGE colours, in the Chats card header (accessible name "New chat").

## 0.12.2 — 2026-12-21
- **Research trace, stage 2: SATOM's own path**. The case trace now also shows each call **SATOM made to the FortiWeb** for every attack-log read, as its own step `satom.fortiweb`: GUI login, each log page with its filter, config reads, each with status and ms. Then, as `fortiweb.backend`, **where the FortiWeb forwards** the request: VIP → virtual server → server policy → web protection profile → server pool (+ health check) → back-end servers. That chain is drawn on the page and labelled **derived** (read from the configuration, not observed). The `satom.attack_log` answer now carries every field the FortiWeb logged per row (`full`: raw log line, match location, signature, pool, `pcap_id`…), with session values masked by SATOM.
  Needs SATOM `6e05b99e5` or later. An older SATOM sends none of it and nothing extra is recorded.
- **Trace retention:** the scheduler deletes trace rows older than 180 days (`trace::RETENTION_DAYS`). PoC verdicts and evidence stay in `research_poc_runs`, and the history stays in the audit log.

## 0.12.1 — 2026-12-21
- **ATLAS chat fixes** (found while documenting the chat):
  - A message, its pending answer and the job are written in ONE transaction with the chat row locked: a lost enqueue can no longer leave a chat "still answering" forever, and two quick posts cannot create two pending answers.
  - Automatic actions run only AFTER the answer is stored, through the same claim as a click (`proposed → running`, committed before the side effect): a crash, a re-run job or a failed final write can no longer create a second research case or AI task. A crash while running leaves the action *running* (visible, not re-run).
  - The hourly cap of automatic actions holds across simultaneous answers (per-user advisory lock).
  - Prompt-injection boundary: `<untrusted>`/`</untrusted>` inside data is neutralised before wrapping (`ai::fence`), in the chat and in agent tasks.
  - Uppercase UUIDs from the model are normalised (the case or signature is found); running a proposed action requires `ai.run`; errors shown after a click are redacted.

## 0.12.0 — 2026-12-21
- **ATLAS chat**. Sidebar › Research › **ATLAS chat** (`/ai/chat`, permission `ai.run`; chats are private to their owner; not deletable since 0.12.3).
  - Multi-turn: ATLAS gets the last 20 messages, an overview (open research cases, recent signatures, proposals waiting review) and the full record of every CVE / case / signature the conversation names. Context is redacted and wrapped as untrusted data, same as agent tasks.
  - ATLAS answers `{reply, actions}`. Only two action kinds exist: **open a research case** (title, summary, CVEs) and **escalate to an agent** (any specialist, or `atlas` for a formal plan, on a CVE / case / signature). Anything else the model writes is shown as `invalid`; more than 3 per answer are `dropped`.
  - **Autonomy, chosen by an admin in Settings › AI › ATLAS chat** (`ai.chat.autonomy`, audited): **propose** (default: every action is a card with Run / Dismiss), **reversible** (escalations run at once, their output still waits in AI review; opening a case waits for a click), **auto** (both run at once). In every mode an action runs with the chatting person's permissions, is audited (`ai.chat.action`, actor `ai` when ATLAS ran it alone), and automatic actions are capped at 20 per user and hour (above that they wait for a click). No mode can approve, sign, publish, deploy or close: no such action exists.
  - Run is row-locked: a double click cannot run an action twice. Each answer records provider, model, time and the autonomy in force; the AI call goes to the trace as `ai.chat` (subject `chat:<id>`).
  - Migration 0013 (additive): `ai_chats`, `ai_chat_messages`. Tests: `chat::tests` (allowlist, modes, prompt) + `chat_tests::atlas_chat_autonomy_modes` (mock Ollama; the three modes, privacy, permissions, per-turn cap, double click); a mutation on the reversible mode bites.

## 0.11.0 — 2026-12-21
- **Research case trace**. Case page › PoC › **Full trace** (`/research/<id>/trace`, `?format=json` = download):
  - **Calls step by step**: every outbound call FORGE makes for the case and its signatures, with request, response, HTTP status, time and the job that ran it:
    - `poc.start`: inputs, SATOM deployment, planned requests.
    - `poc.request`: one row per request. The exact URL, the curl command, and the status line, headers and body (≤16 KiB) that came back **through the FortiWeb**: block page or backend answer.
    - `satom.attack_log`: SATOM URL, status, time and its full JSON answer (the FortiWeb attack-log rows).
    - `poc.verdict`: each read, pending or final, with per-request TP/FN/FP/TN.
    - `ai.chat`: an agent's full system prompt, the user message as sent (redacted context), the reply, tokens and time.
  - **Jobs** of the case (PoC send/check, AI tasks, lab runs): status, attempts, queued/started/finished, duration, payload, last error. `jobs` now records `started_at`/`finished_at`.
  - **AI agents** (instruction, output, issues), **lab validations** (rule sent to the engine, summary, per-request evidence) and the case's **audit trail**.
  - Migration 0012 (additive): table `trace_events`, `jobs.started_at/finished_at`. Recording never fails the work it describes. Calls are recorded from this version on: older PoC runs keep their evidence on the case page.
- **Security and correctness fixes** found while writing the developer notes for all 272 undocumented/stale functions (Documentation Center now fully analysed):
  - **Forced password change** (`/login/password`): only accepted when the change is actually DUE (expired or admin-set); with 2FA on it needs the authenticator code BEFORE the new password is stored (before, the password alone could replace a 2FA account's password); every other session of the account ends.
  - **LDAP/AD**: an empty password is never sent in a bind, also for the service account (an unreadable stored bind password used to become an unauthenticated bind). **RADIUS**: the reply's Message-Authenticator is verified when present (Blast-RADIUS, reply side); oversized NAS-Identifier refused. A first-time directory user is authenticated once (no double lockout counting, works with one-time-password RADIUS).
  - **Sign-in**: service accounts and unknown names pay the same argon2 cost as a real check (no timing oracle); the failed-attempt map is bounded; the directory-provisioning audit is written only when a user was created.
  - **Secrets on disk**: `forge update-keygen` and `forge backup-decrypt` create their files 0600 from the start (`create_new` for the key); the backup work directory (plaintext `secret.key` + dump) is removed on every exit path, also on errors.
  - **2FA off** works for directory users (code only; local users: password + code). **AI review**: accept/reject claim the task atomically, so two reviewers cannot apply a proposal twice. `/account?token=` no longer displays arbitrary text as a new token.
  - **Research PoC**: an unreadable attack log is retried within the 6 reads before ending as an error; a failed send or a lost job ends the run (`poc::fail`, scheduler `expire_stale` after 20 min) so no case stays in `poc`; deployments are keyed `<SATOM pairing>:<import id>`; a refused status change still saves the other fields.
  - Smaller: learned FortiWeb limits keep one note; `released_for` ignores revoked packages; VEYRS KEV sync no longer stops after page 1 when `total` is absent; OpenAPI lists `/api/v1/system/backup`; trust-store probe brackets IPv6; NVD User-Agent carries the version; switching off "Backed up by SATOM" works after its service account was deactivated; unknown integration → 404; audit rows for NVD refresh and manual integration sync.
  - `forge docs-inventory` prints the documentation state (documented | stale | extracted) as a last column.

## 0.10.0 — 2026-12-21
- **Research case PoC on a real FortiWeb**. New states: `open · analysis · mitigation` → **poc** → **checked** → **closed**.
  - Case page › **PoC on a FortiWeb**: choose *where* (a SATOM deployment = signature × FortiWeb, from `/api/v1/forge/deployments`), the **target URL** (the site behind that FortiWeb's server policy) and an optional **request to prove** (`METHOD /path?query`, sent byte for byte). *Run the PoC* moves the case to **poc**.
  - FORGE sends the signature's test cases + the benign baseline + the request to prove with `curl --path-as-is` (an un-normalised `.%2e/` must reach the WAF), each tagged `FORGE-PoC/<marker>.<n>` (User-Agent) and `forge_poc=<marker>.<n>` (query).
  - FORGE reads the FortiWeb's attack log through SATOM (`GET /api/v1/forge/attack-log`, SATOM 4.20+, read cap `forge`; FORGE stays read-only), every 15 s up to 6 times. **checked** = every attack request is in the log as *this* signature's rule and no benign request is (another rule firing does not count). A miss or a false positive sends the case back to **analysis** with the per-request evidence; an unreadable log (SATOM/device down) is an *error* and the case returns to where it was.
  - **Approve & close**: only a `checked` case, permission **`research.close`** (new, not granted to operators by default); `poc`/`checked` can't be set by hand; an admin may still close without a PoC (audited `research.closed_without_poc`). Audited: `research.poc_started/passed/failed/error`, `research.status`, `research.closed`.
  - Migration 0011 (additive): status CHECK widened, `research_cases.poc_input`, table `research_poc_runs` (attempts, requests, evidence, raw log rows).
- **FortiWeb: two `url_decode` passes rendered exactly** (CVE-2021-42013, `.%%32%65/`): per byte `(?:%|%25)` + each hex digit literal or `%HH`, so `%252e`, `%%32%65`, `%2%65` and mixes match, triple encoding does not. The signature schema now accepts `url_decode` twice (still no other duplicate transform, at most two). `.` (any char) under a double decode stays refused.
- **Fix — ModSecurity `uri_raw` was pre-decoded.** SecLang mapped `uri_raw` to `REQUEST_URI`, which ModSecurity-nginx hands over already url-decoded once (measured in the lab: `/a/%2541` matched `%41`), so every `uri_raw` signature got one extra decode there (a triple-encoded URI was a false positive for the double-decode traversal rule). Now `REQUEST_URI_RAW` on both engines (Coraza already behaved raw).
- **Fix — a failed engine could be masked.** Lab runs per engine go in parallel; the first to finish decided the state, so a Coraza pass finishing first left a ModSecurity failure unseen (`validated → failed` is not a transition). Now the version is concluded only when none of its runs is pending: *failed* if the latest run of any engine failed or errored (`lab::verdict_for`).

## 0.9.0 — 2026-12-21
- **Any FortiWeb build through SATOM; released only after a verified deploy** (SATOM is the single API to every FortiWeb, FORGE stays read-only). Rule change: *no measured profile ⇒ no export* becomes **no SATOM-verified deploy on that build ⇒ no release**; the lab probe stays, optional, to generate within measured limits.
  - **Candidate renderings.** A package now renders FortiWeb for every build a paired SATOM reports (`devices`, from `/api/v1/appliances`) on top of the lab-measured ones: `basis` = `measured` (probe profile, strict as before) or `candidate` (baseline facts, exact firmware string; what is not measured is a warning `candidate: …`, real refusals — negation, unmapped targets, numeric operators — stay refusals). `adapters::fortiweb_candidate`; FORGE's own CLI export stays strict.
  - **SATOM verifies.** SATOM deploys a candidate on a FortiWeb tagged `lab` (write, re-read, `unverified` = failed, rollback on failure) and reports the verdict in `/api/v1/forge/deployments` (SATOM 4.20+).
  - **FORGE releases.** Every SATOM sync ingests those verdicts (migration 0010, table `fortiweb_verifications`): `verified` = released for that (package, signature, exact build), audited `release.granted`. New `GET /api/v1/packages/releases` (read scope) = signed `forge.release/1` list (same key as packages, valid 24 h, revoked packages excluded); SATOM pins it like packages and only deploys released signatures on non-lab FortiWebs.
  - **FORGE learns.** A failed step whose re-read shows the device kept a strict prefix of the expression (silent truncation) records that build's expression limit as a `pack` capability profile (provenance + evidence, audited `capability.learned`); the next package's candidate for that build refuses longer expressions.
  - Package page: per FortiWeb rendering *measured/candidate* + *released / not released*; *Deployed via SATOM* shows the firmware, lab tag, verdict, rollback and the failed step.
- **FortiWeb: `url_decode` is written into the expression** . Before, the transform was dropped with a warning while the target is `REQUEST_RAW_URI` (raw), so `path-traversal-uri` v2 did not match `/cgi-bin/.%2e/.%2e/` (CVE-2021-41773). Now each literal/class also accepts its `%HH` form (`+` for space), e.g. `\.\.[/\\]` → `(?:\.|%2[eE])(?:\.|%2[eE])(?:[/\\]|%2[fF]|%5[cC])`; `\d`, `\w`, negated classes or a repeated `url_decode` make the rendering non-exportable instead of a warning. The measured length limit applies to the expanded expression. Packages built before keep their old rendering: rebuild to get it.

## 0.8.4 — 2026-12-21
- **Sidebar alert:** *AI review* shows a red ⓘ while any AI proposal waits for Accept/Reject (hover = how many).
- **Research cases list:**
  - New **Review** column per case: AI proposals *waiting* (red) and *done* (accepted or rejected).
  - **Filter by column** in the table header (title, status, confidence, CVE, review = waiting/complete/no AI tasks, source, owner); server-side, like CVE intelligence.
  - **Active cases only** switch (hides closed cases), saved on the user's profile: it stays on across sessions and devices. Migration 0009 (additive): `users.prefs`.
  - **New research case** opens in a modal window (button top-right); *Open research case* from a CVE page opens it pre-filled.

## 0.8.3 — 2026-12-21
- **AI review queue** (`/ai/review`, sidebar › Research › **AI review**): every finished AI proposal nobody has accepted or rejected yet, with agent (tasks delegated by an accepted ATLAS plan are marked), subject (research case title, signature slug or CVE, linked), who started it and when, and a **Review** button to the task page where Accept/Reject live. Any signed-in user sees it, so operators no longer need the admin-only task list in Settings › AI to find what waits for them; deciding still needs `ai.run` (the page says so when it is missing). The dashboard KPI *AI proposals awaiting review* now links to it.

## 0.8.2 — 2026-12-21
- **Backup controlled from SATOM.** When this FORGE is connected to SATOM, SATOM backs it up automatically once both sides agree: here, Settings › System › Backup › **2 · Backed up by SATOM** → pick the service account whose key SATOM holds (the FORGE packages connection) and tick *Allow SATOM to back up this server* (needs the passphrase); in SATOM, turn on the schedule in Connected products — FORGE. No second key: the allowed account's key collects even with read scope; switch off = HTTP 403 again. Setting `backup.satom` (`{enabled, user_id}`), audited (`backup.satom_enabled` / `backup.satom_disabled`). Write-scoped keys with `system.backup` keep working for operator scripts.

## 0.8.1 — 2026-12-21
- **NVD API key (Direct mode).** Settings › Integrations › VEYRS · CVE source › Direct now has an optional **NVD API key** field, shown only while Direct is selected (via VEYRS, VEYRS holds the key and FORGE calls no feed). Stored encrypted (`cve.direct.nvd_api_key_enc`), never shown back; empty = keep, "remove it" = clear; only the UUID shape NVD issues is accepted; set/cleared is in the audit trail (`cve.source.changed`), never the value. With a key FORGE sends the `apiKey` header and paces NVD at 0.7 s instead of 6.5 s (NVD: 50 instead of 5 requests / 30 s). The key is free: https://nvd.nist.gov/developers/request-an-api-key.

## 0.8.0 — 2026-12-20
Deployment through SATOM. FORGE stays read-only towards SATOM; SATOM pulls.
- **`GET /api/v1/packages/keys`** (read): the package-signing public keys (ed25519, base64, key id, active, created). A consumer pins them and verifies every package against the pinned keys only. SATOM does this when it connects (Settings › Connected products — FORGE packages); compare the key ids it shows with Settings › Package signing here.
- **How a package reaches a FortiWeb:** in FORGE, Settings › API keys → key for a new service account with **no permissions** (read is enough). In SATOM, connect with it; then Exceptions › *FortiWeb* › **FORGE packages** lists the packages, verifies the one opened (sha256, signature, expiry, revocation), and offers each signature only when the package has a FortiWeb rendering measured on **exactly** that device's firmware string (no measured profile, no deployment). Import creates the custom rule and its conditions as SATOM desired state; Deploy previews the writes, then applies rule → conditions → optional custom-protection-group → optional binding to a signature policy (refused if the policy already binds another group, or if a rule with that name already exists on the device).
- **Package page › Deployed via SATOM:** each paired SATOM is read on every inventory sync (`GET /api/v1/forge/deployments`, SATOM read capability `forge`) and the package page lists, per FortiWeb, imported / deployed / deploy failed, group and signature policy, who and when. An older SATOM (404) or a restricted token (403) shows the reason; the inventory sync itself never fails for it.
- Pairing screen (Settings › Integrations › SATOM) and product docs now describe both read calls; the "no deployment" statement is gone.
- Migration 0008 (additive): `integrations.deployments`, `deployments_at`, `deployments_error`.

## 0.7.0 — 2026-12-20
Copied from VEYRS (API keys, password policy, outbound proxy, diagnostics, web certificate) and from SATOM (directory sign-in, backup to SATOM's backup server).
- **API keys with service accounts and expiry** (Settings › Access & Identity › **API keys**): issue a key for a **new service account** (API-only identity: no password, no interactive sign-in, operator permissions you tick) or for an existing account. Every key expires, 1–3650 days (default 365, the VEYRS bounds); expired keys stop working at once. The key is shown once on the response page, never in a URL (this also closes the "token in redirect URL" audit finding for Profile tokens, which now take an expiry too). The list shows account kind, expiry and state (active / expiring in 30 days / expired / revoked / no expiry for pre-0.7 keys).
- **Password policy** (Settings › Access & Identity › **Password policy**, VEYRS model): minimum length (≥ 12), upper/lower/digit/symbol, not the user or display name, last-N history (≤ 24), maximum age (days) and Profile warning. Every broken rule is listed at once. An expired password, or one an administrator set (new user, reset), must be replaced at the next sign-in on a dedicated form before any session exists. Applies to local accounts only.
- **Sign-in sources** (Settings › Access & Identity › **Sign-in sources**, SATOM model): **LDAP** (service bind → search → user re-bind), **Active Directory** (bind as `user@domain`, optional confirmation and group filter under a base DN) and **FortiAuthenticator / RADIUS** (PAP Access-Request with Message-Authenticator; reply authenticator verified). Enabled sources are tried in order for an unknown user name; the first that accepts creates the account (operator, default permissions chosen on the page, optionally disabled until an admin approves), pinned to that source from then on. Local accounts are never sent to a directory. LDAPS / StartTLS verify against the public roots + Trust store. Secrets sealed at rest; "Test saved settings" proves a user without creating it. Trusted hosts and FORGE 2FA still apply. The browser always sees "invalid username or password"; the audit keeps the directory's reason.
- **Outbound proxy** (Settings › System › **Outbound proxy**, VEYRS model): http(s) proxy with optional user/password for every outbound connection (SATOM, VEYRS, feeds, AI providers), bypass list (hosts, `.domain`, IPs, CIDRs) and "direct to private networks". Applies without a restart; Test fetches a URL through it.
- **Diagnostics** (Settings › System › **Diagnostics**): database and migrations, disk, secret key file mode, update and certificate runners, failed/stuck jobs, KEV/EPSS freshness, CVE source, admins without 2FA, API keys expiring or without expiry, passwords due, directory order, trust-store CAs expiring, web certificate, proxy, last backup — each with the fix. Optional network pass (CVE feeds through the current client) and JSON output.
- **Web certificate** (Settings › System › **Web certificate**): upload the server certificate chain + private key for FORGE's own HTTPS :443. The web console validates and queues; the new root runner `forge-tls.path` → `forge tls-run` checks the key matches, installs into `/etc/forge/tls`, writes the nginx :443 site, `nginx -t`, reloads and checks :443 serves the new certificate, restoring the previous files on any failure.
- **Backup collected by SATOM** (Settings › System › **Backup**): `GET /api/v1/system/backup` (write-scoped key holding the new grantable permission `system.backup`) returns one file — database dump, instance secret key, config (the root-only update signing key stays out) — **encrypted inside FORGE** with the operator's passphrase (Argon2id + XChaCha20-Poly1305), so SATOM and its backup server only hold ciphertext. Also downloadable from the page. Restore: `forge backup-decrypt <in> <out>` (passphrase in `FORGE_BACKUP_PASSPHRASE`) then `scripts/restore.sh`.
- Migration 0007 (additive): `users.kind`, `auth_source`, `password_changed_at`, `password_must_change`, `password_history`, `created_by`; `api_tokens.expires_at`.
- Install: `deployment/forge-tls.{path,service}` (installed and enabled by `scripts/install.sh`).

## 0.6.0 — 2026-12-20
- **Trust store** (Settings › System › **Trust store**, same model as VEYRS): the private CAs FORGE accepts when it connects out (SATOM, VEYRS, CISA/FIRST/NVD feeds, AI providers), on top of the bundled public roots.
  - Import by uploading a certificate file (`.pem`, `.crt`, `.cer`, `.der`; DER is converted in the browser) or by pasting PEM. A pasted chain keeps only its CA certificates; a server's own certificate (CA:FALSE) and private keys are refused with the reason. Re-importing the same CA is idempotent (SHA-256 fingerprint).
  - Each CA shows role (root/intermediate), subject/issuer, expiry and state (valid / expiring in 30 days / expired); enable, disable or remove it.
  - **Test a server**: connects with the current store and says whether the chain verifies, with advice (unknown issuer → import its root; expired; name mismatch).
  - Changes apply to the next outbound connection without a restart (the shared HTTP client is rebuilt). Import, enable/disable, remove and every probe are audited (`trust_store.*`).
- Migration 0006 (additive): table `trusted_cas`.

## 0.5.0 — 2026-12-20
- **CVE source, two modes** (Settings › Integrations › **VEYRS · CVE source**, its own entry next to SATOM & devices):
  - **Direct** (default): FORGE collects CISA KEV, FIRST EPSS and NVD itself, as before.
    Choosing Direct shows the three feed URLs FORGE calls (editable, e.g. for an internal mirror; empty = official default; https only, validated before saving).
  - **Via VEYRS**: VEYRS collects for FORGE. The same jobs read `/api/v1/intel/kev` and `/api/v1/intel/cve/{id}` (CVSS v2/v3/v4, EPSS, KEV, CWE, CPE ranges, references in one call; raw payload kept in `cve_raw` as source `veyrs`) and FORGE calls no external feed. Paced at ~3 requests/s (VEYRS allows 240/min per key).
  - Changing the mode is audited (`cve.source.changed`) and queues a sync. The page lists the recent CVE syncs and where each one read from.
- **VEYRS connection** on the same page (or CLI `forge veyrs-connect <url>`, key in `FORGE_VEYRS_KEY`): FORGE checks the key first (identity via `/api/v1/auth/me`, refuses any key that can write, confirms CVE read) and stores it encrypted. Connecting does not change the mode. Disconnecting erases the key and sets the mode back to Direct.
- Migration 0005 (additive): `integrations.kind` accepts `veyrs`. The SATOM page and its inventory refresh only take SATOM rows.

## 0.4.0 — 2026-12-20
- **Two-factor authentication (TOTP, RFC 6238)** per account in Profile: QR code + base32 key, confirmation with a live code, turn off with password + code. Sign-in asks for the code after the password (pending session of 5 min, token rotated after the code, a code is accepted once, 5 wrong codes end the attempt). Admins clear a lost device in Settings › Users (**Reset 2FA**).
- **Trusted hosts** (Settings › Access & Identity › Trusted hosts): per-account IP/CIDR allowlist (max 16; empty = any), enforced at sign-in and on that account's API tokens. A refused source sees "invalid username or password"; the audit trail keeps the real reason. Anti-lockout: an admin cannot save a list that excludes their own address. nginx now takes the client address from the reverse proxy only (realip module, `deployment/nginx-forge.conf`).
- CLI `forge user-unlock <username>`: clears 2FA and trusted hosts (lockout recovery), audited.
- **Settings menu**: groups start collapsed; only the group of the current page opens. **Audit trail** moved to Settings › System and **AI agents & tasks** to Settings › AI (`/audit` and `/ai` redirect; both admin level now).
- **Sidebar bottom bar**: Settings plus a **Jobs** icon; it has the footer's height so both top lines meet. Top bar, footer and that bar share one height token (`--f-bar-h`), and the sidebar, content and Settings menu share one top gap.
- **Theme** chooser is a segmented control (System / Light / Dark) with the app's components instead of a native select.

## 0.3.0 — 2026-12-20
- **Developer Documentation & Technical Audit Center** at `/docs`, opened in its own tab (user menu, footer and top-bar search open it in a new tab). Its own documentation sidebar, with the same components and themes as the app.
- **Generated reference** (`devref.rs`), computed from the live repository, database and recorded test logs, so it cannot drift:
  - source files (inventory + line-numbered source viewer)
  - modules (dependency graph, cycle detection)
  - 395 functions (signature, parameters, return type, callers/callees, call graph, SQL per table, permission checks, audit actions, I/O, error sites, tests that reach them, executed lines)
  - types
  - endpoints (auth, checks, tests, frontend→backend map)
  - tables (live schema, FKs, indexes, ER diagram, usage matrix)
  - permissions catalog vs enforcement
  - background processes
- **Human analysis** for every function and test in `docs/devref/notes/*.json`, hash-stamped. A changed function turns its analysis *stale*. `/docs/dev/status` lists new, modified and removed functions, endpoints and files against `docs/devref/snapshot.json` (`forge docs-snapshot`).
- **Testing & QA:**
  - test inventory with categories, steps, assertions and results parsed from every `cargo test` log, plus run history
  - traceability matrices (function, module, API and table → tests)
  - real line/function/region coverage from `cargo llvm-cov` (54.4 % lines, first measurement)
  - failed-test analysis, gaps and recommended tests
- **Audit:** generated heuristic findings, security audit (SEC-001…020), technical audit, RustSec scan (`cargo audit`) with verification.
- **New documents:**
  - product: overview, feature catalogue, design system, user guide
  - architecture: system overview, execution flow, data flow
  - testing: test gaps
- **Updated documents:** developer guide, testing strategy, database design.
- CLI: `forge docs-inventory`, `forge docs-snapshot`. HTTP tests now render every documentation page and log internal errors.

## 0.2.0 — 2026-12-20
- **SATOM-style chrome**: full-width top bar (navigation toggle, brand, search, user menu with Profile, Documentation, Theme, Sign out), sidebar with **Settings** at the bottom (admins), footer with version.
- **Settings** area with a left section menu: System › Software update · Access & Identity › Users, Permissions, API tokens · Integrations › SATOM & devices · Lab & engines › Lab device · AI › Providers & data policy · Release › Package signing keys. AI-provider management, SATOM pairing, lab-device configuration, users, tokens and signing keys moved here; `/admin` → Profile (`/account`), `/integrations` → Settings.
- **Access levels**: `admin` (every permission) and `operator` (only the `area.action` permissions an admin grants; none = read-only). Users page creates users with level + permissions, edits them, resets passwords, (de)activates; anti-lockout. Migration `0003_access_levels` maps researcher/reviewer/viewer onto operator permissions. CLI: `forge user-add <name> <admin|operator> [perm,…]`.
- **Web-console software update** (SATOM flow): signed `forge-update-<v>.tar.gz` (Ed25519 manifest + per-file sha256), upload → preflight → apply → root runner (`forge-updater.path` → `forge update-run`): verify, DB backup, snapshot, install, restart, health check, automatic rollback. Live progress + recent updates with step log. Build: `scripts/build-update.sh`; keys: `forge update-keygen`. Docs: FORGE_SOFTWARE_UPDATE.
- Inputs use `box-sizing: border-box` (no more overflow/tall fields).

## 0.1.0 — 2026-12-20
- First release: CVE intelligence, research cases, signature lifecycle, ModSecurity/Coraza lab, FortiWeb per-build probe, AI agents, SATOM pairing, signed packages, Documentation Center.
