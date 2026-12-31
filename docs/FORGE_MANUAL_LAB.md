# Manual Lab

The Manual Lab is where an operator does hands-on web testing inside FORGE,
alongside the automated signature work — same login, same engagement, same
findings and evidence, one HTTP history. Nothing here is a second platform: it
reuses FORGE's own data model, permissions, audit log and AI.

Everything an operator sends leaves FORGE through **one** egress — the
interception proxy — and that egress refuses any destination outside the active
engagement's authorised scope **before** the request is sent. Scope is enforced
in code at the network layer, not in the browser and not by the AI.

## Before you can test: an authorised engagement

1. **Engagements** (`/engagements`) — create an engagement for the client and
   the work. Another person records the written authorisation
   (`engagements.authorise`) and its last day (UTC, 366 days at most). Until
   that is on record, and after that day, nothing can be tested.
   Whoever created the engagement or wrote part of its scope cannot authorise it.
2. **Scope** — add include/exclude rules (host exact, `.domain.com` suffix,
   IPv4 CIDR, or `*`; ports as `*` or lists/ranges). **Excludes win, and the
   default is deny**: a destination is reachable only if a rule allows it.
   When a rule names a host, each engagement chooses how its IP address counts:
   - **Its IP address must be in scope too** (default): list the name and the
     address. If the name has several addresses, all of them must be listed.
   - **The name is enough**: for targets behind a CDN, whose address changes.
     An excluded address is still refused, and a name that resolves to a private
     address needs that address in scope.

   Widening the scope withdraws the authorisation: a new include rule, an
   exclusion removed, or "the name is enough". Narrowing it does not.

   Closing the engagement, withdrawing its authorisation or reaching its last
   day stops the proxy's traffic at once. A fuzzer run cut by a restart of FORGE
   ends as an error with the results it had; it never starts again on its own.
3. **Manual Lab** (`/manual`) — pins the active engagement and shows its scope
   and recent activity. The tools attach here.

Permissions: `engagements.edit` (operator default) to run the tools;
`engagements.authorise` and `findings.validate` are the human gates
(operator-default OFF).

## The tools

- **Proxy** (`/manual/proxy`) — start a session on the authorised engagement,
  download the CA certificate, point a browser at the proxy and enter the proxy
  user and password the page shows (needs `engagements.edit`). Every request is
  scope-checked and recorded; an out-of-scope destination is refused with 403
  before it leaves FORGE.
- **HTTP history** (`/manual/history`, `/manual/flow/{id}`) — one history for
  every tool. Filter by method, host, status and scope; out-of-scope attempts
  are kept and marked blocked. Send any flow to the Repeater or the Fuzzer.
- **Request Editor & Repeater** (`/manual/repeater`) — edit a request and send
  it again as often as you like. It goes through the same egress, so it is
  scope-checked exactly like browser traffic and lands in the history tagged
  `repeater`.
- **Compare** (`/manual/compare`) — pick two flows and diff their response
  bodies (e.g. two Repeater sends with one thing changed).
- **Fuzzer** (`/manual/fuzzer`) — put the marker `FUZZ` in the URL, a header or
  the body, give a payload list, and FORGE sends the request once per payload
  through the proxy (tagged `fuzzer`). Sends are **sequential, rate-limited and
  bounded**; high-volume testing is not on by default. An administrator sets the
  ceiling (maximum requests, minimum delay) on this page; the code hard-caps
  requests at 1000 and the delay at 50 ms, and the admin setting can only make
  it tighter, never more aggressive.

### ZAP and Burp in the browser (optional, not in the package)

The package does not include them. On a server where you run your own containers
of them, `FORGE_LABTOOLS_URL` (an `https://` address) makes **Manual Lab › Tool
Manager** open them. You need `engagements.edit`.

- Both run in containers with no network except FORGE's proxy. Start the proxy
  on an engagement first: without one, every request is refused with 403.
- Their requests appear in the HTTP history as `zap` and `burp`.
- **Burp** asks you to accept its licence the first time. Continue without a
  licence key: that is Community Edition. Never enter a Professional key.
  Community keeps only temporary projects, so save what you need as evidence.
  Burp's built-in browser needs one setting here: Settings › Tools › Burp's
  browser › allow it to run without a sandbox (the container blocks the sandbox).
- Each tool has one shared screen: two operators would see the same window in
  Burp, and in ZAP the second one takes the session over.

### From a request in Burp to a signature

Burp starts with the **Custom AI Agent** extension loaded and set up: local
model (`qwen3:14b` on Ollama), privacy mode STRICT (host names, cookies and
tokens are masked before the model sees them), scanners off.

1. Start the proxy on an authorised engagement, and add the target to Burp's own
   scope as well (Target › Scope): the extension's scanners only touch that.
2. In Proxy › HTTP history or Repeater, right-click the request › Extensions ›
   Custom AI Agent › Custom prompts › **Draft WAF signature for FORGE**. Burp
   shows exactly what the model will receive before you press Send; the answer
   appears in the Custom AI Agent tab.
3. Press **Copy** on the answer, open the clipboard panel at the left edge of
   the Burp page to take the text out, and paste only the JSON into
   **Signatures › New signature**. FORGE rejects it if the format or the regular
   expression is wrong. If Burp says *The AI asked to run a tool* with the
   signature's name, press Deny: it mistook the JSON for a tool call.
4. Add the attack and benign variants it lists as test cases, then validate and
   review as usual. **The draft is an AI hypothesis**: in our trials the model
   missed a variant (`UNION ALL SELECT`) and listed an attack as benign. Read
   each case before adding it, and add your own.

- The extension reaches the model through one internal address
  (`http://ollama:11434`), which accepts Burp only and three calls only. A cloud
  provider would not work: the container has no route to it, and the proxy
  refuses it as out of scope.
- Tool calls the model proposes ask for your approval in the chat.
- Its chat needs its MCP server on. It listens inside the container only; do not
  turn on *External access*.
- The scanners that plug into Burp Scanner need Burp Professional and are not
  available here.

## PoC, evidence, findings, report

- **PoC on a real FortiWeb** (from a research case) is versioned: every run is a
  numbered attempt on the case page, with its requests, marker and verdict.
- **Evidence** (`/manual/evidence`) — capture a flow or a note verbatim with a
  sha256 so a finding traces to exactly what was observed. Originals are never
  edited; **Sanitize** makes a redacted copy as a new row that references the
  original.
- **Findings** (`/manual/findings`) — vulnerability management on the same
  engagement/evidence model (no parallel store). A finding records its **source**
  (manual / AI hypothesis / tool) explicitly. Lifecycle:
  `draft → ready → validated | rejected → archived`. Confirming or rejecting is
  a human step behind `findings.validate`: **a tool alert or an AI hypothesis
  never becomes a confirmed vulnerability on its own.** A validated finding is
  read-only until moved back to `ready`.
- **Engagement report** (`/engagements/{id}/report`) — printable: scope and
  recorded authorisation, methodology (the tools that recorded traffic), and
  findings by severity with their sha256 evidence, keeping the source/validated
  distinction visible.

## Ask ATLAS at every step

On the Manual Lab overview, any flow and the Repeater there is an **Ask ATLAS**
box that opens a chat seeded with that step's context (engagement, request,
response). ATLAS leans on the `lab-operator` agent; it proposes, the operator
decides. The AI clearly distinguishes a hypothesis from a reproduced, validated
finding, and it never widens the scope — the code does the enforcing.

## SATOM and the device context

FORGE reads FortiWeb inventory, deployed signatures and the attack log from
SATOM read-only; it never writes a Fortinet configuration (that stays in
SATOM's own approval workflow). When FORGE runs on a server SATOM manages, an
administrator opens the one hostguard exception in SATOM › Settings ›
Integrations › FORGE.

## Tool inventory and licensing

**Tool Manager** (`/manual/tools`) lists the approved toolchain with edition,
version, licence and integration status, and offers a downloadable SBOM. It is
read-only — no package is installed from the UI. Policy: open-source or
free-Community editions only; no paid licence is required for any core function.

## What is not built yet

An isolated runner for scripts and a terminal. ZAP alerts are not imported as
findings: record them by hand from the HTTP history.
