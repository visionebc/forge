<!-- group: P · Product -->
# ARES: prove that the protection really acts

ARES (Advanced Resilience & Exposure Simulation) is the test module of FORGE, in **Validation › ARES**. FORGE decides what protection is needed and builds it, SATOM installs it on the device, and ARES checks that it acts. It sends a small, known amount of traffic to a device you are authorised to test and says **passed**, **failed** or **inconclusive**, with the evidence.

ARES only proves. It writes nothing to a device, and it is not a tool to take a service down: no floods, no forged source addresses, no free payload in load tests, and no public address as a target.

## How a verdict is made

Three records of the same request are compared. An HTTP code alone never proves a block: a WAF can answer 200 with its block page, and an application can answer 403 by itself.

```mermaid
flowchart LR
  R[Runner<br/>what was sent] --> D[Device<br/>WAF or balancer] --> T[Target<br/>what arrived]
  D -. log, through SATOM .-> F[FORGE<br/>fixed rule]
  R -. report .-> F
  T -. report .-> F
  class R,T lab
  class D ext
  class F human
```

| Request | Arrived at the server | In the log of the device | Result |
|---|---|---|---|
| Attack | no | yes | **blocked** |
| Attack | no | no | **blocked, not logged** |
| Attack | yes | yes | **detected** only: it was seen and let through |
| Attack | yes | no | **missed** |
| Legitimate | yes | no | **passed** |
| Legitimate | any | yes, or it did not arrive | **false positive** |
| Any | any | the log could not be read | **unknown** |

- *Passed*: every attack was stopped (or at least detected, when the asset is not marked *Must block*) and nothing legitimate was touched.
- *Failed*: one attack got through, or one legitimate request was stopped.
- *Inconclusive*: the test cannot tell. The log could not be read, the runner could not keep the rate, or somebody stopped the test. ARES never turns this into a *passed*.

The rule is code. The AI can explain a result; it cannot decide, start, approve or widen a test.

## What it tests

| Test | Question it answers | Level |
|---|---|---|
| **Security checks** | Are the eleven fixed scenarios stopped (SQL injection, XSS, command injection, file inclusion, template and NoSQL injection, evasion, EICAR, scanner, repeated sign-in), and does legitimate traffic pass? | R0 |
| **Bot mitigation** | Does the bot policy of the WAF (Bot Protection Profile) tell a person from a program? | R0 |
| **API contract** | Are requests that break the OpenAPI document refused, and the correct ones accepted? | R0 |
| **TLS** | Versions, weak ciphers, the certificate and its name, the cost of a handshake with and without resumption | R0 |
| **Rate limit** | Slightly over the limit you configured: is the excess cut, and does another visitor still get in? | R1 |
| **Load** | Requests per second, latency (p50, p95, p99), errors, new connections; constant, steps, ramp, short peak, long run. HTTP/1.1 and HTTP/2 | R1 |
| **Detection under load** | The attacks mixed into legitimate load | R1 |
| **TCP, UDP, DNS** | Connection time, round trip and loss | R1 |
| **Capacity** | The highest rate held within your limits of errors and latency | R2 |
| **Failure of a server** | A server behind the balancer fails: how many seconds and requests are lost? | R2 |

**R0** checks a function. **R1** is load. **R2** can be felt by others, and a **second person** has to approve it. More than 200 requests per second, 50 connections or 10 minutes also makes a test R2.

### Bot mitigation

The runner has a real Chromium. The same page is visited by eight clients: a browser that moves the mouse, clicks, scrolls and types like a person; the same browser with nobody in front of it; a script; a command line tool; a headless browser; one that disguises itself; one without a User-Agent; and a crawler that follows every link, also the hidden ones. Compare two policies, a strict one and a soft one, with two assets and the same test.

- Give the runner **three addresses** (`ARES_SOURCES`): the person, the idle browser and the scripts each use their own. A WAF judges the address, so one address for all mixes the results. With fewer, ARES says so in the result.
- A FortiWeb remembers for a while an address that it took for a person. Use addresses that have not visited the policy that day.
- A device may recognise that this browser is automated. That is correct, not a false alarm, and ARES then says *inconclusive* about people and still tells what happened to the bots.
- One browser is close to a visitor, but it is not a thousand of them. Machine learning that needs many sessions is not judged by this test.

### Failure of a server

Only the ARES target fails: it closes its port, answers with errors or answers late, for the time in the plan, and recovers by itself. ARES never touches the balancer. The result is the longest time losing requests, how many were lost and when service was normal again. Moving a pair of devices from one unit to the other (HA) is not automated: start a load test and move it yourself.

## What keeps it safe

Each barrier is enough by itself to stop the traffic.

1. **FORGE** sends an order only for a registered asset, inside an engagement that is authorised, in date and in scope. The address is fixed when the plan is made.
2. **The runner** checks the signature and the expiry of the order, runs it once, and only reaches the networks written on that machine. FORGE cannot change that list or its ceilings.
3. **The network**: put the runner and the target on a network without a way out.

A running test asks FORGE for permission every second and stops by itself 5 seconds after losing it. **Stop everything** is on every ARES page, for anybody signed in. A restart never starts a test again. These ceilings are in the code and no setting raises them: 2,000 requests per second, 200 connections, 10 minutes (4 hours at 100 requests per second or less) and 5 GB.

## Set it up

1. **Switch it on.** *ARES › Runners*. ARES is off after an installation or an upgrade.
2. **Register a runner** on the same page. FORGE shows its settings once. On the machine that will send the traffic, never on the FORGE server:
   ```
   tar -xf forge-runner-<version>.tar && cd forge-runner-<version>
   docker load -i image.tar.gz
   cp runner.env.example runner.env    # paste what FORGE showed, write ARES_NETWORKS and ARES_SOURCES
   chmod 600 runner.env
   docker compose --env-file version.env up -d
   ```
3. **Put the target behind the device.** It is the same image: `forge-runner target`. It answers a harmless page on port 8080 and tells ARES what arrived. Without it ARES only has the log, and many results stay *unknown*.
4. **Create an engagement** whose scope has the device and the target, and let a second person authorise it.
5. **Register the asset** (*ARES › Assets*): the address of the virtual server, the direct address of the target, the servers behind it, where its log is read (SATOM, or the runner for ModSecurity), the device and its policy. Tick *Must block* when an alert is not enough.
6. **New test**: choose, read the plan and its checks, start.

| Setting of the runner | Meaning |
|---|---|
| `ARES_FORGE_URL`, `ARES_RUNNER`, `ARES_TOKEN`, `ARES_FORGE_KEY` | What FORGE shows once when the runner is registered |
| `ARES_NETWORKS` | The networks it may ever send to. Empty refuses every order |
| `ARES_SOURCES` | Its own addresses to send from: two for the rate limit, three for bots |
| `ARES_MAX_RPS`, `ARES_MAX_CONNS`, `ARES_MAX_SECS`, `ARES_MAX_MB` | Lower ceilings for this machine |
| `ARES_WAF_LOG` | JSON audit log of a ModSecurity or Coraza on the same machine |

### Try it without a device

With several runners, FORGE uses one that is online and whose `ARES_NETWORKS` include the asset; the form lets you choose another.

`demo.yaml`, in the same folder, starts a complete bench on one machine: the runner, ModSecurity with the OWASP rules, and the target. The steps are in its first lines. `WAF_MODE=DetectionOnly` makes the WAF only write to its log, and ARES tells the difference.

## Use the results

- **Overview**: what was proven on each asset, tests by day, what got worse, and the highest load held.
- **Before and after**: repeat a test with *Run again* after changing a policy, a firmware or an exception. ARES compares it with the last run of the same test and marks what got worse.
- **A proof expires** when the firmware or the policy changes, when the asset is edited, or after 90 days. FORGE learns the firmware from SATOM every time it synchronises, and the policy with each test: after changing a policy, repeat the test, or let a nightly campaign do it. It is shown as *to be repeated*.
- **Campaigns** run several tests in order, by hand, every day or every week, and can stop at the first failure. Tests of level R2 cannot be scheduled.
- **Report** (PDF) and export of each test (PDF, CSV and signed JSON). `POST /api/v1/range/reports/verify` says whether a JSON is authentic.
- **Create finding** sends a failed test to the Manual Lab findings.
- **Captures** reads a PCAP and keeps only sizes, times and flows, with the addresses replaced. Its rhythm can shape a load test, with synthetic requests.

## With SATOM and VEYRS

- **SATOM** gives FORGE the evidence: the log rows of each test, CPU, memory, firmware and a fingerprint of the policy (`GET /api/v1/forge/evidence`, read only, SATOM 4.21). SATOM shows the proven protection of its devices in *WAF › FORGE › Signatures*. FORGE never writes to SATOM.
- **VEYRS** shows the same proofs next to the risks they reduce. A risk is not lower because a rule exists; it is lower when the rule was proven and the proof still counts.
- Both read `GET /api/v1/range/coverage` with a FORGE key without permissions.

## Checked on real devices

Laboratory of December 2026: FortiWeb 7.6.8 and 8.0.8, FortiADC 8.0.4 and ModSecurity 3 with the OWASP Core Rule Set, on an isolated network with a harmless target. The devices ran without a paid licence, so the figures of load say that ARES measures, not what the devices can do.

| Test | FortiWeb 7.6.8 / 8.0.8 | FortiADC 8.0.4 | ModSecurity |
|---|---|---|---|
| Security checks | 7 of 19 single attacks blocked with *Standard Protection*; the others reached the server and were not logged. Same figures, *detected*, with the alert-only copy | 5 blocked with *High-Level-Security*, 3 detected with *Alert-Only* | 18 blocked; the test virus and the repeated sign-ins get through |
| Before and after | Signature 050180003 is off by default. Once on, *directory traversal in a parameter* and two evasions went from *not detected* to *detected*. Off again: ARES marked the three as worse | — | Changed to detection only: 17 attacks marked as worse |
| Attack log off | — | *Inconclusive*, as it must be | — |
| Bots, strict policy | Known bots, the hidden link and the idle browser are stopped. The browser that acts like a person was recognised as automated, which is true, so ARES does not say how people are treated | not tested | not tested |
| Bots, soft policy | Logged and let through; three kinds of client not noticed | not tested | not tested |
| Rate limit (20/s) | 14/s passes, 26/s is cut and logged, another visitor is not affected | not tested | not tested |
| API contract | Three correct calls pass, four broken ones are refused; a path outside the document gets through | not tested | not tested |
| TLS | TLS 1.2 and 1.3 only, valid certificate | not tested | not tested |
| Failure of a server | 10 s without service on 7.6.8 (passed); 10 to 12 s on 8.0.8 (once over the limit of 10 s) | 20 s with the health check of the pool off (failed); 4 to 6 s with it on (passed) | not tested |
| Capacity, long run | 200 requests/s held, the most that was asked; 2 minutes at 10 requests/s | 200 requests/s held | not tested |
| Safety | Traffic stopped 1 s after the button, 1 s after the runner restarted and 3 s after FORGE went down. Nothing started again by itself | | |

**Not tested on a real device:** the failover of a pair (HA), Coraza, HAProxy, Nginx and OPNsense, and a campaign with hours of load.

## Permissions

| Key | Allows | Default |
|---|---|---|
| `range.run` | Create and start tests R0 and R1 | yes |
| `range.approve` | Approve a test R2 that somebody else requested | no |
| `range.assets` | Register assets and campaigns | no |
| `range.runners` | Register and revoke runners, switch ARES on and off | no |

## API

| Route | Use |
|---|---|
| `GET /api/v1/range/assets` | Assets |
| `GET /api/v1/range/runs`, `GET …/runs/{id}` | Tests, with filters `asset`, `batch`, `verdict` |
| `POST /api/v1/range/runs` | Create a test: `{"asset", "work", "limits"}`. `"dry_run": true` returns the plan and its checks and starts nothing |
| `POST /api/v1/range/runs/{id}/stop`, `POST /api/v1/range/stop-all` | Stop |
| `GET /api/v1/range/coverage` | Proven protection: `check`, `verdict`, `stale`, `run_id` |
| `POST /api/v1/range/reports/verify` | Check the signature of an exported report |

`work` is one of `{"do":"probes","scenarios":[…]}`, `{"do":"bot","path":"/"}`, `{"do":"limit","path":"/","limit":20,"window_s":1}`, `{"do":"api"}`, `{"do":"tls"}`, `{"do":"load",…}`, `{"do":"tcp"}`, `{"do":"udp"}` or `{"do":"dns","zone":"example.test"}`.

## If something does not work

| What you see | Reason |
|---|---|
| *Inconclusive*, the log could not be read | The device does not write its attack log (on a FortiADC it is off by default), or SATOM is older than 4.21 |
| *Inconclusive*, the runner could not keep the rate | The machine of the runner is the limit. Lower the rate or give it more CPU |
| An API contract test refuses correct calls | The runner is older than 0.33.0 and adds a parameter that the contract does not know: update it |
| Everything *arrives*, nothing is logged | The asset points to a policy without protection, or directly to the target |
| Nothing arrives and nothing is logged | A second machine on the network has the address of the device |
| The order is refused | The address is not in `ARES_NETWORKS`, or the clocks of FORGE and the runner differ |
