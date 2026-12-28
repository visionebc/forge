<!-- group: 4 · Integrations -->
# Fortinet device capability model — per exact build

> Owner requirement: "SATOM is the secret weapon: learn, **per build**, the limits of custom-signature syntax (regex length, supported fields, PCRE flavour). Without it you generate signatures the device rejects silently."

## What was verified

| Fact | Source |
|---|---|
| Rule structure `waf/custom-protection-rule` + `meet-condition` (operator, request-/response-target, expression, case-sensitive, threshold) | SATOM `app/services/wpp_exceptions.py`, wire-confirmed on FortiWeb 7.6.8 |
| Installing a rule ≠ enabling it (group → signature policy → WPP) | same file |
| SATOM does **not** hold per-build limits; its regex lab approximates PCRE with Python `re` and caps input at 2048 chars as a UI guard | SATOM `app/services/regex_lab.py` |
| **Longest expression on FortiWeb 7.6.8 build1128: 2071 characters.** A longer one (4096 tried) is answered with HTTP 200 and silently cut to 2071: the device keeps a different rule from the one sent, with no error. FORGE refuses to export it | probe on a lab FortiWeb, write + readback |
| FortiWeb REST accepts some writes with 200 and silently ignores or truncates gated fields | measured on 7.6.8 |
| Measured on `FortiWeb-KVM 7.6.8,build1128(GA.M),260602` | REST `system/status.systemstatus` read by FORGE |

## Model (`forge_core::capability::Profile`)

`engine · firmware (VERBATIM, e.g. "FortiWeb-KVM 7.6.8,build1128(GA.M),260602") · targets · operators · transforms · regex_max_len · max_conditions · regex_constructs{name: accepted} · native_targets · actions · notes`.
`None` = **not measured** and is treated as "refuse to export", never as "unlimited".

Profiles by source: `builtin` (documented facts only), `probe` (measured on a lab device), `pack`/`manual` (reserved).

## The probe (`crates/forge-server/src/fortiweb.rs::probe`)

Write + **readback** on the lab FortiWeb; every test object is named `forge-probe-*` and deleted.

1. **Regex length**: exponential search 64 → 65536, then binary search on the boundary. The accepted length is the largest expression the device stored **byte-exactly**.
2. **Constructs**: `inline_caseless, non_capturing_group, lookahead, lookbehind, named_group_pcre, atomic_group, possessive_quantifier, backreference, backslash_k, unicode_property, recursion` — accepted by the configuration parser? (Acceptance ≠ match semantics; documented in the profile notes.)
3. **Targets**: every 7.6.8 request target written once.
4. **Numeric targets**: `BODY_LENGTH HEADER_LENGTH CONTENT_LENGTH ARGS_NUMBER COOKIE_NUMBER RESPONSE_CODE` written once with `GT` and a threshold.
5. **Max conditions**: conditions appended to one rule until the device refuses (capped at 64).
6. Evidence of every step (HTTP code, errcode, readback) stored with the profile and shown in the UI.

## How it is enforced

`forge_core::adapters::fortiweb` refuses export when: no exact-build profile, length over the measured limit, a construct the build rejected, more conditions than measured, an unmappable target/operator/transform. `push_test` then writes the actual rendering to the lab device and verifies every condition by readback (`compat_results.check_kind = device_accept`).

## Linking to SATOM inventory

SATOM `/api/v1/appliances` returns the firmware string verbatim and `firmware_checked_at`. FORGE matches it **exactly** against measured profiles and shows, per device, whether a measured profile exists. A device on a build that was never probed cannot receive a FortiWeb rendering.

## Not covered (stated, not hidden)

- Traffic tests run only on a lab FortiWeb with a bench (Settings › Lab devices). Without one, a rendering is written and read back, and its matching is not proven.
- FortiGate and FortiADC have renderings since 0.25.0 ([Device controls](FORGE_CONTROL_FORMAT.md)). They are checked against the captured configuration schema of FortiOS 8.0.3 and FortiADC 7.6.7 and 8.0.4, and were never run on a device.
