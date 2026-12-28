<!-- group: 3 · Research & protection -->
# Device controls: `forge.control/1`

A **control** is any setting of a FortiGate, FortiWeb or FortiADC that stops or detects an attack and is not the canonical HTTP signature (`forge.signature/1`): an IPS signature, an HTTP limit, a parameter rule, a file hash list, a WebSocket policy. The page **Device controls** lists the 63 kinds; **New control** opens one with its tested template.

Source of truth: `crates/forge-core/data/kinds.json` (the kinds), `data/schema.json` (what each version accepts), `src/controls.rs` (`Control::validate`, `render`) · JSON Schema: `schemas/control-v1.json`.

## What to choose for a CVE

The CVE page proposes kinds from the weakness (CWE) of the CVE. In this order:

1. The vendor's own signature, when it exists (`fgt-ips-vendor`, or the FortiWeb signature database).
2. The control that describes the flaw exactly: a numeric parameter that takes only digits is better protected by *Parameter validation* than by a pattern.
3. A canonical signature or an IPS signature with a pattern.
4. A script, only when nothing else can express it.

## Fields

| Field | Meaning |
|---|---|
| `schema` | must be `forge.control/1` |
| `name`, `description`, `severity`, `references`, `false_positive_notes` | as in `forge.signature/1` |
| `action` | `block` or `alert` |
| `product` | `fortigate`, `fortiweb` or `fortiadc` |
| `kind` | one of the kinds below, of that product |
| `objects[]` | 1–8 objects: `collection`, `name`, `fields`, `children` (table → rows), `text` (script source) |

`$N`, `$RID` and `$RID2` stand for the name and the numbers FORGE gives the objects. Every object is created under FORGE's own name; a control can only hold the collections its kind uses, so it cannot change anything else on the device.

## What the server checks on every save

- The document has no unknown field, and the kind belongs to the product.
- Every collection, table, field and option exists in the schema of the measured versions: FortiOS 8.0.3, FortiWeb 7.6.8 and 8.0.8, FortiADC 7.6.7 and 8.0.4.
- An IPS or application signature is a complete `F-SBID( … )` of at most 4095 characters; a FortiGate WAF pattern has at most 511.
- Patterns compile with PCRE2.

A verdict is given per version: *exportable*, or what is missing.

## Kinds

### FortiGate
| Kind | What it does | Mode |
|---|---|---|
| `fgt-ips-web` | IPS: web attack (decoded URI, host, headers, body, file) | FORGE writes it |
| `fgt-ips-protocol` | IPS: other protocols (DNS, SMTP, IMAP, POP3, FTP, SSH, Telnet, LDAP, RADIUS, SNMP, MSSQL, SMB, DCE RPC, SIP, RTSP, TFTP, DHCP, WebSocket) | FORGE writes it |
| `fgt-ips-ot` | IPS: industrial protocols (Modbus, DNP3, IEC 104, COTP) | FORGE writes it |
| `fgt-ips-bytes` | IPS: text, raw bytes and PCRE, also negated | FORGE writes it |
| `fgt-ips-binary` | IPS: numeric fields inside a binary protocol (byte_test, byte_jump) | FORGE writes it |
| `fgt-ips-size` | IPS: sizes (URI, header, body, Content-Length, chunk, host) | FORGE writes it |
| `fgt-ips-rate` | IPS: rate per time, IP or DNS domain | FORGE writes it |
| `fgt-ips-session` | IPS: multi-step attack (session tags) | FORGE writes it |
| `fgt-ips-l4` | IPS: IP, TCP, UDP and ICMP headers | FORGE writes it |
| `fgt-ips-file` | IPS: real file type, checksum and size | FORGE writes it |
| `fgt-ips-tls` | IPS: TLS version, client fingerprint and server name | FORGE writes it |
| `fgt-ips-sensor` | IPS sensor: action, quarantine, rate, exempt IP, packet capture | FORGE writes it |
| `fgt-ips-vendor` | IPS: Fortinet's own signature for the CVE (first choice) | FORGE writes it |
| `fgt-ids` | IDS: detect without blocking (one-arm sniffer) | FORGE writes it |
| `fgt-waf-signature` | FortiGate WAF profile: custom signature (13 zones, 511 characters) | FORGE writes it |
| `fgt-waf-constraint` | FortiGate WAF profile: HTTP limits and exceptions | FORGE writes it |
| `fgt-waf-url` | FortiGate WAF profile: URL and method | FORGE writes it |
| `fgt-app-control` | Application control: custom signature | FORGE writes it |
| `fgt-threat-feed` | Threat feed published by FORGE (IP, domain, URL, file hash) | FORGE writes it |
| `fgt-dns-filter` | DNS filter: domains | FORGE writes it |
| `fgt-web-filter` | Web filter: URL | FORGE writes it |
| `fgt-dlp` | DLP: data types, dictionary and sensor | FORGE writes it |
| `fgt-file-filter` | File filter by real type | FORGE writes it |
| `fgt-dos` | DoS policy | a setting to turn on |
| `fgt-virtual-patch` | Virtual patching for OT and IoT devices | a setting to turn on |

- Without deep SSL inspection the FortiGate does not see inside HTTPS.
- An IPS signature does not separate parameters from cookies; the WAF profile (`fgt-waf-signature`) does.
- The IPS does not join a body that arrives in several packets.

### FortiWeb
| Kind | What it does | Mode |
|---|---|---|
| `fwb-custom-signature` | Custom signature: every zone, numbers, sizes, response code, erase data | FORGE writes it |
| `fwb-custom-rule` | Custom policy: signature + URL, header, parameter, method, country, IP, time, user, frequency | FORGE writes it |
| `fwb-http-constraints` | HTTP protocol limits (57 checks) and exceptions | FORGE writes it |
| `fwb-param-validation` | Parameter validation and custom data types | FORGE writes it |
| `fwb-url-access` | URL access: allow, deny or restrict by origin | FORGE writes it |
| `fwb-allow-method` | Allowed HTTP methods | FORGE writes it |
| `fwb-url-rewrite` | URL rewriting: 403, remove or change headers | FORGE writes it |
| `fwb-file-security` | File security: custom file type by content | FORGE writes it |
| `fwb-file-list` | File list by MD5 or SHA-256 (from 8.0) | FORGE writes it |
| `fwb-dlp` | DLP: patterns, dictionaries and sensors | FORGE writes it |
| `fwb-json` | JSON limits and schema | FORGE writes it |
| `fwb-xml` | XML: entities, DTD and limits | FORGE writes it |
| `fwb-graphql` | GraphQL: introspection, depth and batches | FORGE writes it |
| `fwb-openapi` | OpenAPI: data that breaks the contract | needs something of yours |
| `fwb-websocket` | WebSocket: origin, size, extensions | FORGE writes it |
| `fwb-grpc` | gRPC: size and rate | needs something of yours |
| `fwb-extended-signature` | Attack signatures inside JSON, XML, GraphQL, gRPC and MCP (from 8.0) | FORGE writes it: a setting of the profile, so `objects` is `[]` |
| `fwb-mcp` | MCP security: schema validation, tool poisoning, size (from 8.0) | FORGE writes it |
| `fwb-padding-oracle` | Padding oracle | FORGE writes it |
| `fwb-bot-deception` | Bot deception: hidden link | FORGE writes it |
| `fwb-threshold` | Crawler, scanner, slow attack and brute force thresholds | FORGE writes it |
| `fwb-script` | Script (last resort) | needs something of yours |
| `fwb-sig-exception` | Exception for a false positive | needs something of yours |
| `fwb-syntax` | SQL and XSS syntax detection | a setting to turn on |
| `fwb-webshell` | Web shell detection | a setting to turn on |
| `fwb-bot` | Known and advanced bots | a setting to turn on |
| `fwb-dos` | Layer 7 DoS | a setting to turn on |
| `fwb-ip-reputation` | IP reputation and geography | a setting to turn on |
| `fwb-threat-score` | Threat score profile | a setting to turn on |

### FortiADC
| Kind | What it does | Mode |
|---|---|---|
| `adc-url-protection` | URL and extension protection by pattern | FORGE writes it |
| `adc-param-validation` | Parameter validation | FORGE writes it |
| `adc-http-constraint` | HTTP limits, methods and response codes | FORGE writes it |
| `adc-dlp` | Sensitive data and DLP | FORGE writes it |
| `adc-json` | JSON validation | FORGE writes it |
| `adc-xml` | XML validation | FORGE writes it |
| `adc-openapi` | OpenAPI validation | needs something of yours |
| `adc-content-rewrite` | Content rewriting: 403 by URL, host, referer or source | FORGE writes it |
| `adc-script` | HTTP script (last resort) | needs something of yours |

The FortiADC API does not spell its fields as the CLI does (`request-url` is `url`). FORGE translates them with `data/adc-rest.json`; a field without a known API name is reported, never sent.

## Measured on the lab FortiWebs (7.6.8 and 8.0.8, 2026-12-28)

- **A signature that joins the URL or a header with the body only works when both arrive in the same packet.** FORGE uses a custom policy in that case, which joins them always.
- FortiWeb looks at about the first 64 KB of a body. For larger limits use the declared size (`content_length`).
- `max-http-body-length` and `max-http-content-length` are in KB.
- A file list blocks only when the profile also has a File Security policy with at least one rule (an empty policy is not enough). The template brings one that forbids no file type.
- With Standard Protection alone, 8.0.8 lets an SQL injection pass inside JSON, XML, GraphQL or an MCP message; `fwb-extended-signature` blocks the four.
- JSON `object-depth` counts objects, not arrays.
- A negated header condition matches only when the request carries that header.
- A script with a syntax error is refused; a policy that names it anyway **stops listening** until it is disabled and enabled again.
- In a script, `HTTP:url()` arrives decoded: encode it before a redirect. `HTTP:reply` after the body has arrived works on 8.0.8 and does nothing on 7.6.8.
- *URL access* rules answer "maximum number of entries" on the 7.6.8 lab unit even with none configured. They work on 8.0.8.
- *MCP security* blocks a message over the limit or outside the MCP schema, when the server behind it answers MCP and gives a session. Without that answer it inspects nothing.
- The crawler counter (403 and 404 answers) blocks the client with the action *block period*; with *deny* it refuses one request of every N. The brute-force login counter never tripped in the lab: for a login use the frequency of `fwb-custom-rule`.
- *OpenAPI* (8.0.8) blocks a wrong data type, a missing required parameter and a JSON field the contract does not have. A path or a method outside the contract passes: pair it with *URL access* and *Allowed HTTP methods*. Upload the contract to the FortiWeb first; SATOM asks for the name of that file.
- *Signature exception* (8.0.8) works for one URL: the same text passes there and is blocked on any other. One request often trips several signatures, so read the attack log after each exception and add the next one only if it is still blocked.
- *gRPC* (`fwb-grpc`) cannot be installed on 8.0.8 build 0140: the FortiWeb refuses every IDL file (error -3000) and refuses the rule without one (-56). Standard Protection already blocks an SQL injection inside a gRPC message there.
- `fwb-extended-signature` uses the signature policy of the profile: with a policy that has no Fortinet signatures it blocks nothing.
- *MCP security* checks the schema only in a session whose `initialize` it saw. A bad message sent before leaves that session unchecked.
- *Thresholds* with *block period* block the address of the client for the whole period, also for normal requests. Test them last, or from another address.
- `sqli-union-select` also blocks ordinary text that has the words "union select" together.
- *Padding oracle* blocks a client that repeats the last cipher block behind a different one. After some 60 different tokens from one client it no longer blocked that client.

## What has been tested, and how

| Product | Evidence |
|---|---|
| FortiWeb | written, read back and tested with attack and normal traffic on 7.6.8 and 8.0.8 |
| FortiGate | checked against the configuration schema of FortiOS 8.0.3 and installed in a simulator; never on a device |
| FortiADC | checked against the schema and the API names of 7.6.7 and 8.0.4; the lab units have no valid licence |

A control for FortiGate or FortiADC is therefore a *candidate*: test it on your own device before relying on it.

## From FORGE to the device

1. The control follows the same path as a signature: draft → testing → validated → approved by another person → signed package.
2. SATOM pulls the package, shows a preview, writes the objects, reads every one back and binds them where you say.
3. If a step fails, or when you choose **Remove from the device**, SATOM puts back what was there.

SATOM never deletes an object it did not create, and FORGE never writes to SATOM.

A newer package updates a control or a signature that is already on the device: SATOM takes the old version off, installs the new one in the same place and puts the old one back if that fails. The protection is off for a few seconds in between.

## Threat feeds

**Threat feeds** publishes lists of addresses, domains, URLs and file hashes that a FortiGate downloads (`fgt-threat-feed`). The FortiGate signs in with any user name and a FORGE API key (scope `read`) as password; without it the address answers 401.
