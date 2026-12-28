<!-- group: 3 · Research & protection -->
# Canonical signature format — `forge.signature/1`

Source of truth: `crates/forge-core/src/signature.rs` (`Signature::validate`) · JSON Schema: `schemas/signature-v1.json`.

The canonical form describes **what to inspect, how to normalise it and what to match**, plus the **intended action**. It deliberately excludes vendor syntax, policy attachment/activation and deployment scope: those belong to adapters and to the deployment plan.

For protections that are not an HTTP pattern (limits, IPS, files, DLP, WebSocket and more) see [Device controls](FORGE_CONTROL_FORMAT.md).

| Field | Meaning |
|---|---|
| `schema` | must be `forge.signature/1` |
| `name`, `description` | 3–120 printable chars; free text |
| `severity` | `info low medium high critical` |
| `action` | `block` or `alert` (intent; each adapter maps it, e.g. FortiWeb `alert_deny` / `alert`) |
| `conditions[]` | 1–16, **AND**-ed; all request-side or all response-side |
| `conditions[].target` | `args_values args_names uri_raw path query_string headers_values headers_names header cookies_values cookies_names body_raw method response_body response_headers` · numeric: `body_length headers_length content_length args_count cookies_count response_status` |
| `conditions[].operator` | `rx` (PCRE2) `contains eq begins_with ends_with gt lt` |
| `conditions[].transforms` | `lowercase url_decode html_entity_decode compress_whitespace remove_nulls normalize_path base64_decode` (applied in order) |
| `case_insensitive`, `negate` | booleans |
| `references` | `CVE-…`, `CWE-…` or http(s) URL |
| `false_positive_notes` | the benign lookalikes the author considered |

## Validation (server-side, every save)

1. Strict schema: unknown fields rejected (`deny_unknown_fields`).
2. Every `rx` compiled with **PCRE2** (the regex family used by ModSecurity and FortiWeb).
3. `gt`/`lt` need an integer and a numeric target; a numeric target takes only `gt`, `lt` and `eq`; `header` needs `header_name`; no duplicated transforms; no control characters.
4. No mixing of request and response targets.

## Compatibility policy

- Additive changes (new optional field, new enum value) → `forge.signature/1` stays; adapters that do not know a new value must report it as **unsupported**, never ignore it.
- Breaking changes → `forge.signature/2` with an explicit migration function; `/1` documents remain readable.

## Example

```json
{"schema":"forge.signature/1","name":"Path traversal in file argument","severity":"high","action":"block",
 "conditions":[{"target":"args_values","operator":"rx","value":"(?:\\.\\./|\\.\\.\\\\)","transforms":["url_decode"]}],
 "references":["CWE-22"],"false_positive_notes":"Relative links in prose are not sent as arguments."}
```

## Adapter mapping (verified in code + unit tests)

| Canonical | ModSecurity v3 / Coraza (SecLang) | FortiWeb custom-protection-rule |
|---|---|---|
| `args_values` | `ARGS` | `ARGS_VALUE` |
| `args_names` | `ARGS_NAMES` | `ARGS_NAMES` |
| `uri_raw` | `REQUEST_URI` | `REQUEST_RAW_URI` |
| `path` | `REQUEST_FILENAME` | `REQUEST_FILENAME` |
| `query_string` | `QUERY_STRING` | **unsupported** |
| `header` + name | `REQUEST_HEADERS:Name` | header filter of a custom policy |
| `headers_values` / `headers_names` | `REQUEST_HEADERS` / `REQUEST_HEADERS_NAMES` | `REQUEST_HEADERS` / `REQUEST_HEADERS_NAMES` |
| `cookies_*` | `REQUEST_COOKIES[_NAMES]` | `REQUEST_COOKIES[_NAMES]` |
| `body_raw` | `REQUEST_BODY` | `REQUEST_RAW_BODY` |
| `method` | `REQUEST_METHOD` | `HTTP_METHOD` |
| `rx` | `@rx` | `RE` |
| `contains / begins_with / ends_with / eq` | `@contains @beginsWith @endsWith @streq` | `RE` with escaped literal (warning) |
| `gt / lt / eq` on a numeric target | `@gt @lt @eq` | `GT LT EQ` with `threshold` |
| `body_length content_length args_count cookies_count response_status` | `REQUEST_BODY_LENGTH REQUEST_HEADERS:Content-Length &ARGS &REQUEST_COOKIES RESPONSE_STATUS` | `BODY_LENGTH CONTENT_LENGTH ARGS_NUMBER COOKIE_NUMBER RESPONSE_CODE` |
| `headers_length` | **unsupported** | `HEADER_LENGTH` |
| `negate` | `!@op` | path, uri, method and named header, in a custom policy; others **unsupported** |
| transforms | `t:urlDecodeUni …` after `t:none` | `lowercase` → case-sensitive disable; `url_decode` → warning (built-in decoding unverified per build); others unsupported |
| multiple conditions | `chain` | several `meet-condition` rows; URL, method or named header together with the body go to a custom policy, because one signature only joins what arrives in the same packet |
