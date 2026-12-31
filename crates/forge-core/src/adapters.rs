//! Adapters: canonical signature -> engine-specific rule.
//!
//! Every rendering reports `unsupported` (semantics the target cannot express:
//! export MUST be refused) and `warnings` (translation that changes form but is
//! believed equivalent, or relies on unverified engine behaviour). Adapters never
//! silently approximate.

use crate::capability::{uses_construct, Engine, Profile};
use crate::signature::{Action, Condition, Operator, Severity, Signature, Target, Transform};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize)]
pub struct Rendered {
    pub engine: Engine,
    pub firmware: String,
    pub text: String,
    pub payload: Option<Value>,
    pub warnings: Vec<String>,
    pub unsupported: Vec<String>,
}

impl Rendered {
    pub fn exportable(&self) -> bool {
        self.unsupported.is_empty()
    }
}

// ----------------------------------------------------------------- SecLang ---

fn seclang_var(c: &Condition) -> String {
    match c.target {
        Target::ArgsValues => "ARGS".into(),
        Target::ArgsNames => "ARGS_NAMES".into(),
        // RAW: ModSecurity-nginx hands REQUEST_URI over already url-decoded once (measured 2026-12-21:
        // `/a/%2541` matched "%41"); only REQUEST_URI_RAW is the undecoded request target (Coraza: same name, raw).
        Target::UriRaw => "REQUEST_URI_RAW".into(),
        Target::Path => "REQUEST_FILENAME".into(),
        Target::QueryString => "QUERY_STRING".into(),
        Target::HeadersValues => "REQUEST_HEADERS".into(),
        Target::HeadersNames => "REQUEST_HEADERS_NAMES".into(),
        Target::Header => format!("REQUEST_HEADERS:{}", c.header_name.clone().unwrap_or_default()),
        Target::CookiesValues => "REQUEST_COOKIES".into(),
        Target::CookiesNames => "REQUEST_COOKIES_NAMES".into(),
        Target::BodyRaw => "REQUEST_BODY".into(),
        Target::Method => "REQUEST_METHOD".into(),
        Target::ResponseBody => "RESPONSE_BODY".into(),
        Target::ResponseHeaders => "RESPONSE_HEADERS".into(),
        Target::BodyLength => "REQUEST_BODY_LENGTH".into(),
        Target::ContentLength => "REQUEST_HEADERS:Content-Length".into(),
        Target::ArgsCount => "&ARGS".into(),
        Target::CookiesCount => "&REQUEST_COOKIES".into(),
        Target::ResponseStatus => "RESPONSE_STATUS".into(),
        Target::HeadersLength => String::new(),
    }
}

fn seclang_transform(t: Transform) -> &'static str {
    match t {
        Transform::Lowercase => "t:lowercase",
        Transform::UrlDecode => "t:urlDecodeUni",
        Transform::HtmlEntityDecode => "t:htmlEntityDecode",
        Transform::CompressWhitespace => "t:compressWhitespace",
        Transform::RemoveNulls => "t:removeNulls",
        Transform::NormalizePath => "t:normalizePath",
        Transform::Base64Decode => "t:base64Decode",
    }
}

fn seclang_sev(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "ERROR",
        Severity::Medium => "WARNING",
        Severity::Low => "NOTICE",
        Severity::Info => "INFO",
    }
}

/// Render for ModSecurity v3 / Coraza (both SecLang). `rule_id` must be unique
/// in the target ruleset; `tag` identifies the signature (e.g. `forge/sqli-1/v3`).
pub fn seclang(sig: &Signature, engine: Engine, rule_id: u32, tag: &str) -> Rendered {
    let mut unsupported = Vec::new();
    let mut warnings = Vec::new();
    let phase = if sig.is_response() { 4 } else { 2 };
    let n = sig.conditions.len();
    let mut lines = Vec::new();
    for (i, c) in sig.conditions.iter().enumerate() {
        if c.target == Target::HeadersLength { unsupported.push(format!("conditions[{i}]: SecLang has no variable for the total length of the headers")); }
        let mut ts: Vec<&str> = vec!["t:none"];
        ts.extend(c.transforms.iter().map(|t| seclang_transform(*t)));
        let mut value = c.value.clone();
        if c.case_insensitive {
            match c.operator {
                Operator::Rx => {
                    if !value.starts_with("(?i)") {
                        value = format!("(?i){value}");
                    }
                }
                Operator::Gt | Operator::Lt => {}
                _ => {
                    if !c.transforms.contains(&Transform::Lowercase) {
                        ts.push("t:lowercase");
                    }
                    value = value.to_lowercase();
                }
            }
        }
        let trailing_bs = value.chars().rev().take_while(|ch| *ch == '\\').count();
        if trailing_bs % 2 == 1 {
            unsupported.push(format!("conditions[{i}]: value ends with an odd backslash; SecLang quoting would swallow the closing quote"));
        }
        let op = match c.operator {
            Operator::Rx => "@rx",
            Operator::Contains => "@contains",
            Operator::Eq if c.target.is_numeric() => "@eq",
            Operator::Eq => "@streq",
            Operator::BeginsWith => "@beginsWith",
            Operator::EndsWith => "@endsWith",
            Operator::Gt => "@gt",
            Operator::Lt => "@lt",
        };
        let neg = if c.negate { "!" } else { "" };
        // `\"` already reads as a quote in a regular expression; escaping it again would end the argument.
        let mut quoted = String::new();
        for (at, ch) in value.char_indices() {
            if ch == '"' {
                if value[..at].chars().rev().take_while(|c| *c == '\\').count() % 2 == 0 { quoted.push('\\'); }
                else if c.operator != Operator::Rx { unsupported.push(format!("conditions[{i}]: a backslash followed by a quote cannot be written for a plain-text operator")); }
            }
            quoted.push(ch);
        }
        let arg = format!("{neg}{op} {quoted}");
        let mut acts: Vec<String> = Vec::new();
        if i == 0 {
            acts.push(format!("id:{rule_id}"));
            acts.push(format!("phase:{phase}"));
            acts.push(match sig.action { Action::Block => "deny,status:403,log".into(), Action::Alert => "pass,log".into() });
            acts.push(format!("msg:'FORGE {}'", sig.name.replace('\\', "").replace('"', "'").replace('\'', "\\'")));
            acts.push(format!("tag:'{tag}'"));
            acts.push(format!("severity:'{}'", seclang_sev(sig.severity)));
        }
        acts.extend(ts.iter().map(|s| s.to_string()));
        if i + 1 < n {
            acts.push("chain".into());
        }
        lines.push(format!("SecRule {} \"{}\" \"{}\"", seclang_var(c), arg, acts.join(",")));
    }
    if engine == Engine::Coraza {
        for (i, c) in sig.conditions.iter().enumerate() {
            if c.operator == Operator::Rx {
                for k in ["lookahead", "lookbehind", "backreference", "atomic_group", "possessive_quantifier", "backslash_k", "recursion"] {
                    if uses_construct(&c.value, k) {
                        unsupported.push(format!("conditions[{i}]: {k} is a PCRE-only construct; Coraza's @rx uses Go RE2"));
                    }
                }
            }
        }
    }
    if sig.is_response() {
        warnings.push("response-phase rule: requires SecResponseBodyAccess On for response_body".into());
    }
    Rendered { engine, firmware: String::new(), text: lines.join("\n") + "\n", payload: None, warnings, unsupported }
}

// ---------------------------------------------------------------- FortiWeb ---

fn fortiweb_target(t: Target) -> Option<&'static str> {
    Some(match t {
        Target::ArgsValues => "ARGS_VALUE",
        Target::ArgsNames => "ARGS_NAMES",
        Target::Method => "HTTP_METHOD",
        Target::BodyRaw => "REQUEST_RAW_BODY",
        Target::CookiesValues => "REQUEST_COOKIES",
        Target::CookiesNames => "REQUEST_COOKIES_NAMES",
        Target::Path => "REQUEST_FILENAME",
        Target::HeadersValues => "REQUEST_HEADERS",
        Target::HeadersNames => "REQUEST_HEADERS_NAMES",
        Target::UriRaw => "REQUEST_RAW_URI",
        Target::ResponseBody => "RESPONSE_BODY",
        Target::ResponseHeaders => "RESPONSE_HEADER",
        Target::BodyLength => "BODY_LENGTH",
        Target::HeadersLength => "HEADER_LENGTH",
        Target::ContentLength => "CONTENT_LENGTH",
        Target::ArgsCount => "ARGS_NUMBER",
        Target::CookiesCount => "COOKIE_NUMBER",
        Target::ResponseStatus => "RESPONSE_CODE",
        Target::QueryString | Target::Header => return None,
    })
}

/// `%HH` of every UTF-8 byte of `ch`, hex letters as `[eE]` (decoders accept both cases).
fn pct(ch: char) -> String {
    let mut b = [0u8; 4];
    ch.encode_utf8(&mut b).bytes().map(|x| {
        format!("%{:X}{:X}", x >> 4, x & 15).chars().map(|h| if h.is_ascii_alphabetic() { format!("[{}{}]", h.to_ascii_lowercase(), h) } else { h.to_string() }).collect::<String>()
    }).collect()
}

/// What two url_decode passes turn into `ch`: per UTF-8 byte, `%` itself literal or `%25`, and each
/// hex digit literal (both cases) or percent-encoded. Exact: covers `%252e`, `%%32%65`, `%2%65`, mixes.
fn pct2(ch: char) -> String {
    let digit = |h: char| -> String {
        let vs: Vec<char> = if h.is_ascii_alphabetic() { vec![h.to_ascii_lowercase(), h.to_ascii_uppercase()] } else { vec![h] };
        let mut alts: Vec<String> = vs.iter().map(|v| v.to_string()).collect();
        alts.extend(vs.iter().map(|&v| pct(v)));
        format!("(?:{})", alts.join("|"))
    };
    let mut b = [0u8; 4];
    ch.encode_utf8(&mut b).bytes().map(|x| {
        let hx = format!("{:X}{:X}", x >> 4, x & 15);
        let mut it = hx.chars();
        format!("(?:%|%25){}{}", digit(it.next().unwrap()), digit(it.next().unwrap()))
    }).collect()
}

/// One atom (literal char or class) of the decoded value -> `(?:atom|%HH|...)` on the raw value,
/// for `decodes` url_decode passes (1 or 2).
fn encoded_alt(atom: &str, chars: &[char], ci: bool, decodes: usize) -> String {
    let mut alts = vec![atom.to_string()];
    for &c in chars {
        let mut cs = vec![c];
        if ci && c.is_ascii_alphabetic() { cs.push(if c.is_ascii_lowercase() { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() }); }
        for c in cs {
            if c == ' ' { alts.push("\\+".into()); if decodes > 1 { alts.push("%2[bB]".into()); } }
            let mut es = vec![pct(c)];
            if decodes > 1 { es.push(pct2(c)); }
            for e in es { if !alts.contains(&e) { alts.push(e); } }
        }
    }
    format!("(?:{})", alts.join("|"))
}

const WS: [char; 6] = [' ', '\t', '\n', '\r', '\x0b', '\x0c'];

/// Rewrite a regex written for the url-decoded value so it matches the RAW value (each char literal or
/// percent-encoded, `+` for space). Superset-safe: still matches if the device decodes first.
/// Refuses (Err) constructs whose encoded form is not expanded exactly (\d \w, negated classes, \p{}…).
pub fn url_encoded_regex(re: &str, ci: bool, decodes: usize) -> Result<String, String> {
    if !(1..=2).contains(&decodes) { return Err(format!("{decodes} url_decode passes (1 or 2 are rendered)")); }
    let s: Vec<char> = re.chars().collect();
    let mut o = String::new();
    let mut i = 0;
    let lit = |c: char| -> String { if "\\.^$|?*+()[]{}/".contains(c) { format!("\\{c}") } else if c.is_control() { format!("\\x{:02x}", c as u32) } else { c.to_string() } };
    while i < s.len() {
        let c = s[i];
        match c {
            '\\' => {
                let n = *s.get(i + 1).ok_or("trailing backslash")?;
                i += 2;
                match n {
                    'b' | 'B' | 'A' | 'z' | 'Z' => { o.push('\\'); o.push(n); }
                    's' => o.push_str(&encoded_alt("\\s", &WS, false, decodes)),
                    'n' => o.push_str(&encoded_alt("\\n", &['\n'], false, decodes)),
                    't' => o.push_str(&encoded_alt("\\t", &['\t'], false, decodes)),
                    'r' => o.push_str(&encoded_alt("\\r", &['\r'], false, decodes)),
                    'x' => {
                        let h: String = s.get(i..i + 2).ok_or("short \\x escape")?.iter().collect();
                        let ch = char::from(u8::from_str_radix(&h, 16).map_err(|_| "bad \\x escape")?);
                        i += 2;
                        o.push_str(&encoded_alt(&lit(ch), &[ch], ci, decodes));
                    }
                    n if n.is_ascii_alphanumeric() => return Err(format!("escape \\{n}")),
                    n => o.push_str(&encoded_alt(&lit(n), &[n], ci, decodes)),
                }
            }
            '[' => {
                let start = i;
                i += 1;
                if s.get(i) == Some(&'^') { return Err("negated character class".into()); }
                let mut members = Vec::new();
                let mut first = true;
                loop {
                    let c = *s.get(i).ok_or("unterminated character class")?;
                    if c == ']' && !first { i += 1; break; }
                    first = false;
                    let m = if c == '\\' {
                        let n = *s.get(i + 1).ok_or("unterminated character class")?;
                        i += 2;
                        match n { 's' => { members.extend(WS); continue; } 'n' => '\n', 't' => '\t', 'r' => '\r',
                                  n if n.is_ascii_alphanumeric() => return Err(format!("escape \\{n} in class")), n => n }
                    } else { i += 1; c };
                    if s.get(i) == Some(&'-') && s.get(i + 1).is_some_and(|&e| e != ']') {
                        let mut e = s[i + 1];
                        i += 2;
                        if e == '\\' { e = *s.get(i).ok_or("unterminated character class")?; i += 1; }
                        if (e as u32).saturating_sub(m as u32) > 64 { return Err("character range wider than 64".into()); }
                        members.extend((m as u32..=e as u32).filter_map(char::from_u32));
                    } else { members.push(m); }
                }
                let class: String = s[start..i].iter().collect();
                o.push_str(&encoded_alt(&class, &members, ci, decodes));
            }
            '(' if s.get(i + 1) == Some(&'?') => {
                // group syntax copied verbatim up to its body: (?: (?= (?! (?<= (?<! (?<n> (?P<n> (?i) (?i:
                let mut j = i + 2;
                while j < s.len() && !matches!(s[j], ':' | ')' | '=' | '!' | '>') { j += 1; }
                o.extend(&s[i..=j.min(s.len() - 1)]);
                i = j + 1;
            }
            '.' if decodes > 1 => return Err("'.' (any character) under repeated url_decode".into()),
            '.' => { o.push_str("(?:%[0-9a-fA-F]{2}|.)"); i += 1; }
            '{' => {
                // counted quantifier {n} {n,} {n,m}: syntax, not a literal
                let j = s[i..].iter().position(|&x| x == '}').map(|p| i + p).ok_or("unterminated {")?;
                o.extend(&s[i..=j]);
                i = j + 1;
            }
            '(' | ')' | '|' | '^' | '$' | '*' | '+' | '?' => { o.push(c); i += 1; }
            c => { o.push_str(&encoded_alt(&lit(c), &[c], ci, decodes)); i += 1; }
        }
    }
    Ok(o)
}

pub fn regex_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() * 2);
    for ch in s.chars() {
        if "\\.^$|?*+()[]{}/".contains(ch) {
            o.push('\\');
        }
        o.push(ch);
    }
    o
}

/// Render a FortiWeb custom-protection-rule for ONE exact firmware profile.
/// `name` must be a safe device object name ([a-z0-9-], <= 35 chars).
pub fn fortiweb(sig: &Signature, name: &str, profile: &Profile) -> Rendered {
    render_fortiweb(sig, name, profile, true)
}

/// Candidate rendering for a build FORGE has NOT measured (exact firmware string
/// from SATOM's inventory, baseline facts): what is unknown becomes a warning
/// instead of a refusal. Never trusted on its own — SATOM writes it on a lab
/// FortiWeb of that build, re-reads it, and FORGE releases it only after that
/// verified deploy (`forge.release/1`).
pub fn fortiweb_candidate(sig: &Signature, name: &str, profile: &Profile) -> Rendered {
    render_fortiweb(sig, name, profile, false)
}

/// One text condition as (regex, case-insensitive); refusals go to `unsupported`.
fn as_regex(c: &Condition, p: &str, what: &str, native_decodes: usize, warnings: &mut Vec<String>, unsupported: &mut Vec<String>) -> (String, bool) {
    let expr = match c.operator {
        Operator::Rx => c.value.clone(),
        Operator::Contains => { warnings.push(format!("{p}: contains -> RE with escaped literal")); regex_escape(&c.value) }
        Operator::BeginsWith => { warnings.push(format!("{p}: begins_with -> RE ^literal")); format!("^{}", regex_escape(&c.value)) }
        Operator::EndsWith => { warnings.push(format!("{p}: ends_with -> RE literal$")); format!("{}$", regex_escape(&c.value)) }
        Operator::Eq => { warnings.push(format!("{p}: eq -> RE ^literal$")); format!("^{}$", regex_escape(&c.value)) }
        Operator::Gt | Operator::Lt => { unsupported.push(format!("{p}: gt/lt need a numeric target (body_length, headers_length, content_length, args_count, cookies_count, response_status)")); c.value.clone() }
    };
    let mut ci = c.case_insensitive;
    let mut decodes = 0;
    for t in &c.transforms {
        match t {
            Transform::Lowercase => ci = true,
            Transform::UrlDecode => decodes += 1,
            other => unsupported.push(format!("{p}: transform {other:?} has no verified {what} equivalent")),
        }
    }
    // url_decode is rendered INTO the expression (literal | %HH per char): never rely on the device's own decoding.
    let expr = match decodes - native_decodes.min(decodes) {
        0 => expr,
        n => match url_encoded_regex(&expr, ci, n) {
            Ok(e) => e,
            Err(e) => { unsupported.push(format!("{p}: url_decode cannot be rendered exactly: {e}")); expr }
        },
    };
    (expr, ci)
}

/// Conditions a FortiWeb custom policy (`waf/custom-access.rule`) can hold itself: (child table, row).
fn policy_filter(c: &Condition, expr: &str, ci: bool) -> Option<(&'static str, Value)> {
    let re = if ci && !expr.starts_with("(?i)") { format!("(?i){expr}") } else { expr.to_string() };
    let (yes, on) = if c.negate { ("yes", "enable") } else { ("no", "disable") };
    match c.target {
        Target::Path => Some(("url-filter", json!({"request-file": re, "reverse-match": yes}))),
        Target::UriRaw if !re.contains("\\?") => Some(("url-filter", json!({"request-file": re, "reverse-match": yes}))),
        Target::Method => Some(("method", json!({"method-type": "custom", "custom-method-type": "regular", "custom-method-value": re, "method-reverse-match": on}))),
        Target::Header => Some(("http-header-filter", json!({"header-name-type": "custom", "cus-header-name-type": "plain", "custom-header-name": c.header_name, "cus-header-type": "regular", "header-value": re, "cus-header-rev-match": on}))),
        _ => None,
    }
}

fn render_fortiweb(sig: &Signature, name: &str, profile: &Profile, strict: bool) -> Rendered {
    let mut unsupported = Vec::new();
    let mut warnings = Vec::new();
    // Gaps in what was measured: refusals when strict, warnings for a candidate.
    let mut unmeasured: Vec<String> = Vec::new();
    let fw = profile.firmware.clone();
    if profile.engine != Engine::Fortiweb {
        unsupported.push("profile is not a FortiWeb profile".into());
    }
    if profile.firmware.starts_with("baseline") {
        unsupported.push(format!("no measured profile for an exact build ({fw}); run the FortiWeb lab probe against that firmware"));
    }
    if let Some(m) = profile.max_conditions {
        if sig.conditions.len() > m {
            unsupported.push(format!("{} conditions exceed the measured maximum {m} for {fw}", sig.conditions.len()));
        }
    } else {
        unmeasured.push(format!("maximum condition count not measured for {fw}"));
    }
    let direction = if sig.is_response() { "response" } else { "request" };
    let action = match sig.action { Action::Block => "alert_deny", Action::Alert => "alert" };
    if !profile.actions.is_empty() && !profile.actions.iter().any(|a| a == action) {
        unsupported.push(format!("action {action} not offered by {fw}"));
    }
    let severity = match sig.severity {
        Severity::Info => "Info",
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => {
            warnings.push("FortiWeb has no Critical severity; mapped to High".into());
            "High"
        }
    };
    // FortiWeb joins the conditions of one custom signature only when all of them are visible in the same
    // packet: measured 2026-12-28 on 7.6.8 and 8.0.8, URI + argument, body or length never match when the body
    // arrives after the headers (8 of 8). A custom policy joins its URL, method and header filters with ONE
    // signature across packets, and is also the only place for a named header or a negated match.
    let split = !sig.is_response() && sig.conditions.iter().any(|c| c.target.needs_body()) && sig.conditions.iter().any(|c| !c.target.needs_body());
    let special = sig.conditions.iter().any(|c| c.target == Target::Header || c.negate);
    let mut filters: std::collections::BTreeMap<String, Vec<serde_json::Map<String, Value>>> = Default::default();
    let mut conds = Vec::new();
    let mut left_before_body = false;
    let tkey = if sig.is_response() { "response-target" } else { "request-target" };
    for (i, c) in sig.conditions.iter().enumerate() {
        let p = format!("conditions[{i}]");
        if c.target.is_numeric() {
            let tgt = fortiweb_target(c.target).unwrap_or_default();
            let numeric_measured = profile.native_targets.iter().any(|t| ["BODY_LENGTH", "HEADER_LENGTH", "ARGS_NUMBER"].contains(&t.as_str()));
            if !numeric_measured { unmeasured.push(format!("{p}: numeric targets not measured for {fw}: run the lab probe again")); }
            else if !profile.native_targets.iter().any(|t| t == tgt) { unsupported.push(format!("{p}: target {tgt} not accepted by {fw} (probe)")); }
            let op = match c.operator { Operator::Gt => "GT", Operator::Lt => "LT", _ => "EQ" };
            left_before_body |= !c.target.needs_body();
            conds.push(json!({"operator": op, tkey: tgt, "threshold": c.value.trim().parse::<u32>().unwrap_or(0)}));
            continue;
        }
        let (expr, ci) = as_regex(c, &p, "FortiWeb", 0, &mut warnings, &mut unsupported);
        match profile.regex_max_len {
            Some(m) if expr.len() > m => unsupported.push(format!("{p}: expression is {} chars, measured limit for {fw} is {m}", expr.len())),
            Some(_) => {}
            None => unmeasured.push(format!("{p}: expression length limit not measured for {fw}")),
        }
        for (k, ok) in &profile.regex_constructs {
            if !ok && uses_construct(&expr, k) {
                unsupported.push(format!("{p}: construct {k} rejected by {fw} (probe)"));
            }
        }
        if split || special {
            if let Some((table, row)) = policy_filter(c, &expr, ci) {
                if c.negate && c.target == Target::Header { warnings.push(format!("{p}: a negated header only matches when the request carries that header")); }
                filters.entry(table.into()).or_default().push(row.as_object().cloned().unwrap_or_default());
                continue;
            }
        }
        if c.negate {
            unsupported.push(format!("{p}: FortiWeb can only negate a path, uri, method or named header (custom policy)"));
        }
        let Some(tgt) = fortiweb_target(c.target) else {
            unsupported.push(format!("{p}: target {} has no FortiWeb equivalent", c.target.as_str()));
            continue;
        };
        if !profile.native_targets.is_empty() && !profile.native_targets.iter().any(|t| t == tgt) {
            unsupported.push(format!("{p}: target {tgt} not accepted by {fw} (probe)"));
        }
        left_before_body |= !c.target.needs_body();
        conds.push(json!({"operator": "RE", tkey: tgt, "expression": expr, "case-sensitive": if ci { "disable" } else { "enable" }}));
    }
    if split && left_before_body {
        warnings.push("a header or cookie condition and a body condition stay in one signature: FortiWeb only joins them when both arrive in the same packet. Use path, method or a named header instead.".into());
    }
    if strict {
        unsupported.extend(unmeasured);
    } else {
        warnings.extend(unmeasured.into_iter().map(|m| format!("candidate: {m}; SATOM verifies it on a lab FortiWeb of this build")));
    }
    if filters.is_empty() {
        let payload = json!({
            "rule": {"name": name, "type": direction, "action": action, "severity": severity},
            "meet_conditions": conds,
        });
        let mut text = crate::controls::cli("fortiweb", &[signature_object(name, direction, action, severity, &conds)]);
        text.push_str("# Reference CLI rendering. The REST payload is what FORGE pushes and verifies.\n# Binding: add the rule to a custom-protection-group, bind the group in a signature policy\n# used by the web protection profile: until then the rule is installed but NOT enabled.\n");
        return Rendered { engine: Engine::Fortiweb, firmware: fw, text, payload: Some(payload), warnings, unsupported };
    }
    let object = |collection: &str, table: &str, row: Value| crate::controls::Object { collection: collection.into(), name: name.into(), fields: Default::default(), text: None,
        children: [(table.to_string(), vec![row.as_object().cloned().unwrap_or_default()])].into() };
    let mut objects = Vec::new();
    let mut attach = vec![json!({"collection": "waf/web-protection-profile.inline-protection", "field": "custom-access-policy", "merge": "rule"})];
    if !conds.is_empty() {
        // The policy only sees a signature that a bound group already evaluates: it alerts there and blocks here.
        warnings.push("rendered as a custom policy plus an alert-only signature: requests that match the signature on another URL are logged, not blocked".into());
        objects.push(signature_object(name, direction, "alert", "Low", &conds));
        objects.push(object("waf/custom-protection-group", "type-list", json!({"custom-protection-rule": name})));
        attach.insert(0, json!({"collection": "waf/signature", "field": "custom-protection-group", "merge": "type-list", "container": "waf/custom-protection-group"}));
        filters.insert("custom-signature".into(), vec![json!({"custom-signature-enable": "enable", "custom-signature-type": "custom-signature", "custom-signature-name": name}).as_object().cloned().unwrap_or_default()]);
    }
    objects.push(crate::controls::Object { collection: "waf/custom-access.rule".into(), name: name.into(), text: None, children: filters,
        fields: json!({"action": action, "severity": severity}).as_object().cloned().unwrap_or_default() });
    objects.push(object("waf/custom-access.policy", "rule", json!({"rule-name": name})));
    let mut text = crate::controls::cli("fortiweb", &objects);
    text.push_str("# Reference CLI rendering. Binding: the group in a signature policy and the custom policy in the\n# web protection profile that the server policy uses: until then nothing is enabled.\n");
    let payload = json!({"product": "fortiweb", "kind": "fwb-custom-rule", "name": name, "objects": objects, "attach": attach, "needs": []});
    Rendered { engine: Engine::Fortiweb, firmware: fw, text, payload: Some(payload), warnings, unsupported }
}

fn signature_object(name: &str, direction: &str, action: &str, severity: &str, conds: &[Value]) -> crate::controls::Object {
    crate::controls::Object { collection: "waf/custom-protection-rule".into(), name: name.into(), text: None,
        fields: json!({"type": direction, "action": action, "severity": severity}).as_object().cloned().unwrap_or_default(),
        children: [("meet-condition".to_string(), conds.iter().filter_map(|c| c.as_object().cloned()).collect())].into() }
}

// --------------------------------------------------------------- FortiGate ---

/// `"`, `;` and `/` cannot appear in an F-SBID pcre.
fn sbid_pcre(re: &str) -> String {
    let mut o = String::new();
    let mut it = re.chars();
    let hex = |c: char| match c { '"' => Some("\\x22"), ';' => Some("\\x3B"), '/' => Some("\\x2F"), _ => None };
    while let Some(c) = it.next() {
        if c == '\\' {
            let n = it.next().unwrap_or('\\');
            match hex(n) { Some(h) => o.push_str(h), None => { o.push(c); o.push(n); } }
        } else { match hex(c) { Some(h) => o.push_str(h), None => o.push(c) } }
    }
    o
}

/// Split a regex into (starts at the beginning, body, ends at the end) so it can sit inside a longer one.
fn anchors(re: &str) -> Result<(bool, String, bool), String> {
    let start = re.starts_with('^');
    let end = re.ends_with('$') && re.len() - re.trim_end_matches('$').len() == 1 && (re.chars().rev().skip(1).take_while(|c| *c == '\\').count() % 2 == 0);
    let body = &re[start as usize..re.len() - end as usize];
    let (mut depth, mut class, mut prev) = (0i32, false, ' ');
    let mut esc = false;
    for c in body.chars() {
        if esc { esc = false; prev = 'x'; continue; }
        match c {
            '\\' => esc = true,
            ']' if class && prev != '[' => class = false,
            _ if class => {}
            '[' => class = true,
            '(' => depth += 1,
            ')' => depth -= 1,
            '|' if depth == 0 && (start || end) => return Err("an anchor next to a top-level | (put the alternatives in a group)".into()),
            '^' | '$' => return Err("an anchor in the middle of the expression".into()),
            _ => {}
        }
        prev = c;
    }
    Ok((start, body.to_string(), end))
}

/// FortiGate custom IPS signature (F-SBID). The IPS engine has no "argument" zone, so a signature on
/// arguments becomes two: one looks in the URL, the other in a form body.
pub fn fortigate_ips(sig: &Signature, slug: &str, rule_id: i32, firmware: &str) -> Rendered {
    let mut unsupported = Vec::new();
    let mut warnings = Vec::new();
    let has_args = sig.conditions.iter().any(|c| c.target.needs_body() && !matches!(c.target, Target::BodyRaw | Target::BodyLength));
    let mut objects = Vec::new();
    for (v, in_body) in if has_args { vec![false, true] } else { vec![false] }.into_iter().enumerate() {
        let (name, rid) = if !has_args { ("$N".to_string(), "$RID") } else { (format!("$N-{}", v + 1), ["$RID", "$RID2"][v]) };
        let mut s = format!("F-SBID( --attack_id {rid}; --name \"{name}\"; --protocol tcp; --service HTTP; --flow {};", if sig.is_response() { "from_server" } else { "from_client" });
        for (i, c) in sig.conditions.iter().enumerate() {
            let p = format!("conditions[{i}]");
            let (mut warn, mut bad) = (Vec::new(), Vec::new());
            if c.target.is_numeric() {
                let ctx = match c.target { Target::BodyLength => "body", Target::HeadersLength => "header", Target::ContentLength => "http_content", _ => { unsupported.push(format!("{p}: {} has no F-SBID equivalent", c.target.as_str())); continue } };
                s.push_str(&format!(" --data_size {}{},{ctx};", match c.operator { Operator::Gt => ">", Operator::Lt => "<", _ => "=" }, c.value.trim()));
                continue;
            }
            // The uri context is already decoded once by the IPS engine.
            let uri = matches!(c.target, Target::Path | Target::QueryString) || (matches!(c.target, Target::ArgsValues | Target::ArgsNames) && !in_body) || (c.target == Target::UriRaw && c.transforms.contains(&Transform::UrlDecode));
            let (re, ci) = as_regex(c, &p, "FortiGate IPS", uri as usize, &mut warn, &mut bad);
            let (st, b, en) = match anchors(&re) { Ok(a) => a, Err(e) => { bad.push(format!("{p}: {e}")); (false, re.clone(), false) } };
            // `lazy` = what may sit between the start of the zone and the match.
            let zone = |lazy: &str, end: &str| format!("{}(?:{b}){}", if st { "" } else { lazy }, if en { end } else { "" });
            if c.target == Target::Method {
                match b.as_str() { "GET" | "POST" if st && en && !c.negate => { s.push_str(&format!(" --parsed_type HTTP_{b};")); unsupported.extend(bad); continue; } _ => {} }
            }
            let name_ci = |n: &str| if ci { n.to_string() } else { format!("(?i:{n})") };
            let (ctx, full, m) = match c.target {
                Target::Path => ("uri", format!("^{}", zone("[^?]*?", "(?:\\?|$)")), ""),
                Target::QueryString => ("uri", format!("\\?{}", zone(".*?", "$")), ""),
                Target::UriRaw if uri => ("uri", format!("^{}", zone(".*?", "$")), ""),
                Target::UriRaw => ("packet_origin", format!("^[A-Z]+ {}", zone("[^ \\r\\n]*?", " ")), ""),
                Target::Method => ("packet_origin", format!("^{}", zone("[A-Z]*?", " ")), ""),
                Target::ArgsValues => (if in_body { "body" } else { "uri" }, format!("{}[^=&]*={}", if in_body { "(?:^|&)" } else { "[?&]" }, zone("[^&]*?", "(?:&|$)")), ""),
                Target::ArgsNames => (if in_body { "body" } else { "uri" }, format!("{}{}", if in_body { "(?:^|&)" } else { "[?&]" }, zone("[^=&]*?", "(?:=|&|$)")), ""),
                Target::HeadersValues | Target::ResponseHeaders => ("header", format!("^[^:\\r\\n]+:[ \\t]*{}", zone("[^\\r\\n]*?", "\\r?$")), "m"),
                Target::HeadersNames => ("header", format!("^{}", zone("[^:\\r\\n]*?", ":")), "m"),
                Target::Header => ("header", format!("^{}:[ \\t]*{}", name_ci(c.header_name.as_deref().unwrap_or_default()), zone("[^\\r\\n]*?", "\\r?$")), "m"),
                Target::CookiesValues => ("header", format!("^{}:[^\\r\\n]*?=[ \\t]*{}", name_ci("Cookie"), zone("[^;\\r\\n]*?", "(?:;|\\r?$)")), "m"),
                Target::CookiesNames => ("header", format!("^{}:(?:[^\\r\\n]*;)?[ \\t]*{}", name_ci("Cookie"), zone("[^=;\\r\\n]*?", "=")), "m"),
                _ => ("body", re.clone(), ""),
            };
            s.push_str(&format!(" --pcre {}\"/{}/{}{m}\"; --context {ctx};", if c.negate { "!" } else { "" }, sbid_pcre(&full), if ci { "i" } else { "" }));
            if v == 0 { warnings.extend(warn); }
            for b in bad { if !unsupported.contains(&b) { unsupported.push(b); } }
        }
        s.push_str(" )");
        let sev = match sig.severity { Severity::Critical => "critical", Severity::High => "high", Severity::Medium => "medium", Severity::Low => "low", Severity::Info => "info" };
        objects.push(json!({"collection": "ips/custom", "name": name, "fields": {"signature": s, "severity": sev, "location": if sig.is_response() { "client" } else { "server" }, "os": "all", "application": "All",
            "protocol": "HTTP", "action": if sig.action == Action::Block { "block" } else { "pass" }, "status": "enable", "log": "enable", "comment": "FORGE"}}));
    }
    if has_args { warnings.push("an argument is looked for in the URL by one signature and in a form body by the other: an attack that spreads its conditions over both is not seen".into()); }
    from_control(sig, Engine::FortigateIps, "fgt-ips-web", json!(objects), slug, rule_id, firmware, warnings, unsupported)
}

/// Custom signature inside a FortiGate WAF profile: one expression over the zones the profile knows apart.
pub fn fortigate_waf(sig: &Signature, slug: &str, rule_id: i32, firmware: &str) -> Rendered {
    let (mut unsupported, mut warnings) = (Vec::new(), Vec::new());
    if sig.conditions.len() != 1 { unsupported.push(format!("{} conditions: a WAF profile signature holds one expression (use the IPS signature)", sig.conditions.len())); }
    let c = &sig.conditions[0];
    let zone = match c.target {
        Target::ArgsValues => "arg", Target::ArgsNames => "arg-name", Target::BodyRaw => "req-body", Target::CookiesValues => "req-cookie", Target::CookiesNames => "req-cookie-name",
        Target::Path => "req-filename", Target::HeadersValues => "req-header", Target::HeadersNames => "req-header-name", Target::UriRaw => "req-raw-uri",
        Target::ResponseBody => "resp-body", Target::ResponseHeaders => "resp-hdr", _ => "",
    };
    if zone.is_empty() || c.negate { unsupported.push(format!("conditions[0]: {}{} has no zone in a FortiGate WAF profile", if c.negate { "negated " } else { "" }, c.target.as_str())); }
    let (re, ci) = as_regex(c, "conditions[0]", "FortiGate WAF", 0, &mut warnings, &mut unsupported);
    let sev = match sig.severity { Severity::Critical | Severity::High => "high", Severity::Medium => "medium", _ => "low" };
    let objects = json!([{"collection": "waf/profile", "name": "$N", "fields": {"extended-log": "enable", "comment": "FORGE", "signature": {"custom-signature": [{
        "name": "$N", "status": "enable", "action": if sig.action == Action::Block { "block" } else { "allow" }, "log": "enable", "severity": sev,
        "direction": if sig.is_response() { "response" } else { "request" }, "case-sensitivity": if ci { "disable" } else { "enable" }, "pattern": re, "target": if zone.is_empty() { "arg" } else { zone }}]}}}]);
    from_control(sig, Engine::FortigateWaf, "fgt-waf-signature", objects, slug, rule_id, firmware, warnings, unsupported)
}

#[allow(clippy::too_many_arguments)]
fn from_control(sig: &Signature, engine: Engine, kind: &str, objects: Value, slug: &str, rule_id: i32, firmware: &str, mut warnings: Vec<String>, mut unsupported: Vec<String>) -> Rendered {
    let doc = json!({"schema": crate::controls::SCHEMA_VERSION, "name": sig.name, "severity": sig.severity, "action": sig.action, "product": "fortigate", "kind": kind, "objects": objects, "references": sig.references});
    let mut out = Rendered { engine, firmware: firmware.into(), text: String::new(), payload: None, warnings: vec![], unsupported: vec![] };
    match crate::controls::Control::from_json(&doc) {
        Ok(c) => {
            let r = c.render(slug, rule_id, firmware, "");
            warnings.extend(r.warnings);
            unsupported.extend(r.unsupported);
            if unsupported.is_empty() { out.text = r.text; out.payload = r.payload; }
        }
        Err(e) => unsupported.extend(e.into_iter().map(|i| i.message)),
    }
    Rendered { warnings, unsupported, ..out }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::builtin;
    use serde_json::json;

    fn sig(v: Value) -> Signature {
        Signature::from_json(&v).unwrap()
    }
    fn sqli() -> Signature {
        sig(json!({"schema": "forge.signature/1", "name": "SQLi union", "severity": "high", "action": "block",
            "conditions": [{"target": "args_values", "operator": "rx", "value": "union\\s+select", "case_insensitive": true, "transforms": ["url_decode"]}]}))
    }

    #[test]
    fn seclang_quotes_cannot_leave_their_argument() {
        let mk = |op: &str, value: &str| seclang(&sig(json!({"schema": "forge.signature/1", "name": "it's \"quoted\"", "severity": "high", "action": "block",
            "conditions": [{"target": "args_values", "operator": op, "value": value}]})), Engine::Modsecurity, 1, "t");
        assert!(mk("rx", "a\"b").text.contains("@rx a\\\"b\""));
        assert!(mk("rx", "a\\\"b").text.contains("@rx a\\\"b\""), "already escaped: not twice");
        assert!(!mk("contains", "a\\\"b").exportable() && mk("contains", "a\"b").exportable());
        assert!(mk("rx", "x").text.contains("msg:'FORGE it\\'s \\'quoted\\''"), "{}", mk("rx", "x").text);
    }

    #[test]
    fn seclang_single_rule() {
        let r = seclang(&sqli(), Engine::Modsecurity, 9200001, "forge/sqli/v1");
        assert!(r.exportable());
        assert!(r.text.starts_with("SecRule ARGS \"@rx (?i)union\\s+select\" \"id:9200001,phase:2,deny,status:403,log"));
        assert!(r.text.contains("t:none,t:urlDecodeUni"));
        let raw = sig(json!({"schema": "forge.signature/1", "name": "raw", "severity": "high", "action": "block",
            "conditions": [{"target": "uri_raw", "operator": "rx", "value": "x"}]}));
        assert!(seclang(&raw, Engine::Modsecurity, 1, "t").text.contains("SecRule REQUEST_URI_RAW "), "uri_raw must not be the pre-decoded REQUEST_URI");
        assert!(!r.text.contains("chain"));
    }

    #[test]
    fn seclang_chain_and_quotes() {
        let s = sig(json!({"schema": "forge.signature/1", "name": "it's chained", "severity": "low", "action": "alert",
            "conditions": [{"target": "method", "operator": "eq", "value": "POST"},
                           {"target": "header", "header_name": "Content-Type", "operator": "contains", "value": "a\"b", "case_insensitive": true}]}));
        let r = seclang(&s, Engine::Modsecurity, 9200002, "t");
        let lines: Vec<_> = r.text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(",chain\""));
        assert!(lines[0].contains("msg:'FORGE it\\'s chained'"));
        assert!(lines[1].starts_with("SecRule REQUEST_HEADERS:Content-Type \"@contains a\\\"b\""));
        assert!(lines[1].contains("t:lowercase"));
        assert!(!lines[1].contains("id:"));
    }

    #[test]
    fn coraza_rejects_pcre_only() {
        let s = sig(json!({"schema": "forge.signature/1", "name": "lookbehind", "severity": "low", "action": "block",
            "conditions": [{"target": "args_values", "operator": "rx", "value": "(?<=a)b"}]}));
        assert!(!seclang(&s, Engine::Coraza, 1, "t").exportable());
        assert!(seclang(&s, Engine::Modsecurity, 1, "t").exportable());
    }

    #[test]
    fn fortiweb_baseline_is_never_exportable() {
        let base = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        let r = fortiweb(&sqli(), "forge-x", &base);
        assert!(!r.exportable());
        assert!(r.unsupported.iter().any(|u| u.contains("not measured") || u.contains("no measured profile")));
    }

    #[test]
    fn fortiweb_candidate_warns_where_strict_refuses() {
        let mut p = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        p.firmware = "FortiWeb-KVM 7.4.6,build0884".into();
        assert!(!fortiweb(&sqli(), "forge-x", &p).exportable());
        let c = fortiweb_candidate(&sqli(), "forge-x", &p);
        assert!(c.exportable(), "{:?}", c.unsupported);
        assert!(c.warnings.iter().any(|w| w.starts_with("candidate:") && w.contains("length limit")));
        // A real refusal stays a refusal for a candidate too.
        let neg = sig(json!({"schema": "forge.signature/1", "name": "negated arg", "severity": "high", "action": "block",
            "conditions": [{"target": "args_values", "operator": "rx", "value": "x", "negate": true}]}));
        assert!(!fortiweb_candidate(&neg, "forge-n", &p).exportable());
        // The unmodified baseline is never a candidate either.
        let base = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        assert!(!fortiweb_candidate(&sqli(), "forge-x", &base).exportable());
    }

    #[test]
    fn fortiweb_measured_profile_enforces_length_and_constructs() {
        let mut p = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        p.firmware = "FortiWeb-KVM 7.6.8,build1128(GA.M),260602".into();
        p.regex_max_len = Some(20);
        p.max_conditions = Some(8);
        p.regex_constructs.insert("lookbehind".into(), false);
        // sqli() has url_decode: the length limit applies to the EXPANDED expression (14 -> 213 chars).
        assert!(fortiweb(&sqli(), "forge-x", &p).unsupported.iter().any(|u| u.contains("measured limit")));
        p.regex_max_len = Some(300);
        let r = fortiweb(&sqli(), "forge-x", &p);
        p.regex_max_len = Some(20);
        assert!(r.exportable(), "{:?}", r.unsupported);
        assert_eq!(r.payload.as_ref().unwrap()["meet_conditions"][0]["request-target"], "ARGS_VALUE");
        assert_eq!(r.payload.as_ref().unwrap()["meet_conditions"][0]["case-sensitive"], "disable");
        let long = sig(json!({"schema": "forge.signature/1", "name": "long", "severity": "low", "action": "block",
            "conditions": [{"target": "args_values", "operator": "rx", "value": "(?<=abc)defghijklmnopqrstuvwxyz"}]}));
        let r = fortiweb(&long, "forge-y", &p);
        assert!(r.unsupported.iter().any(|u| u.contains("measured limit")));
        assert!(r.unsupported.iter().any(|u| u.contains("lookbehind")));
    }

    #[test]
    fn fortiweb_unmappable_targets_blocked() {
        let mut p = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        p.firmware = "X".into();
        p.regex_max_len = Some(1000);
        p.max_conditions = Some(8);
        let s = sig(json!({"schema": "forge.signature/1", "name": "qs-test", "severity": "low", "action": "block",
            "conditions": [{"target": "query_string", "operator": "contains", "value": "x"}]}));
        assert!(!fortiweb(&s, "n", &p).exportable());
    }

    #[test]
    fn url_decode_rendered_into_fortiweb_expression() {
        // CVE-2021-41773 on the RAW uri: FortiWeb gets the encoded forms in the rule, no reliance on its decoding.
        let e = url_encoded_regex("\\.\\.[/\\\\]", false, 1).unwrap();
        let re = regex::Regex::new(&e).unwrap();
        for hit in ["/cgi-bin/.%2e/.%2e/etc/passwd", "/x/%2E%2E%2Fetc", "/a/../b", "/a/..%5cb", "/a/%2e%2e\\b"] {
            assert!(re.is_match(hit), "{hit} not matched by {e}");
        }
        for miss in ["/a/b..c", "/file..txt", "/a/.%2f", "/%252e%252e/"] {
            assert!(!re.is_match(miss), "{miss} matched by {e}");
        }
        let ci = regex::Regex::new(&format!("(?i){}", url_encoded_regex("union\\s+select", true, 1).unwrap())).unwrap();
        assert!(ci.is_match("%55nion+%53ELECT") && ci.is_match("UNION%20select") && !ci.is_match("unionselect"));
        assert!(url_encoded_regex("\\d+", false, 1).is_err() && url_encoded_regex("[^a]", false, 1).is_err());
        let mut p = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        p.firmware = "X".into();
        p.regex_max_len = Some(2071);
        p.max_conditions = Some(8);
        let s = sig(json!({"schema": "forge.signature/1", "name": "trav", "severity": "high", "action": "block",
            "conditions": [{"target": "uri_raw", "operator": "rx", "value": "\\.\\.[/\\\\]", "transforms": ["url_decode"]}]}));
        let r = fortiweb(&s, "forge-t", &p);
        assert!(r.exportable() && r.warnings.is_empty(), "{:?} {:?}", r.unsupported, r.warnings);
        assert_eq!(r.payload.unwrap()["meet_conditions"][0]["expression"], e);
        let dbl = sig(json!({"schema": "forge.signature/1", "name": "dbl", "severity": "high", "action": "block",
            "conditions": [{"target": "uri_raw", "operator": "rx", "value": "\\d", "transforms": ["url_decode"]}]}));
        assert!(!fortiweb(&dbl, "forge-d", &p).exportable());
    }

    #[test]
    fn double_url_decode_rendered_exactly() {
        // CVE-2021-42013 (Apache 2.4.50): `.%%32%65/` and `%252e` decode to `.` only after TWO passes.
        let e = url_encoded_regex("\\.\\.[/\\\\]", false, 2).unwrap();
        let re = regex::Regex::new(&e).unwrap();
        for hit in ["/cgi-bin/.%%32%65/.%%32%65/etc/passwd", "/icons/%252e%252e%252f", "/a/.%2%65/b", "/a/%%32%45%2E%25%32%46",
                    "/cgi-bin/.%2e/.%2e/etc/passwd", "/a/../b", "/a/..%5cb", "/a/..%255Cb"] {
            assert!(re.is_match(hit), "{hit} not matched");
        }
        for miss in ["/a/b..c", "/file..txt", "/%25252e%25252e/", "/a/.%2f", "/a/%2e%2e%25"] {
            assert!(!re.is_match(miss), "{miss} matched");
        }
        assert!(url_encoded_regex("a.b", false, 2).is_err() && url_encoded_regex("a", false, 3).is_err());
        let mut p = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        p.firmware = "X".into();
        p.regex_max_len = Some(2071);
        p.max_conditions = Some(8);
        let s = sig(json!({"schema": "forge.signature/1", "name": "trav2", "severity": "high", "action": "block",
            "conditions": [{"target": "uri_raw", "operator": "rx", "value": "\\.\\.[/\\\\]", "transforms": ["url_decode", "url_decode"]}]}));
        let r = fortiweb(&s, "forge-t2", &p);
        assert!(r.exportable(), "{:?}", r.unsupported);
        assert_eq!(r.payload.unwrap()["meet_conditions"][0]["expression"], e);
    }

    fn measured() -> Profile {
        let mut p = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        p.firmware = "FortiWeb-KVM 8.0.8,build0140(GA.M),260917".into();
        p.regex_max_len = Some(2071);
        p.max_conditions = Some(8);
        p.native_targets.extend(["BODY_LENGTH", "HEADER_LENGTH", "ARGS_NUMBER"].map(String::from));
        p
    }
    fn doc(conds: Value) -> Signature {
        sig(json!({"schema": "forge.signature/1", "name": "test", "severity": "high", "action": "block", "conditions": conds}))
    }

    #[test]
    fn fortiweb_joins_url_and_body_in_a_custom_policy() {
        let s = doc(json!([{"target": "path", "operator": "begins_with", "value": "/api/import"}, {"target": "method", "operator": "eq", "value": "POST"}, {"target": "body_raw", "operator": "rx", "value": "evil"}]));
        let r = fortiweb(&s, "forge-x", &measured());
        assert!(r.exportable(), "{:?}", r.unsupported);
        let p = r.payload.unwrap();
        let o = p["objects"].as_array().unwrap();
        assert_eq!(o.iter().map(|o| o["collection"].as_str().unwrap()).collect::<Vec<_>>(), ["waf/custom-protection-rule", "waf/custom-protection-group", "waf/custom-access.rule", "waf/custom-access.policy"]);
        assert_eq!((o[0]["fields"]["action"].as_str(), o[2]["fields"]["action"].as_str()), (Some("alert"), Some("alert_deny")), "only the policy blocks");
        assert_eq!(o[2]["children"]["url-filter"][0]["request-file"], "^\\/api\\/import");
        assert_eq!(o[0]["children"]["meet-condition"].as_array().unwrap().len(), 1);
        assert_eq!(p["attach"].as_array().unwrap().len(), 2);
        // URL conditions alone stay a plain signature.
        let s = doc(json!([{"target": "path", "operator": "rx", "value": "x"}, {"target": "headers_values", "operator": "rx", "value": "y"}]));
        assert!(fortiweb(&s, "n", &measured()).payload.unwrap()["rule"].is_object());
    }

    #[test]
    fn fortiweb_named_header_negation_and_numbers() {
        let s = doc(json!([{"target": "header", "header_name": "X-Token", "operator": "eq", "value": "ok", "negate": true}]));
        let r = fortiweb(&s, "n", &measured());
        assert!(r.exportable() && r.warnings.iter().any(|w| w.contains("carries that header")));
        assert_eq!(r.payload.unwrap()["objects"][0]["children"]["http-header-filter"][0]["cus-header-rev-match"], "enable");
        let s = doc(json!([{"target": "args_count", "operator": "gt", "value": "50"}]));
        let r = fortiweb(&s, "n", &measured());
        assert_eq!(r.payload.unwrap()["meet_conditions"][0], json!({"operator": "GT", "request-target": "ARGS_NUMBER", "threshold": 50}));
        assert!(seclang(&s, Engine::Modsecurity, 1, "t").text.contains("SecRule &ARGS \"@gt 50\""));
        assert!(Signature::from_json(&json!({"schema": "forge.signature/1", "name": "bad", "severity": "low", "action": "block", "conditions": [{"target": "body_length", "operator": "rx", "value": "1"}]})).is_err());
    }

    fn ips_hits(s: &Signature, method: &str, target: &str, headers: &[(&str, &str)], body: &str) -> bool {
        let r = fortigate_ips(s, "x", 7, "8.0.3");
        assert!(r.exportable(), "{:?}", r.unsupported);
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let q = crate::controls::Request { method, path, query, headers: headers.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(), body: body.as_bytes() };
        r.payload.unwrap()["objects"].as_array().unwrap().iter().any(|o| crate::controls::Ips::parse(o["fields"]["signature"].as_str().unwrap()).unwrap().matches(&q).unwrap())
    }

    #[test]
    fn fortigate_ips_keeps_the_zone_of_each_condition() {
        let s = sqli();
        assert!(ips_hits(&s, "GET", "/item?id=1%20UNION%20SELECT%201", &[], ""));
        assert!(ips_hits(&s, "POST", "/item", &[], "id=1+union+select+1") && ips_hits(&s, "POST", "/item", &[], "id=1%20union%20select"));
        assert!(!ips_hits(&s, "GET", "/union%20select/?id=1", &[("X-A", "union select")], ""), "path and headers are not arguments");
        let s = doc(json!([{"target": "path", "operator": "ends_with", "value": "/admin.php"}, {"target": "method", "operator": "eq", "value": "POST"}, {"target": "header", "header_name": "X-Id", "operator": "rx", "value": "^a;\"b/$"}]));
        assert!(ips_hits(&s, "POST", "/x/admin.php?a=1", &[("Host", "h"), ("x-id", "a;\"b/")], ""));
        assert!(!ips_hits(&s, "GET", "/x/admin.php", &[("X-Id", "a;\"b/")], "") && !ips_hits(&s, "POST", "/x/admin.php5", &[("X-Id", "a;\"b/")], "") && !ips_hits(&s, "POST", "/admin.php", &[("X-Other", "a;\"b/")], ""));
        let s = doc(json!([{"target": "cookies_values", "operator": "contains", "value": "evil"}]));
        assert!(ips_hits(&s, "GET", "/", &[("Cookie", "a=1; b=xevil")], "") && !ips_hits(&s, "GET", "/", &[("X-Cookie", "b=evil")], ""));
        assert!(!fortigate_ips(&doc(json!([{"target": "path", "operator": "rx", "value": "^a|b$"}])), "x", 1, "8.0.3").exportable());
        assert!(!fortigate_ips(&s, "x", 1, "7.6.8").exportable(), "no schema captured for FortiOS 7");
    }

    #[test]
    fn fortigate_waf_profile_signature() {
        let r = fortigate_waf(&sqli(), "x", 7, "8.0.3");
        assert!(r.exportable(), "{:?}", r.unsupported);
        assert_eq!(r.payload.unwrap()["objects"][0]["fields"]["signature"]["custom-signature"][0]["target"], "arg");
        let long = doc(json!([{"target": "args_values", "operator": "rx", "value": "a".repeat(600)}]));
        assert!(fortigate_waf(&long, "x", 7, "8.0.3").unsupported.iter().any(|u| u.contains("511")));
        assert!(!fortigate_waf(&doc(json!([{"target": "path", "operator": "rx", "value": "a"}, {"target": "path", "operator": "rx", "value": "b"}])), "x", 7, "8.0.3").exportable());
    }

    #[test]
    fn escape() {
        assert_eq!(regex_escape("a.b(c)"), "a\\.b\\(c\\)");
    }
}
