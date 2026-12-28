//! Capability profiles: what an engine/firmware build can actually express.
//!
//! A profile is keyed by engine + the firmware string VERBATIM as the device
//! reports it (e.g. `FortiWeb-KVM 7.6.8,build1128(GA.M),260602`). Built-in
//! profiles carry only documented/wire-confirmed facts; per-build limits such
//! as the maximum custom-signature regex length are MEASURED by the FortiWeb
//! lab probe and stored as separate profiles. An unmeasured limit is `None`,
//! and adapters treat `None` as "unknown -> refuse to export", never as "unlimited".

use crate::signature::{Operator, Target, Transform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Modsecurity,
    Coraza,
    Fortiweb,
    FortigateIps,
    FortigateWaf,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Modsecurity => "modsecurity",
            Engine::Coraza => "coraza",
            Engine::Fortiweb => "fortiweb",
            Engine::FortigateIps => "fortigate_ips",
            Engine::FortigateWaf => "fortigate_waf",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "modsecurity" => Engine::Modsecurity,
            "coraza" => Engine::Coraza,
            "fortiweb" => Engine::Fortiweb,
            "fortigate_ips" => Engine::FortigateIps,
            "fortigate_waf" => Engine::FortigateWaf,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    pub engine: Engine,
    /// Verbatim firmware string, or `baseline-…` for a documented family baseline.
    pub firmware: String,
    pub targets: Vec<Target>,
    pub operators: Vec<Operator>,
    pub transforms: Vec<Transform>,
    /// Maximum accepted length of one match expression; `None` = not measured.
    pub regex_max_len: Option<usize>,
    /// Maximum AND-ed conditions per rule; `None` = not measured.
    pub max_conditions: Option<usize>,
    /// Regex construct name -> accepted by the device configuration parser.
    #[serde(default)]
    pub regex_constructs: BTreeMap<String, bool>,
    /// Device-native request targets the probe confirmed (FortiWeb tokens).
    #[serde(default)]
    pub native_targets: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Regex constructs the FortiWeb probe tests, with a minimal sample each.
pub const CONSTRUCTS: &[(&str, &str)] = &[
    ("inline_caseless", "(?i)forgeprobe"),
    ("non_capturing_group", "(?:forge)probe"),
    ("lookahead", "forge(?=probe)"),
    ("lookbehind", "(?<=forge)probe"),
    ("named_group_pcre", "(?<forge>probe)x"),
    ("atomic_group", "(?>forge+)probe"),
    ("possessive_quantifier", "forge++probe"),
    ("backreference", "(forge)\\1"),
    ("backslash_k", "forge\\Kprobe"),
    ("unicode_property", "\\p{L}+probe"),
    ("recursion", "(f(?R)?e)"),
];

/// FortiWeb request targets wire-confirmed on 7.6.8 (SATOM repo
/// `app/services/wpp_exceptions.py`, read off `set ?` on a FortiWeb, 2026-08-27).
pub const FORTIWEB_768_REQUEST_TARGETS: &[&str] = &[
    "ARGS_NAMES", "ARGS_VALUE", "HTTP_METHOD", "REQUEST_BODY", "REQUEST_COOKIES",
    "REQUEST_COOKIES_NAMES", "REQUEST_FILENAME", "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES",
    "REQUEST_RAW_BODY", "REQUEST_RAW_URI", "REQUEST_URI",
];
/// Numeric targets (operator GT/LT/EQ with `threshold`), measured on 7.6.8 and 8.0.8.
pub const FORTIWEB_NUMERIC_TARGETS: &[&str] = &["ARGS_NUMBER", "BODY_LENGTH", "CONTENT_LENGTH", "COOKIE_NUMBER", "HEADER_LENGTH"];
pub const FORTIWEB_768_RESPONSE_TARGETS: &[&str] = &["RESPONSE_BODY", "RESPONSE_HEADER"];
pub const FORTIWEB_768_ACTIONS_REQUEST: &[&str] = &[
    "alert", "alert_deny", "block-period", "client-id-block-period", "deny_no_log", "redirect",
    "send_http_response",
];

/// Detect whether an expression uses a construct (heuristic, documented as such).
pub fn uses_construct(expr: &str, construct: &str) -> bool {
    let has = |p: &str| expr.contains(p);
    match construct {
        "named_group_pcre" => {
            let b = expr.as_bytes();
            (0..b.len().saturating_sub(3)).any(|i| &b[i..i + 3] == b"(?<" && b[i + 3].is_ascii_alphabetic())
        }
        "atomic_group" => has("(?>"),
        "possessive_quantifier" => ["++", "*+", "?+", "}+"].iter().any(|p| has(p)),
        "backreference" => regex::Regex::new(r"\\[1-9]").unwrap().is_match(expr),
        "backslash_k" => has("\\K"),
        "unicode_property" => has("\\p{") || has("\\P{"),
        "recursion" => has("(?R)") || regex::Regex::new(r"\(\?[0-9]+\)").unwrap().is_match(expr),
        "lookbehind" => has("(?<=") || has("(?<!"),
        "lookahead" => has("(?=") || has("(?!"),
        "inline_caseless" => has("(?i"),
        "non_capturing_group" => has("(?:"),
        _ => false,
    }
}

/// Built-in profiles and their provenance. Facts only; nothing guessed.
pub fn builtin() -> Vec<(Profile, &'static str)> {
    let all_t = Target::ALL.to_vec();
    let all_o = vec![Operator::Rx, Operator::Contains, Operator::Eq, Operator::BeginsWith, Operator::EndsWith, Operator::Gt, Operator::Lt];
    let all_x = vec![Transform::Lowercase, Transform::UrlDecode, Transform::HtmlEntityDecode, Transform::CompressWhitespace, Transform::RemoveNulls, Transform::NormalizePath, Transform::Base64Decode];
    vec![
        (Profile {
            engine: Engine::Modsecurity, firmware: "libmodsecurity-3".into(), targets: all_t.clone(),
            operators: all_o.clone(), transforms: all_x.clone(), regex_max_len: None, max_conditions: None,
            regex_constructs: BTreeMap::new(), native_targets: vec![], actions: vec!["deny".into(), "pass".into()],
            notes: vec!["SecLang v3 (ModSecurity reference manual). Semantics validated per signature by FORGE lab runs (owasp/modsecurity:nginx-alpine).".into()],
        }, "ModSecurity v3 reference manual + FORGE lab runs"),
        (Profile {
            engine: Engine::Coraza, firmware: "coraza-v3".into(), targets: all_t,
            operators: all_o, transforms: all_x, regex_max_len: None, max_conditions: None,
            regex_constructs: BTreeMap::new(), native_targets: vec![], actions: vec!["deny".into(), "pass".into()],
            notes: vec!["Coraza implements SecLang with Go RE2-based @rx: PCRE-only constructs (lookaround, backreferences, atomic groups) are NOT supported by Coraza's regex engine; FORGE validation runs catch this per signature.".into()],
        }, "Coraza documentation + FORGE lab runs"),
        (Profile {
            engine: Engine::Fortiweb, firmware: "baseline-7.6.8".into(),
            targets: vec![Target::ArgsValues, Target::ArgsNames, Target::Method, Target::BodyRaw, Target::CookiesValues,
                          Target::CookiesNames, Target::Path, Target::HeadersValues, Target::HeadersNames, Target::UriRaw,
                          Target::ResponseBody, Target::ResponseHeaders],
            operators: vec![Operator::Rx, Operator::Contains, Operator::BeginsWith, Operator::EndsWith, Operator::Eq],
            transforms: vec![Transform::Lowercase, Transform::UrlDecode],
            regex_max_len: None, max_conditions: None, regex_constructs: BTreeMap::new(),
            native_targets: FORTIWEB_768_REQUEST_TARGETS.iter().chain(FORTIWEB_768_RESPONSE_TARGETS).map(|s| s.to_string()).collect(),
            actions: FORTIWEB_768_ACTIONS_REQUEST.iter().map(|s| s.to_string()).collect(),
            notes: vec![
                "waf/custom-protection-rule + meet-condition (operator EQ/NE/GT/LT/RE, request-target|response-target, expression, case-sensitive) wire-confirmed on FortiWeb 7.6.8 per SATOM repo app/services/wpp_exceptions.py.".into(),
                "A custom signature only takes effect when its custom-protection-group is bound to a signature policy that a web protection profile uses: creating the rule is not enabling it.".into(),
                "Regex length limit, accepted constructs and max conditions are NOT known for this baseline: run the lab probe for the exact build.".into(),
            ],
        }, "SATOM repo app/services/wpp_exceptions.py (wire-confirmed FortiWeb 7.6.8)"),
        (Profile {
            engine: Engine::FortigateIps, firmware: "baseline".into(),
            targets: Target::ALL.iter().copied().filter(|t| !matches!(t, Target::ArgsCount | Target::CookiesCount | Target::ResponseStatus)).collect(),
            operators: vec![Operator::Rx, Operator::Contains, Operator::BeginsWith, Operator::EndsWith, Operator::Eq],
            transforms: vec![Transform::Lowercase, Transform::UrlDecode],
            regex_max_len: Some(4095), max_conditions: None, regex_constructs: BTreeMap::new(), native_targets: vec![], actions: vec!["pass".into(), "block".into(), "reset".into()],
            notes: vec![
                "F-SBID custom signature, 4095 characters for the whole signature (FortiOS 8.0.3 schema). Syntax: Fortinet Custom IPS and Application Control Signature guide.".into(),
                "Checked by schema and by FORGE's own simulator, not on a FortiGate: the lab FortiGate is read-only.".into(),
                "The engine does not join a body split across packets, and sees HTTPS only with deep inspection.".into(),
            ],
        }, "FortiOS 8.0.3 REST schema + F-SBID guide (simulated)"),
        (Profile {
            engine: Engine::FortigateWaf, firmware: "baseline".into(),
            targets: vec![Target::ArgsValues, Target::ArgsNames, Target::BodyRaw, Target::CookiesValues, Target::CookiesNames, Target::Path, Target::HeadersValues, Target::HeadersNames, Target::UriRaw, Target::ResponseBody, Target::ResponseHeaders],
            operators: vec![Operator::Rx, Operator::Contains, Operator::BeginsWith, Operator::EndsWith, Operator::Eq],
            transforms: vec![Transform::Lowercase, Transform::UrlDecode],
            regex_max_len: Some(511), max_conditions: Some(1), regex_constructs: BTreeMap::new(), native_targets: vec![], actions: vec!["allow".into(), "block".into(), "erase".into()],
            notes: vec!["Custom signature of a FortiGate WAF profile: one expression of 511 characters (FortiOS 8.0.3 schema). The policy must inspect in proxy mode.".into()],
        }, "FortiOS 8.0.3 REST schema (simulated)"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn construct_detection() {
        assert!(uses_construct("(?<name>x)", "named_group_pcre"));
        assert!(!uses_construct("(?<=x)y", "named_group_pcre"));
        assert!(uses_construct("(?<=x)y", "lookbehind"));
        assert!(uses_construct("a++", "possessive_quantifier"));
        assert!(uses_construct("(a)\\1", "backreference"));
        assert!(!uses_construct("union\\s+select", "backreference"));
    }
    #[test]
    fn fortiweb_baseline_has_no_measured_limits() {
        let fw = builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
        assert_eq!(fw.regex_max_len, None);
        assert_eq!(fw.max_conditions, None);
    }
}
