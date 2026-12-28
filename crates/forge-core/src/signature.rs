//! Canonical signature model (`forge.signature/1`).
//!
//! The canonical form describes *detection semantics* (what to inspect, how to
//! normalise it, what to match) and the *intended action*. It deliberately does
//! NOT carry vendor syntax, policy attachment or deployment scope: those belong
//! to adapters and to the deployment plan. JSON Schema: `schemas/signature-v1.json`.

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "forge.signature/1";
pub const MAX_CONDITIONS: usize = 16;
pub const MAX_VALUE_LEN: usize = 8192;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    ArgsValues,
    ArgsNames,
    UriRaw,
    Path,
    QueryString,
    HeadersValues,
    HeadersNames,
    Header,
    CookiesValues,
    CookiesNames,
    BodyRaw,
    Method,
    ResponseBody,
    ResponseHeaders,
    // Numbers: gt, lt or eq against an integer.
    BodyLength,
    HeadersLength,
    ContentLength,
    ArgsCount,
    CookiesCount,
    ResponseStatus,
}

impl Target {
    pub const ALL: [Target; 20] = [
        Target::ArgsValues, Target::ArgsNames, Target::UriRaw, Target::Path, Target::QueryString,
        Target::HeadersValues, Target::HeadersNames, Target::Header, Target::CookiesValues,
        Target::CookiesNames, Target::BodyRaw, Target::Method, Target::ResponseBody,
        Target::ResponseHeaders, Target::BodyLength, Target::HeadersLength, Target::ContentLength,
        Target::ArgsCount, Target::CookiesCount, Target::ResponseStatus,
    ];
    pub fn is_response(self) -> bool {
        matches!(self, Target::ResponseBody | Target::ResponseHeaders | Target::ResponseStatus)
    }
    pub fn is_numeric(self) -> bool {
        matches!(self, Target::BodyLength | Target::HeadersLength | Target::ContentLength | Target::ArgsCount | Target::CookiesCount | Target::ResponseStatus)
    }
    /// Only known once the request body has arrived (arguments may travel in it).
    pub fn needs_body(self) -> bool {
        matches!(self, Target::ArgsValues | Target::ArgsNames | Target::ArgsCount | Target::BodyRaw | Target::BodyLength)
    }
    pub fn as_str(self) -> String {
        serde_json::to_value(self).unwrap().as_str().unwrap().to_string()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    Rx,
    Contains,
    Eq,
    BeginsWith,
    EndsWith,
    Gt,
    Lt,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    Lowercase,
    UrlDecode,
    HtmlEntityDecode,
    CompressWhitespace,
    RemoveNulls,
    NormalizePath,
    Base64Decode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Block,
    Alert,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub target: Target,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    pub operator: Operator,
    pub value: String,
    #[serde(default)]
    pub transforms: Vec<Transform>,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default)]
    pub negate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub schema: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    pub action: Action,
    /// All conditions must match (logical AND).
    pub conditions: Vec<Condition>,
    /// CVE-…, CWE-… or http(s) URLs.
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub false_positive_notes: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

fn issue(path: impl Into<String>, message: impl Into<String>) -> Issue {
    Issue { path: path.into(), message: message.into() }
}

impl Signature {
    /// Parse + validate in one step; any problem comes back as issues.
    pub fn from_json(v: &serde_json::Value) -> Result<Self, Vec<Issue>> {
        let sig: Signature = serde_json::from_value(v.clone())
            .map_err(|e| vec![issue("$", format!("schema error: {e}"))])?;
        let issues = sig.validate();
        if issues.is_empty() { Ok(sig) } else { Err(issues) }
    }

    pub fn is_response(&self) -> bool {
        self.conditions.first().map(|c| c.target.is_response()).unwrap_or(false)
    }

    pub fn validate(&self) -> Vec<Issue> {
        let mut out = Vec::new();
        if self.schema != SCHEMA_VERSION {
            out.push(issue("schema", format!("must be \"{SCHEMA_VERSION}\"")));
        }
        let n = self.name.trim().chars().count();
        if !(3..=120).contains(&n) || self.name.chars().any(char::is_control) {
            out.push(issue("name", "3–120 printable characters"));
        }
        if self.conditions.is_empty() || self.conditions.len() > MAX_CONDITIONS {
            out.push(issue("conditions", format!("1–{MAX_CONDITIONS} conditions required")));
        }
        let resp = self.conditions.iter().filter(|c| c.target.is_response()).count();
        if resp != 0 && resp != self.conditions.len() {
            out.push(issue("conditions", "cannot mix request and response targets in one signature"));
        }
        for (i, c) in self.conditions.iter().enumerate() {
            let p = format!("conditions[{i}]");
            match (&c.target, &c.header_name) {
                (Target::Header, Some(h)) if valid_header_name(h) => {}
                (Target::Header, _) => out.push(issue(format!("{p}.header_name"), "required for target=header: [A-Za-z0-9-]{1,64}")),
                (_, Some(_)) => out.push(issue(format!("{p}.header_name"), "only allowed with target=header")),
                _ => {}
            }
            if c.value.is_empty() || c.value.len() > MAX_VALUE_LEN {
                out.push(issue(format!("{p}.value"), format!("1–{MAX_VALUE_LEN} bytes")));
            }
            if c.value.chars().any(|ch| ch.is_control() && ch != '\t') {
                out.push(issue(format!("{p}.value"), "control characters are not allowed"));
            }
            if c.target.is_numeric() && (!matches!(c.operator, Operator::Gt | Operator::Lt | Operator::Eq) || c.value.trim().parse::<u32>().is_err() || !c.transforms.is_empty() || c.negate) {
                out.push(issue(p.clone(), format!("{} is a number: use gt, lt or eq with a whole number, without transforms or negate", c.target.as_str())));
            }
            match c.operator {
                Operator::Rx => {
                    if let Err(e) = pcre2::bytes::RegexBuilder::new().caseless(c.case_insensitive).build(&c.value) {
                        out.push(issue(format!("{p}.value"), format!("invalid PCRE2 pattern: {e}")));
                    }
                }
                Operator::Gt | Operator::Lt => {
                    if c.value.trim().parse::<i64>().is_err() {
                        out.push(issue(format!("{p}.value"), "gt/lt need an integer"));
                    }
                }
                _ => {}
            }
            // url_decode may repeat once: decoding twice is meaningful (double-encoding evasion, CVE-2021-42013).
            let decodes = c.transforms.iter().filter(|t| **t == Transform::UrlDecode).count();
            let mut t: Vec<_> = c.transforms.iter().filter(|t| **t != Transform::UrlDecode).cloned().collect();
            let others = t.len();
            t.sort();
            t.dedup();
            if t.len() != others || decodes > 2 {
                out.push(issue(format!("{p}.transforms"), "duplicate transform (only url_decode may appear twice)"));
            }
        }
        for (i, r) in self.references.iter().enumerate() {
            if !valid_reference(r) {
                out.push(issue(format!("references[{i}]"), "expected CVE-YYYY-NNNN, CWE-N or an http(s) URL"));
            }
        }
        out
    }
}

fn valid_header_name(h: &str) -> bool {
    !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub(crate) fn valid_reference(r: &str) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"^(CVE-\d{4}-\d{4,}|CWE-\d{1,5}|https?://\S{3,500})$").unwrap())
        .is_match(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base() -> serde_json::Value {
        json!({"schema": SCHEMA_VERSION, "name": "SQLi union select", "severity": "high", "action": "block",
               "conditions": [{"target": "args_values", "operator": "rx", "value": "union\\s+select", "case_insensitive": true}],
               "references": ["CWE-89"]})
    }

    #[test]
    fn valid_signature_parses() {
        assert!(Signature::from_json(&base()).is_ok());
    }

    #[test]
    fn invalid_pcre_is_rejected() {
        let mut v = base();
        v["conditions"][0]["value"] = json!("(unclosed");
        let e = Signature::from_json(&v).unwrap_err();
        assert!(e.iter().any(|i| i.message.contains("PCRE2")));
    }

    #[test]
    fn unknown_fields_and_mixed_direction_rejected() {
        let mut v = base();
        v["vendor_syntax"] = json!("x");
        assert!(Signature::from_json(&v).is_err());
        let mut v = base();
        v["conditions"].as_array_mut().unwrap().push(json!({"target": "response_body", "operator": "contains", "value": "x"}));
        assert!(Signature::from_json(&v).unwrap_err().iter().any(|i| i.message.contains("mix")));
    }

    #[test]
    fn header_target_needs_name() {
        let mut v = base();
        v["conditions"][0]["target"] = json!("header");
        assert!(Signature::from_json(&v).is_err());
        v["conditions"][0]["header_name"] = json!("User-Agent");
        assert!(Signature::from_json(&v).is_ok());
    }

    #[test]
    fn only_url_decode_may_repeat_and_at_most_twice() {
        let mut v = base();
        v["conditions"][0]["transforms"] = json!(["url_decode", "url_decode"]);
        assert!(Signature::from_json(&v).is_ok(), "double decoding is meaningful");
        v["conditions"][0]["transforms"] = json!(["url_decode", "url_decode", "url_decode"]);
        assert!(Signature::from_json(&v).is_err());
        v["conditions"][0]["transforms"] = json!(["lowercase", "url_decode", "lowercase"]);
        assert!(Signature::from_json(&v).is_err());
    }

    #[test]
    fn bad_reference_rejected() {
        let mut v = base();
        v["references"] = json!(["not a ref"]);
        assert!(Signature::from_json(&v).is_err());
    }
}
