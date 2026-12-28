//! Mitigation-applicability classification for a CVE.
//!
//! This is a TRIAGE HEURISTIC (CWE class + description keywords), never a
//! verdict: confidence is at most "medium", every result carries its evidence,
//! and a human override in the UI always wins over it.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    WafMitigable,
    IpsMitigable,
    ApplicationLayer,
    VendorPatch,
    Configuration,
    NotNetworkMitigable,
    ResearchRequired,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::WafMitigable => "waf_mitigable",
            Class::IpsMitigable => "ips_mitigable",
            Class::ApplicationLayer => "application_layer",
            Class::VendorPatch => "vendor_patch",
            Class::Configuration => "configuration",
            Class::NotNetworkMitigable => "not_network_mitigable",
            Class::ResearchRequired => "research_required",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Verdict {
    pub class: Class,
    pub confidence: &'static str,
    pub evidence: String,
}

const WAF_CWES: &[u32] = &[20, 22, 23, 74, 77, 78, 79, 80, 88, 89, 91, 93, 94, 95, 97, 98, 113, 116, 434, 444, 502, 564, 611, 643, 652, 917, 918, 943, 1236, 1336];
const MEMORY_CWES: &[u32] = &[119, 120, 121, 122, 125, 190, 191, 415, 416, 476, 680, 787, 822, 823, 824];
const CONFIG_CWES: &[u32] = &[16, 260, 521, 522, 1188, 1392, 1393];
const SECRET_CWES: &[u32] = &[798, 321, 259];
const LOCAL_CWES: &[u32] = &[59, 61, 377, 426, 427, 732];

fn cwe_num(s: &str) -> Option<u32> {
    s.strip_prefix("CWE-")?.parse().ok()
}

pub fn classify(cwes: &[String], description: &str) -> Verdict {
    let d = description.to_lowercase();
    let nums: Vec<u32> = cwes.iter().filter_map(|c| cwe_num(c)).collect();
    let web_kw: Vec<&str> = ["http", "web", "url", "request", "parameter", "query", "header", "cookie", "api", "endpoint", "upload", "path traversal", "servlet", "php", "jsp", "rest"]
        .into_iter().filter(|k| d.contains(k)).collect();
    let local = ["local attacker", "locally", "local user", "physical access", "local privilege"].iter().any(|k| d.contains(k));
    let hit = |set: &[u32]| nums.iter().copied().filter(|n| set.contains(n)).collect::<Vec<_>>();
    let fmt = |v: &[u32]| v.iter().map(|n| format!("CWE-{n}")).collect::<Vec<_>>().join(", ");

    if local {
        return Verdict { class: Class::NotNetworkMitigable, confidence: "medium", evidence: "description indicates local/physical access".into() };
    }
    let w = hit(WAF_CWES);
    if !w.is_empty() {
        let (conf, extra) = if web_kw.is_empty() { ("low", "no web keyword in description".to_string()) } else { ("medium", format!("web keywords: {}", web_kw.join(", "))) };
        return Verdict { class: Class::WafMitigable, confidence: conf, evidence: format!("input-borne weakness {} ; {extra}; a compensating WAF rule may apply, vendor patch still required", fmt(&w)) };
    }
    let m = hit(MEMORY_CWES);
    if !m.is_empty() {
        let class = if d.contains("remote") || d.contains("network") || d.contains("crafted packet") { Class::IpsMitigable } else { Class::VendorPatch };
        return Verdict { class, confidence: "low", evidence: format!("memory-safety weakness {}; only a patch fixes it, a network IPS may compensate if the trigger is network-delivered", fmt(&m)) };
    }
    let s = hit(SECRET_CWES);
    if !s.is_empty() {
        return Verdict { class: Class::VendorPatch, confidence: "medium", evidence: format!("embedded credential/key {}", fmt(&s)) };
    }
    let c = hit(CONFIG_CWES);
    if !c.is_empty() {
        return Verdict { class: Class::Configuration, confidence: "low", evidence: format!("configuration weakness {}", fmt(&c)) };
    }
    if !hit(LOCAL_CWES).is_empty() {
        return Verdict { class: Class::NotNetworkMitigable, confidence: "low", evidence: format!("typically local weakness {}", fmt(&hit(LOCAL_CWES))) };
    }
    if [287, 306, 862, 863, 284, 285, 639].iter().any(|n| nums.contains(n)) {
        return Verdict { class: Class::ApplicationLayer, confidence: "low", evidence: "authentication/authorization weakness: a WAF can only block known exploit paths; research required".into() };
    }
    Verdict { class: Class::ResearchRequired, confidence: "none", evidence: if nums.is_empty() { "no CWE mapping available".into() } else { format!("no rule for {}", cwes.join(", ")) } }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(c: &[&str], d: &str) -> Verdict {
        classify(&c.iter().map(|s| s.to_string()).collect::<Vec<_>>(), d)
    }
    #[test]
    fn classes() {
        assert_eq!(v(&["CWE-89"], "SQL injection via the id parameter of a web endpoint").class, Class::WafMitigable);
        assert_eq!(v(&["CWE-89"], "SQL injection via the id parameter").confidence, "medium");
        assert_eq!(v(&["CWE-787"], "out-of-bounds write in parser").class, Class::VendorPatch);
        assert_eq!(v(&["CWE-787"], "remote attacker crafted packet").class, Class::IpsMitigable);
        assert_eq!(v(&["CWE-79"], "a local attacker can").class, Class::NotNetworkMitigable);
        assert_eq!(v(&[], "x").class, Class::ResearchRequired);
        assert_ne!(v(&["CWE-22"], "path traversal in url").confidence, "high");
    }
}
