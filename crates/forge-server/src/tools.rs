//! Native Tool Manager inventory (§3, §5 of the Manual-Lab spec).
//!
//! The approved toolchain is data in code (reviewed, versioned with the binary), not a user-editable
//! list: the spec forbids arbitrary package installation from the UI. Each entry records the exact
//! edition, licence and licence reference, what the tool is for, and its real integration status in
//! FORGE today. The page at /manual/tools renders this; `sbom()` serialises it for the compliance SBOM.
//!
//! `status` uses the spec's vocabulary. A tool that is wired into FORGE and reachable is
//! `Integrated`; one approved but not running on this host is `Available`.

#[derive(Clone, Copy, PartialEq)]
pub enum Status {
    Integrated, // wired into FORGE and reachable
    Available,  // approved, not running on this host
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Integrated => "integrated",
            Status::Available => "available",
        }
    }
}

pub struct Tool {
    pub name: &'static str,
    pub edition: &'static str,
    pub version: &'static str,
    pub license: &'static str,
    pub license_ref: &'static str,
    pub purpose: &'static str,
    pub status: Status,
    /// How FORGE uses it, and any licence note the operator must respect.
    pub note: &'static str,
}

impl Tool {
    /// Where the tool's own screen opens, on hosts that run it. ZAP and Burp are separate containers
    /// that are not in the FORGE bundle: `FORGE_LABTOOLS_URL` says they exist here.
    pub fn url(&self) -> Option<String> {
        let path = match self.name { "OWASP ZAP" => "/zap/", "Burp Suite" | "Custom AI Agent" => "/burp/", _ => return None };
        std::env::var("FORGE_LABTOOLS_URL").ok().filter(|b| b.starts_with("https://")).map(|b| format!("{}{path}", b.trim_end_matches('/')))
    }

    pub fn status(&self) -> Status {
        if self.url().is_some() { Status::Integrated } else { self.status }
    }
}

const fn t(name: &'static str, edition: &'static str, version: &'static str, license: &'static str,
    license_ref: &'static str, purpose: &'static str, status: Status, note: &'static str) -> Tool {
    Tool { name, edition, version, license, license_ref, purpose, status, note }
}

pub const TOOLS: &[Tool] = &[
    t("mitmproxy", "open source", "11.1.3", "MIT", "https://github.com/mitmproxy/mitmproxy/blob/main/LICENSE",
      "HTTP/HTTPS interception — the single egress and HTTP history", Status::Integrated,
      "Runs as the `proxy` service; every tool's traffic goes through it so scope is enforced in one place."),
    t("curl", "open source", "system", "curl (MIT-like)", "https://curl.se/docs/copyright.html",
      "HTTP requests for the Repeater and the fuzzer", Status::Integrated,
      "Sends through the proxy with --path-as-is; no shell, args vector only."),
    t("ModSecurity v3 + Coraza", "open source", "nginx-alpine / local", "Apache-2.0", "https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/LICENSE",
      "WAF engines for isolated signature validation", Status::Integrated,
      "Run in the network-less lab daemon; already part of signature validation."),
    t("OWASP ZAP", "open source", "2.17.1", "Apache-2.0", "https://github.com/zaproxy/zaproxy/blob/main/LICENSE",
      "Passive/active web scanning, GUI in the browser", Status::Available,
      "Separate container with no network of its own except FORGE's proxy. Its alerts are tool observations, never confirmed findings."),
    t("Burp Suite", "Community Edition", "2026.12.4", "proprietary, free Community licence", "https://portswigger.net/burp/documentation/desktop/about/license",
      "Manual web testing, GUI in the browser", Status::Available,
      "Community only — never Professional. Separate container whose only way out is FORGE's proxy, so its traffic joins the one history. Internal operators only; do not redistribute."),
    t("Custom AI Agent", "Burp extension, full build", "1.1.0", "MIT", "https://github.com/six2dez/burp-ai-agent/blob/main/LICENSE",
      "AI analysis inside Burp; drafts signatures in FORGE's format", Status::Available,
      "Uses the local Ollama model only. What it sends to a target leaves through FORGE's proxy, so the scope applies. Its findings and drafts are AI hypotheses until validated here."),
];

/// A plain-text SBOM for the deployed toolchain (compliance artifact, §3.4).
pub fn sbom() -> String {
    let mut s = String::from("FORGE Manual Lab — software bill of materials\nname\tedition\tversion\tlicense\tstatus\tlicense_ref\n");
    for x in TOOLS {
        s.push_str(&format!("{}\t{}\t{}\t{}\t{}\t{}\n", x.name, x.edition, x.version, x.license, x.status().as_str(), x.license_ref));
    }
    s
}
