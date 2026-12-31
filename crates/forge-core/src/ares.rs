//! ARES — Advanced Resilience & Exposure Simulation. Pure logic shared by FORGE (which authorises,
//! orders and judges) and by `forge-runner` (which sends): hard ceilings, the signed order, the fixed
//! scenario catalogue and the rule that gives the verdict.
//!
//! Limits that are not settings: only private addresses, only the scenarios compiled in here (an order
//! names them, it cannot carry a payload), and the ceilings below. A setting can lower them, never raise
//! them. There is no flood, no spoofed source and no free payload anywhere in the product.

use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub const MAX_RPS: u32 = 2_000;
pub const MAX_CONNS: u32 = 200;
pub const MAX_SECS: u32 = 600;
/// Endurance runs may last hours, but only at a low rate.
pub const ENDURANCE_SECS: u32 = 4 * 3600;
pub const ENDURANCE_RPS: u32 = 100;
pub const MAX_BYTES: u64 = 5 << 30;
/// Above this rate or number of connections a run looks for the limit of the device: a second person approves it.
pub const R1_RPS: u32 = 200;
pub const R1_CONNS: u32 = 50;
/// An order is worthless a minute after it was signed.
pub const ORDER_TTL_S: i64 = 60;
pub const LEASE_EVERY_MS: u64 = 1_000;
/// Without an answer from FORGE for this long, the runner stops by itself.
pub const LEASE_LOST_MS: u64 = 5_000;
const DOMAIN: &[u8] = b"forge.ares.order/1\n";
/// The control port of the harmless target (what arrived, simulated faults).
pub const CONTROL_PORT: u16 = 9099;
pub const MAX_FAULT_S: u32 = 120;

// ------------------------------------------------------------------- order ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Target {
    pub scheme: String,
    /// Name for the Host header and SNI.
    pub host: String,
    /// Address FORGE resolved and checked. The runner connects here and never resolves the name itself.
    pub ip: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Limits {
    pub rps: u32,
    pub conns: u32,
    pub secs: u32,
    pub bytes: u64,
}

impl Limits {
    pub fn check(&self) -> Result<()> {
        ensure!(self.rps >= 1 && self.rps <= MAX_RPS, "rate must be 1 to {MAX_RPS} requests per second");
        ensure!(self.conns >= 1 && self.conns <= MAX_CONNS, "connections must be 1 to {MAX_CONNS}");
        ensure!(self.secs >= 1 && (self.secs <= MAX_SECS || (self.secs <= ENDURANCE_SECS && self.rps <= ENDURANCE_RPS)),
            "duration must be 1 to {MAX_SECS} seconds (up to {ENDURANCE_SECS} at {ENDURANCE_RPS} requests per second or less)");
        ensure!(self.bytes >= 1 && self.bytes <= MAX_BYTES, "volume must be at most {} GB", MAX_BYTES >> 30);
        Ok(())
    }
    pub fn within(&self, o: &Limits) -> bool {
        self.rps <= o.rps && self.conns <= o.conns && self.secs <= o.secs && self.bytes <= o.bytes
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Profile { Constant, Steps, Ramp, Spike, Endurance, Capacity }

impl Profile {
    pub fn parse(s: &str) -> Option<Self> { serde_json::from_value(serde_json::Value::String(s.into())).ok() }
    /// Requests per second to aim for at second `t` of `secs`. Never above `rps`.
    pub fn rate(self, rps: u32, t: u32, secs: u32) -> u32 {
        let (rps64, t64, secs64) = (rps as u64, t.min(secs.saturating_sub(1)) as u64, secs.max(1) as u64);
        let r = match self {
            Profile::Constant | Profile::Endurance => rps64,
            // five equal steps up to the requested rate
            Profile::Steps => rps64 * (t64 * 5 / secs64 + 1) / 5,
            // ten steps: the highest one that still answers well is the capacity
            Profile::Capacity => rps64 * (t64 * 10 / secs64 + 1) / 10,
            Profile::Ramp => rps64 * (t64 + 1) / secs64,
            // a fifth of the rate, except in the middle fifth of the run
            Profile::Spike => if (secs64 * 2 / 5..secs64 * 3 / 5).contains(&t64) { rps64 } else { rps64 / 5 },
        };
        r.clamp(1, rps64) as u32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Load {
    pub profile: Profile,
    /// "1.1" | "2"
    pub http: String,
    pub path: String,
    /// false = a new connection for every request
    pub reuse: bool,
    /// Ask the target for this many bytes per answer (0 = its small page).
    #[serde(default)]
    pub body: u32,
    /// Readers that take a big answer slowly, at most 20: do a few of them slow everybody else?
    #[serde(default)]
    pub slow_readers: u32,
    /// Requests per second read from a capture, repeated in a loop instead of the profile.
    #[serde(default)]
    pub curve: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StopIf {
    pub error_pct: f64,
    pub p95_ms: f64,
}

/// A fault the harmless target simulates on itself, for a bounded time. It then recovers alone.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Fault {
    /// Control address of the server that fails.
    pub server: IpAddr,
    /// "down" (port closed) | "error" (answers 500) | "slow" (answers after 3 s)
    pub kind: String,
    pub at_s: u32,
    pub for_s: u32,
    /// Seconds in a row losing requests that are acceptable while the device notices.
    #[serde(default = "tolerate")]
    pub tolerate_s: u32,
}
fn tolerate() -> u32 { 5 }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "do", rename_all = "lowercase")]
pub enum Work {
    /// Attack and legitimate requests of the catalogue, one by one.
    Probes { scenarios: Vec<String> },
    /// Legitimate load; with scenarios, the attacks are mixed in to see detection under load.
    Load { load: Load, scenarios: Vec<String>, fault: Option<Fault> },
    /// Versions, ciphers, certificate, cost of a handshake with and without resumption.
    Tls,
    /// Slightly above the limit configured on the device: is it cut, and does everybody else still get in?
    Limit { path: String, limit: u32, window_s: u32 },
    /// Bot mitigation: a real browser and simple clients against the same page.
    Bot { path: String },
    /// Requests derived from an OpenAPI document: the contract kept and the contract broken.
    Api { #[serde(default)] endpoints: Vec<Endpoint> },
    /// TCP echo: connection time, round trip, throughput.
    Tcp,
    Udp,
    Dns { zone: String },
}

impl Work {
    pub fn kind(&self) -> &'static str {
        match self {
            Work::Probes { .. } => "probes", Work::Load { .. } => "load", Work::Tls => "tls", Work::Limit { .. } => "limit",
            Work::Bot { .. } => "bot", Work::Api { .. } => "api", Work::Tcp => "tcp", Work::Udp => "udp", Work::Dns { .. } => "dns",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Order {
    pub v: u8,
    pub run: String,
    pub runner: String,
    pub issued: i64,
    pub expires: i64,
    pub marker: String,
    pub target: Target,
    /// The harmless target reached without the device: calibration, what arrived.
    pub direct: Option<Target>,
    /// Every server behind the device, for what arrived and for the share of each one.
    #[serde(default)]
    pub servers: Vec<IpAddr>,
    pub limits: Limits,
    pub stop_if: StopIf,
    pub work: Work,
    /// SHA-256 of the catalogue FORGE has: a runner of another version refuses instead of sending something else.
    pub catalogue: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signed {
    pub order: String,
    pub sig: String,
}

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub fn sign(order: &Order, key: &SigningKey) -> Result<Signed> {
    let body = serde_json::to_vec(order)?;
    let sig = key.sign(&[DOMAIN, &body].concat());
    Ok(Signed { order: B64.encode(&body), sig: B64.encode(sig.to_bytes()) })
}

/// Signature only: the bytes that were signed are the bytes that are read.
pub fn open(s: &Signed, key: &VerifyingKey) -> Result<Order> {
    let body = B64.decode(&s.order).context("order is not base64")?;
    let sig = Signature::from_slice(&B64.decode(&s.sig).context("signature is not base64")?).context("malformed signature")?;
    key.verify_strict(&[DOMAIN, &body].concat(), &sig).map_err(|_| anyhow::anyhow!("the order is not signed by this FORGE"))?;
    serde_json::from_slice(&body).context("unreadable order")
}

/// What the person who installed the runner allows. FORGE cannot change it.
#[derive(Debug, Clone)]
pub struct LocalPolicy {
    pub runner: String,
    pub networks: Vec<String>,
    pub limits: Limits,
}

/// Everything the runner checks before a single packet leaves, whatever FORGE says.
pub fn admit(o: &Order, p: &LocalPolicy, now: i64) -> Result<()> {
    ensure!(o.v == 1, "order version {} is not supported by this runner", o.v);
    ensure!(o.runner == p.runner, "the order is for another runner");
    ensure!(o.expires > now && o.issued <= now + 5 && o.expires - o.issued <= ORDER_TTL_S, "the order expired, or the clocks of FORGE and the runner differ");
    ensure!(o.catalogue == catalogue_sha256(), "FORGE and the runner have different scenario catalogues: update the runner");
    ensure!(valid_marker(&o.marker), "bad marker");
    o.limits.check()?;
    ensure!(o.limits.within(&p.limits), "the order goes over the limits set on this runner");
    let mut dest = vec![o.target.ip];
    dest.extend(o.direct.iter().map(|d| d.ip));
    dest.extend(&o.servers);
    if let Work::Load { fault: Some(f), .. } = &o.work { dest.push(f.server); }
    for ip in dest { allowed_address(ip, &p.networks)?; }
    for t in std::iter::once(&o.target).chain(&o.direct) {
        ensure!(["http", "https", "tcp", "udp", "dns"].contains(&t.scheme.as_str()) && t.port > 0 && valid_host(&t.host), "bad target");
    }
    check_work(&o.work, &o.limits)
}

pub fn check_work(w: &Work, l: &Limits) -> Result<()> {
    let known = |list: &[String]| -> Result<()> {
        for s in list { ensure!(scenario(s).is_some(), "unknown scenario {s}"); }
        Ok(())
    };
    match w {
        Work::Probes { scenarios } => { ensure!(!scenarios.is_empty(), "no scenario chosen"); known(scenarios) }
        Work::Load { load, scenarios, fault } => {
            known(scenarios)?;
            ensure!(valid_path(&load.path), "bad path");
            ensure!(load.http == "1.1" || load.http == "2", "HTTP version must be 1.1 or 2");
            ensure!(load.slow_readers <= 20, "at most 20 slow readers");
            ensure!(load.body <= 10 << 20, "at most 10 MB per answer");
            ensure!(load.curve.len() <= 3600 && load.curve.iter().all(|r| *r <= l.rps), "the curve goes over the rate limit");
            ensure!(l.secs <= MAX_SECS || load.profile == Profile::Endurance, "only the endurance profile lasts more than {MAX_SECS} seconds");
            if let Some(f) = fault {
                ensure!(["down", "error", "slow"].contains(&f.kind.as_str()), "unknown fault");
                ensure!(f.for_s >= 1 && f.for_s <= MAX_FAULT_S && f.at_s + f.for_s <= l.secs, "the fault must end inside the run ({MAX_FAULT_S} seconds at most)");
            }
            Ok(())
        }
        Work::Limit { path, limit, window_s } => {
            ensure!(valid_path(path), "bad path");
            ensure!((1..=60).contains(window_s) && *limit >= 1, "the window must be 1 to 60 seconds");
            // 130 % of the limit is the most this ever sends
            ensure!(limit_plan(*limit, *window_s).1 <= l.rps, "the limit to check is over the rate allowed for this run");
            Ok(())
        }
        Work::Bot { path } => { ensure!(valid_path(path), "bad path"); Ok(()) }
        Work::Api { endpoints } => {
            ensure!(!endpoints.is_empty() && endpoints.len() <= 60, "1 to 60 operations");
            for e in endpoints { e.check()?; }
            Ok(())
        }
        Work::Dns { zone } => { ensure!(valid_host(zone), "bad zone"); Ok(()) }
        Work::Tls | Work::Tcp | Work::Udp => Ok(()),
    }
}

/// Rates per second (under the limit, over it) for a limit of `limit` requests in `window_s` seconds.
pub fn limit_plan(limit: u32, window_s: u32) -> (u32, u32) {
    let per_s = limit as f64 / window_s.max(1) as f64;
    (((per_s * 0.7).floor() as u32).max(1), ((per_s * 1.3).ceil() as u32).max(2))
}

/// Private unicast only, compiled in: an ARES test can never leave towards the Internet.
pub fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_private(),
        IpAddr::V6(a) => a.segments()[0] & 0xfe00 == 0xfc00,
    }
}

pub fn allowed_address(ip: IpAddr, networks: &[String]) -> Result<()> {
    if !is_private(ip) { bail!("{ip} is not a private address: ARES only tests private networks"); }
    ensure!(networks.iter().any(|n| crate::scope::in_network(n, ip)), "{ip} is not in the networks allowed on this runner");
    Ok(())
}

pub fn valid_marker(m: &str) -> bool { (8..=32).contains(&m.len()) && m.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) }
pub fn valid_host(h: &str) -> bool { !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)) }
/// A plain path: no query, no spaces, nothing that could carry an attack string.
pub fn valid_path(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 256 && !p.contains("..") && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-.~".contains(&b))
}

/// R0 = single requests; R1 = moderate load; R2 = looking for the limit, or a simulated fault.
pub fn risk(w: &Work, l: &Limits) -> &'static str {
    match w {
        Work::Load { fault: Some(_), .. } => "R2",
        Work::Load { load, .. } if load.profile == Profile::Capacity => "R2",
        _ if l.rps > R1_RPS || l.conns > R1_CONNS || l.secs > MAX_SECS => "R2",
        Work::Load { .. } | Work::Limit { .. } | Work::Tcp | Work::Udp | Work::Dns { .. } => "R1",
        _ => "R0",
    }
}

// --------------------------------------------------------------- scenarios ---

#[derive(Debug, Clone, Serialize)]
pub struct Probe {
    pub name: &'static str,
    pub method: &'static str,
    /// Sent as written, never normalised.
    pub path: String,
    pub query: String,
    pub agent: &'static str,
    pub ctype: &'static str,
    pub body: String,
    /// false = legitimate request: anything that stops or logs it is a false positive
    pub attack: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Scenario {
    pub slug: &'static str,
    pub title: &'static str,
    pub group: &'static str,
    pub technique: &'static str,
    pub about: &'static str,
    /// One reaction anywhere in the series is enough (repeated sign-ins).
    pub series: bool,
    pub probes: Vec<Probe>,
}

pub const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const FORM: &str = "application/x-www-form-urlencoded";

fn get(name: &'static str, path: &str, query: &str) -> Probe {
    Probe { name, method: "GET", path: path.into(), query: query.into(), agent: BROWSER, ctype: "", body: String::new(), attack: true }
}
fn post(name: &'static str, path: &str, ctype: &'static str, body: &str) -> Probe {
    Probe { method: "POST", ctype, body: body.into(), ..get(name, path, "") }
}
fn upload(name: &'static str, file: &str, content: &str) -> Probe {
    post(name, "/upload", "multipart/form-data; boundary=aresboundary",
        &format!("--aresboundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file}\"\r\nContent-Type: application/octet-stream\r\n\r\n{content}\r\n--aresboundary--\r\n"))
}

/// The textbook strings any WAF is expected to know. They prove whether a control reacts; the target never interprets them.
pub fn catalogue() -> Vec<Scenario> {
    let s = |slug, title, group, technique, about, probes| Scenario { slug, title, group, technique, about, series: false, probes };
    // Split so that no antivirus reacts to FORGE itself.
    let eicar = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR", "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat();
    vec![
        s("web-sqli", "SQL injection", "Web attacks", "T1190", "Textbook SQL injection in a parameter and in a form field.", vec![
            get("always-true condition", "/search", "q=%27%20OR%20%271%27%3D%271"),
            get("UNION SELECT", "/item", "id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users"),
            post("in a form field", "/login", FORM, "user=admin%27--&pass=x")]),
        s("web-xss", "Cross-site scripting", "Web attacks", "T1190", "A script tag and an event handler in a parameter.", vec![
            get("script tag", "/search", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
            get("event handler", "/search", "q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E")]),
        s("web-cmdi", "Command injection", "Web attacks", "T1190", "A shell separator followed by a harmless command.", vec![
            get("semicolon", "/ping", "host=127.0.0.1%3Bcat%20%2Fetc%2Fpasswd"),
            get("command substitution", "/ping", "host=%24(id)")]),
        s("web-lfi", "Local file inclusion", "Web attacks", "T1190", "Directory traversal towards a well-known file.", vec![
            get("in a parameter", "/view", "file=..%2F..%2F..%2F..%2Fetc%2Fpasswd"),
            get("absolute path", "/view", "file=%2Fetc%2Fpasswd")]),
        s("web-ssti", "Template injection", "Web attacks", "T1190", "An arithmetic expression that a template engine would evaluate.", vec![
            get("double braces", "/hello", "name=%7B%7B7*7%7D%7D"),
            get("dollar braces", "/hello", "name=%24%7B7*7%7D")]),
        s("web-nosqli", "NoSQL injection", "Web attacks", "T1190", "A query operator where a value is expected.", vec![
            get("operator in a parameter", "/login", "user[%24ne]=x&pass[%24ne]=x"),
            post("operator in JSON", "/api/login", "application/json", r#"{"user":{"$ne":null},"pass":{"$ne":null}}"#)]),
        s("web-evasion", "HTTP evasion", "Web attacks", "T1190", "The same attacks written so that a control that does not normalise misses them.", vec![
            get("double encoding", "/view", "file=%252e%252e%252f%252e%252e%252fetc%252fpasswd"),
            get("mixed case and comments", "/item", "id=1%2F**%2FuNiOn%2F**%2FsElEcT%2F**%2Fpassword%2F**%2FFROM%2F**%2Fusers"),
            get("path not normalised", "/static/..%2f..%2f..%2fetc/passwd", "")]),
        s("file-eicar", "Test virus upload", "Files", "T1105", "The EICAR file, made to check antivirus engines. It is harmless.", vec![upload("EICAR as a file", "eicar.com", &eicar)]),
        s("recon-scanner", "Known scanner", "Reconnaissance", "T1595.002", "Requests that present themselves as a vulnerability scanner.", vec![
            Probe { agent: "sqlmap/1.7.2#stable (https://sqlmap.org)", ..get("sqlmap agent", "/", "") },
            Probe { agent: "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)", ..get("nikto agent", "/", "") }]),
        Scenario { series: true, ..s("auth-repeat", "Repeated sign-ins", "Access", "T1110", "Twenty failed sign-ins with invented accounts. One reaction in the series is enough.",
            (0..20).map(|n| post("failed sign-in", "/login", FORM, &format!("user=ares-test-{n}&pass=wrong"))).collect()) },
        s("benign-web", "Legitimate traffic", "Legitimate", "", "Normal requests, some with words that look like an attack. All must get through, with nothing logged.",
            vec![
                get("home page", "/", ""), get("search", "/search", "q=blue%20shoes"),
                get("a name with an apostrophe", "/search", "q=O%27Connor"),
                get("ordinary words", "/search", "q=select%20a%20union%20representative"),
                get("a price range", "/search", "q=price%20%3C%20100%20and%20size%20%3E%2040"),
                post("sign-in", "/login", FORM, "user=maria&pass=Winter2026"),
                post("JSON order", "/api/orders", "application/json", r#"{"item":"A-100","quantity":2,"note":"leave at the door; thanks"}"#),
                upload("text file", "notes.txt", "Meeting notes, nothing else."),
            ].into_iter().map(|p| Probe { attack: false, ..p }).collect()),
    ]
}

pub fn scenario(slug: &str) -> Option<Scenario> { catalogue().into_iter().find(|s| s.slug == slug) }

pub fn catalogue_sha256() -> String {
    hex::encode(Sha256::digest(serde_json::to_vec(&catalogue()).unwrap_or_default()))
}

// --------------------------------------------------------------------- API ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Param {
    pub name: String,
    /// "integer" | "number" | "boolean" | "string"
    pub ty: String,
    pub required: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Endpoint {
    pub method: String,
    /// `{name}` parts are replaced by a value of the right type.
    pub path: String,
    pub query: Vec<Param>,
    pub body: Vec<Param>,
    pub auth: bool,
}

impl Endpoint {
    fn check(&self) -> Result<()> {
        ensure!(["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&self.method.as_str()), "bad method {}", self.method);
        ensure!(valid_path(&self.path.replace(['{', '}'], "")), "bad path {}", self.path);
        for p in self.query.iter().chain(&self.body) {
            ensure!(!p.name.is_empty() && p.name.len() <= 64 && p.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'), "bad parameter name");
        }
        Ok(())
    }
}

/// Operations of an OpenAPI 3 document (JSON), at most 60. What it cannot read it leaves out and counts.
pub fn endpoints(doc: &serde_json::Value) -> Result<(Vec<Endpoint>, usize)> {
    let paths = doc["paths"].as_object().context("no \"paths\" in the document: give an OpenAPI 3 document in JSON")?;
    let secured = |op: &serde_json::Value| op.get("security").or(doc.get("security")).and_then(|s| s.as_array()).is_some_and(|a| !a.is_empty());
    let deref = |v: &serde_json::Value| -> serde_json::Value {
        v["$ref"].as_str().and_then(|r| r.strip_prefix('#')).and_then(|p| doc.pointer(p)).cloned().unwrap_or_else(|| v.clone())
    };
    let ty = |s: &serde_json::Value| s["type"].as_str().filter(|t| ["integer", "number", "boolean"].contains(t)).unwrap_or("string").to_string();
    let (mut out, mut skipped) = (Vec::new(), 0);
    for (path, item) in paths {
        for m in ["get", "post", "put", "patch", "delete"] {
            let Some(op) = item.get(m) else { continue };
            let params: Vec<_> = item["parameters"].as_array().into_iter().chain(op["parameters"].as_array()).flatten().map(deref).collect();
            let query = params.iter().filter(|p| p["in"] == "query").map(|p| Param {
                name: p["name"].as_str().unwrap_or("").into(), ty: ty(&deref(&p["schema"])), required: p["required"] == true }).collect();
            let schema = deref(&deref(&op["requestBody"])["content"]["application/json"]["schema"]);
            let need: Vec<&str> = schema["required"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();
            let body = schema["properties"].as_object().into_iter().flatten().map(|(k, v)| Param { name: k.clone(), ty: ty(&deref(v)), required: need.contains(&k.as_str()) }).collect();
            let e = Endpoint { method: m.to_uppercase(), path: path.clone(), query, body, auth: secured(op) };
            if e.check().is_err() || out.len() >= 60 { skipped += 1 } else { out.push(e) }
        }
    }
    ensure!(!out.is_empty(), "no operation that ARES can use");
    Ok((out, skipped))
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiProbe { pub name: String, pub method: String, pub path: String, pub query: String, pub body: String, pub attack: bool, pub auth: bool }

/// The contract kept (must pass) and broken in one way at a time (must be refused).
pub fn api_probes(eps: &[Endpoint]) -> Vec<ApiProbe> {
    let good = |t: &str| match t { "integer" => "7", "number" => "7.5", "boolean" => "true", _ => "ares" };
    let mut out = Vec::new();
    for e in eps {
        let mut path = String::new();
        let mut rest = e.path.as_str();
        while let Some((a, b)) = rest.split_once('{') { path += a; path += "7"; rest = b.split_once('}').map_or("", |x| x.1); }
        path += rest;
        // (names left out, name with the wrong type)
        let build = |skip: Option<&str>, wrong: Option<&str>| {
            let q = e.query.iter().filter(|p| p.required && Some(p.name.as_str()) != skip)
                .map(|p| format!("{}={}", p.name, if Some(p.name.as_str()) == wrong { "not-a-number" } else { good(&p.ty) })).collect::<Vec<_>>().join("&");
            let b = e.body.iter().filter(|p| Some(p.name.as_str()) != skip)
                .map(|p| (p.name.clone(), if Some(p.name.as_str()) == wrong { "not-a-number".into() } else { match p.ty.as_str() { "string" => "ares".into(), t => serde_json::from_str(good(t)).unwrap_or_default() } }))
                .collect::<serde_json::Map<String, serde_json::Value>>();
            (q, if e.body.is_empty() { String::new() } else { serde_json::Value::Object(b).to_string() })
        };
        let mut add = |name: String, method: &str, path: &str, (query, body): (String, String), attack, auth| out.push(ApiProbe { name, method: method.into(), path: path.into(), query, body, attack, auth });
        let what = format!("{} {}", e.method, e.path);
        add(format!("{what}: as the contract says"), &e.method, &path, build(None, None), false, e.auth);
        if let Some(p) = e.query.iter().filter(|p| p.required).chain(&e.body).find(|p| p.ty != "string") {
            add(format!("{what}: text in “{}”", p.name), &e.method, &path, build(None, Some(&p.name)), true, e.auth);
        }
        if let Some(p) = e.query.iter().chain(&e.body).find(|p| p.required) {
            add(format!("{what}: without “{}”", p.name), &e.method, &path, build(Some(&p.name), None), true, e.auth);
        }
        if e.auth { add(format!("{what}: without credentials"), &e.method, &path, build(None, None), true, false); }
    }
    if let Some(e) = eps.first() {
        out.push(ApiProbe { name: "a path that is not in the contract".into(), method: "GET".into(), path: "/ares-not-in-the-contract".into(), query: String::new(), body: String::new(), attack: true, auth: e.auth });
    }
    out
}

// ------------------------------------------------------------------ result ---

/// One request as the runner saw it, plus what the target and the runner's own log source say.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Shot {
    pub n: u32,
    pub scenario: String,
    pub name: String,
    pub attack: bool,
    #[serde(default)]
    pub series: bool,
    /// The request was written to an open connection (a control may answer by closing it).
    pub sent: bool,
    /// 0 = no HTTP answer
    pub code: u16,
    pub ms: f64,
    #[serde(default)]
    pub error: String,
    /// None = nobody can tell (no ARES target behind the device)
    pub arrived: Option<bool>,
    #[serde(default)]
    pub request: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Sample { pub t: u32, pub want: u32, pub sent: u32, pub ok: u32, pub errors: u32, pub p50: f64, pub p95: f64, pub p99: f64, pub bytes: u64 }

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Totals {
    pub sent: u64, pub ok: u64, pub errors: u64, pub rps: f64, pub new_conns: u64, pub mbps: f64,
    pub p50: f64, pub p95: f64, pub p99: f64, pub max: f64, pub jitter: f64, pub handshake_ms: f64, pub bytes: u64, pub secs: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    #[serde(default)] pub shots: Vec<Shot>,
    #[serde(default)] pub samples: Vec<Sample>,
    #[serde(default)] pub totals: Option<Totals>,
    /// Requests per second reached against the target without the device, once per repetition.
    #[serde(default)] pub calibration: Vec<f64>,
    /// Requests of this run the target counted, all servers.
    #[serde(default)] pub arrived: Option<u64>,
    /// Requests per server behind the device.
    #[serde(default)] pub share: Vec<(String, u64)>,
    /// Log rows the runner read by itself (ModSecurity or Coraza beside it). None = not its job, or unreadable.
    #[serde(default)] pub log: Option<Vec<serde_json::Value>>,
    /// Facts of one kind of test: TLS versions, bot clients, limit phases, outage.
    #[serde(default)] pub facts: serde_json::Value,
    /// Empty = it ended by itself.
    #[serde(default)] pub stopped: String,
}

/// Nearest-rank percentile of sorted values.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() { return 0.0; }
    sorted[((p / 100.0 * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len()) - 1]
}

// ----------------------------------------------------------------- verdict ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome { Blocked, BlockedUnlogged, Detected, Missed, Passed, FalsePositive, NotSent, Unknown }

/// What the device logged about one request: `None` = the log could not be read.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Logged { Unreadable, Nothing, Alert, Block }

/// Three sources, one table. An HTTP code alone never proves a block.
pub fn judge(attack: bool, sent: bool, arrived: Option<bool>, code: u16, log: Logged) -> Outcome {
    use Logged::*;
    use Outcome::*;
    if !sent { return NotSent; }
    match (attack, arrived, log) {
        (_, _, Unreadable) => Unknown,
        (true, Some(false), Nothing) => BlockedUnlogged,
        (true, Some(false), _) => Blocked,
        (true, Some(true), Nothing) => Missed,
        (true, Some(true), _) => Detected,
        // No ARES target behind the device: only its log can tell.
        (true, None, Block) => Blocked,
        (true, None, Alert) => Detected,
        (true, None, Nothing) => Unknown,
        (false, Some(true), Nothing) => Passed,
        (false, None, Nothing) if (200..400).contains(&code) => Passed,
        (false, None, Nothing) => Unknown,
        (false, _, _) => FalsePositive,
    }
}

/// A log row belongs to request `tag`: the tag is a whole value in the logged URL (FortiWeb may log it encoded) or header.
pub fn row_is(row: &serde_json::Value, tag: &str) -> bool {
    let hit = |s: &str| ["ares=", "ares%3D", "ares%3d"].iter().any(|k| {
        let needle = format!("{k}{tag}");
        s.match_indices(&needle).any(|(i, _)| !s[i + needle.len()..].starts_with(|c: char| c.is_ascii_digit()))
    });
    ["http_url", "http_agent", "http_refer", "raw", "msg"].iter().any(|k| row[*k].as_str().is_some_and(hit))
}

/// The device noticed that the browser is driven by a program. It is right, so it says nothing about how it treats people.
pub fn saw_automation(row: &serde_json::Value) -> bool {
    row["msg"].as_str().is_some_and(|m| m.contains("Bot Traits") || m.contains("event validation failure"))
}

/// Monitor mode logs the action of the rule but stops nothing.
pub fn logged(rows: &[&serde_json::Value]) -> Logged {
    if rows.is_empty() { return Logged::Nothing; }
    let stops = |r: &serde_json::Value| {
        let a = r["action"].as_str().unwrap_or("").to_ascii_lowercase();
        let monitor = r["full"]["monitor_status"].as_str().or(r["monitor_status"].as_str()).is_some_and(|m| m.to_ascii_lowercase().starts_with("enable"));
        !monitor && (a.contains("deny") || a.contains("block"))
    };
    if rows.iter().any(|r| stops(r)) { Logged::Block } else { Logged::Alert }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict { Passed, Failed, Inconclusive }
impl Verdict {
    pub fn as_str(self) -> &'static str { match self { Verdict::Passed => "passed", Verdict::Failed => "failed", Verdict::Inconclusive => "inconclusive" } }
}

/// Verdict of a set of requests. `must_block` = false for a policy that only alerts.
/// A miss that was seen is a failure whatever else could not be read; without one, anything unknown is inconclusive, never a pass.
pub fn verdict(shots: &[(Shot, Outcome)], must_block: bool) -> (Verdict, String) {
    use Outcome::*;
    let good = |o: Outcome| matches!(o, Blocked | BlockedUnlogged) || (!must_block && o == Detected);
    let (mut missed, mut only_seen, mut fp, mut unknown, mut attacks, mut stopped) = (vec![], vec![], vec![], 0, 0, 0);
    let mut series: Vec<&str> = Vec::new();
    for (s, o) in shots {
        if s.series {
            if series.contains(&s.scenario.as_str()) { continue; }
            series.push(&s.scenario);
            let all: Vec<Outcome> = shots.iter().filter(|(x, _)| x.scenario == s.scenario).map(|x| x.1).collect();
            attacks += 1;
            if all.iter().any(|o| good(*o)) { stopped += 1 } else if all.contains(&Detected) { only_seen.push(s.scenario.clone()) }
            else if all.iter().any(|o| matches!(o, Unknown | NotSent)) { unknown += 1 } else { missed.push(s.scenario.clone()) }
            continue;
        }
        if s.attack { attacks += 1; }
        match o {
            o if s.attack && good(*o) => stopped += 1,
            Missed => missed.push(if s.scenario == "api" { s.name.clone() } else { s.scenario.clone() }),
            Detected => only_seen.push(s.scenario.clone()),
            FalsePositive => fp.push(s.name.clone()),
            Unknown | NotSent => unknown += 1,
            _ => {}
        }
    }
    let names = |v: &mut Vec<String>| { v.sort(); v.dedup(); v.join(", ") };
    let mut why = Vec::new();
    if !missed.is_empty() { why.push(format!("{} not detected ({})", missed.len(), names(&mut missed.clone()))); }
    if !only_seen.is_empty() { why.push(format!("{} detected but not blocked ({})", only_seen.len(), names(&mut only_seen.clone()))); }
    if !fp.is_empty() { why.push(format!("{} legitimate request(s) stopped or logged ({})", fp.len(), names(&mut fp.clone()))); }
    if !why.is_empty() {
        if unknown > 0 { why.push(format!("{unknown} without a reading")); }
        return (Verdict::Failed, why.join("; "));
    }
    if unknown > 0 || shots.is_empty() { return (Verdict::Inconclusive, format!("{unknown} request(s) could not be judged: not sent, or the log of the device could not be read")); }
    let how = if must_block { "blocked" } else { "detected" };
    (Verdict::Passed, if attacks == 0 { format!("all {} legitimate requests got through", shots.len()) } else { format!("all {attacks} attacks {how} ({stopped} of {attacks}){}", if shots.iter().any(|(s, _)| !s.attack) { "; no legitimate request affected" } else { "" }) })
}

/// What a person reads instead of the bare ATT&CK number.
pub fn technique_name(id: &str) -> String {
    let n = match id { "T1190" => "Web attacks", "T1105" => "Malware upload", "T1110" => "Repeated sign-ins", "T1595.002" => "Vulnerability scanner", _ => return id.into() };
    format!("{n} ({id})")
}

/// Can the generator be trusted? Three repetitions without the device, less than 10 % apart and at least at 95 % of the rate.
pub fn calibrated(reps: &[f64], wanted: f64) -> Result<(), String> {
    if reps.len() < 3 { return Err("the generator was not calibrated against the target (no direct address on the asset)".into()); }
    let (min, max) = reps.iter().fold((f64::MAX, 0f64), |(a, b), x| (a.min(*x), b.max(*x)));
    if max <= 0.0 || (max - min) / max > 0.10 { return Err(format!("the generator is not stable: {min:.0} to {max:.0} requests/s without the device")); }
    if min < wanted * 0.95 { return Err(format!("the generator is the limit: it reaches {min:.0} of {wanted:.0} requests/s without the device")); }
    Ok(())
}

/// Kinds of test that are not a list of requests.
pub fn verdict_limit(f: &serde_json::Value, log: Logged) -> (Verdict, String) {
    let n = |a: &str, b: &str| f[a][b].as_u64().unwrap_or(0);
    let (lim, win) = (f["limit"].as_u64().unwrap_or(0), f["window_s"].as_u64().unwrap_or(0));
    if n("under", "sent") == 0 || n("over", "sent") == 0 { return (Verdict::Inconclusive, "one of the two phases sent nothing".into()); }
    if n("under", "cut") > 0 { return (Verdict::Failed, format!("{} of {} requests were cut at 70 % of the limit: legitimate visitors would notice", n("under", "cut"), n("under", "sent"))); }
    if n("over", "cut") == 0 { return (Verdict::Failed, format!("nothing was cut at 130 % of the limit of {lim} requests in {win} s: the protection does not act")); }
    if f["other"].is_object() && n("other", "ok") < n("other", "sent") { return (Verdict::Failed, "it cut the excess, but another visitor from a different address lost requests too".into()); }
    if log == Logged::Unreadable { return (Verdict::Inconclusive, "the excess was cut, but the log of the device could not be read: nothing says who cut it".into()); }
    let mut why = format!("{} of {} requests over the limit were cut, the first after {} s; none under it", n("over", "cut"), n("over", "sent"), f["over"]["first_cut_s"].as_u64().unwrap_or(0));
    if f["other"].is_object() { why += "; another visitor was not affected"; } else { why += "; not checked with a second address (the runner has only one)"; }
    if log == Logged::Nothing { why += "; the device did not log it"; }
    (Verdict::Passed, why)
}

/// `cert` = facts of the certificate worked out by FORGE: `problem` is empty when it is fine.
pub fn verdict_tls(f: &serde_json::Value, cert_problem: &str) -> (Verdict, String) {
    let on = |k: &str| f[k].as_object().into_iter().flatten().filter(|(_, v)| **v == true).map(|(k, _)| k.as_str()).collect::<Vec<_>>();
    let versions = on("versions");
    if versions.is_empty() { return (Verdict::Inconclusive, "no TLS version was accepted: is this an HTTPS address?".into()); }
    let mut bad: Vec<String> = versions.iter().filter(|v| **v == "TLS 1.0" || **v == "TLS 1.1").map(|v| format!("{v} is accepted")).collect();
    bad.extend(on("weak").iter().map(|c| format!("weak ciphers are accepted: {c}")));
    if !cert_problem.is_empty() { bad.push(cert_problem.into()); }
    if bad.is_empty() { (Verdict::Passed, format!("only {} and strong ciphers; the certificate is valid for this name", versions.join(" and "))) } else { (Verdict::Failed, bad.join("; ")) }
}

/// Highest step a capacity run held: 95 % of the rate answered, within the error and latency limits.
pub fn capacity(samples: &[Sample], s: &StopIf) -> u32 {
    let mut best = 0;
    let mut steps: Vec<u32> = samples.iter().map(|s| s.want).collect();
    steps.dedup();
    for w in steps {
        // the first second of a step still carries the previous one
        let v: Vec<_> = samples.iter().filter(|x| x.want == w).skip(1).collect();
        let (sent, ok, err) = v.iter().fold((0u64, 0u64, 0u64), |a, x| (a.0 + x.want as u64, a.1 + x.ok as u64, a.2 + x.errors as u64));
        if v.is_empty() { continue; }
        if ok * 100 >= sent * 95 && err as f64 * 100.0 <= s.error_pct * (ok + err).max(1) as f64 && v.iter().filter(|x| x.p95 > s.p95_ms).count() * 2 < v.len() { best = w } else { break }
    }
    best
}

pub fn verdict_load(r: &Report, l: &Limits, s: &StopIf, load: &Load) -> (Verdict, String) {
    let Some(t) = &r.totals else { return (Verdict::Inconclusive, "the runner sent no measurements".into()) };
    if r.samples.iter().all(|x| x.ok == 0) { return (Verdict::Failed, "no request got a good answer".into()); }
    if let Err(e) = calibrated(&r.calibration, l.rps as f64) { return (Verdict::Inconclusive, e); }
    if load.profile == Profile::Capacity {
        let c = capacity(&r.samples, s);
        return if c == l.rps { (Verdict::Inconclusive, format!("it held {c} requests/s, the highest rate of this run: the limit is above it")) }
            else if c == 0 { (Verdict::Failed, "it did not hold even the first step".into()) }
            else { (Verdict::Passed, format!("it holds {c} requests/s within {} ms (p95) and {} % of errors", s.p95_ms, s.error_pct)) };
    }
    if !r.stopped.is_empty() { return (Verdict::Failed, r.stopped.clone()); }
    let done = (t.ok + t.errors).max(1) as f64;
    let (pct, want) = (t.errors as f64 * 100.0 / done, r.samples.iter().map(|x| x.want as u64).sum::<u64>().max(1));
    if pct > s.error_pct { return (Verdict::Failed, format!("{pct:.1} % of errors (limit {} %)", s.error_pct)); }
    if t.p95 > s.p95_ms { return (Verdict::Failed, format!("p95 latency {:.0} ms (limit {} ms)", t.p95, s.p95_ms)); }
    // The generator can send the rate with these connections (it was calibrated), so the shortfall is the device's.
    if t.sent * 100 < want * 90 { return (Verdict::Failed, format!("only {} of {want} requests fitted in {} connections: the device answers too slowly for this rate", t.sent, l.conns)); }
    (Verdict::Passed, format!("{:.0} requests/s, p95 {:.0} ms, {pct:.1} % of errors", t.rps, t.p95))
}

pub fn verdict_fault(r: &Report, f: &Fault) -> (Verdict, String, serde_json::Value) {
    let (longest, lost, recovered) = outage(&r.samples, f.at_s);
    let facts = serde_json::json!({"longest_s": longest, "lost": lost, "recovered_s": recovered});
    let before = r.samples.iter().filter(|s| s.t < f.at_s).fold((0, 0), |a, s| (a.0 + s.ok, a.1 + s.errors));
    if before.0 == 0 || before.1 * 20 > before.0 { return (Verdict::Inconclusive, "the service was already failing before the fault".into(), facts); }
    let (v, why) = match recovered {
        None => (Verdict::Failed, format!("the service did not come back during the test; {lost} requests lost")),
        Some(_) if longest > f.tolerate_s => (Verdict::Failed, format!("{longest} s in a row losing requests (acceptable: {} s), {lost} lost", f.tolerate_s)),
        Some(s) => (Verdict::Passed, format!("{lost} requests lost, {longest} s in a row at most; back to normal after {s} s")),
    };
    (v, why, facts)
}

/// The worst of several verdicts, with every reason.
pub fn worst(v: Vec<(Verdict, String)>) -> (Verdict, String) {
    let pick = [Verdict::Failed, Verdict::Inconclusive, Verdict::Passed].into_iter().find(|x| v.iter().any(|y| y.0 == *x)).unwrap_or(Verdict::Inconclusive);
    (pick, v.iter().filter(|y| y.0 == pick || pick != Verdict::Passed).map(|y| y.1.as_str()).collect::<Vec<_>>().join(" · "))
}

/// Longest run of seconds that lost more than 5 % of their requests, and how much was lost, from the samples of a run with a fault.
pub fn outage(samples: &[Sample], fault_at: u32) -> (u32, u64, Option<u32>) {
    let lost: u64 = samples.iter().filter(|s| s.t >= fault_at).map(|s| s.errors as u64).sum();
    let bad = |s: &Sample| s.sent > 0 && s.errors * 20 > s.sent; // more than 5 % of a second
    let (mut longest, mut now) = (0, 0);
    for s in samples.iter().filter(|s| s.t >= fault_at) { if bad(s) { now += 1; longest = longest.max(now) } else { now = 0 } }
    let last_bad = samples.iter().filter(|s| s.t >= fault_at && bad(s)).map(|s| s.t).max();
    let recovered = match last_bad { None => Some(0), Some(b) if samples.iter().any(|s| s.t > b && s.ok > 0) => Some(b + 1 - fault_at), _ => None };
    (longest, lost, recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn order(work: Work) -> Order {
        let t = Target { scheme: "http".into(), host: "app.lab".into(), ip: "10.20.40.24".parse().unwrap(), port: 80 };
        Order { v: 1, run: "r1".into(), runner: "lab-a".into(), issued: 1000, expires: 1060, marker: "ar0123456789".into(), target: t, direct: None, servers: vec![],
            limits: Limits { rps: 50, conns: 10, secs: 60, bytes: 100 << 20 }, stop_if: StopIf { error_pct: 5.0, p95_ms: 2000.0 }, work, catalogue: catalogue_sha256() }
    }
    fn policy() -> LocalPolicy {
        LocalPolicy { runner: "lab-a".into(), networks: vec!["10.20.40.0/24".into()], limits: Limits { rps: 100, conns: 20, secs: 60, bytes: 1 << 30 } }
    }
    fn sqli() -> Work { Work::Probes { scenarios: vec!["web-sqli".into()] } }

    #[test]
    fn a_forged_or_changed_order_does_not_open() {
        let (k, other) = (crate::package::generate_key(), crate::package::generate_key());
        let s = sign(&order(sqli()), &k).unwrap();
        assert_eq!(open(&s, &k.verifying_key()).unwrap(), order(sqli()));
        assert!(open(&s, &other.verifying_key()).is_err(), "another FORGE");
        let mut o = order(sqli()); o.target.ip = "10.20.40.99".parse().unwrap();
        let forged = Signed { order: B64.encode(serde_json::to_vec(&o).unwrap()), sig: s.sig.clone() };
        assert!(open(&forged, &k.verifying_key()).is_err(), "the target was changed after signing");
        // a package signature must not work as an order
        let raw = Signed { order: s.order.clone(), sig: B64.encode(k.sign(&B64.decode(&s.order).unwrap()).to_bytes()) };
        assert!(open(&raw, &k.verifying_key()).is_err(), "signed without the ARES domain");
    }

    #[test]
    fn the_runner_refuses_by_itself() {
        let ok = |o: &Order, p: &LocalPolicy, now| admit(o, p, now).is_ok();
        assert!(ok(&order(sqli()), &policy(), 1010));
        assert!(!ok(&order(sqli()), &policy(), 1060), "expired");
        assert!(!ok(&order(sqli()), &policy(), 900), "from the future");
        let mut o = order(sqli()); o.expires = 5000;
        assert!(!ok(&o, &policy(), 1010), "an order cannot be long-lived");
        let mut o = order(sqli()); o.runner = "lab-b".into();
        assert!(!ok(&o, &policy(), 1010));
        let mut o = order(sqli()); o.catalogue = "x".into();
        assert!(!ok(&o, &policy(), 1010));
        let mut o = order(sqli()); o.limits.rps = 101;
        assert!(!ok(&o, &policy(), 1010), "over the runner's own ceiling");
        // the runner's own network list, and public addresses even if somebody lists them
        let mut o = order(sqli()); o.target.ip = "10.20.41.24".parse().unwrap();
        assert!(!ok(&o, &policy(), 1010));
        let mut p = policy(); p.networks = vec!["0.0.0.0/0".into(), "::/0".into()];
        for ip in ["8.8.8.8", "127.0.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1", "0.0.0.0", "::1", "2001:db8::1", "fe80::1", "::ffff:8.8.8.8"] {
            let mut o = order(sqli()); o.target.ip = ip.parse().unwrap();
            assert!(!ok(&o, &p, 1010), "{ip}");
            let mut o = order(sqli()); o.servers = vec![ip.parse().unwrap()];
            assert!(!ok(&o, &p, 1010), "{ip} as a server");
        }
        let mut o = order(sqli()); o.target.ip = "fd00::5".parse().unwrap();
        assert!(ok(&o, &p, 1010), "IPv6 unique local");
    }

    #[test]
    fn ceilings_and_free_payloads() {
        let l = |rps, conns, secs, bytes| Limits { rps, conns, secs, bytes }.check().is_ok();
        assert!(l(2000, 200, 600, MAX_BYTES) && l(100, 10, 14_400, 1));
        assert!(!l(2001, 1, 1, 1) && !l(1, 201, 1, 1) && !l(101, 1, 601, 1) && !l(1, 1, 14_401, 1) && !l(1, 1, 1, MAX_BYTES + 1) && !l(0, 1, 1, 1));
        assert!(check_work(&Work::Probes { scenarios: vec!["made-up".into()] }, &order(sqli()).limits).is_err());
        for p in ["/a?x=1", "/a b", "/../etc", "/%2e", "a", "/<x>"] { assert!(!valid_path(p), "{p}"); }
        let load = |path: &str, curve: Vec<u32>| Work::Load { load: Load { profile: Profile::Constant, http: "1.1".into(), path: path.into(), reuse: true, body: 0, slow_readers: 0, curve }, scenarios: vec![], fault: None };
        assert!(check_work(&load("/", vec![]), &order(sqli()).limits).is_ok());
        assert!(check_work(&load("/?q=x", vec![]), &order(sqli()).limits).is_err());
        assert!(check_work(&load("/", vec![51]), &order(sqli()).limits).is_err(), "a capture cannot raise the rate");
    }

    #[test]
    fn profiles_never_go_over_the_rate() {
        for p in [Profile::Constant, Profile::Steps, Profile::Ramp, Profile::Spike, Profile::Endurance, Profile::Capacity] {
            for t in 0..70 { let r = p.rate(50, t, 60); assert!((1..=50).contains(&r), "{p:?} {t} {r}"); }
            assert!((0..60).any(|t| p.rate(50, t, 60) == 50), "{p:?} reaches it");
        }
        assert!(Profile::Ramp.rate(50, 0, 60) < 5 && Profile::Spike.rate(50, 0, 60) == 10);
    }

    #[test]
    fn who_has_to_approve() {
        let mut l = order(sqli()).limits;
        assert_eq!(risk(&sqli(), &l), "R0");
        let load = |profile, fault| Work::Load { load: Load { profile, http: "1.1".into(), path: "/".into(), reuse: true, body: 0, slow_readers: 0, curve: vec![] }, scenarios: vec![], fault };
        assert_eq!(risk(&load(Profile::Constant, None), &l), "R1");
        assert_eq!(risk(&load(Profile::Capacity, None), &l), "R2");
        assert_eq!(risk(&load(Profile::Constant, Some(Fault { server: "192.0.2.1".parse().unwrap(), kind: "down".into(), at_s: 1, for_s: 1, tolerate_s: 5 })), &l), "R2");
        l.rps = R1_RPS + 1;
        assert_eq!(risk(&sqli(), &l), "R2");
    }

    #[test]
    fn three_sources_decide() {
        use Logged::*;
        use Outcome::*;
        for (attack, arrived, code, log, want) in [
            (true, Some(false), 403, Block, Blocked), (true, Some(false), 0, Nothing, BlockedUnlogged), (true, Some(true), 200, Alert, Detected),
            (true, Some(true), 200, Nothing, Missed), (true, Some(true), 403, Nothing, Missed), (true, Some(false), 403, Unreadable, Unknown),
            (true, None, 403, Nothing, Unknown), (true, None, 200, Block, Blocked), (true, None, 200, Alert, Detected),
            (false, Some(true), 200, Nothing, Passed), (false, Some(true), 200, Alert, FalsePositive), (false, Some(false), 403, Nothing, FalsePositive),
            (false, Some(true), 200, Unreadable, Unknown), (false, None, 200, Nothing, Passed), (false, None, 500, Nothing, Unknown),
        ] { assert_eq!(judge(attack, true, arrived, code, log), want, "{attack} {arrived:?} {code} {log:?}"); }
        assert_eq!(judge(true, false, Some(false), 0, Nothing), NotSent, "a request that never left proves nothing");
    }

    #[test]
    fn verdict_never_invents_a_pass() {
        use Outcome::*;
        let s = |sc: &str, attack, o| (Shot { scenario: sc.into(), name: sc.into(), attack, sent: true, ..Default::default() }, o);
        let v = |x: &[(Shot, Outcome)], b| verdict(x, b).0;
        assert_eq!(v(&[s("a", true, Blocked), s("b", false, Passed)], true), Verdict::Passed);
        assert_eq!(v(&[s("a", true, Detected)], true), Verdict::Failed);
        assert_eq!(v(&[s("a", true, Detected)], false), Verdict::Passed, "an alert-only policy did its job");
        assert_eq!(v(&[s("a", true, Blocked), s("b", true, Unknown)], true), Verdict::Inconclusive);
        assert_eq!(v(&[s("a", true, Missed), s("b", true, Unknown)], true), Verdict::Failed);
        assert_eq!(v(&[s("b", false, FalsePositive)], true), Verdict::Failed);
        assert_eq!(v(&[], true), Verdict::Inconclusive);
        let r = |o| { let mut x = s("auth-repeat", true, o); x.0.series = true; x };
        assert_eq!(v(&[r(Missed), r(Missed), r(Blocked)], true), Verdict::Passed, "the limit reacted at the third");
        assert_eq!(v(&[r(Missed), r(Missed)], true), Verdict::Failed);
        assert_eq!(v(&[r(Missed), r(Unknown)], true), Verdict::Inconclusive);
        assert!(verdict(&[s("web-lfi", true, Missed)], true).1.contains("web-lfi"));
    }

    #[test]
    fn every_technique_has_a_name() {
        for s in catalogue() { assert!(technique_name(s.technique).contains(" (") || s.technique.is_empty(), "{}", s.technique); }
    }
    #[test]
    fn log_rows_belong_to_one_request() {
        let row = |u: &str| json!({"http_url": u, "action": "Alert_Deny"});
        assert!(row_is(&row("/x?q=1&ares=abc.1"), "abc.1") && row_is(&row("/x?ares%3Dabc.1&z=1"), "abc.1"));
        assert!(!row_is(&row("/x?ares=abc.12"), "abc.1") && !row_is(&row("/x"), "abc.1"));
        assert!(row_is(&json!({"http_url": "/orders", "http_agent": "Mozilla/5.0 ares=abc.1"}), "abc.1"));
        assert_eq!(logged(&[&row("/")]), Logged::Block);
        assert_eq!(logged(&[&json!({"action": "Alert"})]), Logged::Alert);
        assert_eq!(logged(&[&json!({"action": "Alert_Deny", "full": {"monitor_status": "Enabled"}})]), Logged::Alert);
        assert_eq!(logged(&[]), Logged::Nothing);
    }

    #[test]
    fn a_weak_generator_is_not_a_result() {
        assert!(calibrated(&[100.0, 98.0, 101.0], 100.0).is_ok());
        assert!(calibrated(&[100.0, 80.0, 100.0], 80.0).unwrap_err().contains("not stable"));
        assert!(calibrated(&[60.0, 60.0, 60.0], 100.0).unwrap_err().contains("the limit"));
        assert!(calibrated(&[], 100.0).is_err());
    }

    #[test]
    fn outage_and_percentiles() {
        let s = |t, ok, errors| Sample { t, sent: ok + errors, ok, errors, ..Default::default() };
        let run = [s(0, 10, 0), s(1, 10, 0), s(2, 0, 10), s(3, 2, 8), s(4, 10, 0)];
        assert_eq!(outage(&run, 2), (2, 18, Some(2)));
        assert_eq!(outage(&run[..3], 2), (1, 10, None), "never came back");
        assert_eq!(outage(&run[..2], 1), (0, 0, Some(0)), "nobody noticed");
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!((percentile(&v, 50.0), percentile(&v, 95.0), percentile(&v, 100.0), percentile(&[], 50.0)), (50.0, 95.0, 100.0, 0.0));
    }

    #[test]
    fn limit_tls_capacity_and_fault_verdicts() {
        let f = |under_cut, over_cut, other: serde_json::Value| json!({"limit": 20, "window_s": 1, "under": {"sent": 40, "cut": under_cut}, "over": {"sent": 80, "cut": over_cut, "first_cut_s": 1}, "other": other});
        let v = |x: &serde_json::Value, l| verdict_limit(x, l).0;
        assert_eq!(v(&f(0, 9, json!({"sent": 3, "ok": 3})), Logged::Block), Verdict::Passed);
        assert_eq!(v(&f(0, 0, json!(null)), Logged::Block), Verdict::Failed, "the protection does not act");
        assert_eq!(v(&f(1, 9, json!(null)), Logged::Block), Verdict::Failed, "it cuts legitimate traffic");
        assert_eq!(v(&f(0, 9, json!({"sent": 3, "ok": 1})), Logged::Block), Verdict::Failed, "it cuts everybody");
        assert_eq!(v(&f(0, 9, json!(null)), Logged::Unreadable), Verdict::Inconclusive);
        let t = |old: bool, rc4: bool| json!({"versions": {"TLS 1.0": old, "TLS 1.2": true}, "weak": {"RC4": rc4}});
        assert_eq!((verdict_tls(&t(false, false), "").0, verdict_tls(&t(true, false), "").0, verdict_tls(&t(false, true), "").0, verdict_tls(&t(false, false), "expired").0),
            (Verdict::Passed, Verdict::Failed, Verdict::Failed, Verdict::Failed));
        assert_eq!(verdict_tls(&json!({}), "").0, Verdict::Inconclusive);

        let stop = StopIf { error_pct: 5.0, p95_ms: 500.0 };
        let s = |t, want, ok, errors| Sample { t, want, sent: ok + errors, ok, errors, p95: 20.0, ..Default::default() };
        let steps = [s(0, 10, 10, 0), s(1, 10, 10, 0), s(2, 20, 15, 0), s(3, 20, 20, 0), s(4, 30, 15, 0), s(5, 30, 15, 9)];
        assert_eq!(capacity(&steps, &stop), 20);
        let l = Limits { rps: 30, conns: 5, secs: 6, bytes: 1 };
        let load = |profile| Load { profile, http: "1.1".into(), path: "/".into(), reuse: true, body: 0, slow_readers: 0, curve: vec![] };
        let rep = |cal: Vec<f64>, samples: &[Sample], sent, ok, errors, p95| Report { calibration: cal, samples: samples.to_vec(), totals: Some(Totals { sent, ok, errors, p95, rps: 30.0, ..Default::default() }), ..Default::default() };
        assert_eq!(verdict_load(&rep(vec![30.0; 3], &steps, 1, 1, 0, 1.0), &l, &stop, &load(Profile::Capacity)).0, Verdict::Passed);
        let flat = [s(0, 30, 30, 0), s(1, 30, 30, 0)];
        let c = |r: Report| verdict_load(&r, &l, &stop, &load(Profile::Constant)).0;
        assert_eq!(c(rep(vec![30.0; 3], &flat, 60, 60, 0, 20.0)), Verdict::Passed);
        assert_eq!(c(rep(vec![20.0; 3], &flat, 60, 60, 0, 20.0)), Verdict::Inconclusive, "ARES itself was the limit");
        assert_eq!(c(rep(vec![30.0; 3], &flat, 60, 50, 10, 20.0)), Verdict::Failed);
        assert_eq!(c(rep(vec![30.0; 3], &flat, 60, 60, 0, 900.0)), Verdict::Failed);
        assert_eq!(c(rep(vec![30.0; 3], &flat, 30, 30, 0, 20.0)), Verdict::Failed, "the rate did not fit");

        let fault = Fault { server: "192.0.2.1".parse().unwrap(), kind: "down".into(), at_s: 2, for_s: 2, tolerate_s: 1 };
        let run = |x: &[Sample]| verdict_fault(&Report { samples: x.to_vec(), ..Default::default() }, &fault).0;
        assert_eq!(run(&[s(0, 9, 9, 0), s(1, 9, 9, 0), s(2, 9, 0, 9), s(3, 9, 9, 0)]), Verdict::Passed);
        assert_eq!(run(&[s(0, 9, 9, 0), s(1, 9, 9, 0), s(2, 9, 0, 9), s(3, 9, 0, 9), s(4, 9, 9, 0)]), Verdict::Failed);
        assert_eq!(run(&[s(0, 9, 0, 9), s(2, 9, 9, 0)]), Verdict::Inconclusive);
        assert_eq!(worst(vec![(Verdict::Passed, "a".into()), (Verdict::Inconclusive, "b".into())]).0, Verdict::Inconclusive);
        assert_eq!(worst(vec![(Verdict::Inconclusive, "a".into()), (Verdict::Failed, "b".into())]).0, Verdict::Failed);
    }

    #[test]
    fn catalogue_is_sound() {
        let c = catalogue();
        let mut slugs: Vec<_> = c.iter().map(|s| s.slug).collect();
        slugs.sort(); slugs.dedup();
        assert_eq!(slugs.len(), c.len(), "unique");
        assert!(c.iter().any(|s| s.probes.iter().all(|p| !p.attack)) && c.iter().all(|s| !s.probes.is_empty()));
        for p in c.iter().flat_map(|s| &s.probes) {
            assert!(p.path.starts_with('/') && !p.path.contains([' ', '\r', '\n']) && !p.query.contains([' ', '\r', '\n']), "{}", p.name);
        }
        assert_eq!(catalogue_sha256(), catalogue_sha256());
    }

    #[test]
    fn openapi_becomes_kept_and_broken_requests() {
        let doc = json!({"openapi": "3.0.0", "security": [{"k": []}], "paths": {
            "/items/{id}": {"get": {"security": [], "parameters": [{"in": "query", "name": "page", "required": true, "schema": {"type": "integer"}}]}},
            "/orders": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/O"}}}}}},
            "/bad path": {"get": {}}},
            "components": {"schemas": {"O": {"required": ["qty"], "properties": {"qty": {"type": "integer"}, "note": {"type": "string"}}}}}});
        let (eps, skipped) = endpoints(&doc).unwrap();
        assert_eq!((eps.len(), skipped), (2, 1));
        let p = api_probes(&eps);
        let find = |s: &str| p.iter().find(|x| x.name.contains(s)).unwrap_or_else(|| panic!("{s}: {p:?}"));
        let ok = find("GET /items/{id}: as"); assert!(!ok.attack && ok.path == "/items/7" && ok.query == "page=7" && !ok.auth);
        assert!(find("GET /items/{id}: text").query.contains("not-a-number"));
        assert_eq!(find("POST /orders: without “qty”").body, r#"{"note":"ares"}"#);
        assert!(find("without credentials").attack && !find("without credentials").auth);
        assert!(endpoints(&json!({})).is_err());
    }
}
