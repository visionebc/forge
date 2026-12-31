//! forge-runner — the part of ARES that sends traffic, apart from FORGE.
//!
//!   forge-runner run       collect signed orders from FORGE and execute them
//!   forge-runner target    the harmless server the tests are sent to
//!   forge-runner limits    print what this runner allows, and stop
//!
//! What it may do is written where it is installed (environment), never by FORGE: its networks, its
//! ceilings and the public key of the one FORGE it obeys. Without networks it refuses everything.

mod http;
mod load;
mod target;
mod work;

use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use forge_core::ares::{self, Limits, LocalPolicy, Order, Report, Sample, Signed};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub fn var(k: &str) -> Option<String> { std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) }
fn list(k: &str) -> Vec<String> { var(k).map(|v| v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default() }
fn number(k: &str, default: u64) -> Result<u64> { var(k).map_or(Ok(default), |v| v.parse().with_context(|| format!("{k} is not a number"))) }

/// Public key of the FORGE this runner obeys (base64, shown when the runner is registered).
pub fn forge_key() -> Result<ed25519_dalek::VerifyingKey> {
    let raw = base64::engine::general_purpose::STANDARD.decode(var("ARES_FORGE_KEY").context("set ARES_FORGE_KEY")?).context("ARES_FORGE_KEY is not base64")?;
    ed25519_dalek::VerifyingKey::from_bytes(&raw.try_into().map_err(|_| anyhow::anyhow!("ARES_FORGE_KEY is not a 32-byte key"))?).context("ARES_FORGE_KEY is not a valid key")
}

fn policy() -> Result<LocalPolicy> {
    // The default ceilings are far below the ones compiled in: raising them is a decision of whoever installs it.
    let limits = Limits { rps: number("ARES_MAX_RPS", 200)? as u32, conns: number("ARES_MAX_CONNS", 50)? as u32,
        secs: number("ARES_MAX_SECS", ares::MAX_SECS as u64)? as u32, bytes: number("ARES_MAX_MB", 1024)? << 20 };
    ensure!(limits.rps <= ares::MAX_RPS && limits.conns <= ares::MAX_CONNS && limits.secs <= ares::ENDURANCE_SECS && limits.bytes <= ares::MAX_BYTES,
        "a ceiling can only be lowered: at most {} requests/s, {} connections, {} seconds, {} MB", ares::MAX_RPS, ares::MAX_CONNS, ares::ENDURANCE_SECS, ares::MAX_BYTES >> 20);
    Ok(LocalPolicy { runner: var("ARES_RUNNER").context("set ARES_RUNNER to the name registered in FORGE")?, networks: list("ARES_NETWORKS"), limits })
}

/// The state of one run, shared by the traffic and by the lease.
pub struct Ctl {
    pub samples: Mutex<Vec<Sample>>,
    stop: watch::Sender<String>,
}
impl Ctl {
    pub fn new() -> Self { Self { samples: Mutex::default(), stop: watch::channel(String::new()).0 } }
    /// The first reason wins.
    pub fn stop(&self, why: &str) { self.stop.send_if_modified(|s| if s.is_empty() { *s = why.into(); true } else { false }); }
    pub fn reason(&self) -> String { self.stop.borrow().clone() }
    pub async fn stopped(&self) { let mut r = self.stop.subscribe(); let _ = r.wait_for(|s| !s.is_empty()).await; }
}

struct Forge { http: reqwest::Client, base: String, token: String }
impl Forge {
    fn new() -> Result<Self> {
        let base = var("ARES_FORGE_URL").context("set ARES_FORGE_URL")?.trim_end_matches('/').to_string();
        ensure!(base.starts_with("https://") || base.starts_with("http://forge:"), "ARES_FORGE_URL must be https://");
        let token = match var("ARES_TOKEN_FILE") {
            Some(f) => std::fs::read_to_string(&f).with_context(|| format!("reading {f}"))?.trim().to_string(),
            None => var("ARES_TOKEN").context("set ARES_TOKEN_FILE")?,
        };
        let mut b = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).connect_timeout(Duration::from_secs(3));
        if let Some(ca) = var("ARES_FORGE_CA") { b = b.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(&ca).with_context(|| format!("reading {ca}"))?)?); }
        Ok(Self { http: b.build()?, base, token })
    }
    async fn post(&self, what: &str, body: &Value, timeout: Duration) -> Result<Value> {
        let r = self.http.post(format!("{}/api/v1/range/runner/{what}", self.base)).bearer_auth(&self.token).json(body).timeout(timeout).send().await?;
        let code = r.status();
        let v: Value = r.json().await.unwrap_or_default();
        // 409: FORGE already ended that run. There is nothing to insist on.
        if !code.is_success() && code != reqwest::StatusCode::CONFLICT { bail!("FORGE answered {code}: {}", v["error"].as_str().unwrap_or("")); }
        Ok(v)
    }
}

async fn run() -> Result<()> {
    let (forge, policy, key) = (Arc::new(Forge::new()?), policy()?, forge_key()?);
    let sources: Vec<IpAddr> = list("ARES_SOURCES").iter().map(|s| s.parse().with_context(|| format!("ARES_SOURCES: {s}"))).collect::<Result<_>>()?;
    if policy.networks.is_empty() { eprintln!("ARES_NETWORKS is empty: every order will be refused"); }
    println!("forge-runner {} as {} -> {} | networks {:?} | {:?}", env!("CARGO_PKG_VERSION"), policy.runner, forge.base, policy.networks, policy.limits);
    let hello = json!({"version": env!("CARGO_PKG_VERSION"), "networks": policy.networks, "limits": policy.limits, "catalogue": ares::catalogue_sha256(),
        "browser": work::chromium().is_some(), "sources": sources, "log": var("ARES_WAF_LOG").is_some()});
    // An order from before this process started may have been executed already: a restart never repeats a test.
    let born = chrono::Utc::now().timestamp();
    let (mut used, mut quiet) = (HashSet::new(), false);
    loop {
        let signed = match forge.post("claim", &hello, Duration::from_secs(10)).await {
            Ok(v) => { quiet = false; serde_json::from_value::<Signed>(v["order"].clone()).ok() }
            Err(e) => { if !quiet { eprintln!("cannot reach FORGE: {e:#}"); quiet = true; } None }
        };
        let Some(signed) = signed else { tokio::time::sleep(Duration::from_secs(2)).await; continue };
        let order = match ares::open(&signed, &key).and_then(|o| {
            ares::admit(&o, &policy, chrono::Utc::now().timestamp())?;
            ensure!(o.issued >= born, "the order is older than this runner process");
            ensure!(used.insert(o.run.clone()), "the order was already used");
            Ok(o)
        }) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("order refused: {e:#}");
                // The run id is not trusted here: FORGE matches the refusal with the run it handed to this runner.
                forge.post("results", &json!({"refused": format!("{e:#}")}), Duration::from_secs(10)).await.ok();
                continue;
            }
        };
        println!("run {} {} -> {}:{}", order.run, order.work.kind(), order.target.ip, order.target.port);
        let report = execute(forge.clone(), &order, &signed, &sources).await;
        println!("run {} ended {}", order.run, if report.stopped.is_empty() { "by itself" } else { &report.stopped });
        // The result matters more than the next order: insist for two minutes.
        for i in 0..24 {
            match forge.post("results", &json!({"run": order.run, "report": report}), Duration::from_secs(30)).await {
                Ok(_) => break,
                Err(e) if i == 23 => eprintln!("result lost: {e:#}"),
                Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        }
    }
}

async fn execute(forge: Arc<Forge>, order: &Order, signed: &Signed, sources: &[IpAddr]) -> Report {
    let ctl = Arc::new(Ctl::new());
    let lease = tokio::spawn({
        let (ctl, run) = (ctl.clone(), order.run.clone());
        async move {
            let (mut last_ok, mut told) = (Instant::now(), 0usize);
            let mut tick = tokio::time::interval(Duration::from_millis(ares::LEASE_EVERY_MS));
            loop {
                tick.tick().await;
                let new: Vec<Sample> = ctl.samples.lock().unwrap()[told..].to_vec();
                match forge.post("lease", &json!({"run": run, "samples": new}), Duration::from_millis(1500)).await {
                    Ok(v) if v["go"] == true => { last_ok = Instant::now(); told += new.len(); }
                    Ok(v) => ctl.stop(v["why"].as_str().unwrap_or("FORGE withdrew the permission")),
                    Err(_) if last_ok.elapsed() >= Duration::from_millis(ares::LEASE_LOST_MS - 1500) => ctl.stop("the runner lost contact with FORGE"),
                    Err(_) => {}
                }
            }
        }
    });
    // A ceiling on the whole order, calibration included: whatever the work does, it ends.
    let cap = Duration::from_secs(order.limits.secs as u64 * 2 + 180);
    let mut report = match tokio::time::timeout(cap, work::perform(&ctl, order, signed, sources)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => { ctl.stop(&format!("{e:#}")); Report::default() }
        Err(_) => { ctl.stop("the run took longer than ordered"); Report::default() }
    };
    lease.abort();
    report.stopped = ctl.reason();
    report
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider().install_default().ok();
    match std::env::args().nth(1).as_deref() {
        Some("run") => run().await,
        Some("target") => target::serve().await,
        Some("limits") => { println!("{:#?}", policy()?); Ok(()) }
        _ => bail!("usage: forge-runner run | target | limits"),
    }
}
