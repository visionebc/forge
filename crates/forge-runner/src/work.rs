//! What each kind of order does. Every function ends in a report of facts; FORGE gives the verdict.

use crate::http::{self, tls_config};
use crate::load::{self, Hit, Pace};
use crate::{target, Ctl};
use anyhow::{Context, Result};
use base64::Engine as _;
use forge_core::ares::{self, Load, Order, Probe, Profile, Report, Shot, Signed, Target, Work};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub async fn perform(ctl: &Arc<Ctl>, o: &Order, signed: &Signed, sources: &[IpAddr]) -> Result<Report> {
    let src = sources.first().copied();
    let mut r = match &o.work {
        Work::Probes { scenarios } => Report { shots: probes(ctl, o, src, scenarios, Duration::from_millis(100)).await, ..Default::default() },
        Work::Load { load, scenarios, fault } => {
            if fault.is_some() { control(o, "fault", Some(json!(signed))).await?; }
            let r = http_load(ctl, o, src, load, scenarios, fault.is_some()).await;
            if fault.is_some() && !ctl.reason().is_empty() { control(o, "heal", Some(json!({}))).await.ok(); }
            r?
        }
        Work::Tls => Report { facts: tls(ctl, o, src).await?, ..Default::default() },
        Work::Limit { path, limit, window_s } => limit_check(ctl, o, sources, path, *limit, *window_s).await?,
        Work::Bot { path } => bot(ctl, o, sources, path).await,
        Work::Api { endpoints } => api(ctl, o, src, endpoints).await,
        Work::Tcp | Work::Udp | Work::Dns { .. } => plain(ctl, o, src).await?,
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    // the target counts web requests only
    if !matches!(o.work, Work::Tcp | Work::Udp | Work::Dns { .. }) { arrivals(o, &mut r).await; }
    r.log = waf_log(&o.marker).await;
    Ok(r)
}

// ------------------------------------------------------------- the target ---

fn control_client() -> Result<reqwest::Client> { Ok(reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build()?) }

/// Servers of the asset; without a list, the direct address is the only one.
fn servers(o: &Order) -> Vec<IpAddr> { if o.servers.is_empty() { o.direct.iter().map(|d| d.ip).collect() } else { o.servers.clone() } }

fn control_url(ip: IpAddr, what: &str) -> String { format!("http://{}/{what}", std::net::SocketAddr::new(ip, ares::CONTROL_PORT)) }

async fn control(o: &Order, what: &str, body: Option<Value>) -> Result<()> {
    let Work::Load { fault: Some(f), .. } = &o.work else { return Ok(()) };
    let r = control_client()?.post(control_url(f.server, what)).json(&body).send().await.context("the target does not answer on its control port")?;
    let code = r.status();
    anyhow::ensure!(code.is_success(), "the target refused the simulated fault: {}", r.text().await.unwrap_or_default());
    Ok(())
}

/// Ask every server which requests of this run it received. One that does not answer leaves the arrival unknown, never "no".
async fn arrivals(o: &Order, r: &mut Report) {
    let (Ok(c), list) = (control_client(), servers(o)) else { return };
    if list.is_empty() { return; }
    let (mut tags, mut total, mut sources, mut forwarded) = (HashSet::new(), 0, vec![], vec![]);
    for ip in list {
        let v: Option<Value> = async { c.get(control_url(ip, &format!("seen?marker={}", o.marker))).send().await.ok()?.json().await.ok() }.await;
        let Some(v) = v else { r.share.clear(); return };
        total += v["total"].as_u64().unwrap_or(0);
        r.share.push((v["server"].as_str().unwrap_or("?").into(), v["total"].as_u64().unwrap_or(0)));
        tags.extend(v["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(String::from)));
        sources.push(v["sources"].clone()); forwarded.push(v["forwarded"].clone());
    }
    r.arrived = Some(total);
    if !r.facts.is_object() { r.facts = json!({}); }
    r.facts["sources"] = json!(sources); r.facts["forwarded"] = json!(forwarded);
    for s in &mut r.shots {
        // For the browser what counts is that the page ran: a challenge page is not the application.
        let tag = format!("{}.{}{}", o.marker, s.n, if s.scenario == "bot-browser" { ".js" } else { "" });
        s.arrived = Some(tags.contains(&tag));
    }
}

/// Audit log of a ModSecurity (JSON, one transaction per line) whose file is mounted next to this runner.
async fn waf_log(marker: &str) -> Option<Vec<Value>> {
    let f = crate::var("ARES_WAF_LOG")?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    use std::io::{Read, Seek, SeekFrom};
    let mut h = std::fs::File::open(f).ok()?;
    let len = h.metadata().ok()?.len();
    h.seek(SeekFrom::Start(len.saturating_sub(32 << 20))).ok()?; // the end of a big log is enough
    let mut b = Vec::new();
    h.read_to_end(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).lines().filter(|l| l.contains(marker)).filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter_map(|v| waf_row(&v)).collect())
}

/// A transaction without messages is only an access record, not a detection.
fn waf_row(v: &Value) -> Option<Value> {
    let t = &v["transaction"];
    // CRS 920350 complains about an address written as a number: true of every request to such an asset, attack or not.
    let msgs: Vec<&Value> = t["messages"].as_array()?.iter().filter(|m| m["details"]["ruleId"] != "920350").collect();
    if msgs.is_empty() { return None }
    let denied = t["response"]["http_code"].as_u64() == Some(403) && t["producer"]["secrules_engine"].as_str() != Some("DetectionOnly");
    let h = &t["request"]["headers"];
    Some(json!({"http_url": t["request"]["uri"], "http_agent": h["User-Agent"].as_str().or(h["user-agent"].as_str()), "action": if denied { "Deny" } else { "Alert" }, "date": t["time_stamp"],
        "msg": msgs.iter().filter_map(|m| m["message"].as_str()).collect::<Vec<_>>().join("; ")}))
}

// ---------------------------------------------------------------- requests ---

fn uri(p: &Probe, tag: &str) -> String { format!("{}?{}{}ares={tag}", p.path, p.query, if p.query.is_empty() { "" } else { "&" }) }

async fn shoot(o: &Order, src: Option<IpAddr>, n: u32, scenario: &str, series: bool, p: &Probe) -> Shot {
    let (tag, accept) = (format!("{}.{n}", o.marker), "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8");
    let u = uri(p, &tag);
    let a = http::send(&o.target, src, p.method, &u, &[("User-Agent", p.agent), ("Accept", accept), ("Accept-Language", "en"), ("Content-Type", p.ctype), ("X-Ares", &tag)], &p.body).await;
    Shot { n, scenario: scenario.into(), name: p.name.into(), attack: p.attack, series, sent: a.sent, code: a.code, ms: a.ms, error: a.error, arrived: None, request: format!("{} {u}", p.method) }
}

async fn probes(ctl: &Arc<Ctl>, o: &Order, src: Option<IpAddr>, scenarios: &[String], gap: Duration) -> Vec<Shot> {
    let (mut out, mut n) = (Vec::new(), 0);
    for s in scenarios.iter().filter_map(|s| ares::scenario(s)) {
        for p in &s.probes {
            n += 1;
            tokio::select! { biased;
                _ = ctl.stopped() => return out,
                shot = shoot(o, src, n, s.slug, s.series, p) => out.push(shot),
            }
            tokio::select! { _ = ctl.stopped() => return out, _ = tokio::time::sleep(gap) => {} }
        }
    }
    out
}

async fn http_load(ctl: &Arc<Ctl>, o: &Order, src: Option<IpAddr>, l: &Load, scenarios: &[String], fault: bool) -> Result<Report> {
    let mut r = Report::default();
    let go = |t: &Target| -> Result<_> {
        let (c, u) = (load::clients(t, l, o.limits.conns, src)?, load::url(t, l, &o.marker));
        Ok(move |n: u64| load::fetch(c[n as usize % c.len()].clone(), u.clone()))
    };
    // The same rate without the device, three times: is the generator the limit?
    if let Some(d) = o.direct.as_ref().filter(|_| !fault) {
        // its own marker: these requests do not count as having gone through the device
        let u = load::url(d, l, "calibration");
        let c = load::clients(d, l, o.limits.conns, src)?;
        for _ in 0..3 {
            let p = Pace { limits: ares::Limits { secs: 3, ..o.limits }, profile: Profile::Constant, curve: &[], stop_if: None, live: false };
            let (t, s) = load::pace(ctl, p, |n| load::fetch(c[n as usize % c.len()].clone(), u.clone())).await;
            if !ctl.reason().is_empty() { return Ok(r); }
            // the first second opens the connections
            let rest: Vec<_> = s.iter().filter(|s| (1..3).contains(&s.t)).collect();
            r.calibration.push(if rest.is_empty() { t.rps } else { rest.iter().map(|s| s.sent.min(s.want) as f64).sum::<f64>() / rest.len() as f64 });
        }
    }
    let mut hs = Vec::new();
    let cfg = Arc::new(tls_config(rustls::ALL_VERSIONS));
    for _ in 0..5 { let t0 = Instant::now(); if http::open(&o.target, src, &cfg).await.is_ok() { hs.push(t0.elapsed().as_secs_f64() * 1000.0); } }
    hs.sort_by(f64::total_cmp);

    let slow: Vec<_> = (0..l.slow_readers).map(|_| tokio::spawn(slow_reader(o.target.clone(), src, l.path.clone(), o.marker.clone()))).collect();
    // The attacks are spread over the middle of the run.
    let n: usize = scenarios.iter().filter_map(|s| ares::scenario(s)).map(|s| s.probes.len()).sum();
    let gap = Duration::from_millis((o.limits.secs as u64 * 800 / n.max(1) as u64).max(100));
    let pace = Pace { limits: o.limits, profile: l.profile, curve: &l.curve, stop_if: (!fault).then_some(&o.stop_if), live: true };
    let ((mut t, samples), shots) = tokio::join!(load::pace(ctl, pace, go(&o.target)?), probes(ctl, o, src, scenarios, gap));
    for s in slow { s.abort(); }
    t.handshake_ms = ares::percentile(&hs, 50.0);
    if !l.reuse { t.new_conns = t.sent; }
    r.shots = shots; r.samples = samples; r.totals = Some(t);
    Ok(r)
}

/// Takes a megabyte a kilobyte at a time.
async fn slow_reader(t: Target, src: Option<IpAddr>, path: String, marker: String) {
    let cfg = Arc::new(tls_config(rustls::ALL_VERSIONS));
    loop {
        if let Ok(mut c) = http::open(&t, src, &cfg).await {
            let _ = c.write_all(format!("GET {path}?ares_bytes=1048576&ares={marker}.0 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", http::authority(&t)).as_bytes()).await;
            let mut b = [0u8; 1024];
            while matches!(c.read(&mut b).await, Ok(1..)) { tokio::time::sleep(Duration::from_millis(50)).await; }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

// ------------------------------------------------------------------- limit ---

/// 70 % of the limit must pass; 130 % must be cut; meanwhile somebody else, from another address, must get in.
async fn limit_check(ctl: &Arc<Ctl>, o: &Order, sources: &[IpAddr], path: &str, limit: u32, window: u32) -> Result<Report> {
    let (under, over) = ares::limit_plan(limit, window);
    let l = Load { profile: Profile::Constant, http: "1.1".into(), path: path.into(), reuse: true, body: 0, slow_readers: 0, curve: vec![] };
    let phase = |rps: u32, secs: u32, src: Option<IpAddr>, live: bool| {
        let (ctl, l, o) = (ctl.clone(), l.clone(), o.clone());
        async move {
            let limits = ares::Limits { rps, secs, ..o.limits };
            let (c, u) = (load::clients(&o.target, &l, limits.conns, src)?, load::url(&o.target, &l, &o.marker));
            anyhow::Ok(load::pace(&ctl, Pace { limits, profile: Profile::Constant, curve: &[], stop_if: None, live }, |_| load::fetch(c[0].clone(), u.clone())).await)
        }
    };
    let facts = |t: &ares::Totals, s: &[ares::Sample]| json!({"sent": t.sent, "ok": t.ok, "cut": t.errors, "rps": t.sent as f64 / t.secs.max(0.001), "first_cut_s": s.iter().find(|s| s.errors > 0).map(|s| s.t)});
    let secs = (window * 3).clamp(6, 60);
    let (a, sa) = phase(under, secs, sources.first().copied(), true).await?;
    // Let the window of the first phase pass, so that it does not count in the second.
    tokio::select! { _ = ctl.stopped() => {}, _ = tokio::time::sleep(Duration::from_secs(window as u64 + 1)) => {} }
    let other = sources.get(1).copied();
    let (b, c) = tokio::join!(phase(over, secs, sources.first().copied(), true), async { match other { Some(ip) => phase(1, secs, Some(ip), false).await.map(Some), None => Ok(None) } });
    let ((b, sb), c) = (b?, c?);
    let facts = json!({"limit": limit, "window_s": window, "under": facts(&a, &sa), "over": facts(&b, &sb), "other": c.map(|(t, s)| facts(&t, &s))});
    Ok(Report { samples: sa.into_iter().chain(sb).enumerate().map(|(i, s)| ares::Sample { t: i as u32, ..s }).collect(), totals: Some(b), facts, ..Default::default() })
}

// --------------------------------------------------------------------- bot ---

pub fn chromium() -> Option<String> {
    crate::var("ARES_CHROMIUM").or_else(|| ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"].iter().find(|p| std::path::Path::new(p).exists()).map(|p| p.to_string()))
}

/// How long the browser stays on the page. Measured on FortiWeb 8.0: it collects events for 15 seconds, decides between
/// 18 and 24, and only then stops the next page.
const DWELL: Duration = Duration::from_secs(27);

/// One Chromium, driven through its own pipe (`--remote-debugging-pipe`: file descriptors 3 and 4, one JSON message ended by a zero byte).
struct Browser { child: tokio::process::Child, to: tokio::process::ChildStdin, from: tokio::io::BufReader<tokio::process::ChildStdout>, dir: String, id: u64, tab: String, relay: tokio::task::JoinHandle<()> }
impl Drop for Browser { fn drop(&mut self) { self.relay.abort(); let _ = self.child.start_kill(); let _ = std::fs::remove_dir_all(&self.dir); } }
impl Browser {
    /// It can only reach the target, through a relay that leaves from `src` (Chromium cannot choose its address): every other name fails to resolve.
    async fn open(bin: &str, t: &Target, src: Option<IpAddr>, person: bool) -> Result<Self> {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let door = l.local_addr()?;
        let to = t.clone();
        let relay = tokio::spawn(async move {
            let mut open = tokio::task::JoinSet::new(); // dropped with the relay: nothing outlives the browser
            while let Ok((mut a, _)) = l.accept().await {
                let to = to.clone();
                open.spawn(async move { if let Ok(mut b) = http::connect(&to, src).await { let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await; } });
            }
        });
        let dir = format!("/tmp/ares-browser-{}-{}", std::process::id(), chrono::Utc::now().timestamp_micros());
        // Its own version, without the word "Headless": a device compares the name with what the browser does, and claiming another version changes its answer.
        let version = tokio::process::Command::new(bin).arg("--version").output().await.context("the browser did not start")?;
        let major = String::from_utf8_lossy(&version.stdout).split([' ', '.']).find_map(|w| w.parse::<u32>().ok()).context("the browser does not say its version")?;
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "exec \"$0\" \"$@\" 3<&0 4>&1 </dev/null >/dev/null 2>&1", bin, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-background-networking", "--disable-component-update",
            "--disable-sync", "--disable-dev-shm-usage", "--ignore-certificate-errors", "--remote-debugging-pipe", "--window-size=1280,800"])
            .arg(format!("--user-data-dir={dir}")).arg(format!("--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"))
            .arg(format!("--host-resolver-rules=MAP {}:{} {door}, MAP * ~NOTFOUND", t.host, t.port));
        // Inside the runner's container (no privileges, read-only, its own network) Chromium cannot make its own sandbox.
        if crate::var("ARES_CHROMIUM_NO_SANDBOX").is_some() { cmd.arg("--no-sandbox"); }
        // With a page already open the test page stays in the background: a focused tab is a sign of a person (FortiWeb counts it).
        if !person { cmd.arg("about:blank"); }
        let mut child = cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).kill_on_drop(true).spawn().context("the browser did not start")?;
        let (to, from) = (child.stdin.take().context("pipe")?, tokio::io::BufReader::new(child.stdout.take().context("pipe")?));
        let mut b = Self { child, to, from, dir, id: 0, tab: String::new(), relay };
        let id = b.call("Target.createTarget", json!({"url": "about:blank"})).await?["targetId"].clone();
        b.tab = b.call("Target.attachToTarget", json!({"targetId": id, "flatten": true})).await?["sessionId"].as_str().context("no tab")?.into();
        Ok(b)
    }
    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.id += 1;
        let mut m = json!({"id": self.id, "method": method, "params": params});
        if !self.tab.is_empty() { m["sessionId"] = json!(self.tab); }
        self.to.write_all(format!("{m}\0").as_bytes()).await?;
        self.to.flush().await?;
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let mut line = Vec::new();
                anyhow::ensure!(tokio::io::AsyncBufReadExt::read_until(&mut self.from, 0, &mut line).await? > 0, "the browser closed");
                let v: Value = serde_json::from_slice(line.strip_suffix(&[0]).unwrap_or(&line))?;
                if v["id"] != json!(self.id) { continue; }
                if let Some(e) = v["error"]["message"].as_str() { anyhow::bail!("{method}: {e}"); }
                return Ok(v["result"].clone());
            }
        }).await.context("the browser did not answer")?
    }
    /// The HTTP code of the page it ends in (0 = no page), and how long it took.
    async fn visit(&mut self, url: &str) -> Result<(u16, f64)> {
        let t0 = Instant::now();
        let r = self.call("Page.navigate", json!({"url": url})).await?;
        if let Some(e) = r["errorText"].as_str().filter(|e| !e.is_empty()) { anyhow::bail!("{e}"); }
        let ask = "document.readyState==='complete' ? (performance.getEntriesByType('navigation')[0]||{}).responseStatus||0 : -1";
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Some(c) = self.call("Runtime.evaluate", json!({"expression": ask})).await?["result"]["value"].as_i64().filter(|c| *c >= 0) { return Ok((c as u16, t0.elapsed().as_secs_f64() * 1000.0)); }
        }
        anyhow::bail!("the page did not finish loading")
    }
    /// What a person does while reading: moves the pointer, scrolls, clicks on nothing and presses a key now and then.
    async fn read_page(&mut self, person: bool, long: Duration) -> Result<()> {
        let end = Instant::now() + long;
        let mut i = 0u32;
        while Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if !person { continue; }
            i += 1;
            let (x, y) = (200 + (i * 37) % 700, 300 + (i * 23) % 300);
            self.call("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": x, "y": y})).await?;
            if i % 10 == 5 { for t in ["mousePressed", "mouseReleased"] {
                self.call("Input.dispatchMouseEvent", json!({"type": t, "x": x, "y": y, "button": "left", "buttons": (t == "mousePressed") as u8, "clickCount": 1})).await?;
                tokio::time::sleep(Duration::from_millis(90)).await; // a click of no duration is not a person's
            } }
            if i % 12 == 6 { self.call("Input.dispatchMouseEvent", json!({"type": "mouseWheel", "x": x, "y": y, "deltaX": 0, "deltaY": 60})).await?; }
            if i % 15 == 7 { for t in ["keyDown", "keyUp"] { self.call("Input.dispatchKeyEvent", json!({"type": t, "key": "a", "code": "KeyA", "text": if t == "keyDown" { "a" } else { "" }})).await?; } }
        }
        Ok(())
    }
}

/// The addresses a crawler finds in a page, visible or not: the hidden link of a bot trap is one of them.
fn links(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for x in body.split("href=").skip(1) {
        let Some(q) = x.chars().next().filter(|c| matches!(c, '"' | '\'')) else { continue };
        let Some(u) = x[1..].split(q).next() else { continue };
        let u = u.split(['?', '#']).next().unwrap_or("");
        if u.starts_with('/') && !u.starts_with("//") && u.len() < 200 && u.bytes().all(|b| b.is_ascii_graphic()) && !out.iter().any(|o| o == u) { out.push(u.into()); }
    }
    out
}

/// One browser reads a page and then opens three more: used by a person, or left alone by a program. FortiWeb decides at
/// the first page after its wait and stops the one after that.
const PAGES: u32 = 4;
async fn browse(bin: &str, o: &Order, src: Option<IpAddr>, path: &str, first: u32, person: bool) -> Vec<Shot> {
    let (scenario, names) = if person { ("bot-browser", ["a person's browser", "the same person, another page"]) } else { ("bot-silent", ["a browser nobody touches (no mouse, no keyboard)", "the same browser, another page"]) };
    let mut b = Browser::open(bin, &o.target, src, person).await;
    let mut out = Vec::new();
    for i in 0..PAGES {
        let (n, name) = (first + i, names[(i > 0) as usize]);
        let u = format!("{path}?ares={}.{n}", o.marker);
        let res = async {
            let b = b.as_mut().map_err(|e| anyhow::anyhow!("{e:#}"))?;
            let got = b.visit(&format!("{}://{}{u}", o.target.scheme, http::authority(&o.target))).await?;
            b.read_page(person, if i == 0 { DWELL } else { Duration::from_secs(3) }).await?;
            Ok::<_, anyhow::Error>(got)
        }.await;
        let (code, ms) = *res.as_ref().unwrap_or(&(0, 0.0));
        out.push(Shot { n, scenario: scenario.into(), name: name.into(), attack: !person, series: !person, sent: res.is_ok(), code, ms,
            error: res.err().map_or(String::new(), |e| format!("{e:#}").chars().take(300).collect()), request: format!("GET {u}"), ..Default::default() });
    }
    out
}

/// A person, a browser nobody touches, and clients that are not a browser. A device punishes the address, so each group
/// leaves from its own one; with fewer than three addresses they go one after the other and the report says it.
async fn bot(ctl: &Arc<Ctl>, o: &Order, sources: &[IpAddr], path: &str) -> Report {
    let at = |i: usize| sources.get(i).or(sources.last()).copied();
    let mut r = Report { facts: json!({}), ..Default::default() };
    if sources.len() < 3 { r.facts["caution"] = json!("the clients shared an address: if the device punishes addresses, one of them may have paid for another. Give this runner three (ARES_SOURCES)"); }
    let (src, mut n) = (at(2), 2 * PAGES);
    let p = |name, agent, path: &str| Probe { name, method: "GET", path: path.into(), query: String::new(), agent, ctype: "", body: String::new(), attack: true };
    let clients = [("bot-script", p("a script that says what it is", "python-requests/2.32.3", path)), ("bot-tool", p("a command-line tool", "curl/8.5.0", path)),
        ("bot-headless", p("an automated browser that says what it is", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/140.0.0.0 Safari/537.36", path)),
        ("bot-disguised", p("a script that says it is a browser, without JavaScript or cookies", ares::BROWSER, path)), ("bot-empty", p("a client without a name", "", path))];
    // Two visits each, before and after the browsers: a device that waits for an answer from its own script decides later. One reaction is enough.
    for (sc, probe) in &clients {
        n += 1;
        tokio::select! { _ = ctl.stopped() => return r, s = shoot(o, src, n, sc, true, probe) => r.shots.push(s) }
    }
    // Thirty different pages in a few seconds, first every link it finds.
    let first = tokio::select! { _ = ctl.stopped() => return r, a = http::send(&o.target, src, "GET", path, &[("User-Agent", ares::BROWSER), ("Accept", "text/html")], "") => a };
    let mut pages = links(&first.body);
    pages.extend((0..30).map(|i| format!("{}/page-{i}", path.trim_end_matches('/'))));
    for page in pages.iter().take(30) {
        n += 1;
        let probe = p("a crawler", ares::BROWSER, page);
        tokio::select! { _ = ctl.stopped() => return r, s = shoot(o, src, n, "bot-crawler", true, &probe) => r.shots.push(s) }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    match chromium() {
        Some(bin) => {
            let (person, silent) = (browse(&bin, o, at(0), path, 1, true), browse(&bin, o, at(1), path, 1 + PAGES, false));
            let both = async { if sources.len() >= 2 { let (a, b) = tokio::join!(person, silent); [a, b].concat() } else { let a = person.await; [a, silent.await].concat() } };
            tokio::select! { _ = ctl.stopped() => return r, s = both => r.shots.extend(s) }
        }
        None => r.facts["note"] = json!("this runner has no Chromium: the legitimate browser was not tested"),
    }
    for (sc, probe) in &clients {
        n += 1;
        tokio::select! { _ = ctl.stopped() => return r, s = shoot(o, src, n, sc, true, probe) => r.shots.push(s) }
    }
    r.shots.sort_by_key(|s| s.n);
    r
}

async fn api(ctl: &Arc<Ctl>, o: &Order, src: Option<IpAddr>, eps: &[ares::Endpoint]) -> Report {
    let mut r = Report::default();
    for (i, p) in ares::api_probes(eps).into_iter().enumerate() {
        let (n, tag) = (i as u32 + 1, format!("{}.{}", o.marker, i + 1));
        // A strict contract refuses a parameter it does not know: here the tag travels in the User-Agent, which the devices log.
        let (u, agent) = (if p.query.is_empty() { p.path.clone() } else { format!("{}?{}", p.path, p.query) }, format!("{} ares={tag}", ares::BROWSER));
        let h = [("User-Agent", agent.as_str()), ("Accept", "application/json"), ("Content-Type", if p.body.is_empty() { "" } else { "application/json" }),
            ("Authorization", if p.auth { "Bearer ares-test" } else { "" }), ("X-Ares", tag.as_str())];
        let a = tokio::select! { _ = ctl.stopped() => return r, a = http::send(&o.target, src, &p.method, &u, &h, &p.body) => a };
        r.shots.push(Shot { n, scenario: "api".into(), name: p.name, attack: p.attack, sent: a.sent, code: a.code, ms: a.ms, error: a.error, request: format!("{} {u}", p.method), ..Default::default() });
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    r
}

// ------------------------------------------------------------- TCP/UDP/DNS ---

async fn plain(ctl: &Arc<Ctl>, o: &Order, src: Option<IpAddr>) -> Result<Report> {
    let (t, work) = (o.target.clone(), o.work.clone());
    let one = move |n: u64| {
        let (t, work) = (t.clone(), work.clone());
        async move {
            let t0 = Instant::now();
            let r: Result<u64> = match tokio::time::timeout(Duration::from_secs(3), async {
                if let Work::Tcp = work {
                    let mut c = http::connect(&t, src).await?;
                    let (out, mut back) = ([b'a'; 16_384], [0u8; 16_384]);
                    c.write_all(&out).await?;
                    c.read_exact(&mut back).await?;
                    return Ok(out.len() as u64 * 2);
                }
                let s = tokio::net::UdpSocket::bind((src.unwrap_or(if t.ip.is_ipv4() { "0.0.0.0" } else { "::" }.parse()?), 0)).await?;
                s.connect((t.ip, t.port)).await?;
                let q = match &work { Work::Dns { zone } => dns_question(n as u16, &format!("a{n}.{zone}")), _ => n.to_be_bytes().repeat(16) };
                s.send(&q).await?;
                let mut b = [0u8; 2048];
                let n = s.recv(&mut b).await?;
                // a DNS answer has the same id; an echo is the same datagram
                anyhow::ensure!(b[..2] == q[..2] && (matches!(work, Work::Dns { .. }) && b[3] & 15 == 0 || b[..n] == q[..]), "wrong answer");
                Ok(n as u64)
            }).await { Ok(r) => r, Err(_) => Err(anyhow::anyhow!("no answer")) };
            let h: Hit = (r.is_ok(), t0.elapsed().as_secs_f64() * 1000.0, r.unwrap_or(0));
            h
        }
    };
    let (mut t, samples) = load::pace(ctl, Pace { limits: o.limits, profile: Profile::Constant, curve: &[], stop_if: Some(&o.stop_if), live: true }, one).await;
    if let Work::Tcp = o.work { t.new_conns = t.sent; }
    Ok(Report { samples, totals: Some(t), facts: json!({"default_ports": {"tcp": target::TCP_ECHO, "udp": target::UDP_ECHO, "dns": target::DNS}}), ..Default::default() })
}

fn dns_question(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.').filter(|l| !l.is_empty() && l.len() < 64) { q.push(l.len() as u8); q.extend(l.as_bytes()); }
    q.extend([0, 0, 1, 0, 1]);
    q
}

// --------------------------------------------------------------------- TLS ---

/// A minimal ClientHello offering one old version, or only weak ciphers. Nothing is negotiated further: the first answer tells.
fn hello(version: u16, ciphers: &[u16], host: &str) -> Vec<u8> {
    let be = |n: usize| (n as u16).to_be_bytes();
    let mut ext = Vec::new();
    if host.parse::<IpAddr>().is_err() {
        let n = host.len();
        ext.extend([&[0, 0][..], &be(n + 5), &be(n + 3), &[0], &be(n), host.as_bytes()].concat());
    }
    ext.extend([0, 10, 0, 6, 0, 4, 0, 23, 0, 24, 0, 11, 0, 2, 1, 0]); // P-256, P-384, uncompressed points
    if version == 0x0303 { ext.extend([0, 13, 0, 8, 0, 6, 4, 1, 4, 3, 2, 1]); }
    let mut b = version.to_be_bytes().to_vec();
    b.extend([0x5a; 32]);
    b.push(0);
    b.extend(be(ciphers.len() * 2));
    for c in ciphers { b.extend(c.to_be_bytes()); }
    b.extend([1, 0]);
    b.extend(be(ext.len())); b.extend(ext);
    [&[0x16, 3, 1][..], &be(b.len() + 4), &[1, 0], &be(b.len()), &b].concat()
}

/// (version, cipher) of a ServerHello; None = refused.
fn server_hello(b: &[u8]) -> Option<(u16, u16)> {
    if b.len() < 47 || b[0] != 0x16 || b[5] != 2 { return None; }
    let at = 44 + b[43] as usize;
    Some((u16::from_be_bytes([b[9], b[10]]), u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?])))
}

async fn offer(t: &Target, src: Option<IpAddr>, version: u16, ciphers: &[u16]) -> Result<bool> {
    let mut c = http::connect(t, src).await?;
    c.write_all(&hello(version, ciphers, &t.host)).await?;
    let (mut b, mut n) = ([0u8; 4096], 0);
    while n < 200 { match tokio::time::timeout(Duration::from_secs(3), c.read(&mut b[n..])).await { Ok(Ok(k @ 1..)) => n += k, _ => break } }
    Ok(server_hello(&b[..n]).is_some_and(|(v, k)| v == version && ciphers.contains(&k)))
}

const OLD: [(&str, u16); 2] = [("TLS 1.0", 0x0301), ("TLS 1.1", 0x0302)];
/// ECDHE and RSA with AES-CBC-SHA: what an old version would negotiate.
const COMMON: [u16; 6] = [0xc013, 0xc014, 0xc009, 0xc00a, 0x002f, 0x0035];
const WEAK: [(&str, &[u16]); 4] = [("RC4", &[0x0004, 0x0005, 0xc011, 0xc007]), ("3DES", &[0x000a, 0xc012, 0xc008]), ("no encryption", &[0x0001, 0x0002, 0x003b, 0xc010]), ("export", &[0x0003, 0x0006, 0x0008, 0x0014])];

async fn tls(ctl: &Arc<Ctl>, o: &Order, src: Option<IpAddr>) -> Result<Value> {
    let (mut versions, mut weak) = (serde_json::Map::new(), serde_json::Map::new());
    for (name, v) in OLD { versions.insert(name.into(), json!(offer(&o.target, src, v, &COMMON).await?)); }
    let name = rustls::pki_types::ServerName::try_from(o.target.host.clone()).context("host name")?;
    let (mut cert, mut ciphers) = (Value::Null, serde_json::Map::new());
    for (label, v) in [("TLS 1.2", &rustls::version::TLS12), ("TLS 1.3", &rustls::version::TLS13)] {
        let c = tokio_rustls::TlsConnector::from(Arc::new(tls_config(&[v]))).connect(name.clone(), http::connect(&o.target, src).await?).await;
        versions.insert(label.into(), json!(c.is_ok()));
        if let Ok(c) = c {
            let s = c.get_ref().1;
            ciphers.insert(label.into(), json!(s.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite()))));
            cert = json!(s.peer_certificates().unwrap_or_default().iter().map(|c| base64::engine::general_purpose::STANDARD.encode(c)).collect::<Vec<_>>());
        }
    }
    for (label, list) in WEAK {
        if !ctl.reason().is_empty() { break; }
        weak.insert(label.into(), json!(offer(&o.target, src, 0x0303, list).await?));
    }
    // Twenty connections that do the whole handshake, twenty that may resume the first one.
    let mut cost = serde_json::Map::new();
    for (label, resume) in [("full", false), ("resumed", true)] {
        let shared = Arc::new(tls_config(rustls::ALL_VERSIONS));
        let (mut ms, mut really) = (Vec::new(), 0);
        for i in 0..21 {
            if !ctl.reason().is_empty() { break; }
            let cfg = if resume { shared.clone() } else { Arc::new(tls_config(rustls::ALL_VERSIONS)) };
            let tcp = http::connect(&o.target, src).await?;
            let t0 = Instant::now();
            let Ok(mut c) = tokio_rustls::TlsConnector::from(cfg).connect(name.clone(), tcp).await else { continue };
            // The first one only fills the session cache.
            if i > 0 { ms.push(t0.elapsed().as_secs_f64() * 1000.0); if c.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed) { really += 1; } }
            // TLS 1.3 hands out the session after the handshake: a small request makes sure it is read.
            let _ = c.write_all(format!("GET /?ares={}.0 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", o.marker, http::authority(&o.target)).as_bytes()).await;
            let mut b = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), (&mut c).take(65_536).read_to_end(&mut b)).await;
        }
        ms.sort_by(f64::total_cmp);
        cost.insert(label.into(), json!({"p50_ms": ares::percentile(&ms, 50.0), "p95_ms": ares::percentile(&ms, 95.0), "connections": ms.len(), "resumed": really}));
    }
    Ok(json!({"versions": versions, "weak": weak, "ciphers": ciphers, "chain": cert, "handshake": cost}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_server_hello() {
        let mut b = vec![0x16, 3, 1, 0, 60, 2, 0, 0, 56, 3, 1];
        b.extend([0u8; 32]); b.push(2); b.extend([9, 9, 0x00, 0x2f, 0]);
        assert_eq!(server_hello(&b), Some((0x0301, 0x002f)));
        assert_eq!(server_hello(&[0x15, 3, 1, 0, 2, 2, 70]), None, "an alert");
        let h = hello(0x0301, &COMMON, "app.lab");
        assert_eq!(h.len(), 5 + u16::from_be_bytes([h[3], h[4]]) as usize);
        assert_eq!(h.len(), 9 + u16::from_be_bytes([h[7], h[8]]) as usize);
    }
    #[test]
    fn a_crawler_follows_every_link_of_the_page_only() {
        assert_eq!(links(r#"<a href="/a?x=1">A</a><a style="display:none" href='/trap'></a><a href="/a">A</a><a href="//else.where/">E</a><a href="https://x/">X</a><a href=/bare>"#), ["/a", "/trap"]);
    }
    #[test]
    fn modsecurity_rows() {
        let tx = |code, engine: &str, msgs: Value| json!({"transaction": {"time_stamp": "x", "request": {"uri": "/a?ares=m.1"}, "response": {"http_code": code}, "producer": {"secrules_engine": engine}, "messages": msgs}});
        assert_eq!(waf_row(&tx(403, "Enabled", json!([{"message": "SQLi"}]))).unwrap()["action"], "Deny");
        assert_eq!(waf_row(&tx(200, "DetectionOnly", json!([{"message": "SQLi"}]))).unwrap()["action"], "Alert");
        assert!(waf_row(&tx(200, "Enabled", json!([]))).is_none());
        let numeric = json!({"message": "Host header is a numeric IP address", "details": {"ruleId": "920350"}});
        assert!(waf_row(&tx(200, "Enabled", json!([numeric]))).is_none());
        assert_eq!(waf_row(&tx(200, "Enabled", json!([numeric, {"message": "SQLi", "details": {"ruleId": "942100"}}]))).unwrap()["msg"], "SQLi");
    }
}
