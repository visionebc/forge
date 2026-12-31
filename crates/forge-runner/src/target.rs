//! The harmless target: answers a small page to anything, interprets nothing, and remembers which test
//! requests arrived. That memory is what tells a blocked attack from one that only got an odd answer.
//!
//! Ports: ARES_LISTEN (HTTP, default 0.0.0.0:8080), the control port 9099, TCP echo 9100, UDP echo 9101 and
//! DNS 5353. A simulated fault needs an order signed by FORGE, lasts two minutes at most and heals alone.

use anyhow::{ensure, Result};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use forge_core::ares::{self, Signed, Work};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TCP_ECHO: u16 = 9100;
pub const UDP_ECHO: u16 = 9101;
pub const DNS: u16 = 5353;

#[derive(Default)]
struct Seen { total: u64, tags: HashSet<String>, sources: BTreeMap<String, u64>, forwarded: BTreeMap<String, u64>, order: u64 }

pub struct Memory {
    name: String,
    seen: Mutex<HashMap<String, Seen>>,
    /// 0 healthy, 1 error, 2 slow, 3 down
    fault: AtomicU8,
    /// Which fault is current: a later one, or a cancellation, makes the timers of the earlier one harmless.
    epoch: Mutex<u64>,
}

impl Memory {
    pub fn new(name: String) -> Arc<Self> { Arc::new(Self { name, seen: Mutex::default(), fault: AtomicU8::new(0), epoch: Mutex::new(0) }) }

    fn note(&self, tag: &str, from: &str, xff: &str) {
        let Some((marker, _)) = tag.split_once('.') else { return };
        if !ares::valid_marker(marker) || tag.len() > 64 { return; }
        let mut all = self.seen.lock().unwrap();
        // Bounded: the last 200 runs, the first 20,000 tags of each.
        if all.len() >= 200 && !all.contains_key(marker) {
            if let Some(old) = all.iter().min_by_key(|(_, s)| s.order).map(|(k, _)| k.clone()) { all.remove(&old); }
        }
        let next = all.values().map(|s| s.order).max().unwrap_or(0) + 1;
        let s = all.entry(marker.into()).or_insert_with(|| Seen { order: next, ..Default::default() });
        s.total += 1;
        if s.tags.len() < 20_000 && !tag.ends_with(".0") { s.tags.insert(tag.into()); }
        if s.sources.len() < 50 || s.sources.contains_key(from) { *s.sources.entry(from.into()).or_default() += 1; }
        if !xff.is_empty() && xff.len() < 200 && (s.forwarded.len() < 50 || s.forwarded.contains_key(xff)) { *s.forwarded.entry(xff.into()).or_default() += 1; }
    }
}

/// The tag travels in the query and in a header: a device may drop one of the two.
fn tag_of(uri: &Uri, h: &HeaderMap) -> String {
    let q = uri.query().unwrap_or("").rsplit('&').find_map(|p| p.strip_prefix("ares=")).unwrap_or("");
    let t = if q.is_empty() { h.get("x-ares").and_then(|v| v.to_str().ok()).unwrap_or("") } else { q };
    if t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.') { t.to_string() } else { String::new() }
}

async fn page(State(m): State<Arc<Memory>>, axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>, uri: Uri, h: HeaderMap, _body: Bytes) -> Response {
    let tag = tag_of(&uri, &h);
    m.note(&tag, &peer.ip().to_string(), h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or(""));
    match m.fault.load(Ordering::Relaxed) {
        1 => return (StatusCode::INTERNAL_SERVER_ERROR, "simulated fault").into_response(),
        2 => tokio::time::sleep(Duration::from_secs(3)).await,
        _ => {}
    }
    let size = uri.query().unwrap_or("").split('&').find_map(|p| p.strip_prefix("ares_bytes=")).and_then(|n| n.parse::<usize>().ok()).unwrap_or(0).min(10 << 20);
    let served = [("x-ares-server", m.name.clone())];
    if size > 0 { return (served, [(header::CONTENT_TYPE, "application/octet-stream")], vec![b'a'; size]).into_response(); }
    // The script proves that a browser executed the page: it asks for the same tag with ".js" at the end.
    let js = if tag.is_empty() || tag.ends_with(".0") || uri.path() == "/ares-js" { String::new() } else { format!("<script>fetch('/ares-js?ares={tag}.js')</script>") };
    (served, Html(format!("<!doctype html><html lang=en><head><meta charset=utf-8><title>ARES target</title></head><body><h1>It works</h1><p>Harmless ARES target.</p><p><a href=\"/page-1\">One</a> <a href=\"/page-2\">Two</a></p>{js}</body></html>"))).into_response()
}

async fn seen(State(m): State<Arc<Memory>>, Query(q): Query<HashMap<String, String>>) -> Json<Value> {
    let all = m.seen.lock().unwrap();
    let s = q.get("marker").and_then(|k| all.get(k));
    Json(json!({"server": m.name, "total": s.map_or(0, |s| s.total), "tags": s.map(|s| s.tags.iter().cloned().collect::<Vec<_>>()).unwrap_or_default(),
        "sources": s.map(|s| s.sources.clone()).unwrap_or_default(), "forwarded": s.map(|s| s.forwarded.clone()).unwrap_or_default()}))
}

/// Only an order signed by this target's FORGE, and still valid, can make it fail.
fn fault_of(s: &Signed, now: i64) -> Result<(u8, u32, u32)> {
    let o = ares::open(s, &crate::forge_key()?)?;
    ensure!(o.expires > now && o.expires - o.issued <= ares::ORDER_TTL_S, "the order expired");
    ares::check_work(&o.work, &o.limits)?;
    let Work::Load { fault: Some(f), .. } = o.work else { anyhow::bail!("the order has no fault") };
    Ok((match f.kind.as_str() { "error" => 1, "slow" => 2, _ => 3 }, f.at_s, f.for_s))
}

async fn fault(State(m): State<Arc<Memory>>, Json(s): Json<Signed>) -> Response {
    let (kind, at, secs) = match fault_of(&s, chrono::Utc::now().timestamp()) {
        Ok(f) => f,
        Err(e) => return (StatusCode::FORBIDDEN, format!("{e:#}")).into_response(),
    };
    let mine = { let mut e = m.epoch.lock().unwrap(); *e += 1; *e };
    let set = move |m: &Memory, v: u8| if *m.epoch.lock().unwrap() == mine { m.fault.store(v, Ordering::Relaxed) };
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(at as u64)).await;
        set(&m, kind);
        tokio::time::sleep(Duration::from_secs(secs as u64)).await;
        set(&m, 0);
    });
    "ok".into_response()
}

/// Ending a fault early only heals: it needs no order.
async fn heal(State(m): State<Arc<Memory>>) -> &'static str {
    *m.epoch.lock().unwrap() += 1;
    m.fault.store(0, Ordering::Relaxed);
    "ok"
}

/// The web server lives in a runtime of its own: "down" drops it whole, so the port closes and the open connections break.
fn web(m: Arc<Memory>, addr: String) {
    std::thread::spawn(move || loop {
        if m.fault.load(Ordering::Relaxed) != 3 {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
            let (mm, a) = (m.clone(), addr.clone());
            rt.spawn(async move {
                let app = Router::new().fallback(page).with_state(mm).layer(axum::extract::DefaultBodyLimit::max(1 << 20));
                match tokio::net::TcpListener::bind(&a).await {
                    Ok(l) => { let _ = axum::serve(l, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await; }
                    Err(e) => { eprintln!("{a}: {e}"); std::process::exit(1); }
                }
            });
            while m.fault.load(Ordering::Relaxed) != 3 { std::thread::sleep(Duration::from_millis(100)); }
            rt.shutdown_background();
        }
        std::thread::sleep(Duration::from_millis(100));
    });
}

/// The question, answered with 192.0.2.1 (a documentation address).
fn dns_answer(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 17 || q[2] & 0x80 != 0 || q[4..6] != [0, 1] { return None; }
    let mut end = 12;
    while *q.get(end)? != 0 { end += *q.get(end)? as usize + 1; }
    end += 5;
    if end > q.len() { return None; }
    let mut a = q[..2].to_vec();
    a.extend([0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    a.extend(&q[12..end]);
    a.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 192, 0, 2, 1]);
    Some(a)
}

async fn udp(port: u16, answer: fn(&[u8]) -> Option<Vec<u8>>) -> Result<()> {
    let s = tokio::net::UdpSocket::bind(("0.0.0.0", port)).await?;
    tokio::spawn(async move {
        let mut b = [0u8; 2048];
        while let Ok((n, from)) = s.recv_from(&mut b).await {
            // Never answers with more than twice what it received: it cannot be used to amplify.
            if let Some(a) = answer(&b[..n]).filter(|a| a.len() <= n * 2) { let _ = s.send_to(&a, from).await; }
        }
    });
    Ok(())
}

pub async fn serve() -> Result<()> {
    let name = crate::var("ARES_SERVER_NAME").or_else(|| crate::var("HOSTNAME")).unwrap_or_else(|| "target".into());
    let m = Memory::new(name.clone());
    let addr = crate::var("ARES_LISTEN").unwrap_or_else(|| "0.0.0.0:8080".into());
    web(m.clone(), addr.clone());
    udp(UDP_ECHO, |b| Some(b.to_vec())).await?;
    udp(DNS, dns_answer).await?;
    let echo = tokio::net::TcpListener::bind(("0.0.0.0", TCP_ECHO)).await?;
    tokio::spawn(async move {
        while let Ok((mut c, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 16_384];
                while let Ok(Ok(n @ 1..)) = tokio::time::timeout(Duration::from_secs(60), c.read(&mut b)).await { if c.write_all(&b[..n]).await.is_err() { break; } }
            });
        }
    });
    let control = Router::new().route("/seen", get(seen)).route("/fault", post(fault)).route("/heal", post(heal)).with_state(m);
    println!("ARES target {name}: web {addr}, control {}, echo TCP {TCP_ECHO} UDP {UDP_ECHO}, DNS {DNS}", ares::CONTROL_PORT);
    axum::serve(tokio::net::TcpListener::bind(("0.0.0.0", ares::CONTROL_PORT)).await?, control).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_what_arrived_and_only_that() {
        let m = Memory::new("a".into());
        m.note("ar0123456789.3", "192.0.2.1", "");
        m.note("ar0123456789.0", "192.0.2.1", "198.51.100.9"); // load: counted, not listed
        m.note("no-marker", "192.0.2.1", "");
        let all = m.seen.lock().unwrap();
        let s = &all["ar0123456789"];
        assert_eq!((all.len(), s.total, s.tags.len(), s.sources["192.0.2.1"], s.forwarded["198.51.100.9"]), (1, 2, 1, 2, 1));
    }

    #[test]
    fn tag_from_query_or_header() {
        let mut h = HeaderMap::new();
        let u = |s: &str| s.parse::<Uri>().unwrap();
        assert_eq!(tag_of(&u("/x?q=1&ares=abc.1"), &h), "abc.1");
        assert_eq!(tag_of(&u("/x?ares=%3Cscript%3E"), &h), "", "it is written back into a page");
        h.insert("x-ares", "abc.2".parse().unwrap());
        assert_eq!(tag_of(&u("/x"), &h), "abc.2");
    }

    #[test]
    fn dns_answers_one_question() {
        let q = [&[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], b"\x04ares\x03lab\x00\x00\x01\x00\x01"].concat();
        let a = dns_answer(&q).unwrap();
        assert_eq!((&a[..2], &a[a.len() - 4..]), (&q[..2], &[192, 0, 2, 1][..]));
        assert!(dns_answer(&a).is_none(), "answers are not questions");
        assert!(dns_answer(&q[..15]).is_none() && dns_answer(&[]).is_none());
    }
}
