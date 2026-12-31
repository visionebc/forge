//! Paced traffic: a fixed rate that never waits for the answers, a fixed number of requests in flight, one
//! sample per second. It stops by itself when the service degrades or a ceiling is reached.

use crate::Ctl;
use anyhow::Result;
use forge_core::ares::{percentile, Limits, Load, Profile, Sample, StopIf, Target, Totals};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};

/// What one request did: good answer, milliseconds, bytes received.
pub type Hit = (bool, f64, u64);

pub struct Pace<'a> {
    pub limits: Limits,
    pub profile: Profile,
    pub curve: &'a [u32],
    /// None = nothing degrades the run into a stop (a simulated fault is expected to fail).
    pub stop_if: Option<&'a StopIf>,
    /// Keep the samples where the lease sends them to FORGE.
    pub live: bool,
}

pub async fn pace<F, Fut>(ctl: &Arc<Ctl>, p: Pace<'_>, one: F) -> (Totals, Vec<Sample>)
where F: Fn(u64) -> Fut, Fut: Future<Output = Hit> + Send + 'static {
    let slots = Arc::new(Semaphore::new(p.limits.conns as usize));
    let (tx, mut rx) = mpsc::unbounded_channel::<Hit>();
    let mut tasks = tokio::task::JoinSet::new();
    let (t0, mut tick) = (Instant::now(), tokio::time::interval(Duration::from_millis(10)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let rate = |t: u32| if p.curve.is_empty() { p.profile.rate(p.limits.rps, t, p.limits.secs) } else { p.curve[t as usize % p.curve.len()].min(p.limits.rps) };
    let (mut all, mut samples, mut in_second): (Vec<f64>, Vec<Sample>, Vec<f64>) = (vec![], vec![], vec![]);
    let mut now = Sample { want: rate(0), ..Default::default() };
    let (mut tot, mut due, mut last, mut n, mut last_ms, mut jitter) = (Totals::default(), 0f64, t0, 0u64, None::<f64>, 0f64);
    let close = |s: &mut Sample, ms: &mut Vec<f64>, samples: &mut Vec<Sample>| {
        ms.sort_by(f64::total_cmp);
        (s.p50, s.p95, s.p99) = (percentile(ms, 50.0), percentile(ms, 95.0), percentile(ms, 99.0));
        ms.clear();
        samples.push(s.clone());
        if p.live { ctl.samples.lock().unwrap().push(s.clone()); }
    };
    let mut take = |h: Hit, now: &mut Sample, in_second: &mut Vec<f64>, all: &mut Vec<f64>, tot: &mut Totals| {
        let (ok, ms, bytes) = h;
        if ok { now.ok += 1; tot.ok += 1 } else { now.errors += 1; tot.errors += 1 }
        now.bytes += bytes; tot.bytes += bytes;
        if ok {
            in_second.push(ms); all.push(ms);
            if let Some(l) = last_ms { jitter += (ms - l).abs(); }
            last_ms = Some(ms);
        }
    };
    loop {
        tokio::select! { biased; _ = ctl.stopped() => break, _ = tick.tick() => {} }
        while let Ok(h) = rx.try_recv() { take(h, &mut now, &mut in_second, &mut all, &mut tot); }
        let t = t0.elapsed().as_secs() as u32;
        if t != now.t {
            close(&mut now, &mut in_second, &mut samples);
            if let Some(why) = p.stop_if.and_then(|s| degraded(&samples, s)) { ctl.stop(&why); break; }
            now = Sample { t, want: rate(t), ..Default::default() };
        }
        if t >= p.limits.secs { break; }
        if tot.bytes >= p.limits.bytes { ctl.stop("the volume limit of the run was reached"); break; }
        // At most a tenth of a second is ever made up for: a pause must not turn into a burst.
        due = (due + last.elapsed().as_secs_f64() * now.want as f64).min((now.want as f64 / 10.0).max(1.0));
        last = Instant::now();
        while due >= 1.0 {
            due -= 1.0;
            let Ok(slot) = slots.clone().try_acquire_owned() else { continue }; // every connection is busy: the shortfall shows in the sample
            n += 1; now.sent += 1; tot.sent += 1;
            let (f, tx) = (one(n), tx.clone());
            tasks.spawn(async move { let h = f.await; drop(slot); let _ = tx.send(h); });
        }
        while tasks.try_join_next().is_some() {}
    }
    tot.secs = t0.elapsed().as_secs_f64();
    if ctl.reason().is_empty() {
        // The last answers, three seconds at most.
        let _ = tokio::time::timeout(Duration::from_secs(3), async { while tasks.join_next().await.is_some() {} }).await;
    }
    tasks.abort_all();
    while let Ok(h) = rx.try_recv() { take(h, &mut now, &mut in_second, &mut all, &mut tot); }
    if now.sent + now.ok + now.errors > 0 { close(&mut now, &mut in_second, &mut samples); }
    all.sort_by(f64::total_cmp);
    (tot.p50, tot.p95, tot.p99, tot.max) = (percentile(&all, 50.0), percentile(&all, 95.0), percentile(&all, 99.0), all.last().copied().unwrap_or(0.0));
    tot.jitter = if all.len() > 1 { jitter / (all.len() - 1) as f64 } else { 0.0 };
    tot.rps = tot.ok as f64 / tot.secs.max(0.001);
    tot.mbps = tot.bytes as f64 * 8.0 / 1e6 / tot.secs.max(0.001);
    (tot, samples)
}

/// Three bad seconds in a row end the run. The first two do not count: connections are being opened.
fn degraded(samples: &[Sample], s: &StopIf) -> Option<String> {
    let last = samples.get(2..)?.last_chunk::<3>()?;
    let (done, bad): (u32, u32) = last.iter().fold((0, 0), |(d, b), x| (d + x.ok + x.errors, b + x.errors));
    if done > 0 && bad as f64 * 100.0 / done as f64 > s.error_pct { return Some(format!("stopped: {:.0} % of errors in three seconds (limit {} %)", bad as f64 * 100.0 / done as f64, s.error_pct)); }
    if last.iter().all(|x| x.p95 > s.p95_ms) { return Some(format!("stopped: p95 latency over {} ms for three seconds", s.p95_ms)); }
    None
}

/// Clients that always connect to the ordered address. HTTP/2 puts everything on one connection, so several are used.
pub fn clients(t: &Target, l: &Load, conns: u32, src: Option<IpAddr>) -> Result<Vec<reqwest::Client>> {
    let n = if l.http == "2" { conns.clamp(1, 10) } else { 1 };
    (0..n).map(|_| {
        let mut b = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).danger_accept_invalid_certs(true)
            .resolve(&t.host, SocketAddr::new(t.ip, t.port)).timeout(Duration::from_secs(10)).local_address(src)
            .pool_max_idle_per_host(if l.reuse { conns as usize } else { 0 }).user_agent(forge_core::ares::BROWSER);
        b = if l.http == "2" { b.http2_prior_knowledge() } else { b.http1_only() };
        Ok(b.build()?)
    }).collect()
}

pub fn url(t: &Target, l: &Load, marker: &str) -> String {
    let size = if l.body > 0 { format!("ares_bytes={}&", l.body) } else { String::new() };
    format!("{}://{}{}?{size}ares={marker}.0", t.scheme, crate::http::authority(t), l.path)
}

pub async fn fetch(c: reqwest::Client, url: String) -> Hit {
    let t0 = Instant::now();
    let r = async {
        let mut r = c.get(url).send().await?;
        let (ok, mut n) = (r.status().is_success() || r.status().is_redirection(), 0u64);
        while let Some(b) = r.chunk().await? { n += b.len() as u64; }
        Ok::<_, reqwest::Error>((ok, n))
    }.await;
    let (ok, n) = r.unwrap_or((false, 0));
    (ok, t0.elapsed().as_secs_f64() * 1000.0, n)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn limits(rps: u32, conns: u32, secs: u32) -> Limits { Limits { rps, conns, secs, bytes: 1 << 20 } }

    #[tokio::test]
    async fn holds_the_rate_and_never_goes_over_it() {
        let ctl = Arc::new(Ctl::new());
        let p = Pace { limits: limits(100, 20, 3), profile: Profile::Constant, curve: &[], stop_if: None, live: true };
        let (t, s) = pace(&ctl, p, |_| async { tokio::time::sleep(Duration::from_millis(20)).await; (true, 20.0, 10) }).await;
        assert!((255..=315).contains(&t.sent), "{t:?}");
        assert!(s.iter().all(|x| x.sent <= 110), "{s:?}");
        assert_eq!(t.sent, t.ok);
        assert_eq!(ctl.samples.lock().unwrap().len(), s.len());
    }
    #[tokio::test]
    async fn requests_in_flight_are_bounded_and_volume_stops_it() {
        let ctl = Arc::new(Ctl::new());
        let p = Pace { limits: limits(100, 2, 2), profile: Profile::Constant, curve: &[], stop_if: None, live: false };
        let (t, _) = pace(&ctl, p, |_| async { tokio::time::sleep(Duration::from_millis(500)).await; (true, 500.0, 0) }).await;
        assert!(t.sent <= 10, "{t:?}");
        let ctl = Arc::new(Ctl::new());
        let p = Pace { limits: limits(100, 10, 10), profile: Profile::Constant, curve: &[], stop_if: None, live: false };
        pace(&ctl, p, |_| async { (true, 1.0, 1 << 18) }).await;
        assert!(ctl.reason().contains("volume"));
    }
    #[tokio::test]
    async fn a_stop_and_a_degraded_service_end_it() {
        let ctl = Arc::new(Ctl::new());
        let c = ctl.clone();
        tokio::spawn(async move { tokio::time::sleep(Duration::from_millis(300)).await; c.stop("button"); c.stop("later"); });
        let t0 = Instant::now();
        let p = Pace { limits: limits(50, 10, 30), profile: Profile::Constant, curve: &[], stop_if: None, live: false };
        pace(&ctl, p, |_| async { tokio::time::sleep(Duration::from_secs(9)).await; (true, 1.0, 0) }).await;
        assert!(t0.elapsed() < Duration::from_secs(1) && ctl.reason() == "button");
        let ctl = Arc::new(Ctl::new());
        let s = StopIf { error_pct: 5.0, p95_ms: 1000.0 };
        let p = Pace { limits: limits(50, 10, 30), profile: Profile::Constant, curve: &[], stop_if: Some(&s), live: false };
        let (t, _) = pace(&ctl, p, |_| async { (false, 1.0, 0) }).await;
        assert!(t.secs < 7.0 && ctl.reason().contains("errors"), "{t:?} {}", ctl.reason());
    }
}
