//! Reads PCAP and PCAPNG. Only what the packets were like is kept (sizes, times, flows, flags): never their
//! content, and addresses become host-1, host-2… What comes out can feed a synthetic load, not a replay.

use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

const MAX_PACKETS: usize = 2_000_000;
/// Seconds of the rate curve that are kept (what an ARES load accepts).
const MAX_CURVE: usize = 600;

struct Packet<'a> { ts: f64, len: usize, link: u32, data: &'a [u8] }

struct Reader<'a> { b: &'a [u8], big: bool }
impl Reader<'_> {
    fn u16(&self, at: usize) -> Result<u16> { let x: [u8; 2] = self.b.get(at..at + 2).context("truncated file")?.try_into()?; Ok(if self.big { u16::from_be_bytes(x) } else { u16::from_le_bytes(x) }) }
    fn u32(&self, at: usize) -> Result<u32> { let x: [u8; 4] = self.b.get(at..at + 4).context("truncated file")?.try_into()?; Ok(if self.big { u32::from_be_bytes(x) } else { u32::from_le_bytes(x) }) }
}

fn packets(b: &[u8]) -> Result<Vec<Packet<'_>>> {
    let magic: [u8; 4] = b.get(..4).context("empty file")?.try_into()?;
    let mut out = Vec::new();
    let classic = match magic { [0xd4, 0xc3, 0xb2, 0xa1] => Some((false, 1e6)), [0xa1, 0xb2, 0xc3, 0xd4] => Some((true, 1e6)), [0x4d, 0x3c, 0xb2, 0xa1] => Some((false, 1e9)), [0xa1, 0xb2, 0x3c, 0x4d] => Some((true, 1e9)), _ => None };
    if let Some((big, unit)) = classic {
        let r = Reader { b, big };
        let (link, mut at) = (r.u32(20)? & 0xffff, 24);
        while at + 16 <= b.len() && out.len() < MAX_PACKETS {
            let (cap, len) = (r.u32(at + 8)? as usize, r.u32(at + 12)? as usize);
            let Some(data) = b.get(at + 16..(at + 16).saturating_add(cap)) else { break }; // cut in the middle of the last packet
            out.push(Packet { ts: r.u32(at)? as f64 + r.u32(at + 4)? as f64 / unit, len, link, data });
            at += 16 + cap;
        }
        return Ok(out);
    }
    ensure!(magic == [0x0a, 0x0d, 0x0d, 0x0a], "this is not a PCAP or PCAPNG file");
    let (mut at, mut big, mut ifaces) = (0, false, Vec::<(u32, f64)>::new());
    while at + 12 <= b.len() && out.len() < MAX_PACKETS {
        if b[at..at + 4] == [0x0a, 0x0d, 0x0d, 0x0a] { big = b[at + 8..at + 12] == [0x1a, 0x2b, 0x3c, 0x4d]; ifaces.clear(); }
        let r = Reader { b, big };
        let (kind, size) = (r.u32(at)?, r.u32(at + 4)? as usize);
        ensure!(size >= 12 && size % 4 == 0, "damaged PCAPNG block");
        if at + size > b.len() { break; }
        match kind {
            1 if size >= 20 => {
                let (mut unit, mut o) = (1e6, at + 16);
                while o + 4 <= at + size - 4 {
                    let (code, n) = (r.u16(o)?, r.u16(o + 2)? as usize);
                    if code == 0 { break; }
                    if code == 9 && n == 1 { let v = *b.get(o + 4).context("truncated file")?; unit = if v & 0x80 != 0 { 2f64.powi((v & 0x7f) as i32) } else { 10f64.powi(v as i32) }; }
                    o += 4 + n.div_ceil(4) * 4;
                }
                ifaces.push((r.u16(at + 8)? as u32, unit));
            }
            6 if size >= 32 => {
                let &(link, unit) = ifaces.get(r.u32(at + 8)? as usize).context("a packet of an unknown interface")?;
                let ts = ((r.u32(at + 12)? as u64) << 32 | r.u32(at + 16)? as u64) as f64 / unit;
                let (cap, len) = (r.u32(at + 20)? as usize, r.u32(at + 24)? as usize);
                if cap <= size - 32 { out.push(Packet { ts, len, link, data: &b[at + 28..at + 28 + cap] }); }
            }
            _ => {}
        }
        at += size;
    }
    Ok(out)
}

struct Seg<'a> { src: IpAddr, dst: IpAddr, proto: u8, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, window: u16, payload: &'a [u8], len: usize }

fn segment(link: u32, d: &[u8]) -> Option<Seg<'_>> {
    let be = |at: usize| Some(u16::from_be_bytes(d.get(at..at + 2)?.try_into().ok()?));
    let mut at = match link {
        1 => { let mut at = 12; while matches!(be(at)?, 0x8100 | 0x88a8) { at += 4; } if !matches!(be(at)?, 0x0800 | 0x86dd) { return None; } at + 2 }
        113 => 16, 276 => 20, 0 => 4, 12 | 14 | 101 | 228 | 229 => 0, _ => return None,
    };
    let (src, dst, proto, end): (IpAddr, IpAddr, u8, usize) = match d.get(at)? >> 4 {
        4 => {
            let h = d.get(at..at + 20)?;
            let (ihl, total) = ((h[0] & 15) as usize * 4, u16::from_be_bytes([h[2], h[3]]) as usize);
            if ihl < 20 || u16::from_be_bytes([h[6], h[7]]) & 0x1fff != 0 { return None; } // a later fragment has no ports
            let r = (<[u8; 4]>::try_from(&h[12..16]).ok()?.into(), <[u8; 4]>::try_from(&h[16..20]).ok()?.into(), h[9], at + if total == 0 { d.len() - at } else { total });
            at += ihl; r
        }
        6 => { // extension headers are not followed: rare, and the packet still counts in the totals
            let h = d.get(at..at + 40)?;
            let r = (<[u8; 16]>::try_from(&h[8..24]).ok()?.into(), <[u8; 16]>::try_from(&h[24..40]).ok()?.into(), h[6], at + 40 + u16::from_be_bytes([h[4], h[5]]) as usize);
            at += 40; r
        }
        _ => return None,
    };
    let mut s = Seg { src, dst, proto, sport: 0, dport: 0, seq: 0, ack: 0, flags: 0, window: 0, payload: &[], len: 0 };
    if proto == 6 || proto == 17 {
        (s.sport, s.dport) = (be(at)?, be(at + 2)?);
        let head = if proto == 17 { 8 } else {
            let h = d.get(at..at + 20)?;
            (s.seq, s.ack, s.flags, s.window) = (u32::from_be_bytes(h[4..8].try_into().ok()?), u32::from_be_bytes(h[8..12].try_into().ok()?), h[13], u16::from_be_bytes([h[14], h[15]]));
            (h[12] >> 4) as usize * 4
        };
        s.len = end.saturating_sub(at + head);
        s.payload = d.get(at + head..end.min(d.len())).unwrap_or(&[]);
    }
    Some(s)
}

type Key = (IpAddr, u16, IpAddr, u16, u8);
#[derive(Default)]
struct Flow { a: String, b: String, packets: u64, bytes: u64, first: f64, last: f64, rst: bool }

pub fn summary(file: &[u8]) -> Result<Value> {
    let all = packets(file)?;
    if all.is_empty() { bail!("no packets in the file"); }
    let t0 = all.iter().map(|p| p.ts).fold(f64::MAX, f64::min);
    let secs = all.iter().map(|p| p.ts).fold(0.0, f64::max) - t0;
    let mut hosts: HashMap<IpAddr, usize> = HashMap::new();
    let mut flows: HashMap<Key, Flow> = HashMap::new();
    let (mut protos, mut sizes): (BTreeMap<&str, u64>, [u64; 5]) = (BTreeMap::new(), [0; 5]);
    let (mut syn, mut rtt, mut seen): (HashMap<Key, (u32, f64)>, Vec<f64>, HashSet<(Key, u32, usize)>) = Default::default();
    let (mut retrans, mut resets, mut zero, mut unread, mut data) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let span = (secs as usize + 1).min(MAX_CURVE);
    let (mut requests, mut opened, mut bits) = (vec![0u32; span], vec![0u32; span], vec![0u64; span]);
    for p in &all {
        let sec = (p.ts - t0) as usize;
        if let Some(b) = bits.get_mut(sec) { *b += p.len as u64 * 8; }
        sizes[match p.len { 0..=127 => 0, 128..=511 => 1, 512..=1023 => 2, 1024..=1518 => 3, _ => 4 }] += 1;
        let Some(s) = segment(p.link, p.data) else { unread += 1; continue };
        *protos.entry(match s.proto { 6 => "TCP", 17 => "UDP", 1 | 58 => "ICMP", _ => "other" }).or_default() += 1;
        let mut name = |ip| { let n = hosts.len() + 1; format!("host-{}", hosts.entry(ip).or_insert(n)) };
        let (a, b) = (name(s.src), name(s.dst));
        let (out, back): (Key, Key) = ((s.src, s.sport, s.dst, s.dport, s.proto), (s.dst, s.dport, s.src, s.sport, s.proto));
        let key = if flows.contains_key(&back) { back } else { out };
        let f = flows.entry(key).or_insert_with(|| Flow { a: format!("{a}:{}", s.sport), b: format!("{b}:{}", s.dport), first: p.ts, ..Default::default() });
        f.packets += 1; f.bytes += p.len as u64; f.last = p.ts;
        if s.proto != 6 { continue; }
        let (is_syn, is_ack) = (s.flags & 2 != 0, s.flags & 16 != 0);
        if s.flags & 4 != 0 { resets += 1; f.rst = true; } else if s.window == 0 { zero += 1; }
        if is_syn && !is_ack { if syn.insert(out, (s.seq, p.ts)).is_none_or(|(q, _)| q != s.seq) { if let Some(c) = opened.get_mut(sec) { *c += 1; } } else { retrans += 1; } }
        if is_syn && is_ack { if let Some((q, t)) = syn.get(&back) { if q.wrapping_add(1) == s.ack { rtt.push((p.ts - t) * 1000.0); } } }
        if s.len > 0 {
            data += 1;
            if !seen.insert((out, s.seq, s.len)) { retrans += 1; }
            else if [&b"GET "[..], b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS "].iter().any(|m| s.payload.starts_with(m)) { if let Some(c) = requests.get_mut(sec) { *c += 1; } }
        }
    }
    rtt.sort_by(f64::total_cmp);
    let bytes: u64 = all.iter().map(|p| p.len as u64).sum();
    let mut top: Vec<_> = flows.iter().collect();
    top.sort_by_key(|(_, f)| std::cmp::Reverse(f.bytes));
    let http: u32 = requests.iter().sum();
    let r1 = |x: f64| (x * 10.0).round() / 10.0;
    Ok(json!({
        "packets": all.len(), "bytes": bytes, "secs": r1(secs), "mbps": r1(bytes as f64 * 8.0 / 1e6 / secs.max(0.001)), "hosts": hosts.len(), "unread": unread, "protocols": protos,
        "sizes": [["under 128", sizes[0]], ["128 to 511", sizes[1]], ["512 to 1023", sizes[2]], ["1024 to 1518", sizes[3]], ["over 1518", sizes[4]]],
        "tcp": {"opened": opened.iter().map(|x| *x as u64).sum::<u64>(), "retransmitted": retrans, "retransmitted_pct": r1(retrans as f64 * 100.0 / data.max(1) as f64), "resets": resets, "zero_window": zero,
            "handshake_p50": r1(crate::ares::percentile(&rtt, 50.0)), "handshake_p95": r1(crate::ares::percentile(&rtt, 95.0))},
        "http_requests": http, "flows": flows.len(),
        "top": top.iter().take(50).map(|(k, f)| json!({"a": f.a, "b": f.b, "proto": match k.4 { 6 => "TCP", 17 => "UDP", _ => "other" }, "packets": f.packets, "bytes": f.bytes, "secs": r1(f.last - f.first), "reset": f.rst})).collect::<Vec<_>>(),
        // Encrypted traffic shows no requests: then the connections opened are the shape.
        "curve_of": if http > 0 { "HTTP requests" } else { "new TCP connections" }, "curve": if http > 0 { requests } else { opened },
        "mbps_curve": bits.iter().map(|b| r1(*b as f64 / 1e6)).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(src: u8, sport: u16, dst: u8, dport: u16, seq: u32, ack: u32, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p.extend([8, 0, 0x45, 0]); p.extend(((40 + body.len()) as u16).to_be_bytes()); p.extend([0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, src, 10, 0, 0, dst]);
        p.extend(sport.to_be_bytes()); p.extend(dport.to_be_bytes()); p.extend(seq.to_be_bytes()); p.extend(ack.to_be_bytes());
        p.extend([0x50, flags, 1, 0, 0, 0, 0, 0]); p.extend(body); p
    }
    fn talk() -> Vec<(u32, u32, Vec<u8>)> {
        let get = b"GET /secret-path HTTP/1.1\r\n\r\n";
        vec![(0, 0, tcp(1, 5000, 2, 80, 10, 0, 2, b"")), (0, 4000, tcp(2, 80, 1, 5000, 90, 11, 18, b"")), (0, 5000, tcp(1, 5000, 2, 80, 11, 91, 24, get)),
             (1, 0, tcp(1, 5000, 2, 80, 11, 91, 24, get)), (2, 0, tcp(2, 80, 1, 5000, 91, 40, 4, b""))]
    }
    fn check(v: &Value) {
        assert_eq!((v["packets"].as_u64(), v["flows"].as_u64(), v["http_requests"].as_u64()), (Some(5), Some(1), Some(1)), "{v}");
        assert_eq!((v["tcp"]["retransmitted"].as_u64(), v["tcp"]["resets"].as_u64(), v["tcp"]["opened"].as_u64()), (Some(1), Some(1), Some(1)));
        assert_eq!((v["tcp"]["handshake_p50"].as_f64(), &v["curve"]), (Some(4.0), &json!([1, 0, 0])));
        let s = v.to_string();
        assert!(!s.contains("secret-path") && !s.contains("10.0.0."), "content or addresses kept: {s}");
    }
    #[test]
    fn classic_pcap() {
        let mut f = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0];
        for (s, us, p) in talk() { for x in [1000 + s, us, p.len() as u32, p.len() as u32] { f.extend(x.to_le_bytes()); } f.extend(p); }
        check(&summary(&f).unwrap());
        f.truncate(f.len() - 3); // a capture that was cut keeps what is whole
        assert_eq!(summary(&f).unwrap()["packets"], 4);
    }
    #[test]
    fn pcapng() {
        let block = |kind: u32, body: Vec<u8>| { let n = (body.len().div_ceil(4) * 4 + 12) as u32; let mut b = kind.to_le_bytes().to_vec(); b.extend(n.to_le_bytes()); b.extend(&body); b.resize(n as usize - 4, 0); b.extend(n.to_le_bytes()); b };
        let mut f = block(0x0a0d0d0a, vec![0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255]);
        f.extend(block(1, vec![1, 0, 0, 0, 0, 0, 0, 0]));
        for (s, us, p) in talk() {
            let ts = (1000 + s as u64) * 1_000_000 + us as u64;
            let mut b = vec![0; 4]; for x in [(ts >> 32) as u32, ts as u32, p.len() as u32, p.len() as u32] { b.extend(x.to_le_bytes()); } b.extend(p);
            f.extend(block(6, b));
        }
        check(&summary(&f).unwrap());
    }
    #[test]
    fn rubbish() { for b in [&b""[..], b"GIF89a", &[0xd4, 0xc3, 0xb2, 0xa1], &[0x0a, 0x0d, 0x0d, 0x0a, 1, 0, 0, 0, 0, 0, 0, 0]] { assert!(summary(b).is_err()); } }
}
