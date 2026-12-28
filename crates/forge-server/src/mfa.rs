//! Two-factor authentication (TOTP, RFC 6238: HMAC-SHA1, 6 digits, 30 s steps)
//! and trusted hosts (per-user CIDR allowlist checked at sign-in and on API tokens).

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use rand::RngCore;
use std::net::IpAddr;

pub const STEP: u64 = 30;
pub const MAX_TRUSTED_HOSTS: usize = 16;

pub fn new_secret() -> Vec<u8> {
    let mut b = vec![0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// RFC 4648 base32 without padding (what authenticator apps expect).
pub fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        buf = ((buf << 8) | b as u32) & 0xffff; // never more than 12 pending bits
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 { out.push(A[((buf << (5 - bits)) & 31) as usize] as char); }
    out
}

pub fn code_at(secret: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0xf) as usize;
    u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]) % 1_000_000
}

/// The step `code` matches within ±1 step of `now` (clock drift) and newer than
/// `last_step` (a code is accepted once). The caller stores the returned step.
pub fn verify(secret: &[u8], code: &str, now_unix: u64, last_step: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let want: u32 = code.parse().ok()?;
    let cur = now_unix / STEP;
    [cur.saturating_sub(1), cur, cur + 1].into_iter().find(|&s| s as i64 > last_step && code_at(secret, s) == want).map(|s| s as i64)
}

pub fn otpauth_uri(username: &str, secret: &[u8]) -> String {
    format!("otpauth://totp/FORGE:{}?secret={}&issuer=FORGE&algorithm=SHA1&digits=6&period=30", crate::state::urlenc(username), base32(secret))
}

/// Inline SVG (black on white with quiet zone: scans in both themes).
pub fn qr_svg(data: &str) -> String {
    qrcode::QrCode::new(data.as_bytes())
        .map(|c| c.render::<qrcode::render::svg::Color>().min_dimensions(180, 180).quiet_zone(true).build())
        .unwrap_or_default()
}

// ------------------------------------------------------------ trusted hosts ---

/// `a.b.c.d`, `a.b.c.d/n`, IPv6 likewise. Returns the canonical `ip/prefix`.
pub fn parse_cidr(s: &str) -> Option<String> {
    let s = s.trim();
    let (a, p) = match s.split_once('/') { Some((a, p)) => (a, Some(p)), None => (s, None) };
    let ip: IpAddr = a.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let p = match p { Some(p) => p.trim().parse::<u8>().ok().filter(|&p| p <= max)?, None => max };
    Some(format!("{ip}/{p}"))
}

pub fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, p)) = cidr.split_once('/').and_then(|(a, p)| Some((a.parse::<IpAddr>().ok()?, p.parse::<u32>().ok()?))) else { return false };
    let ip = match ip { IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip), v4 => v4 };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) if p <= 32 => { let m = u32::MAX.checked_shl(32 - p).unwrap_or(0); u32::from(a) & m == u32::from(n) & m }
        (IpAddr::V6(a), IpAddr::V6(n)) if p <= 128 => { let m = u128::MAX.checked_shl(128 - p).unwrap_or(0); u128::from(a) & m == u128::from(n) & m }
        _ => false,
    }
}

/// Empty list = any source. A non-empty list refuses an unknown source.
pub fn host_allowed(list: &[String], ip: Option<IpAddr>) -> bool {
    list.is_empty() || ip.is_some_and(|ip| list.iter().any(|c| in_cidr(ip, c)))
}

/// nginx sets X-Real-IP; the router drops the header when anyone else sends it (`web::real_ip_from_proxy_only`).
pub fn client_ip(h: &HeaderMap) -> Option<IpAddr> {
    h.get("x-real-ip")?.to_str().ok()?.trim().parse().ok()
}

/// Textarea input (one per line or comma separated) -> canonical list, or the bad entry.
pub fn parse_host_list(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw.split(|c| c == '\n' || c == ',' || c == ';').map(str::trim).filter(|s| !s.is_empty()) {
        let c = parse_cidr(item).ok_or_else(|| format!("{item} is not an IP address or CIDR"))?;
        if !out.contains(&c) { out.push(c); }
    }
    if out.len() > MAX_TRUSTED_HOSTS { return Err(format!("at most {MAX_TRUSTED_HOSTS} entries")); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_rfc6238_vectors_and_replay() {
        let k = b"12345678901234567890";
        // RFC 6238 appendix B (SHA1), last 6 of the 8 digits
        assert_eq!(code_at(k, 59 / 30), 287082);
        assert_eq!(code_at(k, 1111111109 / 30), 81804);
        assert_eq!(code_at(k, 1234567890 / 30), 5924);
        assert_eq!(verify(k, "287 082", 59, 0), Some(1));
        assert_eq!(verify(k, "287082", 59, 1), None, "same step twice");
        assert_eq!(verify(k, "287082", 59 + 30, 0), Some(1), "one step of drift");
        assert_eq!(verify(k, "287082", 59 + 90, 0), None, "too old");
        assert_eq!(verify(k, "28708", 59, 0), None);
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(k), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn trusted_hosts() {
        assert_eq!(parse_cidr("10.20.30.5"), Some("10.20.30.5/32".into()));
        assert_eq!(parse_cidr(" 10.20.30.0/24 "), Some("10.20.30.0/24".into()));
        assert_eq!(parse_cidr("10.20.30.0/33"), None);
        assert_eq!(parse_cidr("nope"), None);
        let l = parse_host_list("10.20.30.0/24\n192.168.7.9, 2001:db8::/32").unwrap();
        assert_eq!(l.len(), 3);
        assert!(host_allowed(&l, "10.20.30.77".parse().ok()));
        assert!(host_allowed(&l, "::ffff:10.20.30.77".parse().ok()), "v4-mapped");
        assert!(host_allowed(&l, "2001:db8::1".parse().ok()));
        assert!(!host_allowed(&l, "10.0.1.1".parse().ok()));
        assert!(!host_allowed(&l, None), "unknown source refused when a list exists");
        assert!(host_allowed(&[], None), "empty list = any");
        assert!(host_allowed(&["0.0.0.0/0".into()], "8.8.8.8".parse().ok()));
        assert!(parse_host_list("1.2.3.4, x").is_err());
    }
}
