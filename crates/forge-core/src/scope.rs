//! Engagement scope: the authorisation boundary for every manual/automated test.
//!
//! A target (host + port) is in scope only when at least one `include` rule matches
//! AND no `exclude` rule matches — default deny, excludes always win. This is pure
//! logic so the execution layer (proxy addon, tool runner, PoC sender) can call it on
//! the *resolved* destination, not on a user-supplied string, and so it is unit-tested.
//!
//! Host patterns: `*` (any), an exact host/IP, a domain suffix (`.example.com`, matches
//! the apex and any sub-domain), or a CIDR (`10.20.30.0/24`, `fd00:20::/64`). Ports: `*` or a
//! list of numbers and ranges (`80,443,8000-8100`).

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Include,
    Exclude,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "include" => Some(Kind::Include),
            "exclude" => Some(Kind::Exclude),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Include => "include",
            Kind::Exclude => "exclude",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub kind: Kind,
    /// Lower-cased host pattern (see module docs).
    pub host: String,
    /// `*` or a comma list of ports/ranges.
    pub ports: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// An include matched and no exclude did.
    Allowed,
    /// An exclude matched: never test, even if an include also matches.
    Excluded(String),
    /// No include rule matched: not authorised.
    NotListed,
}

impl Decision {
    pub fn allowed(&self) -> bool {
        matches!(self, Decision::Allowed)
    }
    /// Why a destination was refused (for the audit trail and the AI explanation).
    pub fn reason(&self) -> String {
        match self {
            Decision::Allowed => "in scope".into(),
            Decision::Excluded(r) => format!("excluded by scope rule: {r}"),
            Decision::NotListed => "destination is not in the engagement scope".into(),
        }
    }
}

/// Validate a rule as typed by the operator; returns the normalised (host, ports) or an error.
pub fn normalise(host: &str, ports: &str) -> Result<(String, String), String> {
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("host pattern is empty or too long".into());
    }
    // Syntactic checks per pattern form.
    if host != "*" {
        if host.contains('/') {
            parse_cidr(&host).ok_or_else(|| format!("invalid network '{host}'"))?;
        } else {
            let label = host.strip_prefix('.').unwrap_or(&host);
            if label.is_empty() || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':') {
                return Err(format!("invalid host pattern '{host}'"));
            }
        }
    }
    let ports = ports.trim();
    let ports = if ports.is_empty() { "*" } else { ports };
    if ports != "*" {
        for p in ports.split(',') {
            parse_port_spec(p.trim()).ok_or_else(|| format!("invalid port '{p}'"))?;
        }
    }
    Ok((host, ports.to_string()))
}

/// Everything, or a network larger than a /8 (IPv6: a /32): an include rule like that authorises half the Internet.
pub fn is_wide(host: &str) -> bool {
    host == "*" || parse_cidr(host).is_some_and(|(net, len)| len < if net.is_ipv4() { 8 } else { 32 })
}

/// Decide whether `host:port` is authorised by the engagement's rules.
pub fn decide(rules: &[Rule], host: &str, port: u16) -> Decision {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    // Excludes win, scanned first.
    for r in rules.iter().filter(|r| r.kind == Kind::Exclude) {
        if host_matches(&r.host, &host) && port_matches(&r.ports, port) {
            return Decision::Excluded(format!("{} {}", r.host, r.ports));
        }
    }
    for r in rules.iter().filter(|r| r.kind == Kind::Include) {
        if host_matches(&r.host, &host) && port_matches(&r.ports, port) {
            return Decision::Allowed;
        }
    }
    Decision::NotListed
}

/// Decide on a real destination: the host asked for and the address it resolves to (`ip` may be empty
/// when it is unknown). An address equal to the host needs no second check.
///
/// Strict (`by_name` = false): both must be in scope. By name: the host is enough, for targets whose
/// address changes (a CDN), but an excluded address is still refused, and so is a private or
/// loopback one that no rule lists: whoever runs that DNS zone could point it at our own network.
pub fn decide_destination(rules: &[Rule], host: &str, ip: &str, port: u16, by_name: bool) -> Result<(), String> {
    let refuse = |id: &str, d: &Decision| Err(format!("{id}:{port} — {}", d.reason()));
    let d = decide(rules, host, port);
    if !d.allowed() {
        return refuse(host, &d);
    }
    if ip.is_empty() || ip == host {
        return Ok(());
    }
    match decide(rules, ip, port) {
        Decision::Allowed => Ok(()),
        Decision::NotListed if by_name && is_public_ipv4(ip) => Ok(()),
        Decision::NotListed if by_name => Err(format!("{host} resolves to {ip}, which is not a public IPv4 address: add it to the scope if it belongs to the engagement")),
        Decision::NotListed => Err(format!("{host} resolves to {ip}:{port}, which is not in the engagement scope")),
        d => refuse(ip, &d),
    }
}

fn is_public_ipv4(ip: &str) -> bool {
    let Ok(a) = ip.parse::<std::net::Ipv4Addr>() else { return false };
    let o = a.octets();
    !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || o[0] == 0 || o[0] >= 240 || (o[0] == 100 && o[1] & 0xc0 == 64))
}

fn host_matches(pat: &str, host: &str) -> bool {
    if pat == "*" {
        return true;
    }
    if pat.contains('/') {
        return host.parse().is_ok_and(|ip| in_network(pat, ip));
    }
    // One IPv6 address has many spellings.
    if let (Ok(a), Ok(b)) = (pat.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        return a == b;
    }
    if let Some(suffix) = pat.strip_prefix('.') {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    host == pat
}

fn port_matches(spec: &str, port: u16) -> bool {
    if spec == "*" {
        return true;
    }
    spec.split(',').filter_map(|p| parse_port_spec(p.trim())).any(|(lo, hi)| port >= lo && port <= hi)
}

/// A single port (`80`) or an inclusive range (`8000-8100`).
fn parse_port_spec(s: &str) -> Option<(u16, u16)> {
    if let Some((a, b)) = s.split_once('-') {
        let (lo, hi) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        if lo == 0 || hi == 0 || lo > hi {
            return None;
        }
        Some((lo, hi))
    } else {
        let p: u16 = s.parse().ok()?;
        if p == 0 { None } else { Some((p, p)) }
    }
}

/// Is `ip` inside `net/len`? The two must be of the same family.
pub fn in_network(cidr: &str, ip: IpAddr) -> bool {
    let bits = |a: IpAddr| match a { IpAddr::V4(a) => (a.to_bits() as u128) << 96, IpAddr::V6(a) => a.to_bits() };
    let Some((net, len)) = parse_cidr(cidr) else { return false };
    net.is_ipv4() == ip.is_ipv4() && (len == 0 || (bits(net) ^ bits(ip)) >> (128 - len as u32) == 0)
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (net, len) = s.split_once('/')?;
    let (net, len) = (net.parse::<IpAddr>().ok()?, len.parse::<u8>().ok()?);
    (len <= if net.is_ipv4() { 32 } else { 128 }).then_some((net, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(kind: Kind, host: &str, ports: &str) -> Rule {
        Rule { kind, host: host.to_string(), ports: ports.to_string() }
    }

    #[test]
    fn default_deny_and_includes() {
        let rules = vec![r(Kind::Include, "10.20.30.0/24", "*")];
        assert_eq!(decide(&rules, "10.20.30.41", 5020), Decision::Allowed);
        assert_eq!(decide(&rules, "10.0.1.5", 80), Decision::NotListed);
        assert_eq!(decide(&[], "10.20.30.41", 80), Decision::NotListed, "no rules = deny");
    }

    #[test]
    fn wide_includes() {
        for w in ["*", "0.0.0.0/0", "10.0.0.0/7"] { assert!(is_wide(w), "{w}"); }
        for w in ["::/0", "2000::/3"] { assert!(is_wide(w), "{w}"); }
        for n in ["fd00:20::/64", "10.0.0.0/8", "10.20.30.1", "app.example.com", ".example.com"] { assert!(!is_wide(n), "{n}"); }
    }

    #[test]
    fn ipv6_networks() {
        let rules = vec![r(Kind::Include, "fd00:20::/64", "443"), r(Kind::Exclude, "fd00:20::1", "*")];
        assert_eq!(decide(&rules, "fd00:20::5", 443), Decision::Allowed);
        assert_eq!(decide(&rules, "fd00:20:0:1::5", 443), Decision::NotListed, "the next /64");
        assert!(matches!(decide(&rules, "fd00:20:0:0:0:0:0:1", 443), Decision::Excluded(_)), "another spelling of the excluded address");
        assert!(!in_network("0.0.0.0/0", "fd00::1".parse().unwrap()) && !in_network("::/0", "192.0.2.1".parse().unwrap()));
        assert!(in_network("10.20.30.128/25", "10.20.30.200".parse().unwrap()) && !in_network("10.20.30.128/25", "10.20.30.100".parse().unwrap()));
        assert!(normalise("fd00:20::/64", "*").is_ok() && normalise("fd00:20::/129", "*").is_err());
    }

    #[test]
    fn excludes_always_win() {
        let rules = vec![r(Kind::Include, "10.20.30.0/24", "*"), r(Kind::Exclude, "10.20.30.1", "*")];
        assert!(matches!(decide(&rules, "10.20.30.1", 443), Decision::Excluded(_)));
        assert_eq!(decide(&rules, "10.20.30.2", 443), Decision::Allowed);
    }

    #[test]
    fn domain_suffix_and_exact() {
        let rules = vec![r(Kind::Include, ".example.com", "443")];
        assert_eq!(decide(&rules, "app.example.com", 443), Decision::Allowed);
        assert_eq!(decide(&rules, "example.com", 443), Decision::Allowed);
        assert_eq!(decide(&rules, "notexample.com", 443), Decision::NotListed);
        assert_eq!(decide(&rules, "app.example.com", 80), Decision::NotListed, "port not allowed");
        assert_eq!(decide(&rules, "app.example.com.", 443), Decision::Allowed, "trailing dot ignored");
        let exact = vec![r(Kind::Include, "host.example.com", "*")];
        assert_eq!(decide(&exact, "sub.host.example.com", 80), Decision::NotListed, "exact is not a suffix");
    }

    #[test]
    fn ports_lists_and_ranges() {
        let rules = vec![r(Kind::Include, "*", "80,443,8000-8100")];
        assert_eq!(decide(&rules, "anything", 8050), Decision::Allowed);
        assert_eq!(decide(&rules, "anything", 8443), Decision::NotListed);
        assert_eq!(decide(&rules, "anything", 80), Decision::Allowed);
    }

    #[test]
    fn address_check_strict_and_by_name() {
        let ok = |rules: &[Rule], ip: &str, by_name| decide_destination(rules, "app.example.com", ip, 443, by_name).is_ok();
        let name = vec![r(Kind::Include, "app.example.com", "443")];
        assert!(!ok(&name, "104.16.1.1", false), "strict: the address must be listed too");
        assert!(ok(&name, "104.16.1.1", true), "by name: a public address is fine");
        for ip in ["10.20.30.248", "127.0.0.1", "169.254.169.254", "172.16.5.2", "100.64.0.1", "0.0.0.0", "::1", "::ffff:10.20.30.1"] {
            assert!(!ok(&name, ip, true), "by name: {ip} must be listed");
        }
        let both = vec![r(Kind::Include, "app.example.com", "443"), r(Kind::Include, "10.20.30.248", "443")];
        assert!(ok(&both, "10.20.30.248", false) && ok(&both, "10.20.30.248", true));
        let excl = vec![r(Kind::Include, "app.example.com", "443"), r(Kind::Exclude, "104.16.0.0/16", "*")];
        assert!(!ok(&excl, "104.16.1.1", true), "an excluded address always loses");
        assert!(decide_destination(&name, "other.example.com", "104.16.1.1", 443, true).is_err(), "the name itself must be in scope");
        assert!(decide_destination(&[r(Kind::Include, "10.20.30.5", "*")], "10.20.30.5", "10.20.30.5", 443, false).is_ok());
    }

    #[test]
    fn normalise_rejects_garbage() {
        assert!(normalise("10.20.30.0/24", "80,443").is_ok());
        assert!(normalise("  .Example.COM ", "").is_ok(), "empty ports -> *, host lower-cased");
        assert_eq!(normalise(".Example.COM", "").unwrap(), (".example.com".into(), "*".into()));
        assert!(normalise("10.20.30.0/40", "*").is_err(), "bad prefix length");
        assert!(normalise("host", "0").is_err(), "port 0");
        assert!(normalise("host", "90-80").is_err(), "reversed range");
        assert!(normalise("", "*").is_err());
    }
}
