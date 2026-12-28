//! Secret redaction applied to every piece of context before it reaches an AI
//! provider (and to error strings before they are stored/logged).

use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static [Regex] {
    static P: OnceLock<Vec<Regex>> = OnceLock::new();
    P.get_or_init(|| {
        [
            r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}",
            r#"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization)\b(\s*["']?\s*[:=]\s*["']?)[^\s"',}]+"#,
            r"\bfmk_[A-Za-z0-9_]{8,}",
            r"\bforge_[A-Za-z0-9]{8,}_[A-Za-z0-9]{8,}",
            r"\bsk-(ant-)?[A-Za-z0-9_-]{16,}",
            r"\bAKIA[0-9A-Z]{16}\b",
        ]
        .iter()
        .map(|p| Regex::new(p).unwrap())
        .collect()
    })
}

/// Returns the redacted text and how many secrets were removed.
pub fn redact(text: &str) -> (String, usize) {
    let mut out = text.to_string();
    let mut n = 0;
    for (i, re) in patterns().iter().enumerate() {
        n += re.find_iter(&out).count();
        out = if i == 2 { re.replace_all(&out, "$1$2[REDACTED]").into_owned() } else { re.replace_all(&out, "[REDACTED]").into_owned() };
    }
    (out, n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts_common_secrets() {
        let (o, n) = redact("password=hunter2 Authorization: Bearer abcdefghijkl sk-ant-0123456789abcdefXYZ fmk_abc_defghijklmn");
        assert!(!o.contains("hunter2") && !o.contains("abcdefghijkl") && !o.contains("0123456789abcdef") && !o.contains("defghijklmn"), "{o}");
        assert!(n >= 4);
        assert_eq!(redact("union select 1").1, 0);
    }
}
