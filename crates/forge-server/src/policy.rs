//! Password policy (VEYRS model, Settings › Access › Password policy): one
//! installation-wide rule set in setting `auth.password_policy`. Applies to LOCAL
//! accounts only: directory (LDAP/AD/RADIUS) passwords live in the directory and
//! service accounts have none. Every broken rule is reported, not only the first.

use crate::state::{set_setting, setting};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

pub const KEY: &str = "auth.password_policy";
pub const FLOOR: usize = 12;
pub const MAX_LENGTH: usize = 128;
pub const HISTORY_MAX: usize = 24;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub min_length: usize,
    pub require_upper: bool,
    pub require_lower: bool,
    pub require_digit: bool,
    pub require_symbol: bool,
    pub forbid_personal: bool,
    /// Previous passwords that may not be reused (0 = no history).
    pub history: usize,
    /// Days a local password lives (0 = never expires).
    pub max_age_days: i64,
    /// Profile warns this many days before expiry.
    pub warn_days: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self { min_length: FLOOR, require_upper: false, require_lower: false, require_digit: false, require_symbol: false,
               forbid_personal: true, history: 0, max_age_days: 0, warn_days: 14 }
    }
}

impl Policy {
    /// Bounds: never below the 12-char floor, history ≤ 24, age ≤ 10 years.
    pub fn clamped(mut self) -> Self {
        self.min_length = self.min_length.clamp(FLOOR, MAX_LENGTH);
        self.history = self.history.min(HISTORY_MAX);
        self.max_age_days = self.max_age_days.clamp(0, 3650);
        self.warn_days = self.warn_days.clamp(0, 90);
        self
    }

    pub fn describe(&self) -> Vec<String> {
        let mut r = vec![format!("at least {} characters", self.min_length)];
        let kinds: Vec<&str> = [(self.require_upper, "an upper-case letter"), (self.require_lower, "a lower-case letter"), (self.require_digit, "a digit"), (self.require_symbol, "a symbol")]
            .iter().filter(|k| k.0).map(|k| k.1).collect();
        if !kinds.is_empty() { r.push(format!("at least {}", kinds.join(", "))); }
        if self.forbid_personal { r.push("not your user name or display name".into()); }
        if self.history > 0 { r.push(format!("not one of your last {} passwords", self.history)); }
        if self.max_age_days > 0 { r.push(format!("changed every {} days", self.max_age_days)); }
        r
    }

    /// Rules that need no database (length, classes, personal tokens).
    pub fn check_text(&self, pw: &str, personal: &[&str]) -> Vec<String> {
        let mut p = vec![];
        let n = pw.chars().count();
        if n < self.min_length { p.push(format!("it must be at least {} characters long", self.min_length)); }
        if n > MAX_LENGTH { p.push(format!("it must be at most {MAX_LENGTH} characters long")); }
        if self.require_upper && !pw.chars().any(|c| c.is_uppercase()) { p.push("it must contain an upper-case letter".into()); }
        if self.require_lower && !pw.chars().any(|c| c.is_lowercase()) { p.push("it must contain a lower-case letter".into()); }
        if self.require_digit && !pw.chars().any(|c| c.is_ascii_digit()) { p.push("it must contain a digit".into()); }
        if self.require_symbol && !pw.chars().any(|c| !c.is_alphanumeric()) { p.push("it must contain a symbol".into()); }
        if self.forbid_personal {
            let low = pw.to_lowercase();
            // Tokens shorter than 3 chars would forbid half the alphabet.
            if personal.iter().flat_map(|s| s.to_lowercase().split(|c: char| !c.is_alphanumeric()).map(str::to_string).collect::<Vec<_>>())
                .any(|t| t.chars().count() >= 3 && low.contains(&t)) {
                p.push("it must not contain your user name or display name".into());
            }
        }
        p
    }

    pub fn expired(&self, changed_at: Option<chrono::DateTime<chrono::Utc>>) -> bool {
        self.max_age_days > 0 && changed_at.is_some_and(|c| c + chrono::Duration::days(self.max_age_days) < chrono::Utc::now())
    }
}

pub async fn load(db: &PgPool) -> Policy {
    setting(db, KEY).await.and_then(|v| serde_json::from_value::<Policy>(v).ok()).unwrap_or_default().clamped()
}

pub async fn save(db: &PgPool, p: &Policy) -> anyhow::Result<()> {
    set_setting(db, KEY, serde_json::to_value(p)?).await?;
    // Age clocks start now for accounts that never changed their password under a policy.
    if p.max_age_days > 0 {
        sqlx::query("UPDATE users SET password_changed_at=now() WHERE password_changed_at IS NULL AND auth_source='local' AND kind='human'").execute(db).await?;
    }
    Ok(())
}

/// Full check for `user` (None = a new account): text rules + history.
pub async fn validate(db: &PgPool, p: &Policy, user: Option<Uuid>, username: &str, display: &str, pw: &str) -> Result<(), String> {
    let mut problems = p.check_text(pw, &[username, display]);
    if let (Some(id), true) = (user, p.history > 0) {
        let (cur, hist): (String, Vec<String>) = sqlx::query_as("SELECT password_hash, password_history FROM users WHERE id=$1").bind(id).fetch_one(db).await.map_err(|e| e.to_string())?;
        if std::iter::once(&cur).chain(hist.iter()).take(p.history).any(|h| crate::auth::verify_password(h, pw)) {
            problems.push(format!("it must not be one of your last {} passwords", p.history));
        }
    }
    if problems.is_empty() { Ok(()) } else { Err(format!("password refused: {}", problems.join("; "))) }
}

/// Store a new password (old hash kept in the history the policy asks for).
/// `must_change` = an administrator set it: the owner must choose their own at next sign-in.
pub async fn set_password(db: &PgPool, p: &Policy, user: Uuid, pw: &str, must_change: bool) -> anyhow::Result<String> {
    let hash = crate::auth::hash_password(pw)?;
    let name: String = sqlx::query_scalar(
        "UPDATE users SET password_history = CASE WHEN $3 > 0 THEN (ARRAY[password_hash] || password_history)[1:$3] ELSE '{}' END,
         password_hash=$2, password_changed_at=now(), password_must_change=$4 WHERE id=$1 RETURNING username")
        .bind(user).bind(&hash).bind(p.history as i32).bind(must_change).fetch_one(db).await?;
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rules_bounds_and_expiry() {
        let p = Policy { min_length: 3, history: 99, max_age_days: -5, ..Default::default() }.clamped();
        assert_eq!((p.min_length, p.history, p.max_age_days), (FLOOR, HISTORY_MAX, 0), "floor and caps hold");
        let strict = Policy { require_upper: true, require_lower: true, require_digit: true, require_symbol: true, ..Default::default() };
        let all = strict.check_text("short", &[]);
        assert_eq!(all.len(), 4, "every broken rule is listed: {all:?}");
        assert!(strict.check_text("Correct-Horse-9-battery", &[]).is_empty());
        assert!(!strict.check_text("Alice-Horse-9-battery", &["alice", ""]).is_empty(), "user name inside the password");
        assert!(Policy::default().check_text("ab-correct-horse-battery", &["ab"]).is_empty(), "2-char tokens are ignored");
        assert!(!Policy::default().check_text(&"x".repeat(129), &[]).is_empty());
        let aged = Policy { max_age_days: 30, ..Default::default() };
        assert!(aged.expired(Some(chrono::Utc::now() - chrono::Duration::days(31))));
        assert!(!aged.expired(Some(chrono::Utc::now() - chrono::Duration::days(29))));
        assert!(!aged.expired(None) && !Policy::default().expired(Some(chrono::Utc::now() - chrono::Duration::days(9999))));
    }
}
