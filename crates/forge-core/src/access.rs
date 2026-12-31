//! Access levels and the permission catalog.
//!
//! Two levels only: `admin` holds every permission (including the admin-only
//! ones: Settings, users, software update); `operator` holds the subset an admin
//! grants from the operator-grantable permissions. An operator with no
//! permissions is read-only. Keys follow `area.action`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Operator,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "operator" => Some(Role::Operator),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
        }
    }
}

pub struct Permission {
    pub key: &'static str,
    pub area: &'static str,
    pub label: &'static str,
    pub admin_only: bool,
    /// Pre-selected when an admin creates an operator.
    pub operator_default: bool,
}

const fn p(key: &'static str, area: &'static str, label: &'static str, admin_only: bool, operator_default: bool) -> Permission {
    Permission { key, area, label, admin_only, operator_default }
}

pub const PERMISSIONS: &[Permission] = &[
    p("cves.manage", "Research", "Refresh CVE sources, import CVEs, re-fetch NVD and classify mitigation", false, true),
    p("research.edit", "Research", "Create and edit research cases and add notes", false, true),
    p("research.close", "Research", "Approve a checked research case (PoC passed on a FortiWeb) and close it", false, false),
    p("signatures.edit", "Engineering", "Create and edit signatures and test cases; move drafts through the lifecycle", false, true),
    p("signatures.validate", "Engineering", "Run lab validation and push-to-test", false, true),
    p("signatures.review", "Engineering", "Approve or reject versions (never your own), deprecate and revoke signatures", false, false),
    p("lab.probe", "Engineering", "Run the per-build capability probe on the lab FortiWeb", false, true),
    p("packages.manage", "Release", "Build and revoke signed signature packages", false, false),
    p("coverage.edit", "Release", "Record CVE coverage with evidence", false, true),
    p("engagements.edit", "Pentest", "Create and edit engagements and their authorised scope", false, true),
    p("engagements.authorise", "Pentest", "Confirm an engagement has written authorisation (gates all testing)", false, false),
    p("findings.validate", "Pentest", "Confirm or reject a finding — promote an observation to a validated vulnerability (human gate)", false, false),
    p("range.run", "ARES", "Create and start tests of level R0 and R1 on registered assets", false, true),
    p("range.approve", "ARES", "Approve tests of level R2 requested by somebody else", false, false),
    p("range.assets", "ARES", "Register the assets ARES may test, and the campaigns", false, false),
    p("range.runners", "ARES", "Register and revoke runners; switch ARES on and off", true, false),
    p("ai.run", "Platform", "Run AI agents, cancel tasks and accept or reject AI proposals", false, true),
    p("system.backup", "Administration", "Download the encrypted FORGE backup (for SATOM's backup collector; needs a write-scoped API key)", false, false),
    p("settings.manage", "Administration", "Settings: AI providers and data policy, SATOM pairing, lab device, signing keys", true, false),
    p("users.manage", "Administration", "Create users, set level and permissions, reset passwords, deactivate", true, false),
    p("system.update", "Administration", "Upload, verify and apply FORGE software updates", true, false),
];

pub fn get(key: &str) -> Option<&'static Permission> {
    PERMISSIONS.iter().find(|p| p.key == key)
}

/// Keys an admin may grant to an operator.
pub fn grantable(key: &str) -> bool {
    get(key).map(|p| !p.admin_only).unwrap_or(false)
}

pub fn operator_defaults() -> Vec<String> {
    PERMISSIONS.iter().filter(|p| p.operator_default).map(|p| p.key.to_string()).collect()
}

/// Effective permissions: admin = all; operator = stored ∩ grantable (unknown or
/// admin-only keys stored by mistake grant nothing).
pub fn effective(role: Role, stored: &[String]) -> Vec<String> {
    match role {
        Role::Admin => PERMISSIONS.iter().map(|p| p.key.to_string()).collect(),
        Role::Operator => PERMISSIONS.iter().filter(|p| !p.admin_only && stored.iter().any(|s| s == p.key)).map(|p| p.key.to_string()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn levels_and_grants() {
        assert_eq!(effective(Role::Admin, &[]).len(), PERMISSIONS.len());
        let op = effective(Role::Operator, &["signatures.edit".into(), "users.manage".into(), "bogus".into()]);
        assert_eq!(op, vec!["signatures.edit".to_string()], "admin-only and unknown keys never reach an operator");
        assert!(effective(Role::Operator, &[]).is_empty());
        assert!(!grantable("system.update") && grantable("ai.run") && !grantable("nope"));
        assert!(operator_defaults().iter().all(|k| grantable(k)));
        assert_eq!(Role::parse("operator"), Some(Role::Operator));
        assert_eq!(Role::parse("viewer"), None);
    }
}
