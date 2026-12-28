//! Signature lifecycle state machine and who may move it.
//!
//! Separation of duties: the approver of a version can never be its author, not
//! even an admin, and no AI agent ever holds an approval gate (AI actors are not
//! users with permissions; they can only create versions, which land in Generated/Draft).

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Draft,
    Research,
    Generated,
    Testing,
    Failed,
    Validated,
    PendingApproval,
    Approved,
    Published,
    Deprecated,
    Revoked,
}

impl State {
    pub const ALL: [State; 11] = [
        State::Draft, State::Research, State::Generated, State::Testing, State::Failed, State::Validated,
        State::PendingApproval, State::Approved, State::Published, State::Deprecated, State::Revoked,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            State::Draft => "draft",
            State::Research => "research",
            State::Generated => "generated",
            State::Testing => "testing",
            State::Failed => "failed",
            State::Validated => "validated",
            State::PendingApproval => "pending_approval",
            State::Approved => "approved",
            State::Published => "published",
            State::Deprecated => "deprecated",
            State::Revoked => "revoked",
        }
    }
    pub fn parse(s: &str) -> Option<State> {
        State::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

/// What a human actor may do on the lifecycle, derived from their permissions
/// (`signatures.edit`, `signatures.review`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Actor {
    pub edit: bool,
    pub review: bool,
}

pub const EDITOR: Actor = Actor { edit: true, review: false };
pub const REVIEWER: Actor = Actor { edit: false, review: true };
pub const BOTH: Actor = Actor { edit: true, review: true };
pub const READONLY: Actor = Actor { edit: false, review: false };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Only FORGE itself (validation engine, package builder).
    System,
    Researcher,
    Reviewer,
    ReviewerNotAuthor,
}

pub fn gate(from: State, to: State) -> Option<Gate> {
    use State::*;
    Some(match (from, to) {
        (Draft | Research | Generated, Draft | Research | Generated) if from != to => Gate::Researcher,
        (Failed, Draft) => Gate::Researcher,
        (Draft | Research | Generated | Failed | Validated, Testing) => Gate::System,
        (Testing, Validated | Failed) => Gate::System,
        (Validated, PendingApproval | Draft) => Gate::Researcher,
        (PendingApproval, Approved) => Gate::ReviewerNotAuthor,
        (PendingApproval, Draft) => Gate::Reviewer,
        (Approved, Published) => Gate::System,
        (Published, Deprecated) => Gate::Reviewer,
        (Approved | Published | Deprecated, Revoked) => Gate::Reviewer,
        _ => return None,
    })
}

/// `actor = None` means the system itself.
pub fn check(from: State, to: State, actor: Option<Actor>, is_author: bool) -> Result<(), String> {
    let g = gate(from, to).ok_or_else(|| format!("transition {} -> {} is not allowed", from.as_str(), to.as_str()))?;
    match (g, actor) {
        (Gate::System, None) => Ok(()),
        (Gate::System, Some(_)) => Err("this transition is performed by FORGE itself (validation/package build)".into()),
        (_, None) => Ok(()),
        (Gate::Researcher, Some(a)) if a.edit => Ok(()),
        (Gate::Reviewer, Some(a)) if a.review => Ok(()),
        (Gate::ReviewerNotAuthor, Some(a)) if a.review && !is_author => Ok(()),
        (Gate::ReviewerNotAuthor, Some(a)) if a.review => Err("separation of duties: the author of this version cannot approve it".into()),
        _ => Err("your permissions do not allow this transition".into()),
    }
}

/// Editing a signature creates a new version and resets it to Draft, voiding
/// earlier validation/approval. Revoked signatures are frozen.
pub fn can_edit(from: State) -> bool {
    from != State::Revoked
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separation_of_duties() {
        assert!(check(State::PendingApproval, State::Approved, Some(REVIEWER), false).is_ok());
        assert!(check(State::PendingApproval, State::Approved, Some(BOTH), true).is_err());
        assert!(check(State::PendingApproval, State::Approved, Some(EDITOR), false).is_err());
    }
    #[test]
    fn system_only_gates() {
        assert!(check(State::Testing, State::Validated, Some(BOTH), false).is_err());
        assert!(check(State::Testing, State::Validated, None, false).is_ok());
        assert!(check(State::Approved, State::Published, Some(REVIEWER), false).is_err());
    }
    #[test]
    fn illegal_and_viewer() {
        assert!(check(State::Draft, State::Approved, Some(BOTH), false).is_err());
        assert!(check(State::Draft, State::Research, Some(READONLY), false).is_err());
        assert!(!can_edit(State::Revoked));
        assert_eq!(State::parse("pending_approval"), Some(State::PendingApproval));
    }
}
