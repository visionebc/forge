//! Validation metrics computed from REAL per-case outcomes only.

use serde::Serialize;

#[derive(Debug, Clone, Copy)]
pub struct Outcome {
    pub expect_block: bool,
    pub blocked: bool,
    pub ms: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Summary {
    pub n: usize,
    pub tp: u32,
    pub tn: u32,
    pub fp: u32,
    pub fn_: u32,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    pub f1: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub max_ms: Option<f64>,
}

impl Summary {
    /// Release gate: every positive blocked, no negative blocked, at least one of each.
    pub fn passes(&self) -> bool {
        self.fp == 0 && self.fn_ == 0 && self.tp > 0 && self.tn > 0
    }
}

fn ratio(a: u32, b: u32) -> Option<f64> {
    if b == 0 { None } else { Some(a as f64 / b as f64) }
}

/// Nearest-rank percentile on a sorted slice.
fn pct(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil().max(1.0) as usize;
    Some(sorted[rank.min(sorted.len()) - 1])
}

pub fn summarize(outcomes: &[Outcome]) -> Summary {
    let (mut tp, mut tn, mut fp, mut fn_) = (0, 0, 0, 0);
    for o in outcomes {
        match (o.expect_block, o.blocked) {
            (true, true) => tp += 1,
            (false, false) => tn += 1,
            (false, true) => fp += 1,
            (true, false) => fn_ += 1,
        }
    }
    let precision = ratio(tp, tp + fp);
    let recall = ratio(tp, tp + fn_);
    let f1 = match (precision, recall) {
        (Some(p), Some(r)) if p + r > 0.0 => Some(2.0 * p * r / (p + r)),
        (Some(_), Some(_)) => Some(0.0),
        _ => None,
    };
    let mut ms: Vec<f64> = outcomes.iter().map(|o| o.ms).collect();
    ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    Summary { n: outcomes.len(), tp, tn, fp, fn_, precision, recall, f1, p50_ms: pct(&ms, 50.0), p95_ms: pct(&ms, 95.0), max_ms: ms.last().copied() }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn o(e: bool, b: bool, ms: f64) -> Outcome {
        Outcome { expect_block: e, blocked: b, ms }
    }
    #[test]
    fn confusion_matrix() {
        let s = summarize(&[o(true, true, 1.0), o(true, false, 2.0), o(false, false, 3.0), o(false, true, 4.0)]);
        assert_eq!((s.tp, s.fn_, s.tn, s.fp), (1, 1, 1, 1));
        assert_eq!(s.precision, Some(0.5));
        assert_eq!(s.recall, Some(0.5));
        assert_eq!(s.f1, Some(0.5));
        assert_eq!(s.p50_ms, Some(2.0));
        assert_eq!(s.max_ms, Some(4.0));
        assert!(!s.passes());
    }
    #[test]
    fn gate_needs_both_classes() {
        assert!(!summarize(&[o(true, true, 1.0)]).passes());
        assert!(summarize(&[o(true, true, 1.0), o(false, false, 1.0)]).passes());
        assert_eq!(summarize(&[]).precision, None);
    }
}
