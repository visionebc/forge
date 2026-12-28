//! Line diff for the Repeater: compare two HTTP responses so an operator sees what a
//! request change moved. Pure LCS over lines; `Op` drives the template's colouring.

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Op {
    Same,
    Del,
    Add,
}

/// shortcut: both sides capped at `MAX` lines, so the LCS table stays bounded (MAX² cells);
/// bodies longer than that are compared up to the cap. Raise if whole-body diffs are needed.
const MAX: usize = 1500;

/// Unified line diff of `a` → `b`. Deletions (only in `a`) then additions (only in `b`),
/// with unchanged lines in place — the order a reader expects.
pub fn lines(a: &str, b: &str) -> Vec<(Op, String)> {
    let x: Vec<&str> = a.lines().take(MAX).collect();
    let y: Vec<&str> = b.lines().take(MAX).collect();
    // LCS length table.
    let mut c = vec![vec![0u32; y.len() + 1]; x.len() + 1];
    for i in (0..x.len()).rev() {
        for j in (0..y.len()).rev() {
            c[i][j] = if x[i] == y[j] { c[i + 1][j + 1] + 1 } else { c[i + 1][j].max(c[i][j + 1]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < x.len() && j < y.len() {
        if x[i] == y[j] {
            out.push((Op::Same, x[i].to_string()));
            i += 1;
            j += 1;
        } else if c[i + 1][j] >= c[i][j + 1] {
            out.push((Op::Del, x[i].to_string()));
            i += 1;
        } else {
            out.push((Op::Add, y[j].to_string()));
            j += 1;
        }
    }
    out.extend(x[i..].iter().map(|l| (Op::Del, l.to_string())));
    out.extend(y[j..].iter().map(|l| (Op::Add, l.to_string())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_dels_and_same_in_order() {
        let d = lines("a\nb\nc", "a\nx\nc\nd");
        assert_eq!(d, vec![
            (Op::Same, "a".into()),
            (Op::Del, "b".into()),
            (Op::Add, "x".into()),
            (Op::Same, "c".into()),
            (Op::Add, "d".into()),
        ]);
    }

    #[test]
    fn identical_is_all_same_and_empty_both_ways() {
        assert!(lines("one\ntwo", "one\ntwo").iter().all(|(o, _)| *o == Op::Same));
        assert_eq!(lines("", ""), vec![]);
        assert_eq!(lines("gone", ""), vec![(Op::Del, "gone".into())]);
    }
}
