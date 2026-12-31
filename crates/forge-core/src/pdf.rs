//! A small PDF writer: headings, wrapped text, tables and line charts on A4, with the built-in Helvetica.
//! Enough for a report; anything more would be a dependency.

pub enum Block { H(String), P(String), Table { widths: Vec<f64>, rows: Vec<Vec<String>> }, Line { title: String, unit: String, points: Vec<f64> } }

const W: f64 = 595.0;
const H: f64 = 842.0;
const M: f64 = 48.0;
/// Helvetica widths of the characters 32 to 126, in thousandths of the size.
const WIDTHS: [u16; 95] = [278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584];

fn byte(c: char) -> u8 {
    match c { '\n' | '\t' => b' ', '–' => 0x96, '—' => 0x97, '‘' => 0x91, '’' => 0x92, '“' => 0x93, '”' => 0x94, '…' => 0x85, '•' => 0x95, '→' => b'>', c if (c as u32) < 32 => b'?', c if (c as u32) < 256 && !(0x7f..0xa0).contains(&(c as u32)) => c as u8, _ => b'?' }
}
fn width(s: &str, size: f64) -> f64 { s.chars().map(|c| { let b = byte(c); if (32..127).contains(&b) { WIDTHS[b as usize - 32] as f64 } else { 556.0 } }).sum::<f64>() * size / 1000.0 }

fn wrap(s: &str, size: f64, max: f64) -> Vec<String> {
    let mut out = vec![String::new()];
    for word in s.split_whitespace() {
        let mut word = word.to_string();
        loop {
            let last = out.last_mut().expect("never empty");
            let joined = if last.is_empty() { word.clone() } else { format!("{last} {word}") };
            if width(&joined, size) <= max { *last = joined; break; }
            if !last.is_empty() { out.push(String::new()); continue; }
            // one word longer than the line: cut it
            let mut cut = String::new();
            for c in word.chars() { if !cut.is_empty() && width(&format!("{cut}{c}"), size) > max { break; } cut.push(c); }
            word = word[cut.len()..].to_string();
            *last = cut; if word.is_empty() { break; } out.push(String::new());
        }
    }
    out
}

struct Page { pages: Vec<Vec<u8>>, y: f64 }
impl Page {
    fn raw(&mut self, s: &str) { self.pages.last_mut().expect("a page").extend(s.as_bytes()); }
    fn room(&mut self, h: f64) { if self.y - h < M + 14.0 { self.pages.push(Vec::new()); self.y = H - M; } }
    fn text(&mut self, x: f64, y: f64, size: f64, bold: bool, grey: f64, s: &str) {
        self.raw(&format!("BT /F{} {size} Tf {grey} g {x:.1} {y:.1} Td (", if bold { 2 } else { 1 }));
        let p = self.pages.last_mut().expect("a page");
        for c in s.chars() { let b = byte(c); if matches!(b, b'(' | b')' | b'\\') { p.push(b'\\'); } p.push(b); }
        self.raw(") Tj ET\n");
    }
}

pub fn write(title: &str, foot: &str, blocks: &[Block]) -> Vec<u8> {
    let mut p = Page { pages: vec![Vec::new()], y: H - M };
    for l in wrap(title, 18.0, W - 2.0 * M) { p.y -= 20.0; let y = p.y; p.text(M, y, 18.0, true, 0.05, &l); }
    p.y -= 8.0;
    for b in blocks {
        match b {
            Block::H(s) => { p.room(44.0); p.y -= 24.0; let y = p.y; p.text(M, y, 12.5, true, 0.1, s); p.y -= 4.0; }
            Block::P(s) => for l in wrap(s, 9.5, W - 2.0 * M) { p.room(13.0); p.y -= 13.0; let y = p.y; p.text(M, y, 9.5, false, 0.2, &l); },
            Block::Table { widths, rows } => for (i, row) in rows.iter().enumerate() {
                let cells: Vec<Vec<String>> = row.iter().zip(widths).map(|(c, w)| wrap(c, 8.5, w * (W - 2.0 * M) - 6.0)).collect();
                let h = cells.iter().map(|c| c.len()).max().unwrap_or(1).min(55) as f64 * 11.0 + 5.0;
                p.room(h);
                let (mut x, top) = (M, p.y);
                for (c, w) in cells.iter().zip(widths) { for (n, l) in c.iter().take(55).enumerate() { p.text(x, top - 11.0 * (n + 1) as f64, 8.5, i == 0, if i == 0 { 0.35 } else { 0.1 }, l); } x += w * (W - 2.0 * M); }
                p.y -= h; let y = p.y;
                p.raw(&format!("0.85 G 0.5 w {M} {y:.1} m {} {y:.1} l S\n", W - M));
            },
            Block::Line { title, unit, points } if points.len() > 1 => {
                p.room(120.0); p.y -= 14.0;
                let max = points.iter().cloned().fold(0.0, f64::max).max(1e-9);
                let y = p.y; p.text(M, y, 9.5, true, 0.2, &format!("{title} (highest {max:.0} {unit})"));
                let (base, h, w) = (p.y - 92.0, 84.0, W - 2.0 * M);
                p.raw(&format!("0.85 G 0.5 w {M} {base:.1} m {} {base:.1} l S\n0.44 0.2 0.78 RG 1.4 w 1 j ", W - M));
                for (i, v) in points.iter().enumerate() { p.raw(&format!("{:.1} {:.1} {} ", M + w * i as f64 / (points.len() - 1) as f64, base + h * v / max, if i == 0 { "m" } else { "l" })); }
                p.raw("S\n"); p.y = base - 6.0;
            }
            Block::Line { .. } => {}
        }
    }
    let n = p.pages.len();
    let mut out: Vec<u8> = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut at = Vec::new();
    let mut obj = |out: &mut Vec<u8>, body: &[u8]| { at.push(out.len()); out.extend(format!("{} 0 obj\n", at.len()).as_bytes()); out.extend(body); out.extend(b"\nendobj\n"); };
    obj(&mut out, b"<</Type/Catalog/Pages 2 0 R>>");
    obj(&mut out, format!("<</Type/Pages/Count {n}/Kids[{}]>>", (0..n).map(|i| format!("{} 0 R", 5 + i * 2)).collect::<Vec<_>>().join(" ")).as_bytes());
    for f in ["Helvetica", "Helvetica-Bold"] { obj(&mut out, format!("<</Type/Font/Subtype/Type1/BaseFont/{f}/Encoding/WinAnsiEncoding>>").as_bytes()); }
    for i in 0..n {
        let mut one = Page { pages: vec![std::mem::take(&mut p.pages[i])], y: 0.0 };
        one.text(M, M - 14.0, 7.5, false, 0.45, &format!("{foot}  •  page {} of {n}", i + 1));
        let body = one.pages.remove(0);
        obj(&mut out, format!("<</Type/Page/Parent 2 0 R/MediaBox[0 0 {W} {H}]/Resources<</Font<</F1 3 0 R/F2 4 0 R>>>>/Contents {} 0 R>>", 6 + i * 2).as_bytes());
        obj(&mut out, &[format!("<</Length {}>>\nstream\n", body.len()).as_bytes(), &body, b"\nendstream"].concat());
    }
    let start = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", at.len() + 1).as_bytes());
    for a in &at { out.extend(format!("{a:010} 00000 n \n").as_bytes()); }
    out.extend(format!("trailer\n<</Size {}/Root 1 0 R>>\nstartxref\n{start}\n%%EOF\n", at.len() + 1).as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wraps_and_paginates() {
        assert_eq!(wrap("one two three", 10.0, 42.0), ["one two", "three"]);
        assert!(wrap(&"x".repeat(300), 10.0, 100.0).iter().all(|l| width(l, 10.0) <= 100.0));
        let rows = (0..200).map(|i| vec![format!("row {i} (a\\b)"), "“ok” → ñ 日".into()]).collect();
        let f = write("Title", "foot", &[Block::H("h".into()), Block::P("text ".repeat(400)), Block::Table { widths: vec![0.5, 0.5], rows }, Block::Line { title: "t".into(), unit: "ms".into(), points: vec![0.0, 0.0] }]);
        let s = String::from_utf8_lossy(&f);
        assert!(s.starts_with("%PDF-1.4") && s.ends_with("%%EOF\n") && s.contains("row 199 \\(a\\\\b\\)"));
        let start: usize = s.rsplit("startxref\n").next().unwrap().lines().next().unwrap().parse().unwrap();
        assert!(f[start..].starts_with(b"xref"));
    }
}
