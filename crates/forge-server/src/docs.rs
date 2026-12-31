//! Documentation Center. Markdown documents from `docs/` plus references that
//! are GENERATED from the live source tree and database at request time, so they
//! cannot drift: symbols (file:line, doc comments, textual call sites), HTTP
//! endpoints (from the router source), tests, and the database schema.

use regex::Regex;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub fn list_docs(dir: &Path) -> Vec<Value> {
    let mut out: Vec<Value> = std::fs::read_dir(dir).into_iter().flatten().flatten()
        .filter(|e| e.path().extension().map(|x| x == "md").unwrap_or(false))
        .filter_map(|e| {
            let slug = e.path().file_stem()?.to_string_lossy().to_string();
            let txt = std::fs::read_to_string(e.path()).ok()?;
            let title = txt.lines().find(|l| l.starts_with("# ")).map(|l| l[2..].trim().to_string()).unwrap_or(slug.clone());
            let group = txt.lines().find_map(|l| l.strip_prefix("<!-- group: ").and_then(|r| r.strip_suffix(" -->"))).unwrap_or("Reference").to_string();
            Some(json!({"slug": slug, "title": title, "group": group, "bytes": txt.len()}))
        }).collect();
    out.sort_by(|a, b| (a["group"].as_str(), a["slug"].as_str()).cmp(&(b["group"].as_str(), b["slug"].as_str())));
    for d in &mut out { // "6 · AI": the prefix only orders the list
        if let Some((_, name)) = d["group"].as_str().and_then(|g| g.split_once(" · ")) { d["group"] = json!(name.to_string()); }
    }
    out
}

/// The "i" of every screen: template file -> article of the user manual that explains it, and what the screen is for.
/// An article (`docs/MANUAL_*.md`) names its screens in its header: `<!-- screen: cves.html -->` takes its first paragraph,
/// `<!-- screen: cve.html · Title · Text -->` carries its own words.
pub fn screens(dir: &Path) -> std::collections::HashMap<String, Value> {
    let mut out = std::collections::HashMap::new();
    for d in list_docs(dir) {
        let slug = d["slug"].as_str().unwrap_or_default();
        if !slug.starts_with("MANUAL_") { continue; }
        let md = std::fs::read_to_string(dir.join(format!("{slug}.md"))).unwrap_or_default();
        let first = md.lines().skip_while(|l| !l.starts_with("# ")).skip(1).find(|l| !l.trim().is_empty()).unwrap_or_default();
        for s in md.lines().filter_map(|l| l.strip_prefix("<!-- screen: ")?.strip_suffix(" -->")) {
            let mut p = s.splitn(3, " · ");
            let (file, title, text) = (p.next().unwrap_or_default(), p.next(), p.next());
            out.insert(file.to_string(), json!({"slug": slug, "title": title.or(d["title"].as_str()), "text": text.unwrap_or(first)}));
        }
    }
    out
}

pub fn safe_slug(s: &str) -> bool {
    !s.is_empty() && s.len() < 100 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Web, mail and relative addresses only: a scheme such as `javascript:` becomes "#".
fn safe_url(u: pulldown_cmark::CowStr<'_>) -> pulldown_cmark::CowStr<'_> {
    let scheme = u.split(['/', '?', '#']).next().unwrap_or("").split_once(':').map(|(s, _)| s.trim().to_ascii_lowercase());
    if scheme.is_none_or(|s| ["http", "https", "mailto"].contains(&s.as_str())) { u } else { "#".into() }
}

pub fn render_markdown(md: &str) -> String {
    let md: String = md.lines().filter(|l| !l.starts_with("<!-- group:") && !l.starts_with("<!-- screen:")).collect::<Vec<_>>().join("\n");
    let md = md.as_str();
    use pulldown_cmark::{html, CodeBlockKind, Event, Options, Parser, Tag, TagEnd};
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_HEADING_ATTRIBUTES);
    let mut in_mermaid = false;
    // Raw HTML in docs is escaped (docs are repo content, but defence in depth); mermaid blocks become <pre class=mermaid>.
    let events = Parser::new_ext(md, opts).map(|ev| match ev {
        Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(ref l))) if l.as_ref() == "mermaid" => { in_mermaid = true; Event::Html("<pre class=\"mermaid\">".into()) }
        Event::End(TagEnd::CodeBlock) if in_mermaid => { in_mermaid = false; Event::Html("</pre>".into()) }
        Event::Text(t) if in_mermaid => Event::Html(crate::state::html_escape(&t).into()),
        Event::Html(h) | Event::InlineHtml(h) => Event::Text(h),
        Event::Start(Tag::Link { link_type, dest_url, title, id }) => Event::Start(Tag::Link { link_type, dest_url: safe_url(dest_url), title, id }),
        Event::Start(Tag::Image { link_type, dest_url, title, id }) => Event::Start(Tag::Image { link_type, dest_url: safe_url(dest_url), title, id }),
        e => e,
    });
    let mut out = String::new();
    html::push_html(&mut out, events);
    // Heading anchors for the "On this page" index (same slug as `slugify`).
    let re = Regex::new(r"<h([1-4])>(.*?)</h[1-4]>").unwrap();
    re.replace_all(&out, |c: &regex::Captures| {
        let text = Regex::new(r"<[^>]+>").unwrap().replace_all(&c[2], "").to_string();
        format!("<h{0} id=\"{1}\">{2}</h{0}>", &c[1], slugify(&text), &c[2])
    }).to_string()
}

/// Anchor id for a heading text (lowercase, alphanumerics and dashes).
pub fn slugify(t: &str) -> String {
    let s: String = t.to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { '-' }).collect();
    s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-")
}

fn rs_files(root: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let mut stack = vec![root.join("crates")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() { if p.file_name().map(|n| n != "target").unwrap_or(false) { stack.push(p); } }
            else if p.extension().map(|x| x == "rs").unwrap_or(false) { v.push(p); }
        }
    }
    v.sort();
    v
}

pub fn symbols(root: &Path) -> Vec<Value> {
    let re = Regex::new(r"^\s*(pub(?:\([a-z]+\))?\s+)?(async\s+)?(fn|struct|enum|trait|const|static|type)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    let files = rs_files(root);
    let sources: Vec<(String, Vec<String>)> = files.iter().filter_map(|p| {
        let rel = p.strip_prefix(root).ok()?.to_string_lossy().to_string();
        Some((rel, std::fs::read_to_string(p).ok()?.lines().map(String::from).collect()))
    }).collect();
    let mut out = Vec::new();
    for (rel, lines) in &sources {
        let mut in_tests = false;
        for (i, l) in lines.iter().enumerate() {
            if l.trim_start().starts_with("mod tests") { in_tests = true; }
            let Some(c) = re.captures(l) else { continue };
            let kind = c.get(3).unwrap().as_str();
            let name = c.get(4).unwrap().as_str();
            let mut doc = Vec::new();
            let mut j = i;
            while j > 0 && lines[j - 1].trim_start().starts_with("///") { j -= 1; doc.insert(0, lines[j].trim_start().trim_start_matches("///").trim().to_string()); }
            let mut callers = Vec::new();
            if kind == "fn" {
                let pat = format!("{name}(");
                'outer: for (r2, l2) in &sources {
                    for (k, line) in l2.iter().enumerate() {
                        if (r2 != rel || k != i) && line.contains(&pat) && !line.trim_start().starts_with("//") {
                            callers.push(format!("{r2}:{}", k + 1));
                            if callers.len() >= 12 { break 'outer; }
                        }
                    }
                }
            }
            out.push(json!({"file": rel, "line": i + 1, "kind": kind, "name": name, "public": c.get(1).is_some(), "async": c.get(2).is_some(),
                            "test_code": in_tests, "doc": doc.join(" "), "call_sites": callers}));
        }
    }
    out
}

pub fn endpoints(root: &Path) -> Vec<Value> {
    let re = Regex::new(r#"\.route\("([^"]+)",\s*(.+?)\)\s*$"#).unwrap();
    let m = Regex::new(r"(get|post|put|delete|patch)\(([a-zA-Z0-9_:]+)\)").unwrap();
    let mut out = Vec::new();
    for p in rs_files(root) {
        let rel = p.strip_prefix(root).map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        for (i, l) in std::fs::read_to_string(&p).unwrap_or_default().lines().enumerate() {
            if let Some(c) = re.captures(l.trim()) {
                let methods: Vec<Value> = m.captures_iter(&c[2]).map(|x| json!({"method": x[1].to_uppercase(), "handler": &x[2]})).collect();
                out.push(json!({"path": &c[1], "methods": methods, "file": rel, "line": i + 1}));
            }
        }
    }
    out
}

pub fn tests(root: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    for p in rs_files(root) {
        let rel = p.strip_prefix(root).map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        let txt = std::fs::read_to_string(&p).unwrap_or_default();
        let lines: Vec<&str> = txt.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim();
            if t == "#[test]" || t.starts_with("#[tokio::test") {
                if let Some((k, f)) = lines.iter().enumerate().skip(i + 1).take(3).find(|(_, x)| x.contains("fn ")) {
                    let name = f.split("fn ").nth(1).unwrap_or("").split('(').next().unwrap_or("").trim();
                    out.push(json!({"file": rel, "line": k + 1, "name": name, "async": t.starts_with("#[tokio")}));
                }
            }
        }
    }
    out
}

pub fn search(root: &Path, docs: &Path, q: &str) -> Vec<Value> {
    let ql = q.to_lowercase();
    let mut out = Vec::new();
    for d in list_docs(docs) {
        let slug = d["slug"].as_str().unwrap_or_default();
        let txt = std::fs::read_to_string(docs.join(format!("{slug}.md"))).unwrap_or_default();
        for (i, l) in txt.lines().enumerate() {
            if l.to_lowercase().contains(&ql) {
                out.push(json!({"kind": "doc", "title": d["title"], "href": format!("/docs/{slug}"), "where": format!("{slug}.md:{}", i + 1), "text": l.chars().take(200).collect::<String>()}));
                if out.len() > 80 { return out; }
            }
        }
    }
    for s in symbols(root) {
        if s["name"].as_str().unwrap_or_default().to_lowercase().contains(&ql) {
            out.push(json!({"kind": s["kind"], "title": s["name"], "href": format!("/docs/ref/code?q={}", s["name"].as_str().unwrap_or("")), "where": format!("{}:{}", s["file"].as_str().unwrap_or(""), s["line"]), "text": s["doc"]}));
        }
    }
    for e in endpoints(root) {
        if e["path"].as_str().unwrap_or_default().to_lowercase().contains(&ql) {
            out.push(json!({"kind": "endpoint", "title": e["path"], "href": "/docs/ref/endpoints", "where": format!("{}:{}", e["file"].as_str().unwrap_or(""), e["line"]), "text": e["methods"].to_string()}));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn markdown_escapes_raw_html_and_keeps_mermaid() {
        let h = render_markdown("# T\n<script>x</script>\n\n```mermaid\ngraph TD; A-->B\n```\n");
        assert!(!h.contains("<script>"));
        let l = render_markdown("[a](JavaScript:alert(1)) [b](/docs/x) [c](https://e.example/a:b) [d](page#a:b) ![e](data:text/html,x)");
        assert!(!l.to_lowercase().contains("javascript:") && !l.contains("data:") && l.contains("href=\"/docs/x\"") && l.contains("https://e.example/a:b") && l.contains("page#a:b"), "{l}");
        assert!(h.contains("<pre class=\"mermaid\">"));
        assert!(h.contains("A--&gt;B"));
    }
    /// Mermaid ends a sequence message at ";" and a state name at "::", and then draws an error instead of the diagram.
    #[test]
    fn document_diagrams_avoid_known_syntax_traps() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
        let mut n = 0;
        for d in list_docs(&dir) {
            let md = std::fs::read_to_string(dir.join(format!("{}.md", d["slug"].as_str().unwrap()))).unwrap();
            for g in md.split("```mermaid\n").skip(1).map(|g| g.split("\n```").next().unwrap()) {
                n += 1;
                assert!(!(g.starts_with("sequenceDiagram") && g.contains(';')), "{}: ';' in a sequence diagram", d["slug"]);
                assert!(!(g.starts_with("stateDiagram") && g.contains("::")), "{}: '::' in a state diagram", d["slug"]);
            }
        }
        assert!(n > 0);
    }
    /// Every screen has its "i", every article is in the menu, and every picture and link of the manual exists.
    #[test]
    fn the_manual_covers_every_screen() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let (docs, tpl) = (root.join("docs"), root.join("templates"));
        let have = screens(&docs);
        let pages = std::fs::read_dir(&tpl).unwrap().map(|e| (String::new(), e)).chain(std::fs::read_dir(tpl.join("settings")).unwrap().map(|e| ("settings/".to_string(), e)));
        for (dir, e) in pages {
            let name = format!("{dir}{}", e.unwrap().file_name().to_string_lossy());
            let Ok(t) = std::fs::read_to_string(tpl.join(&name)) else { continue };
            if name.contains("/_") || !(t.starts_with("{% extends \"base.html\"") || t.starts_with("{% extends \"settings/_base.html\"")) || name == "docs_ref.html" { continue; }
            let h = have.get(&name).unwrap_or_else(|| panic!("{name} has no article in the manual"));
            assert!(h["text"].as_str().is_some_and(|x| (40..420).contains(&x.len()) && !x.contains(['*', '`', '['])), "{name}: the text of its i must be short and plain: {}", h["text"]);
        }
        for s in have.keys() { assert!(tpl.join(s).is_file(), "the manual names a screen that does not exist: {s}"); }
        let menu = std::fs::read_to_string(tpl.join("devdocs/_base.html")).unwrap();
        let re = Regex::new(r"\]\(([^)#\s]+)").unwrap();
        for d in list_docs(&docs) {
            let slug = d["slug"].as_str().unwrap();
            if !slug.starts_with("MANUAL_") { continue; }
            assert!(menu.contains(&format!("\"/docs/{slug}\"")), "{slug} is not in the menu");
            for c in re.captures_iter(&std::fs::read_to_string(docs.join(format!("{slug}.md"))).unwrap()) {
                let l = &c[1];
                if l.starts_with("http") || l.starts_with('/') { continue; }
                assert!(docs.join(l).is_file() || docs.join(format!("{l}.md")).is_file(), "{slug}: {l} does not exist");
            }
        }
    }
    #[test]
    fn slug_safety() {
        assert!(safe_slug("FORGE_API_REFERENCE"));
        assert!(!safe_slug("../etc/passwd"));
    }
}
