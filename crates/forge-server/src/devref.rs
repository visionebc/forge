//! Developer Documentation engine (Documentation Center › Developer reference).
//!
//! Everything here is EXTRACTED from the live repository, database and recorded
//! test logs at request time (cached per source fingerprint), so it cannot drift:
//! files, modules, functions (signature, parameters, return type, line range,
//! callers/callees, SQL per table, permission checks, audit actions, I/O),
//! types, endpoints (router source), tables, tests (+ results from the logs),
//! traceability matrices and audit heuristics. Human analysis lives in
//! `docs/devref/notes/*.json` keyed by function id and stamped with the body
//! hash; a changed body turns its analysis "stale" instead of silently wrong.
//!
//! Static analysis is textual (no compiler front-end): call resolution and
//! endpoint matching are heuristics and say so where they are shown.

use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

// ------------------------------------------------------------------ model ---

#[derive(Debug, Clone, Serialize)]
pub struct Param { pub name: String, pub ty: String }

#[derive(Debug, Clone, Serialize)]
pub struct Func {
    pub id: String,
    pub name: String,
    pub file: String,
    pub module: String,
    pub crate_name: String,
    pub line: usize,
    pub end: usize,
    pub lines: usize,
    pub visibility: String,
    pub is_async: bool,
    pub owner: Option<String>,
    pub kind: String,
    pub signature: String,
    pub params: Vec<Param>,
    pub ret: String,
    pub doc: String,
    pub hash: String,
    pub test_code: bool,
    pub test_attr: Option<String>,
    pub calls: Vec<String>,
    pub calls_unresolved: Vec<String>,
    pub called_by: Vec<String>,
    pub sql: Vec<Value>,
    pub tables_read: Vec<String>,
    pub tables_written: Vec<String>,
    pub transaction: bool,
    pub permissions: Vec<String>,
    pub audit_actions: Vec<String>,
    pub templates: Vec<String>,
    pub jobs: Vec<String>,
    pub fs_ops: Vec<String>,
    pub processes: Vec<String>,
    pub http_out: bool,
    pub logging: Vec<String>,
    pub errors: Value,
    pub branches: usize,
    pub endpoints: Vec<String>,
    pub tests_direct: Vec<String>,
    pub tests_indirect: Vec<String>,
    pub assertions: Vec<String>,
    pub hits: Vec<String>,
    #[serde(skip)]
    pub body: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TypeDef { pub name: String, pub kind: String, pub file: String, pub module: String, pub line: usize, pub visibility: String, pub doc: String, pub fields: Vec<String>, pub methods: Vec<String> }

#[derive(Debug, Clone, Serialize)]
pub struct Endpoint { pub path: String, pub method: String, pub handler: String, pub handler_id: Option<String>, pub file: String, pub line: usize, pub layer: String, pub auth: String, pub permissions: Vec<String>, pub tests: Vec<String> }

#[derive(Debug, Clone, Serialize)]
pub struct SrcFile { pub path: String, pub kind: String, pub language: String, pub module: String, pub lines: usize, pub purpose: String, pub functions: Vec<String>, pub types: Vec<String>, pub deps: Vec<String>, pub doc_status: String, pub test_status: String }

#[derive(Debug, Clone, Serialize)]
pub struct Module { pub name: String, pub crate_name: String, pub file: String, pub doc: String, pub functions: Vec<String>, pub types: Vec<String>, pub depends_on: Vec<String>, pub used_by: Vec<String>, pub tables: Vec<String>, pub endpoints: Vec<String>, pub tests: Vec<String>, pub fn_tested: usize, pub fn_total: usize }

#[derive(Debug, Clone, Serialize)]
pub struct TestResult { pub status: String, pub message: String, pub log: String, pub at: String }

pub struct Analysis {
    pub root: PathBuf,
    pub fingerprint: String,
    pub generated_at: String,
    pub funcs: Vec<Func>,
    pub by_id: HashMap<String, usize>,
    pub types: Vec<TypeDef>,
    pub endpoints: Vec<Endpoint>,
    pub files: Vec<SrcFile>,
    pub modules: Vec<Module>,
    pub tables: Vec<String>,
    pub migrations: BTreeMap<String, Vec<String>>,
    pub results: HashMap<String, TestResult>,
    pub runs: Vec<Value>,
    pub notes: HashMap<String, Value>,
    pub module_notes: HashMap<String, Value>,
    pub frontend: Vec<Value>,
    pub cycles: Vec<Vec<String>>,
}

impl Analysis {
    pub fn get(&self, id: &str) -> Option<&Func> { self.by_id.get(id).map(|i| &self.funcs[*i]) }
    pub fn note(&self, f: &Func) -> (String, Option<&Value>) {
        match self.notes.get(&f.id) {
            None => ("extracted".into(), None),
            Some(n) if n["hash"].as_str().map(|h| h == f.hash).unwrap_or(true) => ("documented".into(), Some(n)),
            Some(n) => ("stale".into(), Some(n)),
        }
    }
}

// ---------------------------------------------------------------- caching ---

static CACHE: OnceLock<Mutex<Option<Arc<Analysis>>>> = OnceLock::new();

fn tracked_files(root: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(root).map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            if excluded(&rel) { continue; }
            if p.is_dir() { stack.push(p); } else { v.push(p); }
        }
    }
    v.sort();
    v
}

/// Exclusion criteria (shown on the file inventory): build output, VCS data,
/// third-party vendored assets, binary images and generated packages.
pub const EXCLUSIONS: &[(&str, &str)] = &[
    ("target/", "Cargo build output"), (".git/", "version-control data"), ("static/vendor/", "third-party assets (Bootstrap, Bootstrap Icons, Chart.js, Mermaid, Inter font)"),
    ("dist/", "generated update packages"), ("Cargo.lock", "generated dependency lock (versions are listed on the Dependencies page)"),
    ("*.png / *.jpg / *.ico / *.woff2", "binary assets"),
];

fn excluded(rel: &str) -> bool {
    rel.starts_with("target") || rel.starts_with(".git") || rel.starts_with("static/vendor") || rel.starts_with("dist") || rel == "Cargo.lock"
        || [".png", ".jpg", ".jpeg", ".ico", ".woff2", ".gz"].iter().any(|x| rel.ends_with(x))
}

fn fingerprint(root: &Path, data_dir: &Path) -> String {
    let mut h = Sha256::new();
    for p in tracked_files(root).iter().chain(std::fs::read_dir(data_dir.join("test-results")).into_iter().flatten().flatten().map(|e| e.path()).collect::<Vec<_>>().iter()) {
        if let Ok(m) = std::fs::metadata(p) {
            h.update(p.to_string_lossy().as_bytes());
            h.update(m.len().to_le_bytes());
            if let Ok(t) = m.modified() { h.update(format!("{t:?}").as_bytes()); }
        }
    }
    hex::encode(h.finalize())[..16].to_string()
}

pub fn analysis(root: &Path, data_dir: &Path) -> Arc<Analysis> {
    let fp = fingerprint(root, data_dir);
    let cell = CACHE.get_or_init(|| Mutex::new(None));
    if let Some(a) = cell.lock().unwrap().as_ref() { if a.fingerprint == fp { return a.clone(); } }
    let a = Arc::new(build(root, data_dir, fp));
    *cell.lock().unwrap() = Some(a.clone());
    a
}

// --------------------------------------------------------------- scanning ---

/// Index of the matching close brace for the `{` at `open` (skips strings, raw
/// strings, char literals, comments).
fn match_brace(s: &[u8], open: usize) -> Option<usize> {
    let (mut i, mut depth) = (open, 0i32);
    while i < s.len() {
        let c = s[i];
        match c {
            b'/' if s.get(i + 1) == Some(&b'/') => { while i < s.len() && s[i] != b'\n' { i += 1; } continue; }
            b'/' if s.get(i + 1) == Some(&b'*') => { i += 2; while i + 1 < s.len() && !(s[i] == b'*' && s[i + 1] == b'/') { i += 1; } i += 2; continue; }
            b'r' if (s.get(i + 1) == Some(&b'"') || s.get(i + 1) == Some(&b'#')) && (i == 0 || !(s[i - 1].is_ascii_alphanumeric() || s[i - 1] == b'_')) => {
                let mut j = i + 1; let mut hashes = 0;
                while s.get(j) == Some(&b'#') { hashes += 1; j += 1; }
                if s.get(j) == Some(&b'"') {
                    j += 1;
                    loop {
                        if j >= s.len() { return None; }
                        if s[j] == b'"' && (0..hashes).all(|k| s.get(j + 1 + k) == Some(&b'#')) { j += 1 + hashes; break; }
                        j += 1;
                    }
                    i = j; continue;
                }
            }
            b'"' => { i += 1; while i < s.len() && s[i] != b'"' { if s[i] == b'\\' { i += 1; } i += 1; } i += 1; continue; }
            b'\'' => {
                if s.get(i + 1) == Some(&b'\\') { i += 2; while i < s.len() && s[i] != b'\'' { i += 1; } i += 1; continue; }
                if s.get(i + 2) == Some(&b'\'') { i += 3; continue; }
                // multi-byte char literal like '✓'
                if let Some(k) = (i + 2..(i + 6).min(s.len())).find(|k| s[*k] == b'\'') { if s[i + 1] >= 0x80 { i = k + 1; continue; } }
            }
            b'{' => depth += 1,
            b'}' => { depth -= 1; if depth == 0 { return Some(i); } }
            _ => {}
        }
        i += 1;
    }
    None
}

fn line_of(starts: &[usize], off: usize) -> usize { match starts.binary_search(&off) { Ok(i) => i + 1, Err(i) => i } }

fn split_top(s: &str, sep: char) -> Vec<String> {
    let (mut out, mut cur, mut d) = (Vec::new(), String::new(), 0i32);
    for c in s.chars() {
        match c { '(' | '<' | '[' | '{' => d += 1, ')' | '>' | ']' | '}' => d -= 1, _ => {} }
        if c == sep && d == 0 { out.push(cur.trim().to_string()); cur.clear(); } else { cur.push(c); }
    }
    if !cur.trim().is_empty() { out.push(cur.trim().to_string()); }
    out
}

fn module_of(rel: &str) -> (String, String) {
    let krate = rel.split('/').nth(1).unwrap_or("").to_string();
    let inner = rel.splitn(4, '/').nth(3).unwrap_or(rel).trim_end_matches(".rs").replace('/', "::");
    let m = inner.trim_end_matches("::mod").to_string();
    let m = if m == "lib" || m == "main" { "crate root".to_string() } else { m };
    (krate, m)
}

fn str_literals(body: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#""((?:[^"\\]|\\.)*)""#).unwrap());
    re.captures_iter(body).map(|c| c[1].to_string()).collect()
}

const COMMON_METHODS: &[&str] = &["new", "get", "parse", "as_str", "len", "map", "find", "from", "into", "clone", "is_empty", "contains", "insert", "push", "join", "split", "trim", "send", "json", "text", "run", "open", "list", "seal", "check", "render", "log", "default", "load", "save", "begin", "step", "read", "write", "verify", "test", "start", "status", "health", "search", "fmt", "to"];

fn build(root: &Path, data_dir: &Path, fp: String) -> Analysis {
    let files = tracked_files(root);
    let rs: Vec<(String, String)> = files.iter().filter(|p| p.extension().map(|x| x == "rs").unwrap_or(false))
        .filter_map(|p| Some((p.strip_prefix(root).ok()?.to_string_lossy().to_string(), std::fs::read_to_string(p).ok()?))).collect();
    let fn_re = Regex::new(r"(?m)^([ \t]*)(pub(?:\([a-z]+\))?\s+)?(const\s+)?(async\s+)?(unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    let ty_re = Regex::new(r"(?m)^[ \t]*(pub(?:\([a-z]+\))?\s+)?(struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    let impl_re = Regex::new(r"(?m)^[ \t]*impl(?:<[^>]*>)?\s+(?:([A-Za-z_:<>]+)\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    let modtests_re = Regex::new(r"(?m)^[ \t]*mod\s+tests\s*\{").unwrap();

    // migrations -> tables
    let mut migrations: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut tables: BTreeSet<String> = BTreeSet::new();
    let ct = Regex::new(r"(?i)CREATE TABLE (?:IF NOT EXISTS )?([a-z_][a-z0-9_]*)").unwrap();
    let at = Regex::new(r"(?i)(?:ALTER TABLE|INSERT INTO|UPDATE|CREATE (?:UNIQUE )?INDEX [a-z0-9_]+ ON)\s+(?:IF EXISTS\s+)?([a-z_][a-z0-9_]*)").unwrap();
    for p in files.iter().filter(|p| p.starts_with(root.join("migrations"))) {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let txt = std::fs::read_to_string(p).unwrap_or_default();
        let mut t: BTreeSet<String> = ct.captures_iter(&txt).map(|c| c[1].to_lowercase()).collect();
        tables.extend(t.iter().cloned());
        t.extend(at.captures_iter(&txt).map(|c| c[1].to_lowercase()));
        migrations.insert(name, t.into_iter().collect());
    }
    let sql_t = Regex::new(r"(?i)\b(FROM|JOIN|INTO|UPDATE|TRUNCATE)\s+([a-z_][a-z0-9_]*)").unwrap();

    let mut funcs: Vec<Func> = Vec::new();
    let mut types: Vec<TypeDef> = Vec::new();
    for (rel, src) in &rs {
        let b = src.as_bytes();
        let starts: Vec<usize> = std::iter::once(0).chain(src.match_indices('\n').map(|(i, _)| i + 1)).collect();
        let lines: Vec<&str> = src.lines().collect();
        let (krate, module) = module_of(rel);
        let whole_test = rel.ends_with("http_tests.rs");
        let test_ranges: Vec<(usize, usize)> = modtests_re.find_iter(src).filter_map(|m| { let o = m.end() - 1; match_brace(b, o).map(|e| (o, e)) }).collect();
        let impls: Vec<(usize, usize, String)> = impl_re.captures_iter(src).filter_map(|c| {
            let s = c.get(0).unwrap().start();
            let o = src[s..].find('{').map(|x| s + x)?;
            if src[s..o].contains(';') { return None; }
            Some((s, match_brace(b, o)?, c[2].to_string()))
        }).collect();
        let mut seen: HashMap<String, usize> = HashMap::new();
        for c in fn_re.captures_iter(src) {
            let start = c.get(0).unwrap().start();
            let name = c[6].to_string();
            let line = line_of(&starts, start).max(1);
            if lines.get(line - 1).map(|l| l.trim_start().starts_with("//")).unwrap_or(false) { continue; }
            // signature until the body `{` (or `;` for declarations)
            let rest = &src[start..];
            let (mut d, mut open, mut semi) = (0i32, None, false);
            for (i, ch) in rest.char_indices() {
                match ch { '(' | '<' | '[' => d += 1, ')' | '>' | ']' => d -= 1, '{' if d <= 0 => { open = Some(start + i); break; } ';' if d <= 0 => { semi = true; break; } _ => {} }
            }
            if semi || open.is_none() { continue; }
            let open = open.unwrap();
            let Some(close) = match_brace(b, open) else { continue };
            let sig = src[start..open].split_whitespace().collect::<Vec<_>>().join(" ");
            let body = src[open..=close].to_string();
            let end = line_of(&starts, close + 1).max(line);
            // params / return
            let after_name = sig.splitn(2, &format!("fn {name}")).nth(1).unwrap_or("");
            let pstart = { let mut dd = 0; after_name.char_indices().find(|(_, ch)| { match ch { '<' => dd += 1, '>' => dd -= 1, '(' if dd == 0 => return true, _ => {} } false }).map(|(i, _)| i) };
            let (mut params, mut ret) = (Vec::new(), String::new());
            if let Some(ps) = pstart {
                let mut dd = 0; let mut pe = ps;
                for (i, ch) in after_name[ps..].char_indices() { match ch { '(' => dd += 1, ')' => { dd -= 1; if dd == 0 { pe = ps + i; break; } } _ => {} } }
                for p in split_top(&after_name[ps + 1..pe], ',') {
                    let parts = split_top(&p, ':');
                    if parts.len() >= 2 { params.push(Param { name: parts[0].clone(), ty: parts[1..].join(":") }); }
                    else if !p.is_empty() { params.push(Param { name: p.clone(), ty: "receiver".into() }); }
                }
                let tail = &after_name[pe + 1..];
                if let Some(r) = tail.split("->").nth(1) { ret = r.split(" where ").next().unwrap_or("").trim().to_string(); }
            }
            let in_tests = whole_test || test_ranges.iter().any(|(s, e)| start > *s && start < *e);
            // attributes + doc comments above
            let mut doc = Vec::new(); let mut test_attr = None;
            let mut j = line - 1;
            while j > 0 {
                let t = lines[j - 1].trim_start();
                if let Some(d) = t.strip_prefix("///") { doc.insert(0, d.trim().to_string()); }
                else if t.starts_with("#[") { if t.starts_with("#[test]") { test_attr = Some("#[test]".into()); } else if t.starts_with("#[tokio::test") { test_attr = Some("#[tokio::test]".into()); } }
                else if !(t.starts_with("//") && !t.starts_with("///")) { break; }
                j -= 1;
            }
            let owner = impls.iter().filter(|(s, e, _)| start > *s && start < *e).map(|(_, _, n)| n.clone()).last();
            let n = seen.entry(name.clone()).or_insert(0); *n += 1;
            let id = if *n == 1 { format!("{rel}::{name}") } else { format!("{rel}::{name}#{n}") };
            let norm: String = body.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n");
            let hash = hex::encode(Sha256::digest(format!("{sig}\n{norm}").as_bytes()))[..12].to_string();
            let vis = c.get(2).map(|v| v.as_str().trim().to_string()).unwrap_or_else(|| "private".into());
            funcs.push(Func { id, name, file: rel.clone(), module: module.clone(), crate_name: krate.clone(), line, end, lines: end + 1 - line, visibility: vis,
                is_async: c.get(4).is_some(), owner, kind: String::new(), signature: sig, params, ret, doc: doc.join(" "), hash, test_code: in_tests, test_attr,
                calls: vec![], calls_unresolved: vec![], called_by: vec![], sql: vec![], tables_read: vec![], tables_written: vec![], transaction: false,
                permissions: vec![], audit_actions: vec![], templates: vec![], jobs: vec![], fs_ops: vec![], processes: vec![], http_out: false, logging: vec![],
                errors: json!({}), branches: 0, endpoints: vec![], tests_direct: vec![], tests_indirect: vec![], assertions: vec![], hits: vec![], body });
        }
        for c in ty_re.captures_iter(src) {
            let s = c.get(0).unwrap().start();
            let line = line_of(&starts, s + 1).max(1);
            let mut doc = Vec::new(); let mut j = line - 1;
            while j > 0 { let t = lines[j - 1].trim_start(); if let Some(d) = t.strip_prefix("///") { doc.insert(0, d.trim().to_string()); } else if !t.starts_with("#[") { break; } j -= 1; }
            let mut fields = Vec::new();
            if let Some(o) = src[s..].find(['{', ';', '(']).map(|x| s + x) {
                if b[o] == b'{' { if let Some(e) = match_brace(b, o) {
                    for l in src[o + 1..e].lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#[")) {
                        fields.push(l.trim_end_matches(',').to_string());
                    }
                } }
            }
            types.push(TypeDef { name: c[3].to_string(), kind: c[2].to_string(), file: rel.clone(), module: module.clone(), line, visibility: c.get(1).map(|v| v.as_str().trim().to_string()).unwrap_or_else(|| "private".into()), doc: doc.join(" "), fields, methods: vec![] });
        }
    }

    // ---- call resolution
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, f) in funcs.iter().enumerate() { by_name.entry(f.name.clone()).or_default().push(i); }
    let call_re = Regex::new(r"(?:([A-Za-z_][A-Za-z0-9_]*)::)?(\.)?\b([a-z_][a-z0-9_]*)\s*(?:::<[^>]*>)?\(").unwrap();
    let stem = |f: &Func| f.file.rsplit('/').next().unwrap_or("").trim_end_matches(".rs").to_string();
    let mut edges: Vec<(usize, usize)> = Vec::new();
    for i in 0..funcs.len() {
        let body = funcs[i].body.clone();
        let mut calls: BTreeSet<usize> = BTreeSet::new();
        let mut unresolved: BTreeSet<String> = BTreeSet::new();
        for c in call_re.captures_iter(&body) {
            let name = &c[3];
            if name == funcs[i].name && c.get(1).is_none() && c.get(2).is_none() { continue; }
            let Some(cands) = by_name.get(name) else { continue };
            let qual = c.get(1).map(|m| m.as_str());
            let method = c.get(2).is_some();
            let pick: Vec<usize> = if let Some(q) = qual {
                cands.iter().copied().filter(|k| stem(&funcs[*k]) == q || funcs[*k].owner.as_deref() == Some(q) || funcs[*k].module.ends_with(q)).collect()
            } else if method {
                let m: Vec<usize> = cands.iter().copied().filter(|k| funcs[*k].owner.is_some()).collect();
                if m.len() == 1 && !COMMON_METHODS.contains(&name) { m } else { vec![] }
            } else {
                let same: Vec<usize> = cands.iter().copied().filter(|k| funcs[*k].file == funcs[i].file && funcs[*k].owner.is_none()).collect();
                if !same.is_empty() { same } else { let free: Vec<usize> = cands.iter().copied().filter(|k| funcs[*k].owner.is_none()).collect(); if free.len() == 1 { free } else { vec![] } }
            };
            let pick: Vec<usize> = pick.into_iter().filter(|k| *k != i && (funcs[i].test_code || !funcs[*k].test_code)).collect();
            if pick.len() == 1 { calls.insert(pick[0]); } else if !method && qual.is_some() && pick.is_empty() { } else if pick.len() > 1 { unresolved.insert(format!("{name} ({} candidates)", pick.len())); }
        }
        for k in &calls { edges.push((i, *k)); }
        funcs[i].calls = calls.iter().map(|k| funcs[*k].id.clone()).collect();
        funcs[i].calls_unresolved = unresolved.into_iter().collect();
    }
    for (a, b2) in &edges { let id = funcs[*a].id.clone(); funcs[*b2].called_by.push(id); }

    // ---- per-function facts
    let need_re = Regex::new(r#"\.need\("([a-z_.]+)"\)"#).unwrap();
    let who_re = Regex::new(r#"who\([^)]*Some\("([a-z_.]+)"\)"#).unwrap();
    let audit_re = Regex::new(r#"audit::log\([^"]*"[a-z]+",\s*"([a-z_.]+)""#).unwrap();
    let tpl_re = Regex::new(r#""([a-z_/]+\.html)""#).unwrap();
    let job_re = Regex::new(r#"(?:enqueue|enqueue_once)\(&?[a-z_.]+,\s*"([a-z_]+)""#).unwrap();
    let fs_re = Regex::new(r"(?:std::)?fs::([a-z_]+)\(").unwrap();
    let cmd_re = Regex::new(r#"Command::new\("([^"]+)"\)"#).unwrap();
    let log_re = Regex::new(r"(tracing::(?:info|warn|error|debug)|eprintln|println)!").unwrap();
    let assert_re = Regex::new(r"(?m)^\s*(assert(?:_eq|_ne)?!\(.*)$").unwrap();
    for f in funcs.iter_mut() {
        let body = f.body.clone();
        for lit in str_literals(&body) {
            let l = lit.trim_start().to_uppercase();
            let op = ["SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "TRUNCATE"].iter().find(|k| l.starts_with(**k)).map(|s| s.to_string());
            let Some(op) = op else { continue };
            let mut tt: BTreeSet<String> = sql_t.captures_iter(&lit).map(|c| c[2].to_lowercase()).filter(|t| tables.contains(t)).collect();
            if op == "INSERT" || op == "UPDATE" || op == "DELETE" || op == "TRUNCATE" {
                let target = sql_t.captures_iter(&lit).find(|c| matches!(c[1].to_uppercase().as_str(), "INTO" | "UPDATE" | "FROM" | "TRUNCATE")).map(|c| c[2].to_lowercase());
                if let Some(t) = target.filter(|t| tables.contains(t)) { if !f.tables_written.contains(&t) { f.tables_written.push(t.clone()); } tt.remove(&t); }
            }
            for t in &tt { if !f.tables_read.contains(t) { f.tables_read.push(t.clone()); } }
            if !tt.is_empty() || op != "SELECT" { f.sql.push(json!({"op": op, "sql": lit.chars().take(400).collect::<String>()})); }
        }
        f.transaction = body.contains(".begin()") || body.contains("commit()");
        let mut perms: Vec<String> = need_re.captures_iter(&body).map(|c| format!("permission {}", &c[1])).collect();
        perms.extend(who_re.captures_iter(&body).map(|c| format!("permission {} (API write)", &c[1])));
        if body.contains("need_admin()") || body.contains("admin(&st, &jar)") || body.contains("admin_post(&st") { perms.push("admin level".into()); }
        if body.contains("post_guard(") || body.contains("admin_post(") || body.contains("check_csrf(") { perms.push("CSRF token".into()); }
        if body.contains("auth::require(") || body.contains("post_guard(") || body.contains("admin(&st") || body.contains("admin_post(") { perms.push("signed-in session".into()); }
        if body.contains("who(&st") { perms.push("bearer token or session".into()); }
        if body.contains("lifecycle::check(") { perms.push("lifecycle gate (signatures.edit / signatures.review, never own version)".into()); }
        perms.dedup();
        f.permissions = perms;
        f.audit_actions = audit_re.captures_iter(&body).map(|c| c[1].to_string()).collect::<BTreeSet<_>>().into_iter().collect();
        f.templates = tpl_re.captures_iter(&body).map(|c| c[1].to_string()).collect::<BTreeSet<_>>().into_iter().collect();
        f.jobs = job_re.captures_iter(&body).map(|c| c[1].to_string()).collect::<BTreeSet<_>>().into_iter().collect();
        f.fs_ops = fs_re.captures_iter(&body).map(|c| c[1].to_string()).collect::<BTreeSet<_>>().into_iter().collect();
        f.processes = cmd_re.captures_iter(&body).map(|c| c[1].to_string()).collect::<BTreeSet<_>>().into_iter().collect();
        f.http_out = body.contains(".http.") || body.contains("reqwest::") || body.contains("st.http") || body.contains("c.get(&url)");
        f.logging = log_re.captures_iter(&body).map(|c| c[1].to_string()).collect::<BTreeSet<_>>().into_iter().collect();
        f.errors = json!({"question_mark": body.matches("?;").count() + body.matches("?)").count() + body.matches("?.").count() + body.matches("?\n").count(),
            "bail": body.matches("bail!").count(), "app_error": body.matches("AppError::").count(), "unwrap": body.matches(".unwrap()").count(),
            "expect": body.matches(".expect(").count(), "panic": body.matches("panic!").count(), "returns_result": f.ret.contains("Result") || f.ret == "R" || f.ret == "ApiR"});
        f.branches = 1 + body.matches("if ").count() + body.matches("match ").count() + body.matches(" && ").count() + body.matches(" || ").count() + body.matches("=>").count().saturating_sub(body.matches("match ").count());
        if f.test_attr.is_some() { f.assertions = assert_re.captures_iter(&body).map(|c| c[1].chars().take(220).collect()).collect(); }
    }

    // ---- endpoints
    let route_re = Regex::new(r#"\.route\("([^"]+)",\s*(.+)\)\s*$"#).unwrap();
    let mh = Regex::new(r"(get|post|put|delete|patch)\(([a-zA-Z0-9_:]+)\)").unwrap();
    let inline = Regex::new(r#"(get|post)\(\|\|[^"]*"([^"]+)""#).unwrap();
    let mut endpoints = Vec::new();
    for (rel, src) in rs.iter().filter(|(r, _)| r.ends_with("web/mod.rs") || r.ends_with("api.rs")) {
        for (i, l) in src.lines().enumerate() {
            let Some(c) = route_re.captures(l.trim()) else { continue };
            let layer = if c[2].contains("DefaultBodyLimit") { "body limit 128 MiB".to_string() } else { String::new() };
            for m in mh.captures_iter(&c[2]) {
                let h = m[2].to_string();
                let (q, n) = h.rsplit_once("::").map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((String::new(), h.clone()));
                let hid = funcs.iter().find(|f| f.name == n && f.owner.is_none() && !f.test_code && (if q.is_empty() { f.file == *rel } else { f.file.ends_with(&format!("{q}.rs")) })).map(|f| f.id.clone());
                endpoints.push(Endpoint { path: c[1].to_string(), method: m[1].to_uppercase(), handler: h, handler_id: hid, file: rel.clone(), line: i + 1, layer: layer.clone(), auth: String::new(), permissions: vec![], tests: vec![] });
            }
            for m in inline.captures_iter(&c[2]) {
                endpoints.push(Endpoint { path: c[1].to_string(), method: m[1].to_uppercase(), handler: format!("inline redirect → {}", &m[2]), handler_id: None, file: rel.clone(), line: i + 1, layer: String::new(), auth: "public (redirect only)".into(), permissions: vec![], tests: vec![] });
            }
        }
    }
    // static files
    endpoints.push(Endpoint { path: "/static/*".into(), method: "GET".into(), handler: "tower_http ServeDir (static_dir)".into(), handler_id: None, file: "crates/forge-server/src/web/mod.rs".into(), line: rs.iter().find(|(r, _)| r.ends_with("web/mod.rs")).and_then(|(_, s)| s.lines().position(|l| l.contains("nest_service"))).map(|x| x + 1).unwrap_or(0), layer: String::new(), auth: "public".into(), permissions: vec![], tests: vec![] });
    let id_ix: HashMap<String, usize> = funcs.iter().enumerate().map(|(i, f)| (f.id.clone(), i)).collect();
    // auth/permissions of an endpoint = handler + the guard helpers it calls
    for e in endpoints.iter_mut() {
        let Some(hid) = &e.handler_id else { continue };
        let h = &funcs[id_ix[hid]];
        let mut p = h.permissions.clone();
        for c in &h.calls { let g = &funcs[id_ix[c]]; if ["post_guard", "admin", "admin_post", "who", "require"].contains(&g.name.as_str()) { p.extend(g.permissions.clone()); } }
        p.sort(); p.dedup();
        e.auth = if p.iter().any(|x| x.contains("session") || x.contains("token") || x.contains("admin")) { "authenticated".into() } else { "public".into() };
        e.permissions = p;
        funcs[id_ix[hid]].endpoints.push(format!("{} {}", e.method, e.path));
    }
    for f in funcs.iter_mut() { if !f.endpoints.is_empty() && f.kind.is_empty() { f.kind = "HTTP handler".into(); } }

    // ---- tests: direct calls, endpoints hit, transitive coverage
    let route_pats: Vec<(Regex, usize)> = endpoints.iter().enumerate().filter(|(_, e)| e.handler_id.is_some()).map(|(i, e)| {
        let p = regex::escape(&e.path).replace(r"\{id\}", "[^/?\"]+").replace(r"\{kind\}", "[^/?\"]+").replace(r"\{slug\}", "[^/?\"]+").replace(r"\{engine\}", "[^/?\"]+");
        (Regex::new(&format!("^{p}(?:\\?.*)?$")).unwrap(), i)
    }).collect();
    let tests_ix: Vec<usize> = (0..funcs.len()).filter(|i| funcs[*i].test_attr.is_some()).collect();
    let helper_ids: Vec<usize> = (0..funcs.len()).filter(|i| funcs[*i].test_code && funcs[*i].test_attr.is_none()).collect();
    for &t in &tests_ix {
        let mut lits: Vec<String> = str_literals(&funcs[t].body);
        // HTTP helpers hit paths passed as their first argument; format!("/x/{sid}/y") -> placeholder
        let fmt_re = Regex::new(r"\{[a-z_0-9]+\}").unwrap();
        lits = lits.into_iter().map(|l| fmt_re.replace_all(&l, "X").to_string()).collect();
        let mut hit: BTreeSet<usize> = BTreeSet::new();
        // only tests that actually drive the router (send/Request) can hit an endpoint
        let http = funcs[t].body.contains("send(") || funcs[t].body.contains("Request::");
        for l in lits.iter().filter(|l| http && l.starts_with('/')) {
            for (re, ei) in &route_pats { if re.is_match(l) { hit.insert(*ei); } }
        }
        // methods: a POST via form(...) and GET via Request::get — keep both methods of a matched path
        let mut direct: BTreeSet<usize> = funcs[t].calls.iter().map(|c| id_ix[c]).filter(|k| !funcs[*k].test_code).collect();
        // calls through test helpers (setup -> build_state, login -> auth endpoints)
        for c in funcs[t].calls.clone() { let k = id_ix[&c]; if helper_ids.contains(&k) { for c2 in funcs[k].calls.clone() { let k2 = id_ix[&c2]; if !funcs[k2].test_code { direct.insert(k2); } } for l in str_literals(&funcs[k].body).iter().filter(|l| l.starts_with('/')) { for (re, ei) in &route_pats { if re.is_match(l) { hit.insert(*ei); } } } } }
        let mut reach: BTreeSet<usize> = BTreeSet::new();
        let mut frontier: Vec<usize> = direct.iter().copied().chain(hit.iter().filter_map(|ei| endpoints[*ei].handler_id.as_ref().map(|h| id_ix[h]))).collect();
        while let Some(k) = frontier.pop() {
            if !reach.insert(k) { continue; }
            for c in &funcs[k].calls { let k2 = id_ix[c]; if !funcs[k2].test_code && !reach.contains(&k2) { frontier.push(k2); } }
        }
        let tid = funcs[t].id.clone();
        funcs[t].hits = hit.iter().map(|ei| format!("{} {}", endpoints[*ei].method, endpoints[*ei].path)).collect();
        for ei in &hit { endpoints[*ei].tests.push(tid.clone()); }
        let handlers: BTreeSet<usize> = hit.iter().filter_map(|ei| endpoints[*ei].handler_id.as_ref().map(|h| id_ix[h])).collect();
        for k in reach {
            if direct.contains(&k) || handlers.contains(&k) { funcs[k].tests_direct.push(tid.clone()); } else { funcs[k].tests_indirect.push(tid.clone()); }
        }
    }
    for e in endpoints.iter_mut() { e.tests.sort(); e.tests.dedup(); }

    for f in funcs.iter_mut() {
        if f.kind.is_empty() {
            f.kind = if f.test_attr.is_some() { "test".into() } else if f.test_code { "test helper".into() } else if f.owner.is_some() { "method".into() } else { "function".into() };
        }
    }

    let by_id: HashMap<String, usize> = funcs.iter().enumerate().map(|(i, f)| (f.id.clone(), i)).collect();
    for t in types.iter_mut() { t.methods = funcs.iter().filter(|f| f.owner.as_deref() == Some(t.name.as_str()) && f.file == t.file).map(|f| f.id.clone()).collect(); }

    // ---- module graph
    let mut modules: Vec<Module> = Vec::new();
    let use_re = Regex::new(r"(?:crate|forge_core)::([a-z_]+)").unwrap();
    let mod_names: Vec<(String, String, String)> = rs.iter().map(|(r, _)| { let (k, m) = module_of(r); (r.clone(), k, m) }).collect();
    for (rel, krate, m) in &mod_names {
        let src = &rs.iter().find(|(r, _)| r == rel).unwrap().1;
        let doc: String = src.lines().take_while(|l| l.starts_with("//!") || l.trim().is_empty()).filter_map(|l| l.strip_prefix("//!")).map(str::trim).collect::<Vec<_>>().join(" ");
        let mut deps: BTreeSet<String> = BTreeSet::new();
        for c in use_re.captures_iter(src) {
            let target = &c[1];
            let is_core = c.get(0).unwrap().as_str().starts_with("forge_core");
            let tk = if is_core { "forge-core" } else { krate.as_str() };
            if let Some((_, _, tm)) = mod_names.iter().find(|(_, k2, m2)| k2 == tk && (m2 == target || m2.starts_with(&format!("{target}::")) && m2 == &format!("{target}::mod"))) { if tm != m || tk != krate { deps.insert(format!("{tk}/{tm}")); } }
            else if let Some((_, _, tm)) = mod_names.iter().find(|(_, k2, m2)| k2 == tk && m2.split("::").next() == Some(target)) { if tm != m { deps.insert(format!("{tk}/{}", target)); } }
        }
        let fs_: Vec<&Func> = funcs.iter().filter(|f| &f.file == rel).collect();
        let tested = fs_.iter().filter(|f| !f.test_code && (!f.tests_direct.is_empty() || !f.tests_indirect.is_empty())).count();
        let total = fs_.iter().filter(|f| !f.test_code).count();
        let mut tbls: BTreeSet<String> = BTreeSet::new();
        for f in &fs_ { tbls.extend(f.tables_read.iter().cloned()); tbls.extend(f.tables_written.iter().cloned()); }
        modules.push(Module { name: format!("{krate}/{m}"), crate_name: krate.clone(), file: rel.clone(), doc, functions: fs_.iter().map(|f| f.id.clone()).collect(),
            types: types.iter().filter(|t| &t.file == rel).map(|t| t.name.clone()).collect(), depends_on: deps.into_iter().collect(), used_by: vec![], tables: tbls.into_iter().collect(),
            endpoints: endpoints.iter().filter(|e| e.handler_id.as_ref().map(|h| h.starts_with(&format!("{rel}::"))).unwrap_or(false)).map(|e| format!("{} {}", e.method, e.path)).collect(),
            tests: fs_.iter().filter(|f| f.test_attr.is_some()).map(|f| f.id.clone()).collect(), fn_tested: tested, fn_total: total });
    }
    let names: Vec<String> = modules.iter().map(|m| m.name.clone()).collect();
    for n in &names { let users: Vec<String> = modules.iter().filter(|m| m.depends_on.contains(n)).map(|m| m.name.clone()).collect(); if let Some(m) = modules.iter_mut().find(|m| &m.name == n) { m.used_by = users; } }
    let cycles = find_cycles(&modules);

    // ---- files
    let mut out_files = Vec::new();
    for p in &files {
        let rel = p.strip_prefix(root).unwrap().to_string_lossy().to_string();
        let txt = std::fs::read_to_string(p).unwrap_or_default();
        let ext = p.extension().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        let (kind, lang) = match ext.as_str() {
            "rs" => ("source", "Rust"), "html" => ("template", "HTML + Jinja (minijinja)"), "css" => ("stylesheet", "CSS"), "js" => ("script", "JavaScript"),
            "sql" => ("migration", "SQL (PostgreSQL)"), "sh" => ("script", "Bash"), "md" => ("documentation", "Markdown"), "toml" => ("config", "TOML"),
            "json" => ("data", "JSON"), "service" | "path" | "timer" => ("systemd unit", "systemd"), "conf" => ("config", "nginx"), _ => ("other", "text"),
        };
        let purpose = match ext.as_str() {
            "rs" => txt.lines().take_while(|l| l.starts_with("//!") || l.trim().is_empty()).filter_map(|l| l.strip_prefix("//!")).map(str::trim).collect::<Vec<_>>().join(" "),
            "sh" | "toml" | "conf" | "service" | "path" | "sql" => txt.lines().filter(|l| l.starts_with('#') && !l.starts_with("#!") || l.starts_with("--") || l.starts_with("Description=")).take(2).map(|l| l.trim_start_matches(['#', '-', ' ']).trim_start_matches("Description=").to_string()).collect::<Vec<_>>().join(" "),
            "md" => txt.lines().find(|l| l.starts_with("# ")).map(|l| l[2..].to_string()).unwrap_or_default(),
            "html" => { let r: Vec<String> = funcs.iter().filter(|f| f.templates.iter().any(|t| rel.ends_with(t.as_str()))).map(|f| f.name.clone()).collect(); if r.is_empty() { txt.lines().find(|l| l.contains("{#")).map(|l| l.trim().trim_start_matches("{#").trim_end_matches("#}").trim().to_string()).unwrap_or_else(|| "included/extended by other templates".into()) } else { format!("rendered by {}", r.join(", ")) } }
            _ => String::new(),
        };
        let fns: Vec<&Func> = funcs.iter().filter(|f| f.file == rel).collect();
        let documented = fns.iter().filter(|f| notes_has(root, &f.id)).count();
        let doc_status = if ext != "rs" { if purpose.is_empty() { "file-level: missing".into() } else { "file-level".into() } } else if fns.is_empty() { "no functions".into() } else { format!("{documented}/{} functions analysed", fns.len()) };
        let prod: Vec<&&Func> = fns.iter().filter(|f| !f.test_code).collect();
        let tested = prod.iter().filter(|f| !f.tests_direct.is_empty() || !f.tests_indirect.is_empty()).count();
        let test_status = if ext != "rs" { "—".into() } else if prod.is_empty() { "test code".into() } else { format!("{tested}/{} functions reached by tests", prod.len()) };
        let deps = modules.iter().find(|m| m.file == rel).map(|m| m.depends_on.clone()).unwrap_or_default();
        out_files.push(SrcFile { path: rel.clone(), kind: kind.into(), language: lang.into(), module: if ext == "rs" { let (k, m) = module_of(&rel); format!("{k}/{m}") } else { rel.split('/').next().unwrap_or("").to_string() },
            lines: txt.lines().count(), purpose, functions: fns.iter().map(|f| f.id.clone()).collect(), types: types.iter().filter(|t| t.file == rel).map(|t| t.name.clone()).collect(), deps, doc_status, test_status });
    }

    // ---- frontend -> backend (forms, links, fetch/XHR in templates and forge.js)
    let fe_re = Regex::new(r#"(action|href|fetch\(|open\("POST",)\s*=?\s*"(/[^"{]*)"#).unwrap();
    let mut frontend = Vec::new();
    for p in files.iter().filter(|p| p.extension().map(|x| x == "html" || x == "js").unwrap_or(false)) {
        let rel = p.strip_prefix(root).unwrap().to_string_lossy().to_string();
        for (i, l) in std::fs::read_to_string(p).unwrap_or_default().lines().enumerate() {
            for c in fe_re.captures_iter(l) {
                let url = c[2].split(['?', '#']).next().unwrap_or("").trim_end_matches('/').to_string();
                let url = if url.is_empty() { "/".to_string() } else { url };
                if url.starts_with("/static") { continue; }
                let method = if &c[1] == "action" || c[1].starts_with("open") { "POST" } else { "GET" };
                let m = endpoints.iter().find(|e| e.method == method && route_matches(&e.path, &url));
                frontend.push(json!({"file": rel, "line": i + 1, "element": c[1].trim_end_matches(['(', '=', ',']), "method": method, "url": url, "endpoint": m.map(|e| format!("{} {}", e.method, e.path)), "handler": m.and_then(|e| e.handler_id.clone())}));
            }
        }
    }

    let (results, runs) = test_results(data_dir, &funcs);
    let notes = load_notes(root);
    let module_notes: HashMap<String, Value> = std::fs::read(root.join("docs/devref/modules.json")).ok().and_then(|b| serde_json::from_slice::<HashMap<String, Value>>(&b).ok()).unwrap_or_default();
    Analysis { root: root.to_path_buf(), fingerprint: fp, generated_at: chrono::Utc::now().to_rfc3339(), funcs, by_id, types, endpoints, files: out_files, modules,
        tables: tables.into_iter().collect(), migrations, results, runs, notes, module_notes, frontend, cycles }
}

fn route_matches(route: &str, url: &str) -> bool {
    let (a, b): (Vec<&str>, Vec<&str>) = (route.split('/').collect(), url.split('/').collect());
    a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| (x.starts_with('{') && !y.is_empty()) || x == y)
}

fn notes_has(root: &Path, id: &str) -> bool { load_notes(root).contains_key(id) }

fn load_notes(root: &Path) -> HashMap<String, Value> {
    static N: OnceLock<Mutex<(String, HashMap<String, Value>)>> = OnceLock::new();
    let dir = root.join("docs/devref/notes");
    let stamp: String = std::fs::read_dir(&dir).into_iter().flatten().flatten().filter_map(|e| e.metadata().ok().map(|m| format!("{}{:?}{}", e.path().display(), m.modified().ok(), m.len()))).collect();
    let cell = N.get_or_init(|| Mutex::new((String::new(), HashMap::new())));
    let mut g = cell.lock().unwrap();
    if g.0 != stamp || g.0.is_empty() {
        let mut m = HashMap::new();
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if let Some(obj) = std::fs::read(e.path()).ok().and_then(|b| serde_json::from_slice::<serde_json::Map<String, Value>>(&b).ok()) { for (k, v) in obj { m.insert(k, v); } }
        }
        *g = (stamp, m);
    }
    g.1.clone()
}

fn find_cycles(mods: &[Module]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut seen: HashSet<Vec<String>> = HashSet::new();
    for m in mods {
        // DFS from m looking for paths back to m (bounded)
        let mut stack: Vec<(String, Vec<String>)> = vec![(m.name.clone(), vec![m.name.clone()])];
        while let Some((cur, path)) = stack.pop() {
            if path.len() > 8 { continue; }
            if let Some(cm) = mods.iter().find(|x| x.name == cur) {
                for d in &cm.depends_on {
                    if d == &m.name { let mut c = path.clone(); let min = c.iter().min().unwrap().clone(); let p = c.iter().position(|x| *x == min).unwrap(); c.rotate_left(p); if seen.insert(c.clone()) { out.push(c); } }
                    else if !path.contains(d) { let mut p = path.clone(); p.push(d.clone()); stack.push((d.clone(), p)); }
                }
            }
        }
    }
    out
}

/// Parse every recorded `cargo test` log: per-test status of the newest run and
/// a per-run summary (history). Log names map to functions via module path.
fn test_results(data_dir: &Path, funcs: &[Func]) -> (HashMap<String, TestResult>, Vec<Value>) {
    let dir = data_dir.join("test-results");
    let mut logs: Vec<PathBuf> = std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.file_name().map(|n| n.to_string_lossy().starts_with("test-") && n.to_string_lossy().ends_with(".log")).unwrap_or(false)).collect();
    logs.sort();
    let line_re = Regex::new(r"^test (\S+) \.\.\. (ok|FAILED|ignored)").unwrap();
    let key = |f: &Func| -> String {
        let (_, m) = module_of(&f.file);
        let m = if m == "crate root" { String::new() } else { format!("{m}::") };
        let inner = if f.file.ends_with("http_tests.rs") { "" } else { "tests::" };
        format!("{}|{m}{inner}{}", f.crate_name, f.name)
    };
    let keys: HashMap<String, String> = funcs.iter().filter(|f| f.test_attr.is_some()).map(|f| (key(f), f.id.clone())).collect();
    let mut latest: HashMap<String, TestResult> = HashMap::new();
    let mut runs = Vec::new();
    for p in &logs {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let at = name.trim_start_matches("test-").trim_end_matches(".log").to_string();
        let txt = std::fs::read_to_string(p).unwrap_or_default();
        let mut krate = String::new();
        let (mut pass, mut fail, mut ign) = (0, 0, 0);
        let mut statuses: Vec<(String, String)> = Vec::new();
        for l in txt.lines() {
            if l.contains("Running unittests src/lib.rs") { krate = "forge-core".into(); }
            if l.contains("Running unittests src/main.rs") { krate = "forge-server".into(); }
            if let Some(c) = line_re.captures(l) {
                match &c[2] { "ok" => pass += 1, "FAILED" => fail += 1, _ => ign += 1 }
                statuses.push((format!("{krate}|{}", &c[1]), c[2].to_string()));
            }
        }
        let compile_error = statuses.is_empty() && txt.contains("error");
        runs.push(json!({"log": name, "at": at, "passed": pass, "failed": fail, "ignored": ign, "compile_error": compile_error}));
        for (k, s) in statuses {
            let Some(id) = keys.get(&k) else { continue };
            let short = k.split('|').nth(1).unwrap_or("");
            let message = if s == "FAILED" {
                let marker = format!("---- {short} stdout ----");
                txt.split(&marker).nth(1).map(|r| r.split("\n\n").take(2).collect::<Vec<_>>().join("\n").chars().take(1500).collect()).unwrap_or_default()
            } else { String::new() };
            latest.insert(id.clone(), TestResult { status: match s.as_str() { "ok" => "passed", "FAILED" => "failed", _ => "skipped" }.into(), message, log: name.clone(), at: at.clone() });
        }
    }
    (latest, runs)
}

// -------------------------------------------------------------- utilities ---

/// Mermaid-safe node id.
pub fn mid(s: &str) -> String { s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect() }

pub fn fn_url(id: &str) -> String { format!("/docs/dev/fn?id={}", crate::state::urlenc(id)) }

/// Call graph (callers -> f -> callees) as Mermaid.
pub fn fn_graph(a: &Analysis, f: &Func) -> String {
    let mut s = String::from("flowchart LR\n");
    let label = |id: &str| a.get(id).map(|x| x.name.clone()).unwrap_or_else(|| id.to_string());
    s += &format!("  {}[\"{}\"]:::app\n", mid(&f.id), f.name);
    for c in f.called_by.iter().take(15) { s += &format!("  {}[\"{}\"]:::ext --> {}\n", mid(c), label(c), mid(&f.id)); }
    for c in f.calls.iter().take(20) { s += &format!("  {} --> {}[\"{}\"]:::data\n", mid(&f.id), mid(c), label(c)); }
    s
}

/// Everything `from` reaches, level by level. Stops before a level that would pass `CHAIN_MAX` functions:
/// a drawing with hundreds of boxes cannot be read. Returns the graph and the levels drawn.
pub fn chain_graph(a: &Analysis, from: &Func) -> (String, usize) {
    const CHAIN_MAX: usize = 45;
    let mut s = format!("flowchart LR\n  {}[\"{}\"]:::app\n", mid(&from.id), from.name);
    let mut seen = std::collections::BTreeSet::from([from.id.clone()]);
    let (mut level, mut depth) = (vec![from.id.clone()], 0);
    while depth < 4 {
        let edges: Vec<(&String, &Func)> = level.iter().filter_map(|x| a.get(x)).flat_map(|x| x.calls.iter().filter_map(move |c| Some((&x.id, a.get(c)?)))).collect();
        let next: std::collections::BTreeSet<String> = edges.iter().map(|(_, t)| t.id.clone()).filter(|i| !seen.contains(i)).collect();
        if edges.is_empty() || (depth > 0 && seen.len() + next.len() > CHAIN_MAX) { break; }
        for (x, t) in edges { s += &format!("  {} --> {}[\"{}\"]\n", mid(x), mid(&t.id), t.name); }
        seen.extend(next.iter().cloned());
        level = next.into_iter().collect();
        depth += 1;
    }
    (s, depth)
}

/// Module dependencies without the hubs: a module used by `HUB` others or more only adds lines, so it is
/// returned apart, by name. The table on the page has every dependency.
pub fn module_graph(a: &Analysis) -> (String, Vec<String>) {
    const HUB: usize = 5;
    let mods: Vec<_> = a.modules.iter().filter(|m| !m.file.ends_with("_tests.rs") && m.depends_on.len() + m.used_by.len() > 0).collect();
    let used = |n: &str| mods.iter().filter(|m| m.depends_on.iter().any(|d| d == n)).count();
    let hubs: Vec<String> = mods.iter().filter(|m| used(&m.name) >= HUB).map(|m| m.name.clone()).collect();
    let (mut s, mut linked) = (String::new(), std::collections::BTreeSet::new());
    for m in mods.iter().filter(|m| !hubs.contains(&m.name)) {
        for d in m.depends_on.iter().filter(|d| !hubs.contains(d)) { s += &format!("  {} --> {}\n", mid(&m.name), mid(d)); linked.insert(m.name.as_str()); linked.insert(d.as_str()); }
    }
    let nodes: String = linked.iter().map(|n| { let (krate, name) = n.split_once('/').unwrap_or(("", n)); format!("  {}[\"{name}\"]:::{}\n", mid(n), if krate == "forge-core" { "data" } else { "app" }) }).collect();
    (format!("flowchart LR\n{nodes}{s}"), hubs)
}

/// Tables and the columns that link them. Returns the drawing and the tables without a link. Links to `users`
/// (created_by, owner_id… in most tables) are left out: with them, and every column, it was 11,000 px wide.
pub fn er_diagram(cols: &[Value], fks: &[Value]) -> (String, Vec<String>) {
    let name = |f: &Value, k: &str| f[k].as_str().unwrap_or("").to_string();
    let mut s = String::from("erDiagram\n  direction LR\n");
    let mut linked = std::collections::BTreeSet::new();
    for f in fks.iter().filter(|f| f["ref_table"] != "users") {
        s += &format!("  {} ||--o{{ {} : \"{}\"\n", name(f, "ref_table"), name(f, "table"), name(f, "column"));
        linked.insert(name(f, "ref_table")); linked.insert(name(f, "table"));
    }
    let alone: std::collections::BTreeSet<String> = cols.iter().map(|c| name(c, "table_name")).filter(|t| !linked.contains(t)).collect();
    (s, alone.into_iter().collect())
}

/// Audit heuristics (each finding says it is a heuristic and carries evidence).
pub fn findings(a: &Analysis) -> Vec<Value> {
    let mut out = Vec::new();
    let mut n = 0;
    let mut add = |sev: &str, cat: &str, comp: &str, file: &str, line: usize, desc: String, evidence: String, impact: &str, action: &str| {
        n += 1;
        out.push(json!({"id": format!("AUD-{n:03}"), "severity": sev, "category": cat, "component": comp, "file": file, "line": line, "description": desc, "evidence": evidence, "impact": impact, "action": action, "kind": "heuristic"}));
    };
    let todo = Regex::new(r"\b(TODO|FIXME|XXX|HACK)\b").unwrap();
    for fl in &a.files {
        if !(fl.path.ends_with(".rs") || fl.path.ends_with(".sh") || fl.path.ends_with(".js") || fl.path.ends_with(".html")) { continue; }
        for (i, l) in std::fs::read_to_string(a.root.join(&fl.path)).unwrap_or_default().lines().enumerate() {
            if todo.is_match(l) && !l.contains("todo.is_match") && !l.contains(r"TODO|FIXME") { add("info", "TODO/FIXME", &fl.module, &fl.path, i + 1, "Marker comment".into(), l.trim().chars().take(160).collect(), "Unfinished work recorded in code", "Resolve or move to the backlog"); }
        }
    }
    for f in a.funcs.iter().filter(|f| !f.test_code) {
        if f.lines > 80 { add("medium", "Complexity", &f.module, &f.file, f.line, format!("{} is {} lines long", f.name, f.lines), format!("lines {}-{}", f.line, f.end), "Harder to review and test", "Split into smaller units when it next changes"); }
        if f.branches > 25 { add("medium", "Complexity", &f.module, &f.file, f.line, format!("{} has ~{} decision points", f.name, f.branches), "count of if/match arms/&&/|| (approximation of cyclomatic complexity)".into(), "Many paths to test", "Add tests per branch or simplify"); }
        let unwraps = f.errors["unwrap"].as_u64().unwrap_or(0) + f.errors["expect"].as_u64().unwrap_or(0);
        if unwraps > 0 && !f.file.contains("main.rs") { add("low", "Error handling", &f.module, &f.file, f.line, format!("{} calls unwrap()/expect() {unwraps}×", f.name), "a panic aborts the request task (axum returns 500) or the worker".into(), "Possible panic on unexpected input/state", "Review each call; replace with ? where failure is possible"); }
        let entry = f.name == "main" || f.kind == "HTTP handler" || f.name == "router";
        if f.called_by.is_empty() && !entry && f.visibility == "private" && f.owner.is_none() { add("low", "Possibly unused", &f.module, &f.file, f.line, format!("{} has no textual caller", f.name), "no `name(` reference resolved in the workspace (heuristic: closures, macros and trait dispatch are invisible)".into(), "Dead code or an indirect call", "Confirm by compiling with the function removed"); }
        let writes = !f.tables_written.is_empty();
        if writes && f.kind == "HTTP handler" && f.audit_actions.is_empty() { add("medium", "Audit trail", &f.module, &f.file, f.line, format!("{} writes {} without an audit::log row", f.name, f.tables_written.join(", ")), "handler body has INSERT/UPDATE/DELETE and no audit::log call".into(), "State change without a trace", "Add an audit row or document why not"); }
        if f.kind == "HTTP handler" && f.tests_direct.is_empty() && f.tests_indirect.is_empty() { add("info", "Test gap", &f.module, &f.file, f.line, format!("handler {} is not reached by any test", f.name), f.endpoints.join(", "), "Regression would go unnoticed", "Add an HTTP end-to-end case"); }
    }
    for c in &a.cycles { add("medium", "Circular dependency", &c.join(" → "), "", 0, "Module dependency cycle".into(), c.join(" → "), "Modules cannot be understood or changed in isolation", "Extract the shared part into its own module"); }
    out
}

pub fn status_counts(a: &Analysis) -> Value {
    let prod: Vec<&Func> = a.funcs.iter().filter(|f| !f.test_code).collect();
    let (mut doc, mut stale) = (0, 0);
    for f in &a.funcs { match a.note(f).0.as_str() { "documented" => doc += 1, "stale" => stale += 1, _ => {} } }
    let tests: Vec<&Func> = a.funcs.iter().filter(|f| f.test_attr.is_some()).collect();
    let executed = tests.iter().filter(|t| a.results.contains_key(&t.id)).count();
    let passed = tests.iter().filter(|t| a.results.get(&t.id).map(|r| r.status == "passed").unwrap_or(false)).count();
    let failed = tests.iter().filter(|t| a.results.get(&t.id).map(|r| r.status == "failed").unwrap_or(false)).count();
    let skipped = tests.iter().filter(|t| a.results.get(&t.id).map(|r| r.status == "skipped").unwrap_or(false)).count();
    let documented_tests = tests.iter().filter(|t| a.note(t).0 == "documented").count();
    json!({"functions": a.funcs.len(), "prod_functions": prod.len(), "documented": doc, "stale": stale, "extracted_only": a.funcs.len() - doc - stale,
        "tested_direct": prod.iter().filter(|f| !f.tests_direct.is_empty()).count(), "tested_indirect": prod.iter().filter(|f| f.tests_direct.is_empty() && !f.tests_indirect.is_empty()).count(),
        "untested": prod.iter().filter(|f| f.tests_direct.is_empty() && f.tests_indirect.is_empty()).count(),
        "tests": tests.len(), "tests_documented": documented_tests, "tests_executed": executed, "passed": passed, "failed": failed, "skipped": skipped, "not_executed": tests.len() - executed,
        "files": a.files.len(), "modules": a.modules.len(), "types": a.types.len(), "endpoints": a.endpoints.len(), "tables": a.tables.len()})
}

/// Diff against the committed snapshot (docs/devref/snapshot.json).
pub fn changes(a: &Analysis) -> Value {
    let snap: Value = std::fs::read(a.root.join("docs/devref/snapshot.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(json!({}));
    let old: BTreeMap<String, String> = snap["functions"].as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default();
    let now: BTreeMap<String, String> = a.funcs.iter().map(|f| (f.id.clone(), f.hash.clone())).collect();
    let old_ep: BTreeSet<String> = snap["endpoints"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let now_ep: BTreeSet<String> = a.endpoints.iter().map(|e| format!("{} {}", e.method, e.path)).collect();
    let old_files: BTreeMap<String, String> = snap["files"].as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default();
    let now_files = file_hashes(a);
    json!({"snapshot_commit": snap["commit"], "snapshot_at": snap["generated_at"], "has_snapshot": snap.get("functions").is_some(),
        "new_functions": now.keys().filter(|k| !old.contains_key(*k)).collect::<Vec<_>>(),
        "modified_functions": now.iter().filter(|(k, v)| old.get(*k).map(|o| o != *v).unwrap_or(false)).map(|(k, _)| k).collect::<Vec<_>>(),
        "removed_functions": old.keys().filter(|k| !now.contains_key(*k)).collect::<Vec<_>>(),
        "new_endpoints": now_ep.difference(&old_ep).collect::<Vec<_>>(), "removed_endpoints": old_ep.difference(&now_ep).collect::<Vec<_>>(),
        "new_files": now_files.keys().filter(|k| !old_files.contains_key(*k)).collect::<Vec<_>>(),
        "modified_files": now_files.iter().filter(|(k, v)| old_files.get(*k).map(|o| o != *v).unwrap_or(false)).map(|(k, _)| k).collect::<Vec<_>>(),
        "removed_files": old_files.keys().filter(|k| !now_files.contains_key(*k)).collect::<Vec<_>>()})
}

fn file_hashes(a: &Analysis) -> BTreeMap<String, String> {
    a.files.iter().map(|f| (f.path.clone(), std::fs::read(a.root.join(&f.path)).map(|b| hex::encode(Sha256::digest(&b))[..12].to_string()).unwrap_or_default())).collect()
}

/// `forge docs-snapshot`: record the current inventory as the documented
/// baseline and stamp body hashes into analysis notes that have none.
pub fn write_snapshot(root: &Path, data_dir: &Path, commit: &str) -> anyhow::Result<String> {
    let a = analysis(root, data_dir);
    let snap = json!({"commit": commit, "generated_at": chrono::Utc::now().to_rfc3339(),
        "functions": a.funcs.iter().map(|f| (f.id.clone(), json!(f.hash))).collect::<serde_json::Map<_, _>>(),
        "endpoints": a.endpoints.iter().map(|e| format!("{} {}", e.method, e.path)).collect::<Vec<_>>(),
        "files": file_hashes(&a).into_iter().map(|(k, v)| (k, json!(v))).collect::<serde_json::Map<_, _>>(),
        "tests": a.funcs.iter().filter(|f| f.test_attr.is_some()).map(|f| f.id.clone()).collect::<Vec<_>>()});
    std::fs::create_dir_all(root.join("docs/devref"))?;
    std::fs::write(root.join("docs/devref/snapshot.json"), serde_json::to_vec_pretty(&snap)?)?;
    let mut stamped = 0;
    for e in std::fs::read_dir(root.join("docs/devref/notes")).into_iter().flatten().flatten() {
        let Ok(mut obj) = serde_json::from_slice::<serde_json::Map<String, Value>>(&std::fs::read(e.path())?) else { continue };
        let mut changed = false;
        for (k, v) in obj.iter_mut() {
            if v.get("hash").is_none() { if let Some(f) = a.get(k) { v["hash"] = json!(f.hash); changed = true; stamped += 1; } }
        }
        if changed { std::fs::write(e.path(), serde_json::to_vec_pretty(&obj)? )?; }
    }
    Ok(format!("snapshot: {} functions, {} endpoints, {} files; stamped {stamped} note(s)", a.funcs.len(), a.endpoints.len(), a.files.len()))
}

/// Function list for annotators: id, file:line-end, kind, signature, documentation state (documented | stale | extracted).
pub fn inventory_tsv(root: &Path, data_dir: &Path) -> String {
    let a = analysis(root, data_dir);
    a.funcs.iter().map(|f| format!("{}\t{}:{}-{}\t{}\t{}\t{}\n", f.id, f.file, f.line, f.end, f.kind, f.signature, a.note(f).0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn brace_matching_skips_strings_chars_and_comments() {
        let s = "fn a() { let x = \"}\"; let c = '}'; let r = r#\"}\"#; // }\n let l: &'static str = \"\"; { } }";
        let o = s.find('{').unwrap();
        assert_eq!(match_brace(s.as_bytes(), o), Some(s.len() - 1));
    }
    #[test]
    fn routes_and_params() {
        assert!(route_matches("/signatures/{id}/edit", "/signatures/abc/edit"));
        assert!(!route_matches("/signatures/{id}", "/signatures/abc/edit"));
        assert_eq!(split_top("a: Vec<(u8, u8)>, b: &str", ','), vec!["a: Vec<(u8, u8)>".to_string(), "b: &str".to_string()]);
        assert_eq!(module_of("crates/forge-server/src/web/pages.rs"), ("forge-server".into(), "web::pages".into()));
    }
    #[test]
    fn er_diagram_leaves_out_links_to_users() {
        use serde_json::json;
        let cols = [json!({"table_name": "cves"}), json!({"table_name": "cve_raw"}), json!({"table_name": "jobs"})];
        let fks = [json!({"table": "cve_raw", "column": "cve_id", "ref_table": "cves"}), json!({"table": "jobs", "column": "owner", "ref_table": "users"})];
        let (g, alone) = er_diagram(&cols, &fks);
        assert!(g.contains("cves ||--o{ cve_raw : \"cve_id\"") && !g.contains("users"));
        assert_eq!(alone, ["jobs"]);
    }
    #[test]
    fn analyses_this_repository() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let a = build(&root, Path::new("/nonexistent"), "t".into());
        let f = a.funcs.iter().find(|f| f.file.ends_with("web/settings.rs") && f.name == "user_add").expect("user_add found");
        assert!(f.permissions.iter().any(|p| p == "admin level") && f.tables_written.contains(&"users".to_string()) && f.audit_actions.contains(&"user.create".to_string()), "{f:?}");
        assert!(f.calls.iter().any(|c| c.ends_with("settings.rs::admin_post")));
        assert!(a.endpoints.iter().any(|e| e.path == "/settings/users" && e.method == "POST" && e.handler_id.as_deref() == Some(f.id.as_str())));
        assert!(a.funcs.iter().any(|t| t.test_attr.is_some() && t.name == "settings_users_and_permissions"));
        assert!(f.tests_direct.iter().any(|t| t.ends_with("settings_users_and_permissions")), "HTTP test reaches the handler");
        let (chain, depth) = chain_graph(&a, f);
        assert!(depth >= 1 && chain.contains("[\"admin_post\"]") && chain.matches("-->").count() < 400, "{depth}");
        let (mods, hubs) = module_graph(&a);
        assert!(hubs.iter().any(|h| h == "forge-server/state") && !mods.contains("forge_server_state") && mods.contains("-->"));
        assert!(!f.tests_direct.iter().any(|t| t.ends_with("analyses_this_repository")), "a path literal in a non-HTTP test is not an endpoint hit");
    }
}
