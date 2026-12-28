//! Documentation Center › Developer reference pages (rendered from
//! `crate::devref::Analysis`, the live DB schema and the recorded test logs).

use crate::auth;
use crate::devref::{self, Analysis, Func};
use crate::state::{field, list, render, AppError, AppState, Form, R};
use axum::extract::{Query, State};
use axum_extra::extract::cookie::CookieJar;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

fn a(st: &AppState) -> Arc<Analysis> { devref::analysis(&st.cfg.repo_dir, &st.cfg.data_dir) }

fn commit(st: &AppState) -> String {
    std::process::Command::new("git").args(["-c", &format!("safe.directory={}", st.cfg.repo_dir.display()), "-C"]).arg(&st.cfg.repo_dir).args(["rev-parse", "--short", "HEAD"])
        .output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(|| "n/a (no git checkout)".into())
}

/// Compact row for function tables.
fn row(a: &Analysis, f: &Func) -> Value {
    let (status, note) = a.note(f);
    let tr = a.results.get(&f.id);
    json!({"id": f.id, "name": f.name, "file": f.file, "line": f.line, "end": f.end, "module": format!("{}/{}", f.crate_name, f.module), "kind": f.kind, "owner": f.owner,
        "visibility": f.visibility, "purpose": note.and_then(|n| n["purpose"].as_str()).unwrap_or(&f.doc), "doc_status": status,
        "tested": if f.test_code { "test code" } else if !f.tests_direct.is_empty() { "direct" } else if !f.tests_indirect.is_empty() { "indirect" } else { "none" },
        "calls": f.calls.len(), "callers": f.called_by.len(), "lines": f.lines, "result": tr.map(|r| r.status.clone()), "categories": note.map(|n| n["category"].clone()).unwrap_or(Value::Null)})
}

fn coverage(st: &AppState) -> (BTreeMap<String, BTreeMap<usize, u64>>, Option<Value>, Option<String>) {
    let dir = st.cfg.data_dir.join("test-results");
    let mut files: BTreeMap<String, BTreeMap<usize, u64>> = BTreeMap::new();
    let root = st.cfg.repo_dir.display().to_string();
    let mut cur = String::new();
    for l in std::fs::read_to_string(dir.join("coverage.lcov")).unwrap_or_default().lines() {
        if let Some(p) = l.strip_prefix("SF:") { cur = p.trim_start_matches(&root).trim_start_matches('/').to_string(); }
        else if let Some(d) = l.strip_prefix("DA:") { let mut it = d.split(','); if let (Some(a), Some(b)) = (it.next(), it.next()) { if let (Ok(a), Ok(b)) = (a.parse(), b.parse()) { files.entry(cur.clone()).or_default().insert(a, b); } } }
    }
    let summary = std::fs::read(dir.join("coverage-summary.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let at = std::fs::read_to_string(dir.join("coverage-at.txt")).ok().map(|s| s.trim().to_string());
    (files, summary, at)
}

fn fn_cov(cov: &BTreeMap<String, BTreeMap<usize, u64>>, f: &Func) -> Option<(usize, usize)> {
    let lines = cov.get(&f.file)?;
    let in_range: Vec<&u64> = lines.range(f.line..=f.end).map(|(_, c)| c).collect();
    if in_range.is_empty() { return None; }
    Some((in_range.iter().filter(|c| ***c > 0).count(), in_range.len()))
}

// ---------------------------------------------------------------- landing ---

pub async fn home(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let docs = crate::docs::list_docs(&st.cfg.docs_dir);
    let results = std::fs::read_to_string(st.cfg.data_dir.join("test-results/summary.json")).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok());
    render(&st, Some(&u), "devdocs/home.html", json!({"dsec": "home", "s": devref::status_counts(&an), "docs": docs, "results": results, "commit": commit(&st), "analysed_at": an.generated_at}))
}

// ------------------------------------------------------------- inventories ---

pub async fn files(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let f = field(&q, "q").to_lowercase();
    let lang = field(&q, "lang").to_string();
    let rows: Vec<&devref::SrcFile> = an.files.iter().filter(|x| (f.is_empty() || x.path.to_lowercase().contains(&f) || x.purpose.to_lowercase().contains(&f)) && (lang.is_empty() || x.language == lang)).collect();
    let langs: std::collections::BTreeSet<&str> = an.files.iter().map(|x| x.language.as_str()).collect();
    render(&st, Some(&u), "devdocs/files.html", json!({"dsec": "files", "rows": rows, "langs": langs, "q": q, "exclusions": devref::EXCLUSIONS.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(), "total": an.files.len()}))
}

pub async fn modules(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let rows: Vec<Value> = an.modules.iter().map(|m| json!({"m": m, "note": an.module_notes.get(&m.name)})).collect();
    render(&st, Some(&u), "devdocs/modules.html", json!({"dsec": "modules", "rows": rows, "graph": devref::module_graph(&an), "cycles": an.cycles}))
}

pub async fn module(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let m = an.modules.iter().find(|m| m.name == field(&q, "name")).ok_or_else(AppError::not_found)?;
    let fns: Vec<Value> = m.functions.iter().filter_map(|id| an.get(id)).map(|f| row(&an, f)).collect();
    let types: Vec<&devref::TypeDef> = an.types.iter().filter(|t| t.file == m.file).collect();
    // module-local call graph: functions of this module and their direct calls
    let mut g = String::from("graph LR\n");
    for f in m.functions.iter().filter_map(|id| an.get(id)).filter(|f| !f.test_code) {
        for c in &f.calls { if let Some(t) = an.get(c) { g += &format!("  {}[\"{}\"] --> {}[\"{}{}\"]\n", devref::mid(&f.id), f.name, devref::mid(c), if t.file != f.file { format!("{}::", t.file.rsplit('/').next().unwrap_or("").trim_end_matches(".rs")) } else { String::new() }, t.name); } }
    }
    let funcs_doc = m.functions.iter().filter_map(|id| an.get(id)).filter(|f| an.note(f).0 == "documented").count();
    render(&st, Some(&u), "devdocs/module.html", json!({"dsec": "modules", "md": m, "note": an.module_notes.get(&m.name), "fns": fns, "types": types, "graph": g, "funcs_doc": funcs_doc}))
}

pub async fn functions(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let (fq, fm, fk, fs, ft) = (field(&q, "q").to_lowercase(), field(&q, "module"), field(&q, "kind"), field(&q, "status"), field(&q, "tested"));
    let rows: Vec<Value> = an.funcs.iter().map(|f| row(&an, f)).filter(|r| {
        (fq.is_empty() || r["id"].as_str().unwrap_or("").to_lowercase().contains(&fq) || r["purpose"].as_str().unwrap_or("").to_lowercase().contains(&fq))
            && (fm.is_empty() || r["module"] == fm) && (fk.is_empty() || r["kind"] == fk) && (fs.is_empty() || r["doc_status"] == fs) && (ft.is_empty() || r["tested"] == ft)
    }).collect();
    let mods: Vec<String> = an.modules.iter().map(|m| m.name.clone()).collect();
    let kinds: std::collections::BTreeSet<&str> = an.funcs.iter().map(|f| f.kind.as_str()).collect();
    render(&st, Some(&u), "devdocs/functions.html", json!({"dsec": "functions", "rows": rows, "n": rows.len(), "total": an.funcs.len(), "mods": mods, "kinds": kinds, "q": q}))
}

pub async fn function_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let f = an.get(field(&q, "id")).ok_or_else(AppError::not_found)?;
    let (status, note) = an.note(f);
    let link = |ids: &[String]| -> Vec<Value> { ids.iter().map(|id| an.get(id).map(|x| json!({"id": id, "name": x.name, "file": x.file, "line": x.line, "kind": x.kind})).unwrap_or(json!({"id": id, "name": id}))).collect() };
    let (cov, _, cov_at) = coverage(&st);
    let fc = fn_cov(&cov, f).map(|(c, t)| json!({"covered": c, "total": t, "at": cov_at}));
    // indirect dependencies: callees of callees (depth 2), deduplicated
    let mut indirect: Vec<String> = f.calls.iter().filter_map(|c| an.get(c)).flat_map(|c| c.calls.clone()).filter(|x| x != &f.id && !f.calls.contains(x)).collect();
    indirect.sort(); indirect.dedup();
    let related: Vec<String> = an.funcs.iter().filter(|x| x.file == f.file && x.id != f.id && (x.owner == f.owner) && !x.test_code).take(12).map(|x| x.id.clone()).collect();
    let migs: Vec<String> = an.migrations.iter().filter(|(_, t)| t.iter().any(|t| f.tables_read.contains(t) || f.tables_written.contains(t))).map(|(m, _)| m.clone()).collect();
    let ex_direct: Vec<String> = an.funcs.iter().filter(|x| x.tests_direct.contains(&f.id)).map(|x| x.id.clone()).collect();
    let ex_indirect: Vec<String> = an.funcs.iter().filter(|x| x.tests_indirect.contains(&f.id)).map(|x| x.id.clone()).collect();
    render(&st, Some(&u), "devdocs/function.html", json!({"dsec": if f.test_attr.is_some() { "tests" } else { "functions" }, "f": f, "status": status, "note": note,
        "calls": link(&f.calls), "called_by": link(&f.called_by), "indirect": link(&indirect), "related": link(&related),
        "tests_direct": link(&f.tests_direct), "tests_indirect": link(&f.tests_indirect), "graph": devref::fn_graph(&an, f), "result": an.results.get(&f.id), "cov": fc, "migrations": migs, "ex_direct": link(&ex_direct), "ex_indirect": link(&ex_indirect)}))
}

pub async fn types(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    render(&st, Some(&u), "devdocs/types.html", json!({"dsec": "types", "rows": an.types}))
}

pub async fn callgraph(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    // entry points: HTTP handlers, CLI main, job workers/scheduler roots (no callers, not test code)
    let entries: Vec<Value> = an.funcs.iter().filter(|f| !f.test_code && (f.kind == "HTTP handler" || f.name == "main" || (f.called_by.is_empty() && f.visibility != "private"))).map(|f| {
        let mut seen = std::collections::BTreeSet::new(); let mut st2 = vec![f.id.clone()];
        while let Some(x) = st2.pop() { if seen.insert(x.clone()) { if let Some(g) = an.get(&x) { st2.extend(g.calls.clone()); } } }
        json!({"id": f.id, "name": f.name, "kind": f.kind, "file": f.file, "reach": seen.len() - 1, "endpoints": f.endpoints})
    }).collect();
    let from = field(&q, "from");
    let graph = an.get(from).map(|f| {
        let mut g = String::from("graph LR\n"); let mut seen = std::collections::BTreeSet::new(); let mut stack = vec![(f.id.clone(), 0)];
        while let Some((x, d)) = stack.pop() {
            if !seen.insert(x.clone()) || d >= 4 { continue; }
            if let Some(fx) = an.get(&x) { for c in &fx.calls { if let Some(t) = an.get(c) { g += &format!("  {}[\"{}\"] --> {}[\"{}\"]\n", devref::mid(&x), fx.name, devref::mid(c), t.name); stack.push((c.clone(), d + 1)); } } }
        }
        g
    });
    render(&st, Some(&u), "devdocs/callgraph.html", json!({"dsec": "callgraph", "entries": entries, "graph": graph, "from": from, "from_name": an.get(from).map(|f| f.name.clone())}))
}

// ------------------------------------------------------------- API & data ---

pub async fn endpoints(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let rows: Vec<Value> = an.endpoints.iter().map(|e| json!({"e": e, "purpose": e.handler_id.as_ref().and_then(|h| an.notes.get(h)).and_then(|n| n["purpose"].as_str())})).collect();
    let unmatched = an.frontend.iter().filter(|x| x["endpoint"].is_null()).count();
    render(&st, Some(&u), "devdocs/endpoints.html", json!({"dsec": "endpoints", "rows": rows, "frontend": an.frontend, "unmatched": unmatched}))
}

async fn schema(st: &AppState) -> Result<(Value, Value, Value, Value), AppError> {
    let cols = list(&st.db, "SELECT c.table_name, c.column_name, c.data_type, c.is_nullable, c.column_default, c.ordinal_position,
        EXISTS(SELECT 1 FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage k ON k.constraint_name=tc.constraint_name AND k.table_name=tc.table_name
               WHERE tc.constraint_type='PRIMARY KEY' AND tc.table_name=c.table_name AND k.column_name=c.column_name) AS pk,
        EXISTS(SELECT 1 FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage k ON k.constraint_name=tc.constraint_name AND k.table_name=tc.table_name
               WHERE tc.constraint_type='FOREIGN KEY' AND tc.table_name=c.table_name AND k.column_name=c.column_name) AS fk
        FROM information_schema.columns c WHERE c.table_schema='public' AND c.table_name <> '_sqlx_migrations' ORDER BY c.table_name, c.ordinal_position").await?;
    let fks = list(&st.db, "SELECT cl.relname AS table, a.attname AS column, rf.relname AS ref_table, af.attname AS ref_column, con.confdeltype::text AS on_delete
        FROM pg_constraint con JOIN pg_class cl ON cl.oid=con.conrelid JOIN pg_class rf ON rf.oid=con.confrelid
        JOIN pg_attribute a ON a.attrelid=con.conrelid AND a.attnum=con.conkey[1] JOIN pg_attribute af ON af.attrelid=con.confrelid AND af.attnum=con.confkey[1]
        JOIN pg_namespace n ON n.oid=cl.relnamespace WHERE con.contype='f' AND n.nspname='public' ORDER BY 1,2").await?;
    let idx = list(&st.db, "SELECT tablename AS table, indexname AS name, indexdef AS def FROM pg_indexes WHERE schemaname='public' ORDER BY 1,2").await?;
    let checks = list(&st.db, "SELECT cl.relname AS table, con.conname AS name, pg_get_constraintdef(con.oid) AS def, con.contype::text AS kind FROM pg_constraint con JOIN pg_class cl ON cl.oid=con.conrelid
        JOIN pg_namespace n ON n.oid=cl.relnamespace WHERE n.nspname='public' AND con.contype IN ('c','u') ORDER BY 1,2").await?;
    Ok((cols, fks, idx, checks))
}

pub async fn tables(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let (cols, fks, _idx, _) = schema(&st).await?;
    let names: std::collections::BTreeSet<String> = cols.as_array().unwrap().iter().filter_map(|c| c["table_name"].as_str().map(String::from)).collect();
    let usage: Vec<Value> = names.iter().map(|t| {
        let readers: Vec<Value> = an.funcs.iter().filter(|f| f.tables_read.contains(t) && !f.test_code).map(|f| json!({"id": f.id, "name": f.name, "module": format!("{}/{}", f.crate_name, f.module)})).collect();
        let writers: Vec<Value> = an.funcs.iter().filter(|f| f.tables_written.contains(t) && !f.test_code).map(|f| json!({"id": f.id, "name": f.name, "module": format!("{}/{}", f.crate_name, f.module), "ops": f.sql.iter().filter(|s| s["sql"].as_str().map(|q| q.to_lowercase().contains(&t.to_lowercase())).unwrap_or(false)).filter_map(|s| s["op"].as_str().map(String::from)).collect::<std::collections::BTreeSet<_>>()})).collect();
        let tests: std::collections::BTreeSet<String> = an.funcs.iter().filter(|f| f.tables_read.contains(t) || f.tables_written.contains(t)).flat_map(|f| f.tests_direct.iter().chain(f.tests_indirect.iter()).cloned()).collect();
        json!({"table": t, "readers": readers, "writers": writers, "tests": tests.len(), "migrations": an.migrations.iter().filter(|(_, ts)| ts.contains(t)).map(|(m, _)| m.clone()).collect::<Vec<_>>(), "cols": cols.as_array().unwrap().iter().filter(|c| c["table_name"] == *t).count()})
    }).collect();
    render(&st, Some(&u), "devdocs/tables.html", json!({"dsec": "tables", "usage": usage, "er": devref::er_diagram(cols.as_array().unwrap(), fks.as_array().unwrap()), "fks": fks}))
}

pub async fn table(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let t = field(&q, "name").to_string();
    let (cols, fks, idx, checks) = schema(&st).await?;
    let mine = |v: &Value, k: &str| -> Vec<Value> { v.as_array().unwrap().iter().filter(|c| c[k] == t).cloned().collect() };
    let c = mine(&cols, "table_name");
    if c.is_empty() { return Err(AppError::not_found()); }
    let refs_in: Vec<Value> = fks.as_array().unwrap().iter().filter(|f| f["ref_table"] == t).cloned().collect();
    let fn_rows = |pred: &dyn Fn(&Func) -> bool| -> Vec<Value> { an.funcs.iter().filter(|f| !f.test_code && pred(f)).map(|f| row(&an, f)).collect() };
    let readers = fn_rows(&|f| f.tables_read.contains(&t));
    let writers = fn_rows(&|f| f.tables_written.contains(&t));
    let stmts: Vec<Value> = an.funcs.iter().filter(|f| !f.test_code).flat_map(|f| f.sql.iter().filter(|s| s["sql"].as_str().map(|q| regex::Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&t))).unwrap().is_match(q)).unwrap_or(false)).map(move |s| json!({"fn": f.id, "name": f.name, "op": s["op"], "sql": s["sql"]}))).collect();
    let migs: Vec<String> = an.migrations.iter().filter(|(_, ts)| ts.contains(&t)).map(|(m, _)| m.clone()).collect();
    let rows_n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM \"{}\"", t.replace('"', "\"\""))).fetch_one(&st.db).await.unwrap_or(-1);
    render(&st, Some(&u), "devdocs/table.html", json!({"dsec": "tables", "t": t, "cols": c, "fks": mine(&fks, "table"), "refs_in": refs_in, "idx": mine(&idx, "table"), "checks": mine(&checks, "table"), "readers": readers, "writers": writers, "stmts": stmts, "migrations": migs, "rows": rows_n}))
}

pub async fn permissions(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let catalog: Vec<Value> = forge_core::access::PERMISSIONS.iter().map(|p| json!({"key": p.key, "area": p.area, "label": p.label, "admin_only": p.admin_only, "operator_default": p.operator_default,
        "enforced_in": an.funcs.iter().filter(|f| f.permissions.iter().any(|x| x.starts_with(&format!("permission {}", p.key)))).map(|f| json!({"id": f.id, "name": f.name})).collect::<Vec<_>>()})).collect();
    render(&st, Some(&u), "devdocs/permissions.html", json!({"dsec": "permissions", "catalog": catalog, "endpoints": an.endpoints}))
}

pub async fn processes(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let units: Vec<Value> = std::fs::read_dir(st.cfg.repo_dir.join("deployment")).into_iter().flatten().flatten().filter(|e| { let n = e.file_name().to_string_lossy().to_string(); n.ends_with(".service") || n.ends_with(".path") || n.ends_with(".timer") })
        .map(|e| json!({"name": e.file_name().to_string_lossy(), "content": std::fs::read_to_string(e.path()).unwrap_or_default()})).collect();
    // job kinds handled by the worker: string arms in jobs.rs dispatch
    let jobs_src = std::fs::read_to_string(st.cfg.repo_dir.join("crates/forge-server/src/jobs.rs")).unwrap_or_default();
    let arm = regex::Regex::new(r#"^\s*"([a-z_]+)"\s*=>\s*(.+?),?\s*$"#).unwrap();
    let kinds: Vec<Value> = jobs_src.lines().enumerate().filter_map(|(i, l)| arm.captures(l).map(|c| json!({"kind": &c[1], "handler": c[2].trim_end_matches(','), "line": i + 1,
        "enqueued_by": an.funcs.iter().filter(|f| f.jobs.iter().any(|j| j == &c[1])).map(|f| json!({"id": f.id, "name": f.name})).collect::<Vec<_>>()}))).collect();
    let workers: Vec<Value> = an.funcs.iter().filter(|f| f.file.ends_with("jobs.rs") && !f.test_code).map(|f| row(&an, f)).collect();
    let recent = list(&st.db, "SELECT kind, status, count(*) AS n, max(updated_at) AS last FROM jobs GROUP BY 1,2 ORDER BY 1,2").await?;
    render(&st, Some(&u), "devdocs/processes.html", json!({"dsec": "processes", "units": units, "kinds": kinds, "workers": workers, "recent": recent}))
}

// ---------------------------------------------------------------- testing ---

pub async fn testing(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let s = devref::status_counts(&an);
    let tests: Vec<Value> = an.funcs.iter().filter(|f| f.test_attr.is_some()).map(|f| row(&an, f)).collect();
    let mut by_cat: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for t in &tests { for c in t["categories"].as_array().cloned().unwrap_or_else(|| vec![json!("uncategorised")]) { let e = by_cat.entry(c.as_str().unwrap_or("?").to_string()).or_default(); e.0 += 1; if t["result"] == "passed" { e.1 += 1; } } }
    let failed: Vec<Value> = an.funcs.iter().filter(|f| an.results.get(&f.id).map(|r| r.status == "failed").unwrap_or(false)).map(|f| json!({"f": row(&an, f), "r": an.results.get(&f.id)})).collect();
    let (cov, summary, cov_at) = coverage(&st);
    let by_module: Vec<Value> = an.modules.iter().map(|m| {
        let (mut c, mut t) = (0, 0);
        for f in m.functions.iter().filter_map(|id| an.get(id)).filter(|f| !f.test_code) { if let Some((a1, b1)) = fn_cov(&cov, f) { c += a1; t += b1; } }
        json!({"module": m.name, "fn_tested": m.fn_tested, "fn_total": m.fn_total, "lines_covered": c, "lines_total": t, "tests": m.tests.len()})
    }).collect();
    let last = std::fs::read_to_string(st.cfg.data_dir.join("test-results/summary.json")).ok().and_then(|x| serde_json::from_str::<Value>(&x).ok());
    render(&st, Some(&u), "devdocs/testing.html", json!({"dsec": "testing", "s": s, "by_cat": by_cat.into_iter().map(|(k, v)| json!({"cat": k, "n": v.0, "passed": v.1})).collect::<Vec<_>>(),
        "failed": failed, "runs": an.runs, "by_module": by_module, "summary": summary.as_ref().and_then(|x| x["data"][0]["totals"].as_object().cloned()), "cov_at": cov_at, "last": last}))
}

pub async fn tests(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let cat = field(&q, "category");
    let rows: Vec<Value> = an.funcs.iter().filter(|f| f.test_attr.is_some()).map(|f| {
        let mut r = row(&an, f);
        r["assertions"] = json!(f.assertions.len()); r["hits"] = json!(f.hits.len());
        r["covers"] = json!(an.funcs.iter().filter(|x| x.tests_direct.contains(&f.id) || x.tests_indirect.contains(&f.id)).count());
        r
    }).filter(|r| cat.is_empty() || r["categories"].as_array().map(|c| c.iter().any(|x| x == cat)).unwrap_or(false)).collect();
    let mut cats: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for f in an.funcs.iter().filter(|f| f.test_attr.is_some()) { if let Some(n) = an.notes.get(&f.id) { for c in n["category"].as_array().into_iter().flatten() { if let Some(s) = c.as_str() { cats.insert(s.into()); } } } }
    render(&st, Some(&u), "devdocs/tests.html", json!({"dsec": "tests", "rows": rows, "cats": cats, "cat": cat}))
}

pub async fn matrix(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let view = match field(&q, "view") { "module" | "api" | "db" => field(&q, "view").to_string(), _ => "function".to_string() };
    let tests: Vec<&Func> = an.funcs.iter().filter(|f| f.test_attr.is_some()).collect();
    let tcols: Vec<Value> = tests.iter().map(|t| json!({"id": t.id, "name": t.name})).collect();
    let rows: Vec<Value> = match view.as_str() {
        "function" => an.funcs.iter().filter(|f| !f.test_code).map(|f| json!({"label": f.name, "href": devref::fn_url(&f.id), "sub": format!("{}/{}", f.crate_name, f.module),
            "cells": tests.iter().map(|t| if f.tests_direct.contains(&t.id) { "D" } else if f.tests_indirect.contains(&t.id) { "i" } else { "" }).collect::<Vec<_>>()})).collect(),
        "module" => an.modules.iter().filter(|m| m.fn_total > 0).map(|m| json!({"label": m.name, "href": format!("/docs/dev/module?name={}", crate::state::urlenc(&m.name)), "sub": format!("{}/{} fns reached", m.fn_tested, m.fn_total),
            "cells": tests.iter().map(|t| { let n = m.functions.iter().filter_map(|id| an.get(id)).filter(|f| f.tests_direct.contains(&t.id) || f.tests_indirect.contains(&t.id)).count(); if n > 0 { n.to_string() } else { String::new() } }).collect::<Vec<_>>()})).collect(),
        "api" => an.endpoints.iter().map(|e| json!({"label": format!("{} {}", e.method, e.path), "href": e.handler_id.as_ref().map(|h| devref::fn_url(h)).unwrap_or_default(), "sub": e.handler,
            "cells": tests.iter().map(|t| if e.tests.contains(&t.id) { "D" } else if e.handler_id.as_ref().and_then(|h| an.get(h)).map(|h| h.tests_indirect.contains(&t.id)).unwrap_or(false) { "i" } else { "" }).collect::<Vec<_>>()})).collect(),
        _ => an.tables.iter().map(|tb| json!({"label": tb, "href": format!("/docs/dev/table?name={tb}"), "sub": "",
            "cells": tests.iter().map(|t| { let n = an.funcs.iter().filter(|f| (f.tables_read.contains(tb) || f.tables_written.contains(tb)) && (f.tests_direct.contains(&t.id) || f.tests_indirect.contains(&t.id))).count(); if n > 0 { n.to_string() } else { String::new() } }).collect::<Vec<_>>()})).collect(),
    };
    render(&st, Some(&u), "devdocs/matrix.html", json!({"dsec": "matrix", "view": view, "tcols": tcols, "rows": rows}))
}

pub async fn coverage_page(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let (cov, summary, at) = coverage(&st);
    let files: Vec<Value> = summary.as_ref().and_then(|s| s["data"][0]["files"].as_array().cloned()).unwrap_or_default().into_iter().map(|f| {
        let name = f["filename"].as_str().unwrap_or("").trim_start_matches(&st.cfg.repo_dir.display().to_string()).trim_start_matches('/').to_string();
        json!({"file": name, "lines": f["summary"]["lines"], "functions": f["summary"]["functions"], "regions": f["summary"]["regions"]})
    }).collect();
    let mut fns: Vec<Value> = an.funcs.iter().filter(|f| !f.test_code).filter_map(|f| fn_cov(&cov, f).map(|(c, t)| json!({"f": row(&an, f), "covered": c, "total": t, "pct": if t > 0 { (c * 100) / t } else { 0 }}))).collect();
    fns.sort_by_key(|x| x["pct"].as_u64().unwrap_or(0));
    let log_tail: String = std::fs::read_to_string(st.cfg.data_dir.join("test-results/coverage-run.log")).unwrap_or_default().lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
    render(&st, Some(&u), "devdocs/coverage.html", json!({"dsec": "coverage", "has": !cov.is_empty(), "totals": summary.as_ref().map(|s| s["data"][0]["totals"].clone()), "files": files, "fns": fns, "at": at, "log_tail": log_tail}))
}

// ------------------------------------------------------------------ audit ---

pub async fn audit_page(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let findings = devref::findings(&an);
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for f in &findings { *by.entry(f["category"].as_str().unwrap_or("").to_string()).or_default() += 1; }
    render(&st, Some(&u), "devdocs/audit.html", json!({"dsec": "audit", "findings": findings, "by": by}))
}

pub async fn dependencies(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let mut deps = Vec::new();
    for p in ["Cargo.toml", "crates/forge-core/Cargo.toml", "crates/forge-server/Cargo.toml"] {
        let txt = std::fs::read_to_string(st.cfg.repo_dir.join(p)).unwrap_or_default();
        let Ok(v) = txt.parse::<toml::Table>() else { continue };
        for sec in ["dependencies", "dev-dependencies"] {
            let t = if p == "Cargo.toml" { v.get("workspace").and_then(|w| w.get(sec)) } else { v.get(sec) };
            for (name, spec) in t.and_then(|x| x.as_table()).into_iter().flatten() {
                let ver = spec.as_str().map(String::from).or_else(|| spec.get("version").and_then(|x| x.as_str()).map(String::from)).unwrap_or_else(|| if spec.get("workspace").is_some() { "workspace".into() } else { String::new() });
                let feats = spec.get("features").and_then(|f| f.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                deps.push(json!({"manifest": p, "section": sec, "name": name, "version": ver, "features": feats, "default_features": spec.get("default-features").and_then(|x| x.as_bool()).unwrap_or(true)}));
            }
        }
    }
    let lock_n = std::fs::read_to_string(st.cfg.repo_dir.join("Cargo.lock")).map(|t| t.matches("[[package]]").count()).unwrap_or(0);
    let audit = std::fs::read(st.cfg.data_dir.join("test-results/cargo-audit.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let audit_at = std::fs::metadata(st.cfg.data_dir.join("test-results/cargo-audit.json")).ok().and_then(|m| m.modified().ok()).map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339());
    render(&st, Some(&u), "devdocs/dependencies.html", json!({"dsec": "dependencies", "deps": deps, "lock_n": lock_n, "audit": audit, "audit_at": audit_at}))
}

pub async fn status(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let stale: Vec<Value> = an.funcs.iter().filter(|f| an.note(f).0 == "stale").map(|f| row(&an, f)).collect();
    let missing: Vec<Value> = an.funcs.iter().filter(|f| an.note(f).0 == "extracted").map(|f| row(&an, f)).collect();
    let orphans: Vec<String> = an.notes.keys().filter(|k| an.get(k).is_none()).cloned().collect();
    let undoc_modules: Vec<String> = an.modules.iter().filter(|m| !an.module_notes.contains_key(&m.name)).map(|m| m.name.clone()).collect();
    let docs_history = std::process::Command::new("git").args(["-c", &format!("safe.directory={}", st.cfg.repo_dir.display()), "-C"]).arg(&st.cfg.repo_dir)
        .args(["log", "-n", "25", "--date=short", "--pretty=format:%h\t%ad\t%s", "--", "docs", "CHANGELOG.md", "crates/forge-server/src/devref.rs"]).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().map(|l| { let p: Vec<&str> = l.splitn(3, '\t').collect(); json!({"sha": p.first(), "date": p.get(1), "subject": p.get(2)}) }).collect::<Vec<_>>()).unwrap_or_default();
    render(&st, Some(&u), "devdocs/status.html", json!({"dsec": "status", "s": devref::status_counts(&an), "changes": devref::changes(&an), "stale": stale, "missing": missing, "orphans": orphans,
        "undoc_modules": undoc_modules, "commit": commit(&st), "analysed_at": an.generated_at, "fingerprint": an.fingerprint, "history": docs_history}))
}

/// Source viewer: only files from the inventory (no path traversal possible).
pub async fn source(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let an = a(&st);
    let f = an.files.iter().find(|x| x.path == field(&q, "f")).ok_or_else(AppError::not_found)?;
    let txt = std::fs::read_to_string(st.cfg.repo_dir.join(&f.path))?;
    let (h1, h2) = field(&q, "hl").split_once('-').map(|(a1, b1)| (a1.parse().unwrap_or(0), b1.parse().unwrap_or(0))).unwrap_or((0usize, 0usize));
    let starts: BTreeMap<usize, String> = an.funcs.iter().filter(|x| x.file == f.path).map(|x| (x.line, x.id.clone())).collect();
    let lines: Vec<Value> = txt.lines().enumerate().map(|(i, l)| json!({"n": i + 1, "t": l, "hl": i + 1 >= h1 && i + 1 <= h2, "fn": starts.get(&(i + 1))})).collect();
    render(&st, Some(&u), "devdocs/source.html", json!({"dsec": "files", "file": f, "lines": lines}))
}

/// Unified search over docs + generated reference.
pub async fn search(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let qs = field(&q, "q").trim().to_string();
    let kind = field(&q, "kind").to_string();
    let mut res: Vec<Value> = Vec::new();
    if qs.len() >= 2 {
        let ql = qs.to_lowercase();
        let an = a(&st);
        let want = |k: &str| kind.is_empty() || kind == k;
        if want("doc") { for r in crate::docs::search(&st.cfg.repo_dir, &st.cfg.docs_dir, &qs) { if r["kind"] == "doc" { res.push(r); } } }
        if want("function") || want("test") {
            for f in &an.funcs {
                let k = if f.test_attr.is_some() { "test" } else { "function" };
                if !want(k) { continue; }
                let purpose = an.notes.get(&f.id).and_then(|n| n["purpose"].as_str()).unwrap_or("");
                if f.name.to_lowercase().contains(&ql) || purpose.to_lowercase().contains(&ql) { res.push(json!({"kind": k, "title": f.name, "href": devref::fn_url(&f.id), "where": format!("{}:{}", f.file, f.line), "text": purpose})); }
            }
        }
        if want("module") { for m in &an.modules { if m.name.to_lowercase().contains(&ql) || m.doc.to_lowercase().contains(&ql) { res.push(json!({"kind": "module", "title": m.name, "href": format!("/docs/dev/module?name={}", crate::state::urlenc(&m.name)), "where": m.file, "text": m.doc})); } } }
        if want("file") { for f in &an.files { if f.path.to_lowercase().contains(&ql) { res.push(json!({"kind": "file", "title": f.path, "href": format!("/docs/dev/source?f={}", crate::state::urlenc(&f.path)), "where": f.language, "text": f.purpose})); } } }
        if want("endpoint") { for e in &an.endpoints { if e.path.to_lowercase().contains(&ql) || e.handler.to_lowercase().contains(&ql) { res.push(json!({"kind": "endpoint", "title": format!("{} {}", e.method, e.path), "href": e.handler_id.as_ref().map(|h| devref::fn_url(h)).unwrap_or_else(|| "/docs/dev/endpoints".into()), "where": format!("{}:{}", e.file, e.line), "text": e.handler})); } } }
        if want("table") { for t in &an.tables { if t.contains(&ql) { res.push(json!({"kind": "table", "title": t, "href": format!("/docs/dev/table?name={t}"), "where": "PostgreSQL", "text": ""})); } } }
        res.truncate(300);
    }
    render(&st, Some(&u), "devdocs/search.html", json!({"dsec": "search", "q": qs, "kind": kind, "results": res}))
}
