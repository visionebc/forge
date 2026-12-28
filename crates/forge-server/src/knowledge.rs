//! Knowledge base of ATLAS (RAG): FORGE's documentation, device controls, device capabilities, research
//! cases, signatures and CVEs, cut into passages in the table `knowledge`. `chat::answer` looks up the
//! operator's question here BEFORE it calls the model. Search joins meaning (embeddings, any language) and
//! words (PostgreSQL full text); without an embedding provider only the words remain, and the chat still works.
//! Chats, pentest traffic and findings are never indexed: not everyone who can chat may read them.

use crate::state::{setting, set_setting, AppState};
use crate::{ai, docs};
use anyhow::{Context, Result};
use forge_core::redact::redact;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

/// Setting: {provider: uuid|null (= the default one), model}.
pub const KEY: &str = "ai.knowledge";
/// Setting: why the last embedding run failed (null = it did not).
pub const ERROR: &str = "ai.knowledge.error";
pub const DEFAULT_MODEL: &str = "bge-m3";
/// Passages given to ATLAS per question.
const PASSAGES: usize = 8;
/// Of those, at most this many CVEs: they outnumber the rest 4 to 1 and would push the documentation out.
const MAX_CVES: usize = 4;
/// Longest passage, in bytes (a single longer line stays whole).
const MAX_PASSAGE: usize = 1500;
const BATCH: i64 = 32;

struct Passage { source: String, reference: String, title: String, href: String, body: String }

#[derive(sqlx::FromRow)]
pub struct Hit { source: String, pub title: String, pub href: String, pub body: String }

/// Cut a Markdown document at its headings, and long sections at line ends.
fn cut(slug: &str, md: &str) -> Vec<Passage> {
    let doc = md.lines().find_map(|l| l.strip_prefix("# ")).unwrap_or(slug).trim().to_string();
    let (mut out, mut heading, mut body, mut code) = (Vec::new(), String::new(), String::new(), false);
    let mut flush = |heading: &str, body: &mut String| {
        let text = std::mem::take(body);
        if text.trim().is_empty() { return; }
        let (title, anchor) = if heading.is_empty() { (doc.clone(), String::new()) } else { (format!("{doc} › {heading}"), format!("#{}", docs::slugify(heading))) };
        out.push(Passage { source: "doc".into(), reference: format!("{slug}#{}", out.len()), title, href: format!("/docs/{slug}{anchor}"), body: text.trim().to_string() });
    };
    for l in md.lines().filter(|l| !l.starts_with("<!-- group:")) {
        if l.trim_start().starts_with("```") { code = !code; }
        let h = l.trim_start_matches('#');
        if !code && h.len() < l.len() && h.starts_with(' ') {
            flush(&heading, &mut body);
            heading = if l.starts_with("# ") { String::new() } else { h.trim().replace('`', "") };
            continue;
        }
        if !body.is_empty() && body.len() + l.len() > MAX_PASSAGE { flush(&heading, &mut body); }
        body.push_str(l);
        body.push('\n');
    }
    flush(&heading, &mut body);
    out
}

/// Everything FORGE knows, as passages. EPSS and dates stay out: they change daily and would re-embed every CVE.
async fn collect(st: &AppState) -> Result<Vec<Passage>> {
    let mut out = Vec::new();
    for d in docs::list_docs(&st.cfg.docs_dir) {
        let slug = d["slug"].as_str().unwrap_or_default();
        out.extend(cut(slug, &std::fs::read_to_string(st.cfg.docs_dir.join(format!("{slug}.md")))?));
    }
    out.extend(cut("CHANGELOG", &std::fs::read_to_string(st.cfg.repo_dir.join("CHANGELOG.md")).unwrap_or_default()));
    for k in forge_core::controls::kinds() {
        let mode = match k.mode.as_str() { "generate" => "FORGE writes it", "config" => "FORGE writes it with data of the device", _ => "advice: turn it on in the device" };
        out.push(Passage { source: "control".into(), reference: k.kind.clone(), title: format!("Device control {} ({})", k.kind, k.product), href: format!("/controls?product={}", k.product),
            body: format!("{}\nWhen to use it: {}\n{mode}.{}\nAnswers CWE: {}\n{}\n{}", k.title, k.use_, k.since.as_ref().map(|s| format!(" From version {s}.")).unwrap_or_default(),
                k.cwe.iter().map(|c| c.as_u64().map_or("any".into(), |n| format!("CWE-{n}"))).collect::<Vec<_>>().join(", "), k.native, k.warnings.join("\n")) });
    }
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT 'device', id::text, 'Measured capabilities of ' || engine || ' ' || firmware, '/capabilities/' || id, 'Provenance: ' || provenance || E'\n' || profile::text FROM capability_profiles
         UNION ALL
         SELECT 'case', r.id::text, 'Research case ' || r.title, '/research/' || r.id, concat_ws(E'\n', 'Status: ' || r.status, r.summary, 'Root cause: ' || r.root_cause, 'Preconditions: ' || r.preconditions,
             'Affected: ' || r.affected_versions, 'Mitigation: ' || r.mitigation_feasibility, (SELECT string_agg(left(n.body, 1500), E'\n' ORDER BY n.created_at DESC) FROM research_notes n WHERE n.case_id=r.id)) FROM research_cases r
         UNION ALL
         SELECT 'signature', s.id::text, 'Signature ' || s.slug, '/signatures/' || s.id, concat_ws(E'\n', v.doc->>'name', 'State: ' || s.state || ', version ' || s.current_version, v.doc->>'description', v.doc->>'false_positive_notes', 'References: ' || (v.doc->>'references'))
             FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version
         UNION ALL
         SELECT 'cve', id, concat_ws(' ', id, vendor, product), '/cves/' || id, concat_ws(E'\n', description, array_to_string(cwes, ', '), CASE WHEN kev THEN 'Known exploited (CISA KEV)' END) FROM cves WHERE description <> ''")
        .fetch_all(&st.db).await?;
    out.extend(rows.into_iter().map(|(source, reference, title, href, body)| Passage { source, reference, title, href, body }));
    for p in &mut out { p.title = redact(&p.title).0; p.body = redact(&p.body).0; }
    Ok(out)
}

/// The provider and model that turn text into vectors.
async fn embedder(st: &AppState) -> Result<(ai::Provider, String)> {
    let cfg = setting(&st.db, KEY).await.unwrap_or_default();
    let p = ai::load_provider(st, cfg["provider"].as_str().and_then(|s| Uuid::parse_str(s).ok())).await?;
    ai::check_hosted(st, &p).await?;
    Ok((p, cfg["model"].as_str().unwrap_or(DEFAULT_MODEL).to_string()))
}

/// Job `knowledge_index`: write what changed, drop what is gone, embed what has no vector of the current model.
/// A provider that does not answer is not a failed job: the reason goes to Settings and the next run continues.
pub async fn index(st: &AppState) -> Result<()> {
    let all = collect(st).await?;
    let old: HashMap<(String, String), String> = sqlx::query_as::<_, (String, String, String)>("SELECT source, ref, hash FROM knowledge")
        .fetch_all(&st.db).await?.into_iter().map(|(s, r, h)| ((s, r), h)).collect();
    let mut tx = st.db.begin().await?;
    for p in &all {
        let hash = crate::auth::sha256(&format!("{}\n{}\n{}", p.title, p.href, p.body));
        if old.get(&(p.source.clone(), p.reference.clone())) == Some(&hash) { continue; }
        sqlx::query("INSERT INTO knowledge(source,ref,title,href,body,hash) VALUES($1,$2,$3,$4,$5,$6)
                     ON CONFLICT(source,ref) DO UPDATE SET title=$3, href=$4, body=$5, hash=$6, embedding=NULL, model=NULL")
            .bind(&p.source).bind(&p.reference).bind(&p.title).bind(&p.href).bind(&p.body).bind(hash).execute(&mut *tx).await?;
    }
    let keep: Vec<String> = all.iter().map(|p| format!("{} {}", p.source, p.reference)).collect();
    sqlx::query("DELETE FROM knowledge WHERE NOT (source || ' ' || ref = ANY($1))").bind(keep).execute(&mut *tx).await?;
    tx.commit().await?;
    let err = embed_missing(st).await.err().map(|e| redact(&format!("{e:#}")).0);
    set_setting(&st.db, ERROR, json!(err)).await
}

async fn embed_missing(st: &AppState) -> Result<()> {
    let (p, model) = embedder(st).await?;
    loop {
        let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, hash, title || E'\n' || body FROM knowledge WHERE embedding IS NULL OR model IS DISTINCT FROM $1 ORDER BY source='cve', id LIMIT $2")
            .bind(&model).bind(BATCH).fetch_all(&st.db).await?;
        if rows.is_empty() { return Ok(()); }
        let texts: Vec<&str> = rows.iter().map(|r| r.2.as_str()).collect();
        let vecs = ai::embed(st, &p, &model, &texts, Duration::from_secs(p.timeout_s as u64)).await?;
        for ((id, hash, _), v) in rows.iter().zip(vecs) {
            sqlx::query("UPDATE knowledge SET embedding=$3, model=$4 WHERE id=$1 AND hash=$2").bind(id).bind(hash).bind(v).bind(&model).execute(&st.db).await?;
        }
    }
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let dot = |x: &[f32], y: &[f32]| x.iter().zip(y).map(|(a, b)| a * b).sum::<f32>();
    dot(a, b) / (dot(a, a) * dot(b, b)).sqrt().max(f32::MIN_POSITIVE)
}

/// Passages closest in meaning, best first.
async fn by_meaning(st: &AppState, q: &str) -> Result<Vec<i64>> {
    let (p, model) = embedder(st).await?;
    let v = ai::embed(st, &p, &model, &[q], Duration::from_secs(20)).await?.pop().context("no vector")?;
    // shortcut: reads every vector (2,500 passages); move to pgvector past some 50,000
    let mut near: Vec<(i64, f32)> = sqlx::query_as::<_, (i64, Vec<f32>)>("SELECT id, embedding FROM knowledge WHERE model=$1 AND embedding IS NOT NULL")
        .bind(&model).fetch_all(&st.db).await?.into_iter().map(|(id, e)| (id, cosine(&v, &e))).collect();
    near.sort_by(|a, b| b.1.total_cmp(&a.1));
    Ok(near.into_iter().take(20).map(|n| n.0).collect())
}

/// Passages that share words with the question (any of them), best first. The passages are in English and most
/// questions in Spanish, so "de", "la" or "que" would match by accident: Spanish stop words are left out too.
async fn by_words(st: &AppState, q: &str) -> Result<Vec<i64>> {
    Ok(sqlx::query_scalar("SELECT k.id FROM knowledge k, (SELECT string_agg(quote_literal(lexeme), ' | ')::tsquery AS q FROM unnest(to_tsvector('english', $1)) WHERE ts_lexize('spanish_stem', lexeme) IS DISTINCT FROM '{}') w WHERE k.tsv @@ w.q ORDER BY ts_rank(k.tsv, w.q, 1) DESC, k.id LIMIT 20")
        .bind(q).fetch_all(&st.db).await?)
}

/// The passages that best answer `q`: both searches merged by rank, meaning first (words count half).
pub async fn search(st: &AppState, q: &str) -> Result<Vec<Hit>> {
    let q = redact(q).0;
    let meaning = by_meaning(st, &q).await.unwrap_or_else(|e| { tracing::warn!(error = %redact(&format!("{e:#}")).0, "knowledge search by words only"); vec![] });
    let mut score: HashMap<i64, f32> = HashMap::new();
    for (list, weight) in [(meaning, 1.0), (by_words(st, &q).await?, 0.5)] {
        for (rank, id) in list.into_iter().enumerate() { *score.entry(id).or_default() += weight / (60 + rank) as f32; }
    }
    let mut best: Vec<(i64, f32)> = score.into_iter().collect();
    best.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let ids: Vec<i64> = best.into_iter().map(|b| b.0).collect();
    let hits: Vec<Hit> = sqlx::query_as("SELECT source, title, href, body FROM knowledge WHERE id = ANY($1) ORDER BY array_position($1, id)").bind(ids).fetch_all(&st.db).await?;
    let mut cves = 0;
    Ok(hits.into_iter().filter(|h| { cves += usize::from(h.source == "cve"); h.source != "cve" || cves <= MAX_CVES }).take(PASSAGES).collect())
}

/// What Settings shows: passages and vectors per source, and the last error.
pub async fn status(st: &AppState) -> Result<Value> {
    let sources: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT source, count(*) AS total, count(embedding) AS embedded FROM knowledge GROUP BY source ORDER BY source")).fetch_one(&st.db).await?;
    let cfg = setting(&st.db, KEY).await.unwrap_or_default();
    Ok(json!({"sources": sources, "passages": PASSAGES, "max_cves": MAX_CVES, "error": setting(&st.db, ERROR).await, "provider": cfg["provider"], "model": cfg["model"].as_str().unwrap_or(DEFAULT_MODEL)}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_are_cut_at_headings_not_inside_code() {
        let long = "word ".repeat(100);
        let p = cut("GUIDE", &format!("<!-- group: x -->\n# Guide\nintro\n## Set `up` it\n```\n# not a heading\n```\n## Empty\n## Long\n{long}\n{long}\n{long}\n{long}\n"));
        let got: Vec<(&str, &str)> = p.iter().map(|x| (x.title.as_str(), x.href.as_str())).collect();
        assert_eq!(got, [("Guide", "/docs/GUIDE"), ("Guide › Set up it", "/docs/GUIDE#set-up-it"), ("Guide › Long", "/docs/GUIDE#long"), ("Guide › Long", "/docs/GUIDE#long")]);
        assert!(p[1].body.contains("# not a heading"));
        assert!(p.iter().all(|x| x.body.len() <= MAX_PASSAGE));
        assert_eq!(p[3].reference, "GUIDE#3", "references are unique within a document");
    }

    #[test]
    fn cosine_ignores_length_and_survives_zeros() {
        assert!((cosine(&[1.0, 0.0], &[5.0, 0.0]) - 1.0).abs() < 1e-6);
        assert_eq!(cosine(&[1.0, 0.0], &[0.0, 1.0]), 0.0);
        assert_eq!(cosine(&[0.0], &[0.0]), 0.0);
    }
}
