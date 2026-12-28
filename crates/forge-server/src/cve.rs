//! CVE intelligence ingestion: CISA KEV (full catalog), FIRST EPSS (batched),
//! NVD API 2.0 (per CVE, rate-limited; optional free API key `cve.direct.nvd_api_key_enc`). Provenance: every sync is a
//! `source_syncs` row and every NVD payload is kept verbatim in `cve_raw`.
//! With a VEYRS connection (veyrs.rs) the same jobs read from VEYRS instead and
//! none of these feeds is called: VEYRS is then the single entry point.

use crate::state::AppState;
use anyhow::{bail, Context, Result};
use forge_core::mitigation;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// Direct-mode feeds: (setting key, default). Settings › Integrations › VEYRS · CVE source.
pub const FEEDS: [(&str, &str, &str); 3] = [("kev", "cve.direct.kev_url", KEV_URL), ("epss", "cve.direct.epss_url", EPSS_URL), ("nvd", "cve.direct.nvd_url", NVD_URL)];

/// Configured URL of a direct feed ("kev" | "epss" | "nvd"), default when unset.
pub async fn feed_url(st: &AppState, feed: &str) -> String {
    let (_, key, default) = FEEDS.iter().find(|f| f.0 == feed).copied().unwrap_or(("", "", ""));
    crate::state::setting(&st.db, key).await.and_then(|v| v.as_str().map(String::from)).filter(|s| !s.is_empty()).unwrap_or_else(|| default.to_string())
}

static NVD_LAST: Mutex<Option<Instant>> = Mutex::new(None);
/// NVD public limit 5 req / 30 s; with an API key 50 req / 30 s.
const NVD_GAP: Duration = Duration::from_millis(6500);
const NVD_GAP_KEY: Duration = Duration::from_millis(700);
/// Direct-mode NVD API key, sealed with the installation secret. Never shown back.
pub const NVD_KEY: &str = "cve.direct.nvd_api_key_enc";

/// NVD issues UUID-shaped keys; refuse anything else before storing it.
pub fn valid_nvd_key(s: &str) -> bool {
    regex::Regex::new(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$").unwrap().is_match(s)
}

/// The stored NVD API key (decrypted), if any.
pub async fn nvd_api_key(st: &AppState) -> Option<String> {
    let enc = crate::state::setting(&st.db, NVD_KEY).await?.as_str()?.to_string();
    Some(crate::directory::open(st, &enc)).filter(|k| !k.is_empty())
}

pub fn valid_cve_id(s: &str) -> bool {
    regex::Regex::new(r"^CVE-\d{4}-\d{4,}$").unwrap().is_match(s)
}

async fn begin(st: &AppState, source: &str, url: &str) -> Result<i64> {
    Ok(sqlx::query_scalar("INSERT INTO source_syncs(source,url) VALUES($1,$2) RETURNING id").bind(source).bind(url).fetch_one(&st.db).await?)
}
async fn finish(st: &AppState, id: i64, ok: bool, summary: Value) -> Result<()> {
    sqlx::query("UPDATE source_syncs SET finished_at=now(), ok=$2, summary=$3 WHERE id=$1").bind(id).bind(ok).bind(summary).execute(&st.db).await?;
    Ok(())
}

pub async fn kev_sync(st: &AppState) -> Result<()> {
    if let Some(c) = crate::veyrs::active(st).await? {
        let sid = begin(st, "kev", &c.url("intel/kev")).await?;
        return match crate::veyrs::kev_sync(st, &c).await {
            Ok(s) => { finish(st, sid, true, s).await?; crate::jobs::enqueue_once(st, "epss_sync", json!({})).await?; Ok(()) }
            Err(e) => { finish(st, sid, false, json!({"via": "veyrs", "error": format!("{e:#}")})).await?; Err(e) }
        };
    }
    let kev_url = feed_url(st, "kev").await;
    let sid = begin(st, "kev", &kev_url).await?;
    let res: Result<Value> = async {
        let v: Value = st.http().get(&kev_url).timeout(Duration::from_secs(60)).send().await?.error_for_status()?.json().await?;
        let items = v["vulnerabilities"].as_array().context("KEV: no vulnerabilities array")?;
        let mut n = 0;
        let mut tx = st.db.begin().await?;
        for it in items {
            let id = it["cveID"].as_str().unwrap_or_default();
            if !valid_cve_id(id) { continue; }
            let cwes: Vec<String> = it["cwes"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            sqlx::query(
                "INSERT INTO cves(id, description, vendor, product, kev, kev_date_added, kev_due_date, kev_ransomware, kev_required_action, cwes, sources)
                 VALUES($1,$2,$3,$4,true,$5::date,$6::date,$7,$8,$9, ARRAY['kev'])
                 ON CONFLICT(id) DO UPDATE SET kev=true, vendor=EXCLUDED.vendor, product=EXCLUDED.product,
                   kev_date_added=EXCLUDED.kev_date_added, kev_due_date=EXCLUDED.kev_due_date, kev_ransomware=EXCLUDED.kev_ransomware,
                   kev_required_action=EXCLUDED.kev_required_action,
                   description = CASE WHEN cves.nvd_fetched_at IS NULL THEN EXCLUDED.description ELSE cves.description END,
                   cwes = CASE WHEN cardinality(cves.cwes)=0 THEN EXCLUDED.cwes ELSE cves.cwes END,
                   sources = (SELECT array_agg(DISTINCT s) FROM unnest(cves.sources || ARRAY['kev']) s),
                   updated_at=now()")
                .bind(id)
                .bind(format!("{} — {}", it["vulnerabilityName"].as_str().unwrap_or(""), it["shortDescription"].as_str().unwrap_or("")))
                .bind(it["vendorProject"].as_str().unwrap_or("")).bind(it["product"].as_str().unwrap_or(""))
                .bind(it["dateAdded"].as_str()).bind(it["dueDate"].as_str())
                .bind(it["knownRansomwareCampaignUse"].as_str()).bind(it["requiredAction"].as_str())
                .bind(&cwes)
                .execute(&mut *tx).await?;
            n += 1;
        }
        tx.commit().await?;
        reclassify(st).await?;
        Ok(json!({"catalogVersion": v["catalogVersion"], "dateReleased": v["dateReleased"], "count": v["count"], "upserted": n}))
    }.await;
    match res {
        Ok(s) => { finish(st, sid, true, s).await?; crate::jobs::enqueue_once(st, "epss_sync", json!({})).await?; Ok(()) }
        Err(e) => { finish(st, sid, false, json!({"error": format!("{e:#}")})).await?; Err(e) }
    }
}

/// Re-run the heuristic for every CVE whose classification was not set by a human.
pub async fn reclassify(st: &AppState) -> Result<()> {
    let rows: Vec<(String, Vec<String>, String)> = sqlx::query_as("SELECT id, cwes, description FROM cves WHERE mitigation_source='heuristic'").fetch_all(&st.db).await?;
    let mut tx = st.db.begin().await?;
    for (id, cwes, desc) in rows {
        let v = mitigation::classify(&cwes, &desc);
        sqlx::query("UPDATE cves SET mitigation_class=$2, mitigation_confidence=$3, mitigation_evidence=$4 WHERE id=$1 AND (mitigation_class,mitigation_confidence,mitigation_evidence) IS DISTINCT FROM ($2,$3,$4)")
            .bind(&id).bind(v.class.as_str()).bind(v.confidence).bind(&v.evidence).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn epss_sync(st: &AppState) -> Result<()> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM cves ORDER BY id").fetch_all(&st.db).await?;
    if let Some(c) = crate::veyrs::active(st).await? {
        // VEYRS's per-CVE snapshot carries EPSS with everything else: refresh the whole record.
        return veyrs_batch(st, &c, "epss", &ids).await;
    }
    let epss_url = feed_url(st, "epss").await;
    let sid = begin(st, "epss", &epss_url).await?;
    let mut updated = 0;
    let res: Result<()> = async {
        for chunk in ids.chunks(100) {
            let url = format!("{epss_url}?cve={}", chunk.join(","));
            let v: Value = st.http().get(&url).timeout(Duration::from_secs(60)).send().await?.error_for_status()?.json().await?;
            for d in v["data"].as_array().cloned().unwrap_or_default() {
                let epss: Option<f64> = d["epss"].as_str().and_then(|s| s.parse().ok());
                let pct: Option<f64> = d["percentile"].as_str().and_then(|s| s.parse().ok());
                sqlx::query("UPDATE cves SET epss=$2, epss_percentile=$3, epss_date=$4::date, sources=(SELECT array_agg(DISTINCT s) FROM unnest(sources || ARRAY['epss']) s) WHERE id=$1")
                    .bind(d["cve"].as_str()).bind(epss).bind(pct).bind(d["date"].as_str()).execute(&st.db).await?;
                updated += 1;
            }
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        Ok(())
    }.await;
    finish(st, sid, res.is_ok(), json!({"requested": ids.len(), "updated": updated, "error": res.as_ref().err().map(|e| format!("{e:#}"))})).await?;
    res
}

async fn nvd_wait(gap: Duration) {
    loop {
        let wait = {
            let mut l = NVD_LAST.lock().unwrap();
            match *l {
                Some(t) if t.elapsed() < gap => Some(gap - t.elapsed()),
                _ => { *l = Some(Instant::now()); None }
            }
        };
        match wait { Some(d) => tokio::time::sleep(d).await, None => return }
    }
}

fn pick_cvss(metrics: &Value) -> (Option<f64>, Option<String>, Option<String>) {
    for (key, ver) in [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")] {
        if let Some(m) = metrics[key].as_array().and_then(|a| a.iter().find(|x| x["type"] == "Primary").or(a.first())) {
            let d = &m["cvssData"];
            return (d["baseScore"].as_f64(), Some(ver.into()), d["vectorString"].as_str().map(String::from));
        }
    }
    (None, None, None)
}

fn affected(cfgs: &Value) -> Value {
    let mut out = Vec::new();
    for c in cfgs.as_array().cloned().unwrap_or_default() {
        for n in c["nodes"].as_array().cloned().unwrap_or_default() {
            for m in n["cpeMatch"].as_array().cloned().unwrap_or_default() {
                if m["vulnerable"].as_bool() == Some(true) {
                    out.push(json!({"cpe": m["criteria"], "start_incl": m["versionStartIncluding"], "start_excl": m["versionStartExcluding"],
                                    "end_incl": m["versionEndIncluding"], "end_excl": m["versionEndExcluding"]}));
                }
            }
        }
    }
    Value::Array(out)
}

pub async fn nvd_fetch(st: &AppState, id: &str) -> Result<()> {
    if let Some(c) = crate::veyrs::active(st).await? { return crate::veyrs::fetch(st, &c, id).await; }
    if !valid_cve_id(id) { bail!("fatal: invalid CVE id"); }
    let key = nvd_api_key(st).await;
    nvd_wait(if key.is_some() { NVD_GAP_KEY } else { NVD_GAP }).await;
    let url = format!("{}?cveId={id}", feed_url(st, "nvd").await);
    let mut req = st.http().get(&url).header("User-Agent", format!("FORGE/{} (defensive research)", crate::state::VERSION)).timeout(Duration::from_secs(60));
    if let Some(k) = &key { req = req.header("apiKey", k); }
    let resp = req.send().await?;
    if resp.status().as_u16() == 403 || resp.status().as_u16() == 429 { bail!("NVD rate-limited ({})", resp.status()); }
    let v: Value = resp.error_for_status()?.json().await?;
    let Some(c) = v["vulnerabilities"].as_array().and_then(|a| a.first()).map(|x| x["cve"].clone()) else {
        sqlx::query("UPDATE cves SET nvd_fetched_at=now() WHERE id=$1").bind(id).execute(&st.db).await?;
        bail!("fatal: NVD has no record for {id}");
    };
    let desc = c["descriptions"].as_array().and_then(|a| a.iter().find(|d| d["lang"] == "en")).and_then(|d| d["value"].as_str()).unwrap_or("").to_string();
    let (score, ver, vector) = pick_cvss(&c["metrics"]);
    let mut cwes: Vec<String> = Vec::new();
    for w in c["weaknesses"].as_array().cloned().unwrap_or_default() {
        for d in w["description"].as_array().cloned().unwrap_or_default() {
            if let Some(s) = d["value"].as_str() { if s.starts_with("CWE-") && !cwes.contains(&s.to_string()) { cwes.push(s.into()); } }
        }
    }
    let refs: Vec<Value> = c["references"].as_array().cloned().unwrap_or_default().into_iter().map(|r| json!({"url": r["url"], "tags": r["tags"]})).collect();
    sqlx::query(
        "INSERT INTO cves(id, description, published, last_modified, cvss_score, cvss_version, cvss_vector, cvss, cwes, affected, refs, nvd_fetched_at, sources)
         VALUES($1,$2,$3::timestamptz,$4::timestamptz,$5,$6,$7,$8,$9,$10,$11,now(),ARRAY['nvd'])
         ON CONFLICT(id) DO UPDATE SET description=EXCLUDED.description, published=EXCLUDED.published, last_modified=EXCLUDED.last_modified,
           cvss_score=EXCLUDED.cvss_score, cvss_version=EXCLUDED.cvss_version, cvss_vector=EXCLUDED.cvss_vector, cvss=EXCLUDED.cvss,
           cwes = CASE WHEN cardinality(EXCLUDED.cwes)>0 THEN EXCLUDED.cwes ELSE cves.cwes END,
           affected=EXCLUDED.affected, refs=EXCLUDED.refs, nvd_fetched_at=now(),
           sources=(SELECT array_agg(DISTINCT s) FROM unnest(cves.sources || ARRAY['nvd']) s), updated_at=now()")
        .bind(id).bind(&desc).bind(c["published"].as_str().map(|s| format!("{s}Z"))).bind(c["lastModified"].as_str().map(|s| format!("{s}Z")))
        .bind(score.map(|s| (s * 10.0).round() / 10.0)).bind(ver).bind(vector).bind(&c["metrics"]).bind(&cwes)
        .bind(affected(&c["configurations"])).bind(Value::Array(refs))
        .execute(&st.db).await?;
    sqlx::query("INSERT INTO cve_raw(cve_id,source,url,payload) VALUES($1,'nvd',$2,$3) ON CONFLICT(cve_id,source) DO UPDATE SET payload=EXCLUDED.payload, fetched_at=now(), url=EXCLUDED.url")
        .bind(id).bind(&url).bind(&c).execute(&st.db).await?;
    let v = mitigation::classify(&cwes, &desc);
    sqlx::query("UPDATE cves SET mitigation_class=$2, mitigation_confidence=$3, mitigation_evidence=$4 WHERE id=$1 AND mitigation_source='heuristic'")
        .bind(id).bind(v.class.as_str()).bind(v.confidence).bind(&v.evidence).execute(&st.db).await?;
    Ok(())
}

pub async fn nvd_enrich(st: &AppState, limit: i64) -> Result<()> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM cves WHERE kev AND nvd_fetched_at IS NULL ORDER BY epss DESC NULLS LAST, id DESC LIMIT $1")
        .bind(limit).fetch_all(&st.db).await?;
    if let Some(c) = crate::veyrs::active(st).await? { return veyrs_batch(st, &c, "nvd", &ids).await; }
    let sid = begin(st, "nvd", &feed_url(st, "nvd").await).await?;
    let (mut ok, mut failed) = (0, 0);
    for id in &ids {
        match nvd_fetch(st, id).await {
            Ok(()) => ok += 1,
            Err(e) => { failed += 1; tracing::warn!(cve = %id, error = %format!("{e:#}"), "nvd fetch failed"); if format!("{e}").contains("rate-limited") { break; } }
        }
    }
    finish(st, sid, failed == 0, json!({"requested": ids.len(), "ok": ok, "failed": failed})).await
}

async fn veyrs_batch(st: &AppState, c: &crate::veyrs::Conn, source: &str, ids: &[String]) -> Result<()> {
    let sid = begin(st, source, &c.url("intel/cve")).await?;
    match crate::veyrs::fetch_many(st, c, ids).await {
        Ok(s) => finish(st, sid, s["failed"] == json!(0), s).await,
        Err(e) => { finish(st, sid, false, json!({"via": "veyrs", "error": format!("{e:#}")})).await?; Err(e) }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn nvd_key_shape() {
        assert!(super::valid_nvd_key("0d6e2c4a-1b2c-4d5e-8f90-a1b2c3d4e5f6"));
        for bad in ["", "abc", "0d6e2c4a1b2c4d5e8f90a1b2c3d4e5f6", "0d6e2c4a-1b2c-4d5e-8f90-a1b2c3d4e5f6\n", "zzzzzzzz-1b2c-4d5e-8f90-a1b2c3d4e5f6"] {
            assert!(!super::valid_nvd_key(bad), "{bad:?}");
        }
    }
}
