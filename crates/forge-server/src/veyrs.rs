//! Optional VEYRS connection for CVE intelligence. Setting `cve.source` picks the mode
//! (Settings › Integrations › VEYRS):
//!   "direct" (default) -> FORGE collects CISA KEV, FIRST EPSS and NVD itself (cve.rs);
//!   "veyrs"            -> the same kev/epss/nvd jobs read VEYRS, which ingests those feeds
//!                         for FORGE; FORGE then calls none of them.
//!
//! VEYRS API used (read only, `X-API-Key: veyrs_<prefix>_<secret>`, scope `cve:read`):
//!   GET /api/v1/auth/me            -> key identity + effective permissions
//!   GET /api/v1/intel/kev          -> CISA KEV catalogue (paged)
//!   GET /api/v1/intel/cve/{id}     -> CVE detail: CVSS v2/v3/v4, EPSS, KEV, CWE, CPE, references
//! TLS = WebPKI validation only (no pinning): same trust as the direct feeds it replaces.

use crate::state::AppState;
use anyhow::{bail, Context, Result};
use forge_core::mitigation;
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// VEYRS allows 240 requests/min per key; stay under it.
const GAP: Duration = Duration::from_millis(300);

pub struct Conn {
    pub id: Uuid,
    pub base: String,
    key: String,
}

impl Conn {
    pub fn url(&self, path: &str) -> String { format!("{}/api/v1/{path}", self.base) }

    async fn get(&self, st: &AppState, path: &str) -> Result<(u16, Value)> {
        let r = st.http().get(self.url(path)).header("X-API-Key", &self.key).timeout(Duration::from_secs(30)).send().await
            .with_context(|| format!("VEYRS unreachable ({})", self.base))?;
        let code = r.status().as_u16();
        Ok((code, r.json().await.unwrap_or(json!({}))))
    }

    /// GET that must answer 200; records auth/availability failures on the integration row.
    async fn get_ok(&self, st: &AppState, path: &str) -> Result<Value> {
        let res = self.get(st, path).await;
        let (state, err) = match &res {
            Ok((200, _)) => return Ok(res?.1),
            Ok((404, _)) => bail!("fatal: VEYRS has no record ({path})"),
            Ok((c @ (401 | 403), _)) => ("auth_failed", format!("HTTP {c}: key revoked, expired or lacks cve:read in VEYRS")),
            Ok((c, _)) => ("degraded", format!("HTTP {c} from {path}")),
            Err(e) => ("degraded", format!("{e:#}")),
        };
        sqlx::query("UPDATE integrations SET state=$2, last_error=$3 WHERE id=$1").bind(self.id).bind(state).bind(&err).execute(&st.db).await?;
        bail!("VEYRS: {err}")
    }
}

pub fn parse_base(url: &str) -> Result<String> {
    let u = url.trim().trim_end_matches('/').trim_end_matches("/api/v1");
    let rest = u.strip_prefix("https://").context("fatal: VEYRS URL must be https://")?;
    if rest.is_empty() || rest.contains('/') { bail!("fatal: use the VEYRS base URL only, e.g. https://veyrs.example.com"); }
    Ok(u.to_string())
}

pub const SOURCE_KEY: &str = "cve.source";

/// "direct" | "veyrs".
pub async fn source(st: &AppState) -> String {
    crate::state::setting(&st.db, SOURCE_KEY).await.and_then(|v| v.as_str().map(String::from)).filter(|s| s == "veyrs").unwrap_or_else(|| "direct".into())
}

/// The VEYRS connection to use for CVE jobs: only when the source is "veyrs".
pub async fn active(st: &AppState) -> Result<Option<Conn>> {
    if source(st).await != "veyrs" { return Ok(None); }
    connection(st).await
}

/// The enabled VEYRS connection, if any (whatever the source mode).
pub async fn connection(st: &AppState) -> Result<Option<Conn>> {
    let row: Option<(Uuid, String, Vec<u8>)> = sqlx::query_as(
        "SELECT id, base_url, token_enc FROM integrations WHERE kind='veyrs' AND enabled AND token_enc IS NOT NULL ORDER BY created_at DESC LIMIT 1")
        .fetch_optional(&st.db).await?;
    Ok(match row { Some((id, base, enc)) => Some(Conn { id, base, key: st.sbox.open_string(&enc)? }), None => None })
}

/// Verify URL + key (identity, read-only permissions, CVE read works) and store it.
/// Does NOT change the CVE source: the administrator picks "Via VEYRS" explicitly.
/// `user` None = CLI (`forge veyrs-connect`), audited as system.
pub async fn connect(st: &AppState, url: &str, key: &str, user: Option<Uuid>) -> Result<Uuid> {
    let base = parse_base(url)?;
    if !key.starts_with("veyrs_") { bail!("fatal: expected a VEYRS API key (veyrs_…)"); }
    let probe = Conn { id: Uuid::nil(), base: base.clone(), key: key.into() };
    let (code, me) = probe.get(st, "auth/me").await?;
    match code { 200 => {}, 401 | 403 => bail!("authentication failed (HTTP {code}): key invalid, expired or revoked"), c => bail!("unexpected HTTP {c} from /api/v1/auth/me") }
    let perms: Vec<String> = me["permissions"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let extra: Vec<&String> = perms.iter().filter(|p| !p.ends_with(":read")).collect();
    if !extra.is_empty() {
        bail!("refused: this key can write in VEYRS ({}). Issue a key with scope cve:read only (least privilege)", extra.iter().take(5).map(|s| s.as_str()).collect::<Vec<_>>().join(", "));
    }
    let (code, _) = probe.get(st, "intel/kev?affects_estate=false&size=1").await?;
    if code != 200 { bail!("the key cannot read CVE intelligence (HTTP {code} on /intel/kev): add scope cve:read"); }
    let identity = json!({"key": key.split('_').nth(1).unwrap_or(""), "owner": me["username"].as_str().or(me["email"].as_str()), "organization_id": me["organization_id"], "permissions": perms});
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO integrations(id,kind,name,base_url,token_enc,tls_fingerprint,remote_identity,state,created_by) VALUES($1,'veyrs','VEYRS',$2,$3,'',$4,'connected',$5)
         ON CONFLICT(kind,base_url) DO UPDATE SET token_enc=EXCLUDED.token_enc, remote_identity=EXCLUDED.remote_identity, state='connected', enabled=true, last_error=''
         RETURNING id")
        .bind(Uuid::new_v4()).bind(&base).bind(st.sbox.seal(key.as_bytes())).bind(&identity).bind(user).fetch_one(&st.db).await?;
    crate::audit::log(&st.db, user, if user.is_some() { "user" } else { "system" }, "integration.paired", "integration", &id.to_string(), json!({"kind": "veyrs", "base_url": base, "key": identity["key"], "permissions": identity["permissions"]})).await?;
    Ok(id)
}

/// KEV catalogue from VEYRS -> kev columns. Returns the sync summary.
pub async fn kev_sync(st: &AppState, c: &Conn) -> Result<Value> {
    let t0 = Instant::now();
    let (mut page, mut n) = (1, 0);
    loop {
        let v = c.get_ok(st, &format!("intel/kev?affects_estate=false&size=200&page={page}")).await?;
        let total = v["total"].as_i64(); // optional: without it, a short page is the last one
        let items = v["items"].as_array().cloned().unwrap_or_default();
        let mut tx = st.db.begin().await?;
        for it in &items {
            let id = it["cve_id"].as_str().unwrap_or_default();
            if !crate::cve::valid_cve_id(id) { continue; }
            sqlx::query(
                "INSERT INTO cves(id, description, vendor, product, kev, kev_date_added, kev_due_date, kev_ransomware, kev_required_action, sources)
                 VALUES($1,$2,$3,$4,true,$5::date,$6::date,$7,$8, ARRAY['veyrs'])
                 ON CONFLICT(id) DO UPDATE SET kev=true, vendor=EXCLUDED.vendor, product=EXCLUDED.product,
                   kev_date_added=EXCLUDED.kev_date_added, kev_due_date=EXCLUDED.kev_due_date, kev_ransomware=EXCLUDED.kev_ransomware,
                   kev_required_action=EXCLUDED.kev_required_action,
                   description = CASE WHEN cves.nvd_fetched_at IS NULL THEN EXCLUDED.description ELSE cves.description END,
                   sources = (SELECT array_agg(DISTINCT s) FROM unnest(cves.sources || ARRAY['veyrs']) s), updated_at=now()")
                .bind(id).bind(it["vulnerability_name"].as_str().unwrap_or(""))
                .bind(it["vendor_project"].as_str().unwrap_or("")).bind(it["product"].as_str().unwrap_or(""))
                .bind(it["date_added"].as_str()).bind(it["due_date"].as_str())
                .bind(ransomware(&it["known_ransomware"]))
                .bind(it["required_action"].as_str())
                .execute(&mut *tx).await?;
            n += 1;
        }
        tx.commit().await?;
        if items.len() < 200 || total.is_some_and(|t| page * 200 >= t) || page >= 500 { break; }
        page += 1;
        tokio::time::sleep(GAP).await;
    }
    crate::cve::reclassify(st).await?;
    sqlx::query("UPDATE integrations SET state='connected', last_error='', last_ok_at=now() WHERE id=$1").bind(c.id).execute(&st.db).await?;
    Ok(json!({"via": "veyrs", "pages": page, "upserted": n, "ms": t0.elapsed().as_millis() as u64}))
}

/// VEYRS keeps KEV's ransomware flag as a bool; FORGE keeps CISA's wording.
fn ransomware(v: &Value) -> Option<&'static str> { v.as_bool().map(|b| if b { "Known" } else { "Unknown" }) }

/// Columns FORGE keeps, mapped from a VEYRS `/intel/cve/{id}` snapshot (pure, unit-tested).
pub struct Row {
    pub description: String,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub score: Option<f64>,
    pub version: Option<String>,
    pub vector: Option<String>,
    pub cwes: Vec<String>,
    pub affected: Value,
    pub refs: Value,
    pub epss: Option<f64>,
    pub epss_pct: Option<f64>,
    pub epss_date: Option<String>,
}

pub fn row(s: &Value) -> Row {
    let cv = &s["cvss"];
    let version = if cv["v4"]["score"].is_number() { Some("4.0".into()) }
        else if cv["v3"]["score"].is_number() { Some(cv["v3"]["version"].as_str().unwrap_or("3.1").to_string()) }
        else if cv["v2"]["score"].is_number() { Some("2.0".into()) } else { None };
    let affected = s["cpe_matches"].as_array().map(|a| a.iter().filter(|m| m["vulnerable"] != json!(false)).map(|m| json!({
        "cpe": m["cpe23"], "start_incl": m["version_start_including"], "start_excl": m["version_start_excluding"],
        "end_incl": m["version_end_including"], "end_excl": m["version_end_excluding"]})).collect()).unwrap_or_default();
    let refs = s["references"].as_array().map(|a| a.iter().map(|r| json!({"url": r["url"], "tags": r["tags"]})).collect()).unwrap_or_default();
    Row {
        description: s["description"].as_str().or(s["title"].as_str()).unwrap_or("").to_string(),
        published: s["published_at"].as_str().map(String::from),
        modified: s["modified_at"].as_str().map(String::from),
        score: cv["score"].as_f64().map(|x| (x * 10.0).round() / 10.0),
        version,
        vector: cv["vector"].as_str().map(String::from),
        cwes: s["cwe_ids"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
        affected: Value::Array(affected),
        refs: Value::Array(refs),
        epss: s["epss"]["score"].as_f64(),
        epss_pct: s["epss"]["percentile"].as_f64(),
        epss_date: s["epss"]["scored_on"].as_str().map(String::from),
    }
}

/// One CVE, everything VEYRS knows about it (replaces the NVD + EPSS per-CVE calls).
pub async fn fetch(st: &AppState, c: &Conn, id: &str) -> Result<()> {
    if !crate::cve::valid_cve_id(id) { bail!("fatal: invalid CVE id"); }
    let path = format!("intel/cve/{id}");
    let s = match c.get_ok(st, &path).await {
        Err(e) if format!("{e}").starts_with("fatal:") => {
            sqlx::query("UPDATE cves SET nvd_fetched_at=now() WHERE id=$1").bind(id).execute(&st.db).await?;
            return Err(e);
        }
        r => r?,
    };
    let r = row(&s);
    let k = &s["kev"];
    sqlx::query(
        "INSERT INTO cves(id, description, published, last_modified, cvss_score, cvss_version, cvss_vector, cvss, cwes, affected, refs, epss, epss_percentile, epss_date, nvd_fetched_at, sources)
         VALUES($1,$2,$3::timestamptz,$4::timestamptz,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::date,now(),ARRAY['veyrs'])
         ON CONFLICT(id) DO UPDATE SET description=CASE WHEN EXCLUDED.description<>'' THEN EXCLUDED.description ELSE cves.description END,
           published=EXCLUDED.published, last_modified=EXCLUDED.last_modified,
           cvss_score=EXCLUDED.cvss_score, cvss_version=EXCLUDED.cvss_version, cvss_vector=EXCLUDED.cvss_vector, cvss=EXCLUDED.cvss,
           cwes = CASE WHEN cardinality(EXCLUDED.cwes)>0 THEN EXCLUDED.cwes ELSE cves.cwes END,
           affected=EXCLUDED.affected, refs=EXCLUDED.refs,
           epss=COALESCE(EXCLUDED.epss, cves.epss), epss_percentile=COALESCE(EXCLUDED.epss_percentile, cves.epss_percentile), epss_date=COALESCE(EXCLUDED.epss_date, cves.epss_date),
           nvd_fetched_at=now(), sources=(SELECT array_agg(DISTINCT s) FROM unnest(cves.sources || ARRAY['veyrs']) s), updated_at=now()")
        .bind(id).bind(&r.description).bind(&r.published).bind(&r.modified)
        .bind(r.score).bind(&r.version).bind(&r.vector).bind(&s["cvss"]).bind(&r.cwes)
        .bind(&r.affected).bind(&r.refs).bind(r.epss).bind(r.epss_pct).bind(&r.epss_date)
        .execute(&st.db).await?;
    if k.is_object() {
        sqlx::query("UPDATE cves SET kev=true, vendor=$2, product=$3, kev_date_added=$4::date, kev_due_date=$5::date, kev_required_action=$6, kev_ransomware=$7 WHERE id=$1")
            .bind(id).bind(k["vendor_project"].as_str().unwrap_or("")).bind(k["product"].as_str().unwrap_or(""))
            .bind(k["date_added"].as_str()).bind(k["due_date"].as_str()).bind(k["required_action"].as_str())
            .bind(ransomware(&k["known_ransomware"]))
            .execute(&st.db).await?;
    }
    sqlx::query("INSERT INTO cve_raw(cve_id,source,url,payload) VALUES($1,'veyrs',$2,$3) ON CONFLICT(cve_id,source) DO UPDATE SET payload=EXCLUDED.payload, fetched_at=now(), url=EXCLUDED.url")
        .bind(id).bind(c.url(&path)).bind(&s).execute(&st.db).await?;
    let v = mitigation::classify(&r.cwes, &r.description);
    sqlx::query("UPDATE cves SET mitigation_class=$2, mitigation_confidence=$3, mitigation_evidence=$4 WHERE id=$1 AND mitigation_source='heuristic'")
        .bind(id).bind(v.class.as_str()).bind(v.confidence).bind(&v.evidence).execute(&st.db).await?;
    Ok(())
}

/// Fetch a list of CVEs at the VEYRS pace; stops early if VEYRS is down or the key stopped working.
pub async fn fetch_many(st: &AppState, c: &Conn, ids: &[String]) -> Result<Value> {
    let (mut ok, mut failed) = (0, 0);
    for id in ids {
        match fetch(st, c, id).await {
            Ok(()) => ok += 1,
            Err(e) if format!("{e}").starts_with("fatal:") => failed += 1,
            Err(e) => bail!("stopped after {ok} ok, {failed} failed: {e:#}"),
        }
        tokio::time::sleep(GAP).await;
    }
    if ok > 0 {
        sqlx::query("UPDATE integrations SET state='connected', last_error='', last_ok_at=now() WHERE id=$1").bind(c.id).execute(&st.db).await?;
    }
    Ok(json!({"via": "veyrs", "requested": ids.len(), "ok": ok, "failed": failed}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_maps_to_forge_columns() {
        let s = json!({
            "cve_id": "CVE-2024-3400", "title": "PAN-OS", "description": "Command injection in GlobalProtect",
            "published_at": "2024-04-12T08:15:06+00:00", "modified_at": "2024-04-19T01:00:00+00:00",
            "cvss": {"score": 10.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                     "v2": {"score": null}, "v3": {"score": 10.0, "version": "3.1"}, "v4": {"score": null}},
            "epss": {"score": 0.94, "percentile": 0.999, "scored_on": "2026-12-19"},
            "cwe_ids": ["CWE-77", "CWE-20"],
            "references": [{"url": "https://security.paloaltonetworks.com/CVE-2024-3400", "source": "nvd", "tags": ["Vendor Advisory"]}],
            "cpe_matches": [
                {"cpe23": "cpe:2.3:o:paloaltonetworks:pan-os:*", "vulnerable": true, "version_start_including": "11.1.0", "version_end_excluding": "11.1.2"},
                {"cpe23": "cpe:2.3:h:paloaltonetworks:pa-220:-", "vulnerable": false}]
        });
        let r = row(&s);
        assert_eq!(r.description, "Command injection in GlobalProtect");
        assert_eq!(r.score, Some(10.0));
        assert_eq!(r.version.as_deref(), Some("3.1"));
        assert_eq!(r.cwes, vec!["CWE-77", "CWE-20"]);
        assert_eq!(r.affected.as_array().unwrap().len(), 1, "non-vulnerable CPE rows are platform context, not affected");
        assert_eq!(r.affected[0]["end_excl"], "11.1.2");
        assert_eq!(r.refs[0]["tags"][0], "Vendor Advisory");
        assert_eq!((r.epss, r.epss_date.as_deref()), (Some(0.94), Some("2026-12-19")));
        // v4 wins over v3; empty snapshot maps to nothing instead of panicking.
        let v4 = row(&json!({"cvss": {"score": 9.3, "v4": {"score": 9.3}, "v3": {"score": 9.8}}}));
        assert_eq!(v4.version.as_deref(), Some("4.0"));
        let empty = row(&json!({}));
        assert!(empty.score.is_none() && empty.version.is_none() && empty.cwes.is_empty());
    }

    #[test]
    fn base_url_is_normalised() {
        assert_eq!(parse_base("https://veyrs.example.com/api/v1/").unwrap(), "https://veyrs.example.com");
        assert!(parse_base("http://veyrs.example.com").is_err());
        assert!(parse_base("https://veyrs.example.com/console").is_err());
    }
}
