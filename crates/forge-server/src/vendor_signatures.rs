//! Fortinet's own signatures: every one the FortiWebs, FortiGates and FortiADCs have. SATOM reads the
//! devices and answers `GET /api/v1/forge/signatures`; FORGE keeps a copy, one per catalogue, so that
//! whoever writes a rule sees first what Fortinet already has. Having a signature is not using it:
//! what a FortiGate really does with a CVE is in `crate::ips`.

use crate::state::{list_sql, AppState};
use anyhow::Result;
use serde_json::{json, Value};
use uuid::Uuid;

fn s(v: &Value) -> &str { v.as_str().unwrap_or("") }

/// Does FORGE hold the signatures of this catalogue?
pub async fn has(st: &AppState, catalogue: &str) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM vendor_signatures WHERE catalogue=$1)").bind(catalogue).fetch_one(&st.db).await?)
}

/// Keep one catalogue: the `signatures` of `GET /forge/signatures?catalogue=`.
pub async fn store(st: &AppState, catalogue: &str, rows: &Value) -> Result<u64> {
    Ok(sqlx::query("INSERT INTO vendor_signatures(catalogue,family,sig_id,name,severity,action,enabled,category,location,os,application,service,date,description,cves)
        SELECT $1, r.family, r.id, coalesce(r.name,''), coalesce(r.severity,''), coalesce(r.action,''), coalesce(r.enabled,true), coalesce(r.category,''), coalesce(r.location,''),
               coalesce(r.os,''), coalesce(r.application,''), coalesce(r.service,''), r.date, coalesce(r.description,''), coalesce(r.cves,'{}')
        FROM jsonb_to_recordset($2) AS r(id text, family text, name text, severity text, action text, enabled boolean, category text, location text, os text,
               application text, service text, date date, description text, cves text[])
        WHERE r.family IN ('ips','web') AND r.id <> '' ON CONFLICT DO NOTHING")
        .bind(catalogue).bind(rows).execute(&st.db).await?.rows_affected())
}

/// What each device of one SATOM has now; catalogues that no device has any more are deleted.
pub async fn devices_of(st: &AppState, integration: Uuid, items: &[Value]) -> Result<()> {
    let mut tx = st.db.begin().await?;
    sqlx::query("DELETE FROM vendor_devices USING devices v WHERE v.id=device_id AND v.integration_id=$1").bind(integration).execute(&mut *tx).await?;
    for i in items {
        sqlx::query("INSERT INTO vendor_devices(device_id,catalogue,versions,db_date,read_at,licensed,error)
                     SELECT id, $3, $4, $5::timestamptz, $6::timestamptz, $7, $8 FROM devices WHERE integration_id=$1 AND remote_id=$2")
            .bind(integration).bind(i["appliance_id"].to_string()).bind(s(&i["catalogue"])).bind(&i["versions"]).bind(i["db_date"].as_str())
            .bind(i["read_at"].as_str()).bind(i["licensed"].as_bool()).bind(s(&i["error"])).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM vendor_signatures WHERE catalogue NOT IN (SELECT catalogue FROM vendor_devices)").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Each catalogue with the devices that have it.
const HOLDERS: &str = "SELECT d.catalogue, v.kind, string_agg(v.name, ', ' ORDER BY v.name) AS devices, array_agg(v.id::text) AS ids
    FROM vendor_devices d JOIN devices v ON v.id=d.device_id AND v.present JOIN integrations i ON i.id=v.integration_id AND i.enabled
    WHERE d.catalogue <> '' GROUP BY d.catalogue, v.kind";

/// The signatures of the FortiWebs and FortiADCs that name one CVE. The FortiGates are in `crate::ips::for_cve`.
pub async fn for_cve(st: &AppState, cve: &str) -> Result<Value> {
    Ok(sqlx::query_scalar(&list_sql(&format!("SELECT h.kind, h.devices, g.family, g.sig_id, g.name, g.severity FROM vendor_signatures g JOIN ({HOLDERS}) h USING (catalogue)
        WHERE g.cves @> ARRAY[$1] AND h.kind <> 'fortigate' ORDER BY h.kind DESC, h.devices, g.family DESC, g.name"))).bind(cve).fetch_one(&st.db).await?)
}

pub const PAGE: i64 = 50;
pub const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];

/// `f` = {kind, device, family, id, name, cve, severity, category}; the total and one page, newest CVE first.
pub async fn search(st: &AppState, f: &Value, page: i64) -> Result<(i64, Value)> {
    let from = format!("vendor_signatures g JOIN ({HOLDERS}) h USING (catalogue)
        WHERE ($1->>'kind' = '' OR h.kind = $1->>'kind') AND ($1->>'device' = '' OR $1->>'device' = ANY(h.ids)) AND ($1->>'family' = '' OR g.family = $1->>'family')
        AND ($1->>'id' = '' OR g.sig_id = $1->>'id') AND ($1->>'severity' = '' OR g.severity = $1->>'severity')
        AND ($1->>'name' = '' OR g.name ILIKE '%'||($1->>'name')||'%' OR g.description ILIKE '%'||($1->>'name')||'%')
        AND ($1->>'cve' = '' OR EXISTS (SELECT 1 FROM unnest(g.cves) c WHERE c ILIKE '%'||($1->>'cve')||'%'))
        AND ($1->>'category' = '' OR concat_ws(' ', g.category, g.application, g.service) ILIKE '%'||($1->>'category')||'%')");
    let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {from}")).bind(f).fetch_one(&st.db).await?;
    let rows = sqlx::query_scalar(&list_sql(&format!("SELECT h.kind, h.devices, g.family, g.sig_id, g.name, g.severity, g.action, g.enabled, g.category, g.application, g.service, left(g.description, 300) AS description, g.cves
        FROM {from} ORDER BY (SELECT max(c) FROM unnest(g.cves) c) DESC NULLS LAST, g.sig_id, h.kind, h.devices LIMIT {PAGE} OFFSET $2"))).bind(f).bind((page - 1) * PAGE).fetch_one(&st.db).await?;
    Ok((total, rows))
}

pub async fn devices(st: &AppState) -> Result<Value> {
    Ok(sqlx::query_scalar(&list_sql("SELECT v.id, v.name, v.kind, d.versions, d.db_date, d.read_at, d.licensed, d.error, d.catalogue <> '' AS listed,
            coalesce(n.ips, 0) AS ips, coalesce(n.web, 0) AS web
        FROM vendor_devices d JOIN devices v ON v.id=d.device_id AND v.present JOIN integrations i ON i.id=v.integration_id AND i.enabled
        LEFT JOIN (SELECT catalogue, count(*) FILTER (WHERE family='ips') AS ips, count(*) FILTER (WHERE family='web') AS web FROM vendor_signatures GROUP BY catalogue) n USING (catalogue)
        ORDER BY v.kind DESC, v.name")).fetch_one(&st.db).await?)
}

pub async fn page(axum::extract::State(st): axum::extract::State<AppState>, jar: axum_extra::extract::cookie::CookieJar,
                  axum::extract::Query(q): axum::extract::Query<crate::state::Form>) -> crate::state::R {
    use crate::state::field;
    let u = crate::auth::require(&st, &jar).await?;
    // A value nobody knows is no filter.
    let known = |k: &str, all: &[&str]| all.iter().find(|x| **x == field(&q, k)).copied().unwrap_or("").to_string();
    let f = json!({"kind": known("f_kind", &["fortiweb", "fortigate", "fortiadc"]), "device": field(&q, "f_device"), "family": known("f_family", &["ips", "web"]),
        "id": field(&q, "f_id").trim(), "name": field(&q, "f_name").trim(), "cve": field(&q, "f_cve").trim(), "severity": known("f_severity", &SEVERITIES), "category": field(&q, "f_category").trim()});
    let page: i64 = field(&q, "page").parse().unwrap_or(1).max(1);
    let (total, rows) = search(&st, &f, page).await?;
    let errors: Value = sqlx::query_scalar(&list_sql("SELECT name, signatures_error FROM integrations WHERE kind='satom' AND enabled AND signatures_error<>'' ORDER BY name")).fetch_one(&st.db).await?;
    crate::state::render(&st, Some(&u), "vendor_signatures.html", json!({"rows": rows, "total": total, "page": page, "pages": (total + PAGE - 1) / PAGE, "f": f,
        "devices": devices(&st).await?, "errors": errors, "qs": crate::state::keep_qs(&q), "msg": q.get("msg")}))
}
