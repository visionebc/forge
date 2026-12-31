//! What the IPS of each FortiGate does with each CVE. SATOM reads the FortiGates (signatures, sensors,
//! policies) and answers `GET /api/v1/forge/ips`; FORGE keeps a copy so that a CVE page can say
//! "covered", "switch it on", "update FortiGuard" or "write one", and VEYRS can read the proof.
//! FORGE never writes to SATOM or to a FortiGate from here.

use crate::state::{list_sql, AppState};
use anyhow::Result;
use serde_json::{json, Value};
use uuid::Uuid;

/// A reading older than this proves nothing (SATOM reads every hour).
const FRESH: &str = "(d.read_at IS NOT NULL AND d.read_at > now() - interval '26 hours')";
pub const STATES: [&str; 5] = ["block", "detect", "unused", "absent", "unknown"];

fn s(v: &Value) -> &str { v.as_str().unwrap_or("") }

/// Keep one device of `GET /forge/ips`. `detail` is its `?appliance_id=` answer, None when it did not change.
pub async fn store(st: &AppState, integration: Uuid, item: &Value, detail: Option<&Value>) -> Result<()> {
    let Some(dev): Option<Uuid> = sqlx::query_scalar("SELECT id FROM devices WHERE integration_id=$1 AND remote_id=$2")
        .bind(integration).bind(item["appliance_id"].to_string()).fetch_optional(&st.db).await? else { return Ok(()) };
    let mut tx = st.db.begin().await?;
    sqlx::query("INSERT INTO ips_devices(device_id,read_at,error,db_version,db_date,db_old,licensed) VALUES($1,$2::timestamptz,$3,$4,$5::timestamptz,$6,$7)
                 ON CONFLICT(device_id) DO UPDATE SET read_at=EXCLUDED.read_at, error=EXCLUDED.error, db_version=EXCLUDED.db_version, db_date=EXCLUDED.db_date,
                   db_old=EXCLUDED.db_old, licensed=EXCLUDED.licensed, synced_at=now()")
        .bind(dev).bind(item["read_at"].as_str()).bind(s(&item["error"])).bind(s(&item["db_version"])).bind(item["db_date"].as_str())
        .bind(item["db_old"] != json!(false)).bind(item["licensed"] == json!(true)).execute(&mut *tx).await?;
    if let Some(d) = detail {
        sqlx::query("DELETE FROM ips_coverage WHERE device_id=$1").bind(dev).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO ips_coverage(device_id,cve_id,state,next,zone,signatures)
                     SELECT $1, k, v->>'state', coalesce(v->>'next',''), (v->>'zones')::int, coalesce(v->'signatures','[]'::jsonb)
                     FROM jsonb_each($2) AS e(k,v) WHERE v->>'state' IN ('block','detect','unused')")
            .bind(dev).bind(&d["cves"]).execute(&mut *tx).await?;
        sqlx::query("UPDATE ips_devices SET zones=$2, revision=$3 WHERE device_id=$1").bind(dev).bind(&d["zones"]).bind(s(&d["revision"])).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The revision FORGE holds of one device; "" = none.
pub async fn revision(st: &AppState, integration: Uuid, item: &Value) -> Result<String> {
    Ok(sqlx::query_scalar("SELECT i.revision FROM ips_devices i JOIN devices d ON d.id=i.device_id WHERE d.integration_id=$1 AND d.remote_id=$2")
        .bind(integration).bind(item["appliance_id"].to_string()).fetch_optional(&st.db).await?.unwrap_or_default())
}

/// Devices SATOM no longer lists do not keep an old answer.
pub async fn forget(st: &AppState, integration: Uuid, items: &[Value]) -> Result<()> {
    let ids: Vec<String> = items.iter().map(|i| i["appliance_id"].to_string()).collect();
    sqlx::query("DELETE FROM ips_devices USING devices v WHERE v.id=device_id AND v.integration_id=$1 AND NOT (v.remote_id = ANY($2))")
        .bind(integration).bind(&ids).execute(&st.db).await?;
    Ok(())
}

/// One line per FortiGate and CVE of the FORGE catalogue or of the FortiGate: what it does and the next step.
/// `absent` = it has no signature; `unknown` = the reading is too old to say.
fn lines() -> String {
    format!("SELECT c.id AS cve, c.kev, c.epss, v.id AS device_id, v.name AS device, v.host, d.read_at, d.db_version, d.db_date, d.db_old, d.licensed,
            CASE WHEN NOT {FRESH} THEN 'unknown' ELSE coalesce(p.state, 'absent') END AS state,
            CASE WHEN NOT {FRESH} THEN 'read' WHEN p.state IS NOT NULL THEN p.next WHEN d.db_old THEN 'update' ELSE 'write' END AS next,
            coalesce(p.signatures, '[]'::jsonb) AS signatures, CASE WHEN p.zone IS NULL THEN '[]'::jsonb ELSE coalesce(d.zones->p.zone, '[]'::jsonb) END AS zones
        FROM ips_devices d JOIN devices v ON v.id=d.device_id AND v.present JOIN integrations i ON i.id=v.integration_id AND i.enabled
        CROSS JOIN (SELECT id, kev, epss FROM cves UNION ALL SELECT DISTINCT x.cve_id, false, NULL::double precision FROM ips_coverage x WHERE NOT EXISTS (SELECT 1 FROM cves k WHERE k.id=x.cve_id)) c
        LEFT JOIN ips_coverage p ON p.device_id=d.device_id AND p.cve_id=c.id")
}

/// Every FortiGate for one CVE. A CVE that nobody has recorded yet still gets its line.
pub async fn for_cve(st: &AppState, cve: &str) -> Result<Vec<Value>> {
    let rows: Value = sqlx::query_scalar(&list_sql(&format!("SELECT * FROM ({}) l WHERE cve=$1 ORDER BY device", lines()))).bind(cve).fetch_one(&st.db).await?;
    Ok(rows.as_array().cloned().unwrap_or_default())
}

pub const PAGE: i64 = 50;

/// The IPS page: `f` = {cve, device, state, sig, kev, next}; the total and one page of lines, the ones a FortiGate knows first.
pub async fn search(st: &AppState, f: &Value, page: i64) -> Result<(i64, Value)> {
    let wh = "($1->>'cve' = '' OR cve ILIKE '%'||($1->>'cve')||'%') AND ($1->>'device' = '' OR device_id::text = $1->>'device')
        AND ($1->>'state' = '' OR state = $1->>'state') AND ($1->>'kev' = '' OR kev = ($1->>'kev' = '1'))
        AND ($1->>'next' = '' OR next = $1->>'next')
        AND ($1->>'sig' = '' OR EXISTS (SELECT 1 FROM jsonb_array_elements(signatures) g WHERE g->>'name' ILIKE '%'||($1->>'sig')||'%'))";
    let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM ({}) l WHERE {wh}", lines())).bind(f).fetch_one(&st.db).await?;
    let rows = sqlx::query_scalar(&list_sql(&format!("SELECT * FROM ({}) l WHERE {wh} ORDER BY (state='absent'), kev DESC, epss DESC NULLS LAST, cve DESC, device LIMIT {PAGE} OFFSET $2", lines())))
        .bind(f).bind((page - 1) * PAGE).fetch_one(&st.db).await?;
    Ok((total, rows))
}

pub async fn devices(st: &AppState) -> Result<Value> {
    Ok(sqlx::query_scalar(&list_sql(&format!("SELECT v.id, v.name, d.read_at, NOT {FRESH} AS stale, d.error, d.db_version, d.db_date, d.db_old, d.licensed,
            (SELECT count(*) FROM ips_coverage p WHERE p.device_id=d.device_id AND p.state='block') AS block,
            (SELECT count(*) FROM ips_coverage p WHERE p.device_id=d.device_id AND p.state='detect') AS detect,
            (SELECT count(*) FROM ips_coverage p WHERE p.device_id=d.device_id AND p.state='unused') AS unused
        FROM ips_devices d JOIN devices v ON v.id=d.device_id AND v.present ORDER BY v.name"))).fetch_one(&st.db).await?)
}

/// For VEYRS: what is blocked today, per FortiGate. A FortiGate whose reading is too old proves nothing and lists nothing.
pub async fn proven(st: &AppState) -> Result<Value> {
    Ok(sqlx::query_scalar(&list_sql(&format!("SELECT v.id, v.name AS device, v.host, d.read_at, d.db_version, NOT {FRESH} AS stale, d.zones,
            CASE WHEN {FRESH} THEN coalesce((SELECT jsonb_object_agg(p.cve_id, jsonb_build_object('zone', p.zone, 'signatures', (SELECT coalesce(jsonb_agg(g->>'name'),'[]'::jsonb) FROM jsonb_array_elements(p.signatures) g)))
                FROM ips_coverage p WHERE p.device_id=d.device_id AND p.state='block' AND p.zone IS NOT NULL), '{{}}'::jsonb) ELSE '{{}}'::jsonb END AS cves
        FROM ips_devices d JOIN devices v ON v.id=d.device_id AND v.present JOIN integrations i ON i.id=v.integration_id AND i.enabled ORDER BY v.name"))).fetch_one(&st.db).await?)
}

pub async fn page(axum::extract::State(st): axum::extract::State<AppState>, jar: axum_extra::extract::cookie::CookieJar,
                  axum::extract::Query(q): axum::extract::Query<crate::state::Form>) -> crate::state::R {
    use crate::state::field;
    let u = crate::auth::require(&st, &jar).await?;
    // A state or a step nobody knows is no filter.
    let known = |k: &str, all: &[&str]| all.iter().find(|x| **x == field(&q, k)).copied().unwrap_or("").to_string();
    let f = json!({"cve": field(&q, "f_cve").trim(), "device": field(&q, "f_device"), "sig": field(&q, "f_sig").trim(), "kev": known("kev", &["1", "0"]),
        "state": known("f_state", &STATES), "next": known("f_next", &["none", "close_gaps", "block", "apply", "update", "write", "read"])});
    let page: i64 = field(&q, "page").parse().unwrap_or(1).max(1);
    let (total, rows) = search(&st, &f, page).await?;
    let errors: Value = sqlx::query_scalar(&list_sql("SELECT name, ips_error FROM integrations WHERE kind='satom' AND enabled AND ips_error<>'' ORDER BY name")).fetch_one(&st.db).await?;
    crate::state::render(&st, Some(&u), "ips.html", json!({"rows": rows, "total": total, "page": page, "pages": (total + PAGE - 1) / PAGE, "f": f,
        "devices": devices(&st).await?, "errors": errors, "qs": crate::state::keep_qs(&q), "msg": q.get("msg")}))
}
