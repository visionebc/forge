//! Device controls (`forge.control/1`): everything a FortiGate, FortiWeb or FortiADC can be
//! told to do about a CVE besides the canonical HTTP signature.
//!
//! `data/kinds.json` is the catalogue (one tested template per control), `data/schema.json` the
//! configuration schema of each measured version. A control only holds objects of the
//! collections its kind uses, under FORGE's own names, so it can never touch anything else.

use crate::signature::{Action, Issue, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const SCHEMA_VERSION: &str = "forge.control/1";
const MAX_OBJECTS: usize = 8;
const MAX_TEXT: usize = 65_536;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Attach {
    pub collection: String,
    pub field: String,
    /// Child table to extend when the profile already uses another container in `field`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge: Option<String>,
    /// Row to add when `field` is a table (FortiGate sensor entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<Value>,
    /// Other fields the profile needs with it (`scripting: enable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<Value>,
    /// Which of our objects goes in `field`, when it is not the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Kind {
    pub kind: String,
    pub product: String,
    pub plan: Vec<u32>,
    pub title: String,
    /// generate = FORGE writes it; config = needs something of the operator; recommend = a setting to turn on.
    pub mode: String,
    #[serde(rename = "use")]
    pub use_: String,
    #[serde(default)]
    pub objects: Vec<Object>,
    #[serde(default)]
    pub attach: Option<Attach>,
    /// CWE numbers this control answers, or "*".
    #[serde(default)]
    pub cwe: Vec<Value>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub native: String,
}

impl Kind {
    /// FORGE writes it: objects of its own, or a setting of the profile it attaches to.
    pub fn writes(&self) -> bool { !self.objects.is_empty() || self.setting().is_some() }
    /// The profile setting of a kind that has no objects, in the shape of an object of that profile.
    pub fn setting(&self) -> Option<Object> {
        let a = self.attach.as_ref().filter(|_| self.objects.is_empty())?;
        Some(Object { collection: a.collection.clone(), name: "<web protection profile>".into(), fields: a.set.as_ref()?.as_object()?.clone(), children: BTreeMap::new(), text: None })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub collection: String,
    pub name: String,
    #[serde(default)]
    pub fields: Map<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub children: BTreeMap<String, Vec<Map<String, Value>>>,
    /// Script source, for the scripting collections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub schema: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    pub action: Action,
    pub product: String,
    pub kind: String,
    pub objects: Vec<Object>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub false_positive_notes: String,
}

type Fields = BTreeMap<String, Value>;
type Schema = BTreeMap<String, BTreeMap<String, BTreeMap<String, Fields>>>;

pub fn kinds() -> &'static [Kind] {
    static K: OnceLock<Vec<Kind>> = OnceLock::new();
    K.get_or_init(|| serde_json::from_str(include_str!("../data/kinds.json")).expect("data/kinds.json"))
}

pub fn kind(name: &str) -> Option<&'static Kind> {
    kinds().iter().find(|k| k.kind == name)
}

fn schema() -> &'static Schema {
    static S: OnceLock<Schema> = OnceLock::new();
    S.get_or_init(|| serde_json::from_str(include_str!("../data/schema.json")).expect("data/schema.json"))
}

/// FortiADC only: its REST API does not spell the fields as its CLI does (`request-url` is `url`). Collection -> CLI name -> API name.
fn adc_names() -> &'static BTreeMap<String, BTreeMap<String, String>> {
    static N: OnceLock<BTreeMap<String, BTreeMap<String, String>>> = OnceLock::new();
    N.get_or_init(|| serde_json::from_str(include_str!("../data/adc-rest.json")).expect("data/adc-rest.json"))
}

fn adc_row(coll: &str, row: &Map<String, Value>, bad: &mut Vec<String>) -> Map<String, Value> {
    row.iter().filter_map(|(k, v)| match adc_names().get(coll).and_then(|m| m.get(k)) {
        Some(n) => Some((n.clone(), v.clone())),
        None => { bad.push(format!("{coll}: the FortiADC API name of {k} is not known")); None }
    }).collect()
}

/// `security/waf.url-protection` -> `security_waf_url_protection`, as the API path names it.
fn adc_path(coll: &str) -> String { coll.replace(['/', '.', '-'], "_") }

/// The same objects as the FortiADC REST API takes them.
fn adc_rest(objects: &[Object], attach: &mut [Attach], bad: &mut Vec<String>) -> Vec<Object> {
    for a in attach.iter_mut() {
        let one = |k: &str, bad: &mut Vec<String>| adc_row(&a.collection, &Map::from_iter([(k.to_string(), json!(""))]), bad).keys().next().cloned().unwrap_or_default();
        a.field = one(&a.field, bad);
        a.set = a.set.as_ref().and_then(Value::as_object).map(|o| Value::Object(adc_row(&a.collection, o, bad)));
        a.merge = a.merge.as_ref().map(|m| adc_path(m));
        a.collection = adc_path(&a.collection);
    }
    objects.iter().map(|o| {
        let mut fields = adc_row(&o.collection, &o.fields, bad);
        // A script travels inside its own object: `{mkey, type, script}`.
        if let Some(t) = &o.text { fields.insert("type".into(), json!("HTTP")); fields.insert("script".into(), json!(t)); }
        Object {
            collection: adc_path(&o.collection), name: o.name.clone(), fields, text: None,
            children: o.children.iter().map(|(s, rows)| (adc_path(s), rows.iter().map(|r| adc_row(&format!("{}/{s}", o.collection), r, bad)).collect())).collect(),
        }
    }).collect()
}

/// Versions with a captured schema, oldest first.
pub fn versions(product: &str) -> Vec<&'static str> {
    schema().get(product).map(|v| v.keys().map(String::as_str).collect()).unwrap_or_default()
}

fn nums(v: &str) -> Vec<u32> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// `FortiWeb-KVM 8.0.8,build0140(GA.M)` / `v8.0.3` -> `8.0.8` / `8.0.3`.
pub fn version_of(firmware: &str) -> Option<String> {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"(\d+\.\d+\.\d+)").unwrap()).captures(firmware).map(|c| c[1].to_string())
}

/// The captured schema that speaks for a firmware: the same version (exact), or the closest one of the
/// same branch, then of the same major. Another major has no schema: refuse.
pub fn schema_for(product: &str, version: &str) -> Option<(&'static str, bool)> {
    let want = nums(version);
    let vs = versions(product);
    if let Some(v) = vs.iter().find(|v| nums(v) == want) { return Some((v, true)); }
    let near = |n: usize| vs.iter().rev().find(|v| nums(v).iter().take(n).eq(want.iter().take(n))).map(|v| (*v, false));
    near(2).or_else(|| near(1))
}

impl Control {
    /// Parse and validate. The document must fit at least one captured version of its product.
    pub fn from_json(v: &Value) -> Result<Self, Vec<Issue>> {
        let c: Control = serde_json::from_value(v.clone()).map_err(|e| vec![issue("$", format!("schema error: {e}"))])?;
        let out = c.validate();
        if out.is_empty() { Ok(c) } else { Err(out) }
    }

    pub fn validate(&self) -> Vec<Issue> {
        let mut out = Vec::new();
        if self.schema != SCHEMA_VERSION { out.push(issue("schema", format!("must be \"{SCHEMA_VERSION}\""))); }
        if !(3..=120).contains(&self.name.trim().chars().count()) || self.name.chars().any(char::is_control) { out.push(issue("name", "3–120 printable characters")); }
        for (i, r) in self.references.iter().enumerate() {
            if !crate::signature::valid_reference(r) { out.push(issue(format!("references[{i}]"), "expected CVE-YYYY-NNNN, CWE-N or an http(s) URL")); }
        }
        let Some(k) = kind(&self.kind).filter(|k| k.product == self.product) else {
            out.push(issue("kind", format!("no control \"{}\" for product \"{}\"", self.kind, self.product)));
            return out;
        };
        if !k.writes() { out.push(issue("kind", format!("{} is a setting to turn on, not something FORGE writes: {}", k.kind, k.native))); return out; }
        if self.objects.is_empty() != k.objects.is_empty() || self.objects.len() > MAX_OBJECTS { out.push(issue("objects", if k.objects.is_empty() { format!("{} is a setting of the profile: objects stays empty", k.kind) } else { format!("1–{MAX_OBJECTS} objects required") })); }
        for (i, o) in self.objects.iter().enumerate() {
            let p = format!("objects[{i}]");
            if !k.objects.iter().any(|t| t.collection == o.collection) { out.push(issue(format!("{p}.collection"), format!("{} does not use {}", k.kind, o.collection))); }
            if !own_name(&o.name) { out.push(issue(format!("{p}.name"), "must be $N, $N-<suffix>, $RID, $RID2 or $SIGPOLICY: FORGE only writes its own objects")); }
            match &o.text {
                Some(t) if t.trim().is_empty() || t.len() > MAX_TEXT || !t.contains("when ") => out.push(issue(format!("{p}.text"), format!("a script with at least one `when EVENT {{` block, up to {MAX_TEXT} bytes"))),
                Some(_) if !o.collection.ends_with("/scripting") => out.push(issue(format!("{p}.text"), "only scripting objects have a text")),
                None if o.collection.ends_with("/scripting") => out.push(issue(format!("{p}.text"), "the script source is required")),
                _ => {}
            }
            if let Some(s) = o.fields.get("signature").and_then(Value::as_str) {
                match Ips::parse(s) {
                    Ok(_) => {}
                    Err(es) => out.extend(es.into_iter().map(|e| issue(format!("{p}.fields.signature"), e))),
                }
            }
        }
        if out.is_empty() {
            let per: Vec<Vec<Issue>> = versions(&self.product).into_iter().map(|v| self.check_version(v)).collect();
            if !per.iter().any(Vec::is_empty) { out.extend(per.into_iter().next_back().unwrap_or_default()); }
        }
        out
    }

    /// Every field of every object against the captured schema of one version.
    pub fn check_version(&self, version: &str) -> Vec<Issue> {
        let mut out = Vec::new();
        let Some(t) = schema().get(&self.product).and_then(|p| p.get(version)) else { return vec![issue("$", format!("no schema for {} {version}", self.product))] };
        if let Some(o) = kind(&self.kind).and_then(Kind::setting) { check_fields(t, &o.collection, &o.fields, "setting", &mut out); }
        for (i, o) in self.objects.iter().enumerate() {
            check_fields(t, &o.collection, &o.fields, &format!("objects[{i}].fields"), &mut out);
            for (s, rows) in &o.children {
                for (j, r) in rows.iter().enumerate() { check_fields(t, &format!("{}/{s}", o.collection), r, &format!("objects[{i}].children.{s}[{j}]"), &mut out); }
            }
        }
        out
    }

    /// Placeholders the operator still has to answer when installing (`$INTERFACE`, `$OPENAPI`…).
    pub fn needs(&self) -> Vec<String> {
        static RE: OnceLock<regex::Regex> = OnceLock::new();
        let s = serde_json::to_string(&self.objects).unwrap_or_default();
        let mut v: Vec<String> = RE.get_or_init(|| regex::Regex::new(r"\$(INTERFACE|OPENAPI|IDL|SIGPOLICY|SIGID|FEEDKEY)\b").unwrap()).find_iter(&s).map(|m| m.as_str()[1..].to_string()).collect();
        v.sort();
        v.dedup();
        v
    }

    /// Exact objects for one firmware: `payload` is what SATOM writes, `text` the same as CLI.
    pub fn render(&self, slug: &str, rule_id: i32, firmware: &str, feed_base: &str) -> Rendering {
        let (mut unsupported, mut warnings) = (Vec::new(), kind(&self.kind).map(|k| k.warnings.clone()).unwrap_or_default());
        let version = version_of(firmware).unwrap_or_default();
        match schema_for(&self.product, &version) {
            None => unsupported.push(format!("no captured schema for {} {firmware}", self.product)),
            Some((v, exact)) => {
                if !exact { warnings.push(format!("candidate: checked against the schema of {v}, not of {version}; SATOM verifies it by re-reading what it wrote")); }
                unsupported.extend(self.check_version(v).into_iter().map(|i| format!("{}: {}", i.path, i.message)));
            }
        }
        let name = format!("forge-{}", slug.chars().take(26).collect::<String>());
        let cve = self.references.iter().find(|r| r.starts_with("CVE-"));
        let s = serde_json::to_string(&self.objects).unwrap_or_default();
        if s.contains("$CVE") && cve.is_none() { unsupported.push("needs a CVE-YYYY-NNNN in references".into()); }
        let rid = 1000 + rule_id.rem_euclid(9000);
        let feed = self.objects.iter().find_map(|o| o.fields.get("type").and_then(Value::as_str)).unwrap_or("address");
        let feed = format!("{}/feeds/{feed}.txt", feed_base.trim_end_matches('/'));
        let subs = [("$RID2", (rid + 1).to_string()), ("$RID", rid.to_string()), ("$CVE", cve.cloned().unwrap_or_default()), ("$FEED", feed), ("$N", name.clone())];
        let objects: Vec<Object> = self.objects.iter().map(|o| serde_json::from_value(subst(&serde_json::to_value(o).unwrap(), &subs)).unwrap()).collect();
        let mut attach: Vec<Attach> = kind(&self.kind).and_then(|k| k.attach.as_ref()).map(|a| serde_json::from_value(subst(&serde_json::to_value(a).unwrap(), &subs)).unwrap()).into_iter().collect();
        let written = if self.product == "fortiadc" { adc_rest(&objects, &mut attach, &mut unsupported) } else { objects.clone() };
        let text = if unsupported.is_empty() { self.cli(&objects) } else { String::new() };
        Rendering {
            engine: self.product.clone(), firmware: firmware.to_string(), text,
            payload: unsupported.is_empty().then(|| json!({"product": self.product, "kind": self.kind, "name": name, "objects": written, "attach": attach, "needs": self.needs()})),
            warnings, unsupported,
        }
    }

    /// CLI of these objects, or of the profile setting when the control has none.
    pub fn cli(&self, objects: &[Object]) -> String {
        match kind(&self.kind).and_then(Kind::setting) { Some(o) => cli(&self.product, &[o]), None => cli(&self.product, objects) }
    }

    /// F-SBID signatures of this control that a match would block (a `pass`/tag-only step is not one).
    pub fn ips(&self) -> Vec<Ips> {
        self.objects.iter().filter(|o| o.fields.get("action").and_then(Value::as_str) != Some("pass"))
            .filter_map(|o| o.fields.get("signature").and_then(Value::as_str)).filter_map(|s| Ips::parse(s).ok()).collect()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Rendering {
    pub engine: String,
    pub firmware: String,
    pub text: String,
    pub payload: Option<Value>,
    pub warnings: Vec<String>,
    pub unsupported: Vec<String>,
}

impl Rendering {
    pub fn exportable(&self) -> bool { self.unsupported.is_empty() }
}

/// A draft of one kind, ready to edit.
pub fn template(k: &Kind, name: &str, references: &[String]) -> Value {
    json!({"schema": SCHEMA_VERSION, "name": name, "description": k.use_, "severity": "high", "action": "block", "product": k.product, "kind": k.kind,
        "objects": k.objects, "references": references, "false_positive_notes": ""})
}

pub fn is_control(doc: &Value) -> bool { doc["schema"] == SCHEMA_VERSION }

/// Validate a document of either schema (`forge.signature/1` or `forge.control/1`) and return its normal form.
pub fn check_doc(doc: &Value) -> Result<Value, Vec<Issue>> {
    let v = if is_control(doc) { serde_json::to_value(Control::from_json(doc)?) } else { serde_json::to_value(crate::signature::Signature::from_json(doc)?) };
    v.map_err(|e| vec![issue("$", e.to_string())])
}

/// What a rendered payload installs: its objects in creation order and where they attach. A plain FortiWeb
/// signature (`rule` + `meet_conditions`) also needs a group, the only thing a signature policy can bind.
pub fn install_plan(payload: &Value) -> Option<(Vec<Object>, Vec<Attach>)> {
    if payload["objects"].is_array() {
        return Some((serde_json::from_value(payload["objects"].clone()).ok()?, serde_json::from_value(payload["attach"].clone()).ok()?));
    }
    let mut fields = payload["rule"].as_object()?.clone();
    let name = fields.remove("name")?.as_str()?.to_string();
    let conds: Vec<Map<String, Value>> = serde_json::from_value(payload["meet_conditions"].clone()).ok()?;
    let member = json!({"custom-protection-rule": name}).as_object()?.clone();
    Some((vec![
        Object { collection: "waf/custom-protection-rule".into(), name: name.clone(), fields, children: [("meet-condition".to_string(), conds)].into(), text: None },
        Object { collection: "waf/custom-protection-group".into(), name, fields: Map::new(), children: [("type-list".to_string(), vec![member])].into(), text: None },
    ], vec![Attach { collection: "waf/signature".into(), field: "custom-protection-group".into(), merge: Some("type-list".into()), sub: None, set: None, container: None }]))
}

/// Which fields one collection accepts (for the editor), from the newest captured version.
pub fn fields(product: &str, collection: &str) -> Vec<(String, Value)> {
    let Some(t) = schema().get(product).and_then(|p| p.values().next_back()) else { return vec![] };
    t.iter().filter(|(c, _)| *c == collection || c.starts_with(&format!("{collection}/")))
        .map(|(c, f)| (c.clone(), json!(f.iter().filter(|(_, d)| d["t"] != "table" && d["t"] != "object")
            .map(|(n, d)| json!({"name": n, "type": d["t"], "options": d["o"], "size": d["size"], "min": d["min"], "max": d["max"], "multi": d["m"] == 1})).collect::<Vec<_>>()))).collect()
}

/// Controls that answer a weakness, most specific first; Fortinet's own signature always leads on FortiGate.
pub fn suggest(cwes: &[String]) -> Vec<&'static Kind> {
    let want: Vec<u64> = cwes.iter().filter_map(|c| c.strip_prefix("CWE-")?.parse().ok()).collect();
    let mut v: Vec<(&Kind, usize)> = kinds().iter().filter_map(|k| {
        if k.kind == "fgt-ips-vendor" { return Some((k, 0)); }
        k.cwe.iter().any(|c| c.as_u64().is_some_and(|n| want.contains(&n))).then(|| (k, 1 + k.cwe.len()))
    }).collect();
    v.sort_by_key(|(k, n)| (k.product.clone(), *n));
    v.into_iter().map(|x| x.0).collect()
}

fn issue(path: impl Into<String>, message: impl Into<String>) -> Issue { Issue { path: path.into(), message: message.into() } }

fn own_name(n: &str) -> bool {
    matches!(n, "$N" | "$RID" | "$RID2" | "$SIGPOLICY")
        || n.strip_prefix("$N-").is_some_and(|s| (1..=3).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn subst(v: &Value, subs: &[(&str, String)]) -> Value {
    match v {
        Value::String(s) => Value::String(subs.iter().fold(s.clone(), |s, (k, x)| s.replace(k, x))),
        Value::Array(a) => Value::Array(a.iter().map(|x| subst(x, subs)).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), subst(x, subs))).collect()),
        x => x.clone(),
    }
}

fn check_fields(t: &BTreeMap<String, Fields>, coll: &str, fields: &Map<String, Value>, path: &str, out: &mut Vec<Issue>) {
    let Some(defs) = t.get(coll) else { out.push(issue(path, format!("this version has no {coll}"))); return };
    for (k, v) in fields {
        let p = format!("{path}.{k}");
        match v {
            Value::Object(o) => { check_fields(t, &format!("{coll}/{k}"), o, &p, out); continue; }
            Value::Array(a) => {
                for (i, r) in a.iter().enumerate() {
                    match r.as_object() { Some(o) => check_fields(t, &format!("{coll}/{k}"), o, &format!("{p}[{i}]"), out), None => out.push(issue(format!("{p}[{i}]"), "table rows are objects")) }
                }
                continue;
            }
            Value::String(_) | Value::Number(_) => {}
            _ => { out.push(issue(p, "text, number, object or list of objects")); continue; }
        }
        let Some(d) = defs.get(k) else { out.push(issue(p, format!("{coll} has no field {k} in this version"))); continue };
        let s = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
        if s.starts_with('$') { continue; }
        if s.chars().any(|c| c.is_control() && c != '\t') { out.push(issue(&p, "control characters are not allowed")); }
        if let Some(opts) = d["o"].as_array() {
            // Multi-value options are one space-separated string on all three products.
            for x in if opts.iter().any(|o| o == s.as_str()) { vec![s.as_str()] } else { s.split(' ').collect() } {
                if !opts.iter().any(|o| o == x) { out.push(issue(&p, format!("\"{x}\" is not one of {}", opts.iter().filter_map(Value::as_str).take(24).collect::<Vec<_>>().join(", ")))); }
            }
        }
        if let Some(m) = d["size"].as_u64() { if s.len() as u64 > m { out.push(issue(&p, format!("{} characters, the device keeps {m}", s.len()))); } }
        if d["t"] == "int" {
            match s.parse::<i64>() {
                Err(_) => out.push(issue(&p, "a number")),
                Ok(n) if d["min"].as_i64().is_some_and(|m| n < m) || d["max"].as_i64().is_some_and(|m| n > m) => out.push(issue(&p, format!("{n} is out of range {}–{}", d["min"], d["max"]))),
                _ => {}
            }
        }
    }
}

// --------------------------------------------------------------------- CLI ---

fn cli_value(v: &Value) -> String {
    let s = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-/:".contains(&b)) { return s; }
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn cli_fields(fields: &Map<String, Value>, ind: usize, out: &mut String) {
    let pad = " ".repeat(ind);
    for (k, v) in fields {
        match v {
            Value::Object(o) => { out.push_str(&format!("{pad}config {k}\n")); cli_fields(o, ind + 2, out); out.push_str(&format!("{pad}end\n")); }
            // A list whose rows hold only a reference is `set field a b` on FortiGate.
            Value::Array(a) if a.iter().all(|r| r.as_object().is_some_and(|o| o.len() == 1 && matches!(o.keys().next().unwrap().as_str(), "id" | "name" | "cve-entry"))) =>
                out.push_str(&format!("{pad}set {k} {}\n", a.iter().map(|r| cli_value(r.as_object().unwrap().values().next().unwrap())).collect::<Vec<_>>().join(" "))),
            Value::Array(a) => cli_rows(k, a.iter().filter_map(Value::as_object), ind, out),
            v => out.push_str(&format!("{pad}set {k} {}\n", if v.as_str().is_some_and(|s| s.contains(' ') && !s.contains(['"', '\\', '(', ';']) && k != "comment" && k != "comments" && k != "description") { v.as_str().unwrap().to_string() } else { cli_value(v) })),
        }
    }
}

fn cli_rows<'a>(table: &str, rows: impl Iterator<Item = &'a Map<String, Value>>, ind: usize, out: &mut String) {
    let pad = " ".repeat(ind);
    out.push_str(&format!("{pad}config {table}\n"));
    for (i, r) in rows.enumerate() {
        let mut r = r.clone();
        let key = r.remove("id").unwrap_or_else(|| json!(i + 1));
        out.push_str(&format!("{pad}  edit {}\n", cli_value(&key)));
        cli_fields(&r, ind + 4, out);
        out.push_str(&format!("{pad}  next\n"));
    }
    out.push_str(&format!("{pad}end\n"));
}

/// The same objects as CLI, in creation order.
pub fn cli(product: &str, objects: &[Object]) -> String {
    let mut out = String::new();
    for o in objects {
        // FortiWeb/FortiADC: `waf/url-access.url-access-rule` is `config waf url-access url-access-rule`.
        let path = if product == "fortigate" { o.collection.replace('/', " ") } else { o.collection.replace(['/', '.'], " ") };
        if let Some(t) = &o.text {
            for l in t.lines() { out.push_str(&format!("# {l}\n")); }
            out.push_str("# (paste the lines above, without '# ', in the device's script editor)\n");
        }
        out.push_str(&format!("config {path}\n  edit {}\n", cli_value(&json!(o.name))));
        cli_fields(&o.fields, 4, &mut out);
        for (s, rows) in &o.children { cli_rows(s, rows.iter(), 4, &mut out); }
        out.push_str("  next\nend\n");
    }
    out
}

// ------------------------------------------------------------------ F-SBID ---

/// One HTTP request, as the simulator sees it.
#[derive(Debug, Clone, Default)]
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: Vec<(String, String)>,
    pub body: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refer { Match, Packet, Context }

#[derive(Debug, Clone)]
enum Matcher { Bytes(Vec<u8>), Re(pcre2::bytes::Regex, bool) }

#[derive(Debug, Clone)]
enum Step {
    Find { what: Matcher, not: bool, ctx: String, no_case: bool, dist: Option<(i64, Refer)>, within: Option<(i64, Refer)> },
    Test { n: usize, op: String, value: u64, off: i64, opts: Vec<String> },
    Jump { n: usize, off: i64, opts: Vec<String> },
    DataAt { pos: usize, relative: bool },
    Size { op: String, n: usize, ctx: String },
    Method(&'static str),
}

/// A parsed FortiGate custom IPS / application signature.
#[derive(Debug, Clone)]
pub struct Ips {
    pub name: String,
    steps: Vec<Step>,
    /// Conditions the simulator cannot decide from one HTTP request (service, TCP header, checksum…).
    pub blind: Vec<String>,
    /// Conditions it takes as met (counters, session tags).
    pub assumed: Vec<String>,
    /// Matches in the window before it fires (`--rate count,seconds`).
    pub rate: u64,
}

const SERVICES: &[&str] = &["BO", "COTP", "DCERPC", "DHCP", "DNP3", "DNS", "FTP", "H323", "HTTP", "IEC104", "IM", "IMAP", "LDAP", "MODBUS", "MSSQL", "NBSS", "NNTP", "P2P", "POP3",
    "RADIUS", "RDT", "RPC", "RTCP", "RTP", "RTSP", "SCCP", "SIP", "SMTP", "SNMP", "SSH", "SSL", "TELNET", "TFN", "TFTP", "WEBSOCKET"];
const CONTEXTS: &[&str] = &["packet", "packet_origin", "uri", "header", "body", "banner", "host", "file"];
const FILE_TYPES: &[&str] = &["COMPRESS", "IMAGE", "SCRIPT", "VIDEO", "AUDIO", "STREAM", "MSOFFICE", "PDF", "FLASH", "EXE", "HTML", "XML", "UNKNOWN"];
const PARSED: &[&str] = &["SSL_PCT", "SSL_V2", "SSL_V3", "TLS_V1", "TLS_V2", "SOCK4", "SOCK5", "HTTP_GET", "HTTP_POST", "HTTP_CHUNKED"];
const TRACK: &[&str] = &["src_ip", "dst_ip", "dhcp_client", "dns_domain", "dns_domain_and_ip"];

/// `--key value;` pairs; a `;` inside quotes does not end one.
fn options(s: &str) -> Result<Vec<(String, String)>, String> {
    let body = s.trim().strip_prefix("F-SBID").map(str::trim).and_then(|b| b.strip_prefix('(')).and_then(|b| b.trim_end().strip_suffix(')'))
        .ok_or("must be F-SBID( --option value; … )")?;
    let (mut out, mut cur, mut quoted) = (Vec::new(), String::new(), false);
    for c in body.chars() {
        match c {
            '"' => { quoted = !quoted; cur.push(c); }
            ';' if !quoted => { out.push(std::mem::take(&mut cur)); }
            c => cur.push(c),
        }
    }
    if quoted { return Err("unbalanced quote (write \" as |22| in a pattern, \\x22 in a pcre)".into()); }
    if !cur.trim().is_empty() { return Err(format!("missing ; after \"{}\"", cur.trim())); }
    out.into_iter().map(|o| {
        let o = o.trim().strip_prefix("--").ok_or_else(|| format!("expected --option, got \"{}\"", o.trim()))?;
        let (k, v) = o.split_once(char::is_whitespace).unwrap_or((o, ""));
        Ok((k.to_lowercase(), v.trim().to_string()))
    }).collect()
}

fn unquote(v: &str) -> Option<(bool, &str)> {
    let (not, v) = match v.strip_prefix('!') { Some(r) => (true, r.trim_start()), None => (false, v) };
    v.strip_prefix('"')?.strip_suffix('"').map(|s| (not, s))
}

/// `GET |2F 41|` -> bytes.
fn pattern_bytes(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (i, part) in s.split('|').enumerate() {
        if i % 2 == 0 {
            if let Some(c) = part.chars().find(|c| "\\:".contains(*c)) { return Err(format!("write {c} as |{:02X}| in a pattern", c as u32)); }
            out.extend_from_slice(part.as_bytes());
        } else {
            for h in part.split_whitespace() { out.push(u8::from_str_radix(h, 16).ok().filter(|_| h.len() == 2).ok_or_else(|| format!("bad hex byte \"{h}\""))?); }
        }
    }
    if s.matches('|').count() % 2 == 1 { return Err("unbalanced | in pattern".into()); }
    if out.is_empty() { return Err("empty pattern".into()); }
    Ok(out)
}

fn number(s: &str) -> Option<i64> {
    let s = s.trim();
    s.strip_prefix("0x").map(|h| i64::from_str_radix(h, 16).ok()).unwrap_or_else(|| s.parse().ok())
}

fn refer(v: &str) -> Result<(i64, Refer), String> {
    let mut p = v.split(',').map(str::trim);
    let n = p.next().and_then(number).ok_or_else(|| format!("\"{v}\" needs a number"))?;
    Ok((n, match p.next().map(str::to_lowercase).as_deref() {
        None | Some("match") => Refer::Match, Some("packet") => Refer::Packet, Some("context") => Refer::Context,
        Some(r @ ("reverse" | "lasttag")) => return Err(format!("{r}: the simulator does not know this reference; use MATCH, PACKET or CONTEXT")),
        Some(r) => return Err(format!("unknown reference {r}")),
    }))
}

impl Ips {
    pub fn parse(s: &str) -> Result<Self, Vec<String>> {
        let mut errs = Vec::new();
        if s.len() > 4095 { errs.push(format!("{} characters, FortiOS keeps 4095", s.len())); }
        let opts = options(s).map_err(|e| vec![e])?;
        let mut r = Ips { name: String::new(), steps: vec![], blind: vec![], assumed: vec![], rate: 1 };
        let one_of = |v: &str, set: &[&str], what: &str, errs: &mut Vec<String>| if !set.iter().any(|x| x.eq_ignore_ascii_case(v)) { errs.push(format!("unknown {what} \"{v}\"")); };
        for (k, v) in &opts {
            let res: Result<(), String> = (|| {
                // Modifiers belong to the pattern or pcre before them.
                if let "context" | "no_case" | "distance" | "within" | "distance_abs" | "within_abs" = k.as_str() {
                    let Some(Step::Find { what, ctx, no_case, dist, within, .. }) = r.steps.last_mut() else { return Err(format!("--{k} must follow a --pattern or --pcre")) };
                    match k.as_str() {
                        "context" => { *ctx = v.to_lowercase(); if !CONTEXTS.contains(&ctx.as_str()) { return Err(format!("unknown context \"{v}\"")); } }
                        "no_case" => { if matches!(what, Matcher::Re(..)) { return Err("--no_case is for --pattern; a pcre uses /i".into()); } *no_case = true; }
                        "distance" | "distance_abs" => *dist = Some(refer(v)?),
                        _ => *within = Some(refer(v)?),
                    }
                    return Ok(());
                }
                match k.as_str() {
                    "name" => {
                        let (_, n) = unquote(v).ok_or("--name needs quotes")?;
                        if n.is_empty() || n.len() > 64 { return Err("--name: 1–64 characters".into()); }
                        r.name = n.to_string();
                    }
                    "attack_id" => { if !v.starts_with('$') && !number(v).is_some_and(|n| (1000..=9999).contains(&n)) { return Err("--attack_id: 1000–9999".into()); } }
                    "pattern" => {
                        let (not, p) = unquote(v).ok_or("--pattern needs quotes")?;
                        r.steps.push(Step::Find { what: Matcher::Bytes(pattern_bytes(p)?), not, ctx: "packet".into(), no_case: false, dist: None, within: None });
                    }
                    "pcre" => {
                        let (not, p) = unquote(v).ok_or("--pcre needs quotes")?;
                        let (re, fl) = p.strip_prefix('/').and_then(|p| p.rsplit_once('/')).ok_or("--pcre must be \"/expression/flags\"")?;
                        if re.contains('/') { return Err("write / as \\x2F inside a pcre".into()); }
                        if let Some(c) = fl.chars().find(|c| !"ismxAEGURB".contains(*c)) { return Err(format!("unknown pcre flag {c}")); }
                        let mut b = pcre2::bytes::RegexBuilder::new();
                        b.caseless(fl.contains('i')).dotall(fl.contains('s')).multi_line(fl.contains('m')).extended(fl.contains('x'));
                        let re = if fl.contains('A') { format!("\\A(?:{re})") } else { re.to_string() };
                        r.steps.push(Step::Find { what: Matcher::Re(b.build(&re).map_err(|e| format!("invalid pcre: {e}"))?, fl.contains('R')), not, ctx: "packet".into(), no_case: false, dist: None, within: None });
                    }
                    "byte_test" | "byte_jump" => {
                        let p: Vec<&str> = v.split(',').map(str::trim).collect();
                        let n = p[0].parse().ok().filter(|n| (1..=10).contains(n)).ok_or_else(|| format!("--{k}: 1–10 bytes"))?;
                        let known = |o: &[&str]| o.iter().map(|x| x.to_lowercase()).map(|x| if ["relative", "big", "little", "string", "hex", "dec", "oct", "align"].contains(&x.as_str()) || x.starts_with("multiplier") { Ok(x) } else { Err(format!("--{k}: unknown option {x}")) }).collect::<Result<Vec<_>, _>>();
                        if k == "byte_test" {
                            if p.len() < 4 { return Err("--byte_test bytes,operator,value,offset[,options]".into()); }
                            if ![">", "<", "=", "!", "&", "~", "^"].contains(&p[1]) { return Err(format!("--byte_test: unknown operator {}", p[1])); }
                            r.steps.push(Step::Test { n, op: p[1].into(), value: number(p[2]).ok_or("--byte_test: value must be a number")? as u64, off: number(p[3]).ok_or("--byte_test: offset must be a number")?, opts: known(&p[4..])? });
                        } else {
                            if p.len() < 2 { return Err("--byte_jump bytes,offset[,options]".into()); }
                            r.steps.push(Step::Jump { n, off: number(p[1]).ok_or("--byte_jump: offset must be a number")?, opts: known(&p[2..])? });
                        }
                    }
                    "data_at" => { let (n, rel) = v.split_once(',').map(|(a, b)| (a, b.trim() == "relative")).unwrap_or((v, false)); r.steps.push(Step::DataAt { pos: number(n).ok_or("--data_at needs a number")? as usize, relative: rel }); }
                    "data_size" => {
                        let (n, c) = v.split_once(',').unwrap_or((v, "payload"));
                        let c = c.trim().to_lowercase();
                        if !["payload", "uri", "header", "body", "http_content", "http_chunk", "http_host", "smtp_bdat", "smtp_xexch50"].contains(&c.as_str()) { return Err(format!("--data_size: unknown field {c}")); }
                        let op: String = n.chars().take_while(|c| "<>=".contains(*c)).collect();
                        r.steps.push(Step::Size { n: number(&n[op.len()..]).ok_or("--data_size needs a number")? as usize, op, ctx: c });
                    }
                    "protocol" => { if !["tcp", "udp", "icmp", "icmp6"].contains(&v.to_lowercase().as_str()) && number(v).is_none() { return Err(format!("unknown protocol {v}")); } if !v.eq_ignore_ascii_case("tcp") { r.blind.push(format!("protocol {v}")); } }
                    "service" => { if !SERVICES.iter().any(|x| x.eq_ignore_ascii_case(v)) { return Err(format!("unknown service {v}")); } if !v.eq_ignore_ascii_case("http") { r.blind.push(format!("service {v}")); } }
                    "flow" => match v.as_str() { "from_client" | "bi_direction" => {} "from_server" | "reversed" => r.blind.push("server responses".into()), _ => return Err(format!("unknown flow {v}")) },
                    "parsed_type" => { one_of(v, PARSED, "parsed_type", &mut errs); match v.to_uppercase().as_str() { "HTTP_GET" => r.steps.push(Step::Method("GET")), "HTTP_POST" => r.steps.push(Step::Method("POST")), x => r.blind.push(format!("parsed_type {x}")) } }
                    "file_type" => { one_of(v, FILE_TYPES, "file_type", &mut errs); r.blind.push(format!("file type {v}")); }
                    "crc32" => { let ok = v.split_once(',').is_some_and(|(h, n)| h.len() == 8 && u32::from_str_radix(h, 16).is_ok() && number(n).is_some()); if !ok { return Err("--crc32 needs 8 hex digits,size".into()); } r.blind.push("file checksum".into()); }
                    "rate" => { let p: Vec<_> = v.split(',').collect(); if !(2..=3).contains(&p.len()) || number(p[0]).is_none() || number(p[1]).is_none() { return Err("--rate count,seconds".into()); } r.rate = number(p[0]).unwrap_or(1) as u64; r.assumed.push(format!("the {} seconds of the rate", p[1].trim())); }
                    "track" => one_of(v, TRACK, "track", &mut errs),
                    "tag" => { let op = v.split(',').next().unwrap_or(""); if !["set", "pset", "clear", "toggle", "test", "reset", "quiet", "cset"].contains(&op.trim_start_matches('!')) { return Err(format!("unknown tag operation {op}")); } if op.ends_with("test") { r.assumed.push(format!("tag {v}")); } }
                    "src_port" | "dst_port" => { if !v.chars().all(|c| c.is_ascii_digit() || ":!,[]".contains(c)) || v.is_empty() { return Err(format!("--{k}: port, range or list")); } r.assumed.push(format!("{k} {v}")); }
                    "app_cat" => { number(v).ok_or("--app_cat needs a number")?; }
                    "weight" => { number(v).filter(|n| (0..=255).contains(n)).ok_or("--weight: 0–255")?; }
                    "severity" | "description" | "default_action" | "status" | "log" => {}
                    "src_addr" | "dst_addr" | "same_ip" | "seq" | "ack" | "window_size" | "tcp_flags" | "dhcp_type" | "rpc_num" | "ssl.fingerprint" => r.blind.push(k.clone()),
                    x if ["ip.", "ip6.", "ip[", "ip_", "tcp.", "tcp[", "udp.", "udp[", "icmp.", "icmp6.", "icmp_", "icmp[", "dnp3.", "dns."].iter().any(|p| x.starts_with(p)) => r.blind.push(k.clone()),
                    _ => return Err(format!("unknown option --{k}")),
                }
                Ok(())
            })();
            if let Err(e) = res { errs.push(e); }
        }
        if r.name.is_empty() && !errs.iter().any(|e| e.contains("--name")) { errs.push("--name is required".into()); }
        if r.steps.is_empty() && r.blind.is_empty() && errs.is_empty() { errs.push("nothing to match: it would fire on every packet".into()); }
        if errs.is_empty() { Ok(r) } else { Err(errs) }
    }

    /// Would this signature fire on the request? `Err` = the request alone cannot answer.
    /// shortcut: one packet, one request, no TCP reassembly and no counters; a FortiGate is the real verdict.
    pub fn matches(&self, q: &Request) -> Result<bool, String> {
        if !self.blind.is_empty() { return Err(format!("not decidable from one HTTP request: {}", self.blind.join(", "))); }
        let target = if q.query.is_empty() { q.path.to_string() } else { format!("{}?{}", q.path, q.query) };
        // `RAW`: the body is a whole packet of some other protocol, there is no request around it.
        if q.method == "RAW" { return Ok(run(&self.steps, &|c| if c == "packet" { q.body.to_vec() } else { vec![] }, q.method, ("packet".into(), 0))); }
        let mut head = format!("{} {target} HTTP/1.1\r\n", q.method).into_bytes();
        let start = head.len();
        for (k, v) in &q.headers { head.extend_from_slice(format!("{k}: {v}\r\n").as_bytes()); }
        let header = head[start..].to_vec();
        head.extend_from_slice(b"\r\n");
        head.extend_from_slice(q.body);
        let host = q.headers.iter().find(|h| h.0.eq_ignore_ascii_case("host")).map(|h| h.1.clone().into_bytes()).unwrap_or_default();
        let uri: Vec<u8> = percent_decode(target.as_bytes()).into_iter().map(|b| if b == b'\\' { b'/' } else { b }).collect();
        let ctx = move |c: &str| -> Vec<u8> { match c { "uri" => uri.clone(), "header" => header.clone(), "body" | "file" | "http_content" | "http_chunk" => q.body.to_vec(), "host" | "http_host" => host.clone(), "banner" => vec![], _ => head.clone() } };
        Ok(run(&self.steps, &ctx, q.method, ("packet".into(), 0)))
    }
}

fn percent_decode(s: &[u8]) -> Vec<u8> {
    let (mut o, mut i) = (Vec::with_capacity(s.len()), 0);
    while i < s.len() {
        let h = (s[i] == b'%' && i + 2 < s.len()).then(|| std::str::from_utf8(&s[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        match h { Some(b) => { o.push(b); i += 3; } None => { o.push(s[i]); i += 1; } }
    }
    o
}

/// Depth-first over every occurrence, so a later relative pattern can still use an earlier hit.
fn run(steps: &[Step], ctx: &dyn Fn(&str) -> Vec<u8>, method: &str, last: (String, usize)) -> bool {
    let Some((s, rest)) = steps.split_first() else { return true };
    let next = |l: (String, usize)| run(rest, ctx, method, l);
    match s {
        Step::Method(m) => *m == method && next(last),
        Step::Size { op, n, ctx: c } => { let l = ctx(c).len(); (match op.as_str() { ">" => l > *n, "<" => l < *n, ">=" => l >= *n, "<=" => l <= *n, _ => l == *n }) && next(last) }
        Step::DataAt { pos, relative } => ctx(&last.0).len() > if *relative { last.1 + pos } else { *pos } && next(last),
        Step::Test { n, op, value, off, opts } => {
            let Some((x, _)) = read_int(&ctx(&last.0), *n, *off, opts, last.1) else { return false };
            (match op.as_str() { ">" => x > *value, "<" => x < *value, "=" => x == *value, "!" => x != *value, "&" => x & value != 0, "~" => x & value == 0, _ => x ^ value != 0 }) && next(last)
        }
        Step::Jump { n, off, opts } => {
            let Some((x, end)) = read_int(&ctx(&last.0), *n, *off, opts, last.1) else { return false };
            let mut p = end + x as usize;
            if opts.iter().any(|o| o == "align") { p = p.div_ceil(4) * 4; }
            next((last.0.clone(), p))
        }
        Step::Find { what, not, ctx: c, no_case, dist, within } => {
            let data = ctx(c);
            // Relative to the last match only inside the same buffer.
            let base = |r: Refer| if r == Refer::Match && last.0 == *c { last.1 as i64 } else { 0 };
            let rel = matches!(what, Matcher::Re(_, true));
            let from = dist.map(|(n, r)| base(r) + n).unwrap_or(if rel { base(Refer::Match) } else if let Some((_, r)) = within { base(*r) } else { 0 }).max(0) as usize;
            let to = within.map(|(n, r)| base(r) + n).unwrap_or(i64::MAX);
            let hits: Vec<usize> = match what {
                Matcher::Bytes(p) => (from..=data.len().saturating_sub(p.len())).filter(|i| data.get(*i..i + p.len()).is_some_and(|w| if *no_case { w.eq_ignore_ascii_case(p) } else { w == &p[..] })).map(|i| i + p.len()).collect(),
                Matcher::Re(re, _) => data.get(from..).map(|d| re.find_iter(d).filter_map(Result::ok).map(|m| from + m.end()).collect()).unwrap_or_default(),
            };
            let mut hits = hits.into_iter().filter(|e| *e as i64 <= to);
            if *not { hits.next().is_none() && next(last.clone()) } else { hits.any(|e| next((c.clone(), e))) }
        }
    }
}

fn read_int(d: &[u8], n: usize, off: i64, opts: &[String], last: usize) -> Option<(u64, usize)> {
    let has = |o: &str| opts.iter().any(|x| x == o);
    let at = usize::try_from(off + if has("relative") { last as i64 } else { 0 }).ok()?;
    let b = d.get(at..at + n)?;
    let v = if has("string") { u64::from_str_radix(std::str::from_utf8(b).ok()?.trim(), if has("hex") { 16 } else if has("oct") { 8 } else { 10 }).ok()? }
        else if n > 8 { return None }
        else if has("little") { b.iter().rev().fold(0, |a, x| a << 8 | *x as u64) } else { b.iter().fold(0, |a, x| a << 8 | *x as u64) };
    Some((v, at + n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(k: &str) -> Value { template(kind(k).unwrap(), "test control", &["CVE-2021-41773".into()]) }
    fn get<'a>(path: &'a str, query: &'a str) -> Request<'a> { Request { method: "GET", path, query, headers: vec![("Host".into(), "shop.example".into())], body: b"" } }

    #[test]
    fn the_catalogue_covers_the_plan_and_every_template_is_valid() {
        let mut plan: Vec<u32> = kinds().iter().flat_map(|k| k.plan.clone()).collect();
        plan.sort();
        plan.dedup();
        assert_eq!(plan, (1..=47).collect::<Vec<_>>());
        for k in kinds() {
            let r = Control::from_json(&doc(&k.kind));
            if !k.writes() { assert!(r.is_err(), "{} has nothing to write", k.kind); continue; }
            let c = r.unwrap_or_else(|e| panic!("{}: {e:?}", k.kind));
            let newest = versions(&k.product).pop().unwrap();
            let r = c.render("path-trav", 1234, newest, "https://forge.example");
            assert!(r.exportable(), "{}: {:?}", k.kind, r.unsupported);
            let left = r.payload.unwrap().to_string();
            assert!(!left.contains("$N") && !left.contains("$RID") && !left.contains("$CVE") && !left.contains("$FEED"), "{}: {left}", k.kind);
            if let Some(a) = &k.attach { assert!(schema()[&k.product][newest][&a.collection].contains_key(&a.field), "{} attaches to nothing", k.kind); }
        }
    }

    #[test]
    fn fortiadc_payloads_use_the_api_names() {
        let c = Control::from_json(&doc("adc-param-validation")).unwrap();
        let p = c.render("x", 7, "7.6.7", "").payload.unwrap();
        assert_eq!(p["objects"][0]["collection"], "security_waf_parameter_validation_rule");
        assert_eq!(p["objects"][0]["fields"]["url"], "/item");
        assert_eq!(p["objects"][1]["children"]["parameter_validation_rule_list"][0]["rid"], "forge-x");
        assert_eq!((&p["attach"][0]["field"], &p["attach"][0]["merge"]), (&json!("input_validation_policy_name"), &json!("parameter_validation_rule_list")));
        let p = Control::from_json(&doc("adc-script")).unwrap().render("x", 7, "7.6.7", "").payload.unwrap();
        assert!(p["objects"][0]["fields"]["script"].as_str().unwrap().contains("when HTTP_REQUEST"));
        assert_eq!((&p["attach"][0]["field"], &p["attach"][0]["set"]), (&json!("scripting_list"), &json!({"scripting_flag": "enable"})));
    }

    #[test]
    fn a_control_only_reaches_its_own_objects() {
        let mut d = doc("fwb-url-rewrite");
        d["objects"][0]["name"] = json!("production-policy");
        assert!(Control::from_json(&d).unwrap_err()[0].path.ends_with("name"));
        let mut d = doc("fwb-url-rewrite");
        d["objects"][0]["collection"] = json!("system/admin");
        assert!(Control::from_json(&d).unwrap_err()[0].message.contains("does not use"));
        let mut d = doc("fwb-http-constraints");
        d["objects"][0]["fields"]["no-such-field"] = json!(1);
        assert!(Control::from_json(&d).unwrap_err().iter().any(|i| i.message.contains("no field")));
    }

    #[test]
    fn a_profile_setting_is_a_control_without_objects() {
        let mut d = doc("fwb-extended-signature");
        let c = Control::from_json(&d).unwrap();
        let r = c.render("x", 7, "8.0.8", "");
        assert!(r.text.contains("set signature-extended-detection"), "{}", r.text);
        assert_eq!(r.payload.unwrap()["objects"], json!([]));
        assert!(!c.render("x", 7, "7.6.8", "").exportable(), "7.6 has no such setting");
        d["objects"] = json!([{"collection": "waf/web-protection-profile.inline-protection", "name": "$N"}]);
        assert!(Control::from_json(&d).is_err());
    }

    #[test]
    fn version_gate() {
        assert_eq!(version_of("FortiWeb-KVM 8.0.8,build0140(GA.M),260917").as_deref(), Some("8.0.8"));
        assert_eq!(schema_for("fortiweb", "7.6.8"), Some(("7.6.8", true)));
        assert_eq!(schema_for("fortiweb", "8.0.5"), Some(("8.0.8", false)));
        assert_eq!(schema_for("fortigate", "7.6.8"), None);
        let c = Control::from_json(&doc("fwb-mcp")).unwrap();
        assert!(!c.render("x", 1, "FortiWeb-KVM 7.6.8,build1128", "").exportable(), "MCP security is 8.0 only");
        assert!(c.render("x", 1, "FortiWeb-KVM 8.0.8,build0140", "").exportable());
    }

    #[test]
    fn cli_text() {
        let c = Control::from_json(&doc("fgt-ips-vendor")).unwrap();
        let t = c.render("log4j", 1, "8.0.3", "").text;
        assert!(t.starts_with("config ips sensor\n  edit forge-log4j\n"), "{t}");
        assert!(t.contains("set cve CVE-2021-41773\n"), "{t}");
        let c = Control::from_json(&doc("fwb-custom-rule")).unwrap();
        let t = c.render("x", 1, "7.6.8", "").text;
        assert!(t.contains("config waf custom-access rule\n") && t.contains("    config url-filter\n      edit 1\n        set request-file \"^/login\"\n"), "{t}");
    }

    #[test]
    fn ips_simulator() {
        let c = Control::from_json(&doc("fgt-ips-web")).unwrap();
        let s = &c.ips()[0];
        assert_eq!(s.matches(&get("/cgi-bin/.%2e/.%2e/etc/passwd", "")), Ok(true));
        assert_eq!(s.matches(&get("/CGI-BIN/..\\x", "")), Ok(true), "no_case, and \\ is read as /");
        assert_eq!(s.matches(&get("/cgi-bin/status", "")), Ok(false));
        assert_eq!(s.matches(&Request { method: "POST", ..get("/cgi-bin/../x", "") }), Ok(false), "parsed_type HTTP_GET");
        let ips = |b: &str| Ips::parse(&format!("F-SBID( --name \"t\"; {b} )"));
        let body = |b: &'static [u8]| Request { method: "POST", path: "/", query: "", headers: vec![], body: b };
        let t = ips("--pattern \"|01 02|\"; --context body; --within 2,context; --byte_test 2,>,256,0,relative;").unwrap();
        assert_eq!((t.matches(&body(b"\x01\x02\x04\x00")), t.matches(&body(b"\x01\x02\x00\x10")), t.matches(&body(b"x\x01\x02\x04\x00"))), (Ok(true), Ok(false), Ok(false)));
        // The first "a" is not followed by "b" in time; the second one is.
        let t = ips("--pattern \"a\"; --context body; --pattern \"b\"; --context body; --distance 0; --within 2;").unwrap();
        assert_eq!((t.matches(&body(b"a...ab")), t.matches(&body(b"a...b"))), (Ok(true), Ok(false)));
        let t = ips("--pattern \"user=\"; --context body; --pattern !\"|0A|\"; --context body; --distance 0; --within 10;").unwrap();
        assert_eq!((t.matches(&body(b"user=0123456789abc")), t.matches(&body(b"user=ab\n"))), (Ok(true), Ok(false)));
        assert_eq!(ips("--pattern \"/login\"; --context uri; --data_size >20,uri;").unwrap().matches(&get("/login", "a=aaaaaaaaaaaaaaaaaaaa")), Ok(true));
        let t = Control::from_json(&doc("fgt-ips-binary")).unwrap().ips().remove(0);
        let raw = |b: &'static [u8]| Request { method: "RAW", ..body(b) };
        assert_eq!((t.matches(&raw(b"\x01\x02\x00\x00\x20\x00")), t.matches(&raw(b"\x01\x02\x00\x00\x00\x20"))), (Ok(true), Ok(false)));
        assert_eq!(Control::from_json(&doc("fgt-ips-rate")).unwrap().ips()[0].rate, 20);
        assert!(ips("--service DNP3; --dnp3.function_code in {0x0D};").unwrap().matches(&get("/", "")).is_err());
    }

    #[test]
    fn ips_lint() {
        for (bad, why) in [("--pattern \"a:b\";", "|3A|"), ("--no_case;", "must follow"), ("--patern \"x\";", "unknown option"), ("--pcre \"/a/b/\";", "x2F"), ("--service FOO;", "service"),
                           ("--pattern \"|4|\";", "hex"), ("--pattern \"x\"; --context urii;", "context"), ("--flow from_client;", "every packet"), ("--pattern \"x\"", "missing ;")] {
            let e = Ips::parse(&format!("F-SBID( --name \"t\"; {bad} )")).unwrap_err().join(" | ");
            assert!(e.contains(why), "{bad}: {e}");
        }
        assert!(Ips::parse(&format!("F-SBID( --name \"t\"; --pattern \"{}\"; )", "a".repeat(4100))).unwrap_err()[0].contains("4095"));
    }

    #[test]
    fn suggestions_start_with_the_vendor_signature() {
        let s = suggest(&["CWE-22".into()]);
        let first = |p: &str| s.iter().find(|k| k.product == p).unwrap().kind.as_str();
        assert_eq!(first("fortigate"), "fgt-ips-vendor");
        assert!(s.iter().any(|k| k.kind == "fgt-waf-signature") && s.iter().any(|k| k.product == "fortiadc") && !s.iter().any(|k| k.kind == "fgt-ips-ot"));
    }
}
