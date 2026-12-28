//! Every control template rendered as SATOM receives it. SATOM keeps the output as the contract its installer is
//! tested against (`tests/fixtures/forge_controls.json`): `cargo run -p forge-core --example catalogue`.
use forge_core::controls::{kinds, template, versions, Control};

fn main() {
    let all: Vec<_> = kinds().iter().filter(|k| k.writes()).map(|k| {
        let c = Control::from_json(&template(k, "test control", &["CVE-2021-41773".into()])).expect("valid template");
        c.render("demo", 1234, versions(&k.product).pop().unwrap(), "https://forge.example").payload.expect("exportable")
    }).collect();
    println!("{}", serde_json::to_string_pretty(&all).unwrap());
}
