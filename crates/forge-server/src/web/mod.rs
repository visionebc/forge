//! HTTP router. Every `.route(` line is one entry in the generated endpoint
//! inventory (Documentation Center → Endpoints), so keep one route per line.

mod chat;
mod devdocs;
mod identity;
mod pages;
mod pentest;
mod research_poc;
mod settings;
mod system;
pub mod sig;

pub use pages::COVERAGE_STATES;

use crate::state::AppState;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;
use axum::http::{header, HeaderValue};

/// Trusted hosts and the sign-in throttle believe X-Real-IP, so it only counts when the web server in front
/// of FORGE sent it: anything else that reaches the port (another container) loses the header here.
async fn real_ip_from_proxy_only(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>, mut req: Request, next: Next) -> Response {
    if req.headers().contains_key("x-real-ip") && !trusted_proxy(&st, peer.ip().to_canonical()).await {
        req.headers_mut().remove("x-real-ip");
    }
    next.run(req).await
}

async fn trusted_proxy(st: &AppState, ip: std::net::IpAddr) -> bool {
    if ip.is_loopback() { return true; }
    // Names are resolved each time: a container gets another address when it is recreated.
    for name in &st.cfg.trusted_proxies {
        if tokio::net::lookup_host((name.as_str(), 0)).await.is_ok_and(|mut a| a.any(|a| a.ip().to_canonical() == ip)) { return true; }
    }
    false
}

pub fn router(st: AppState) -> Router {
    let static_dir = st.cfg.static_dir.clone();
    Router::new()
        .route("/", get(pages::dashboard))
        .route("/healthz", get(pages::healthz))
        .route("/login", get(pages::login_form).post(pages::login))
        .route("/login/2fa", get(pages::login_code_form).post(pages::login_code))
        .route("/login/password", get(pages::login_password_form).post(pages::login_password))
        .route("/logout", post(pages::logout))
        .route("/cves", get(pages::cves))
        .route("/cves/refresh", post(pages::cves_refresh))
        .route("/cves/import", post(pages::cve_import))
        .route("/cves/{id}", get(pages::cve))
        .route("/cves/{id}/nvd", post(pages::cve_nvd))
        .route("/cves/{id}/classify", post(pages::cve_classify))
        .route("/research", get(pages::research_list).post(pages::research_create))
        .route("/research/prefs", post(pages::research_prefs))
        .route("/research/{id}", get(pages::research).post(pages::research_update))
        .route("/research/{id}/notes", post(pages::research_note))
        .route("/research/{id}/poc", post(research_poc::research_poc))
        .route("/research/{id}/close", post(research_poc::research_close))
        .route("/research/{id}/trace", get(research_poc::research_trace))
        .route("/signatures", get(sig::list_sigs).post(sig::create))
        .route("/signatures/new", get(sig::new_form))
        .route("/signatures/{id}", get(sig::detail))
        .route("/signatures/{id}/edit", post(sig::edit))
        .route("/signatures/{id}/transition", post(sig::transition))
        .route("/signatures/{id}/validate", post(sig::validate))
        .route("/signatures/{id}/review", post(sig::review))
        .route("/signatures/{id}/push-test", post(sig::push_test))
        .route("/signatures/{id}/cases", post(sig::add_case))
        .route("/signatures/{id}/render/{engine}", get(sig::render_rule))
        .route("/cases/{id}/delete", post(sig::delete_case))
        .route("/controls", get(crate::controls::catalogue))
        .route("/feeds", get(crate::controls::feeds).post(crate::controls::feed_add))
        .route("/feeds/{id}", get(crate::controls::feed_text))
        .route("/feeds/{id}/delete", post(crate::controls::feed_delete))
        .route("/corpus", get(sig::corpus))
        .route("/runs/{id}", get(sig::run))
        .route("/capabilities", get(sig::capabilities))
        .route("/capabilities/probe", post(sig::probe))
        .route("/capabilities/{id}", get(sig::capability))
        .route("/packages", get(sig::packages).post(sig::package_build))
        .route("/packages/verify", post(sig::package_verify))
        .route("/packages/{id}", get(sig::package))
        .route("/packages/{id}/download", get(sig::package_download))
        .route("/packages/{id}/revoke", post(sig::package_revoke))
        .route("/coverage", get(pages::coverage).post(pages::coverage_set))
        .route("/engagements", get(pentest::engagements).post(pentest::create))
        .route("/engagements/{id}", get(pentest::engagement).post(pentest::update))
        .route("/engagements/{id}/authorise", post(pentest::authorise))
        .route("/engagements/{id}/scope-match", post(pentest::scope_match))
        .route("/engagements/{id}/scope", post(pentest::scope_add))
        .route("/engagements/{id}/scope/{rid}/delete", post(pentest::scope_delete))
        .route("/engagements/{id}/report", get(pentest::engagement_report))
        .route("/manual", get(pentest::overview))
        .route("/manual/tools", get(pentest::tools_page))
        .route("/manual/tools/access", get(pentest::tools_access))
        .route("/manual/tools/sbom", get(pentest::tools_sbom))
        .route("/manual/findings", get(pentest::findings_list).post(pentest::finding_create))
        .route("/manual/findings/{id}", get(pentest::finding_view).post(pentest::finding_edit))
        .route("/manual/findings/{id}/transition", post(pentest::finding_transition))
        .route("/manual/findings/{id}/attach", post(pentest::finding_attach))
        .route("/manual/proxy", get(pentest::proxy_page))
        .route("/manual/proxy/start", post(pentest::proxy_start))
        .route("/manual/proxy/stop", post(pentest::proxy_stop))
        .route("/manual/proxy/ca", get(pentest::proxy_ca))
        .route("/manual/repeater", get(pentest::repeater_page))
        .route("/manual/repeater/send", post(pentest::repeater_send))
        .route("/manual/compare", get(pentest::compare))
        .route("/manual/fuzzer", get(pentest::fuzzer_page).post(pentest::fuzzer_start))
        .route("/manual/fuzzer-limits", post(pentest::fuzzer_limits))
        .route("/manual/fuzzer/{id}", get(pentest::fuzzer_run))
        .route("/manual/fuzzer/{id}/stop", post(pentest::fuzzer_stop))
        .route("/manual/history", get(pentest::history))
        .route("/manual/flow/{id}", get(pentest::flow))
        .route("/manual/flow/{id}/evidence", post(pentest::evidence_from_flow))
        .route("/manual/evidence", get(pentest::evidence_list).post(pentest::evidence_note))
        .route("/manual/evidence/{id}", get(pentest::evidence_view))
        .route("/manual/evidence/{id}/download", get(pentest::evidence_download))
        .route("/manual/evidence/{id}/sanitize", post(pentest::evidence_sanitize))
        .route("/ai", get(|| async { axum::response::Redirect::permanent("/settings/ai/agents") }))
        .route("/ai/review", get(pages::ai_review_queue))
        .route("/ai/chat", get(chat::index).post(chat::create))
        .route("/ai/chat/{id}", get(chat::show).post(chat::post))
        .route("/ai/chat/{id}/action", post(chat::action))
        .route("/ai/run", post(pages::ai_run))
        .route("/ai/tasks/{id}", get(pages::ai_task))
        .route("/ai/tasks/{id}/review", post(pages::ai_review))
        .route("/ai/tasks/{id}/cancel", post(pages::ai_cancel))
        .route("/audit", get(|| async { axum::response::Redirect::permanent("/settings/audit") }))
        .route("/jobs", get(pages::jobs))
        .route("/account", get(pages::account))
        .route("/account/password", post(pages::password_change))
        .route("/account/tokens", post(pages::token_add))
        .route("/account/2fa/setup", post(pages::mfa_setup))
        .route("/account/2fa/enable", post(pages::mfa_enable))
        .route("/account/2fa/disable", post(pages::mfa_disable))
        .route("/account/tokens/{id}/revoke", post(pages::token_revoke))
        .route("/admin", get(|| async { axum::response::Redirect::permanent("/account") }))
        .route("/integrations", get(|| async { axum::response::Redirect::permanent("/settings/integrations") }))
        .route("/settings", get(settings::index))
        .route("/settings/update", get(settings::update_page))
        .route("/settings/update/upload", post(settings::update_upload).layer(DefaultBodyLimit::max(128 * 1024 * 1024)))
        .route("/settings/update/apply", post(settings::update_apply))
        .route("/settings/update/delete", post(settings::update_delete))
        .route("/settings/update/status/{id}", get(settings::update_status))
        .route("/settings/users", get(settings::users).post(settings::user_add))
        .route("/settings/users/{id}", post(settings::user_update))
        .route("/settings/users/{id}/toggle", post(settings::user_toggle))
        .route("/settings/users/{id}/password", post(settings::user_password))
        .route("/settings/users/{id}/2fa-reset", post(settings::user_mfa_reset))
        .route("/settings/trusted-hosts", get(settings::trusted_hosts))
        .route("/settings/trust-store", get(settings::trust_store).post(settings::trust_import))
        .route("/settings/trust-store/probe", post(settings::trust_probe))
        .route("/settings/trust-store/{id}/toggle", post(settings::trust_toggle))
        .route("/settings/trust-store/{id}/delete", post(settings::trust_delete))
        .route("/settings/trusted-hosts/{id}", post(settings::trusted_hosts_save))
        .route("/settings/audit", get(pages::audit))
        .route("/settings/permissions", get(settings::permissions))
        .route("/settings/tokens", get(identity::tokens).post(identity::key_issue))
        .route("/settings/password-policy", get(identity::policy_page).post(identity::policy_save))
        .route("/settings/auth-sources", get(identity::sources_page).post(identity::sources_save))
        .route("/settings/auth-sources/test", post(identity::sources_test))
        .route("/settings/proxy", get(system::proxy_page).post(system::proxy_save))
        .route("/settings/proxy/test", post(system::proxy_test))
        .route("/settings/diagnostics", get(system::diagnostics))
        .route("/settings/web-cert", get(system::webcert_page).post(system::webcert_upload))
        .route("/settings/web-cert/status/{id}", get(system::webcert_status))
        .route("/settings/backup", get(system::backup_page))
        .route("/settings/backup/passphrase", post(system::backup_passphrase))
        .route("/settings/backup/satom", post(system::backup_satom))
        .route("/settings/backup/download", post(system::backup_download))
        .route("/settings/integrations", get(pages::integrations))
        .route("/settings/integrations/satom/inspect", post(pages::satom_inspect))
        .route("/settings/integrations/satom/confirm", post(pages::satom_confirm))
        .route("/settings/integrations/veyrs", get(pages::veyrs_page).post(pages::veyrs_connect))
        .route("/settings/integrations/veyrs/source", post(pages::veyrs_source))
        .route("/settings/integrations/{id}/sync", post(pages::integration_sync))
        .route("/settings/integrations/{id}/revoke", post(pages::integration_revoke))
        .route("/settings/lab", get(settings::lab).post(sig::lab_config))
        .route("/settings/lab/remove", post(crate::controls::lab_remove))
        .route("/settings/ai", get(settings::ai))
        .route("/settings/ai/agents", get(pages::ai))
        .route("/settings/ai/chat", get(chat::settings).post(chat::settings_save))
        .route("/settings/ai/knowledge", get(chat::knowledge_page).post(chat::knowledge_save))
        .route("/settings/ai/providers", post(pages::ai_provider_add))
        .route("/settings/ai/providers/{id}/test", post(pages::ai_provider_test))
        .route("/settings/ai/providers/{id}/default", post(pages::ai_provider_default))
        .route("/settings/ai/providers/{id}/delete", post(pages::ai_provider_delete))
        .route("/settings/ai/policy", post(pages::ai_settings))
        .route("/settings/signing", get(settings::signing))
        .route("/settings/signing/rotate", post(settings::signing_rotate))
        .route("/settings/signing/{kid}/revoke", post(settings::signing_revoke))
        .route("/docs", get(devdocs::home))
        .route("/docs/search", get(devdocs::search))
        .route("/docs/dev/files", get(devdocs::files))
        .route("/docs/dev/source", get(devdocs::source))
        .route("/docs/dev/modules", get(devdocs::modules))
        .route("/docs/dev/module", get(devdocs::module))
        .route("/docs/dev/functions", get(devdocs::functions))
        .route("/docs/dev/fn", get(devdocs::function_page))
        .route("/docs/dev/types", get(devdocs::types))
        .route("/docs/dev/callgraph", get(devdocs::callgraph))
        .route("/docs/dev/endpoints", get(devdocs::endpoints))
        .route("/docs/dev/tables", get(devdocs::tables))
        .route("/docs/dev/table", get(devdocs::table))
        .route("/docs/dev/permissions", get(devdocs::permissions))
        .route("/docs/dev/processes", get(devdocs::processes))
        .route("/docs/dev/testing", get(devdocs::testing))
        .route("/docs/dev/tests", get(devdocs::tests))
        .route("/docs/dev/matrix", get(devdocs::matrix))
        .route("/docs/dev/coverage", get(devdocs::coverage_page))
        .route("/docs/dev/audit", get(devdocs::audit_page))
        .route("/docs/dev/dependencies", get(devdocs::dependencies))
        .route("/docs/dev/status", get(devdocs::status))
        .route("/docs/ref/{kind}", get(pages::docs_ref))
        .route("/docs/{slug}", get(pages::doc))
        .merge(crate::api::router())
        .nest_service("/static", ServeDir::new(static_dir))
        .layer(middleware::from_fn_with_state(st.clone(), real_ip_from_proxy_only))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
        .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("same-origin")))
        .layer(SetResponseHeaderLayer::overriding(header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")))
        .with_state(st)
}
