use super::{App, error_response, no_store};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use std::{collections::HashMap, time::Instant};

#[derive(Serialize)]
struct RouteSummary<'a> {
    name: &'a str,
    method: &'a str,
    destination: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    web: Option<&'a crate::web::Spec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_operation: Option<crate::connections::Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    posting: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wallet: Option<&'a crate::wallet::Wallet>,
    domain_allowed: bool,
    approval_required: bool,
    consequential: Option<&'a crate::governance::Consequential>,
    model_review: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pii_scan: Option<crate::decision::PiiAction>,
    local_only: bool,
    request_plugins: Vec<&'a str>,
    response_plugins: Vec<&'a str>,
    request_contract: bool,
    response_contract: bool,
    has_credentials: bool,
    vault_autofill: bool,
}

#[derive(Serialize)]
struct AgentSummary<'a> {
    name: &'a str,
    routes: Vec<&'a str>,
    modes: std::collections::BTreeMap<&'a str, super::policy::Mode>,
    reviewed_routes: Vec<&'a str>,
    suspended: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    has_key_capacity: Option<bool>,
}

#[derive(Serialize)]
struct KeySummary<'a> {
    task_scoped: bool,
    id: &'a str,
    agent: &'a str,
    routes: Vec<&'a str>,
    expires_in_seconds: u64,
    issuer: Option<&'a str>,
    suspended: bool,
}

#[derive(Serialize)]
struct OperatorIdentity {
    name: String,
    suspended: bool,
}

#[derive(Serialize)]
struct Inventory<'a> {
    policy_revision: u64,
    routes: Vec<RouteSummary<'a>>,
    agents: Vec<AgentSummary<'a>>,
    keys: Vec<KeySummary<'a>>,
    approvals: Vec<super::approval::Summary<'a>>,
    operator_identities: Vec<OperatorIdentity>,
}

fn sorted_routes(routes: &std::collections::HashSet<String>) -> Vec<&str> {
    let mut result: Vec<_> = routes.iter().map(String::as_str).collect();
    result.sort_unstable();
    result
}

async fn inventory(State(app): State<App>, headers: HeaderMap) -> Response {
    let result: Result<_, StatusCode> = (|| {
        app.authorize_view(&headers)?;
        let show_operations = app.authorize_admin(&headers).is_ok();
        let policy = app
            .request_rules
            .read()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let decision = app.decision_settings.snapshot()?;
        let mut routes: Vec<_> = app
            .routes
            .iter()
            .map(|(name, route)| RouteSummary {
                name,
                method: route.method.as_str(),
                destination: &route.url[..url::Position::AfterPath],
                web: route.web.as_ref().map(|p| &p.spec),
                connection_operation: route.connection_operation,
                posting: route.posting.as_ref().map(|p| p.summary()),
                wallet: route.wallet.as_ref(),
                domain_allowed: route.domain_allowed,
                approval_required: route.approval_required,
                consequential: route.consequential.as_ref(),
                model_review: route.review.is_some()
                    || decision
                        .screening(name, route)
                        .is_some_and(|s| !s.questions.is_empty()),
                pii_scan: decision.screening(name, route).and_then(|s| s.pii),
                local_only: decision
                    .screening(name, route)
                    .is_some_and(|s| s.local_only),
                request_plugins: route.plugins.request.iter().map(|p| p.name()).collect(),
                response_plugins: route.plugins.response.iter().map(|p| p.name()).collect(),
                request_contract: route.data_policy.request.is_some()
                    || route.web.is_some()
                    || route.posting.is_some()
                    || route.wallet.is_some(),
                response_contract: route.data_policy.response.is_some()
                    || route.web.is_some()
                    || route.posting.is_some()
                    || route.wallet.is_some()
                    || route.connection_operation.is_some(),
                has_credentials: route.authorization.is_some()
                    || route.credential.is_some()
                    || route.openbao_credential.is_some()
                    || route.managed_credential.is_some()
                    || route.oauth_provider.is_some()
                    || route.connection_operation.is_some()
                    || route.web_broker.is_some(),
                vault_autofill: route
                    .managed_credential
                    .as_ref()
                    .is_some_and(|m| m.binding.is_some()),
            })
            .collect();
        routes.sort_unstable_by(|a, b| a.name.cmp(b.name));
        let policy_revision = policy.revision();
        let mut agents: Vec<_> = app
            .agents
            .iter()
            .map(|(name, routes)| {
                let modes: std::collections::BTreeMap<_, _> = routes
                    .iter()
                    .map(|route| {
                        (
                            route.as_str(),
                            app.mode_with_settings(name, route, &policy, &decision),
                        )
                    })
                    .collect();
                let reviewed_routes = modes
                    .iter()
                    .filter(|(route, mode)| {
                        **mode != super::policy::Mode::Deny
                            && (decision
                                .effective(name, route, &app.routes[**route])
                                .is_some_and(|s| !s.questions.is_empty())
                                || decision.plan(name, route).is_some_and(|p| {
                                    !p.specialists.is_empty()
                                        || !p.intent.questions.is_empty()
                                        || !p.inbound.questions.is_empty()
                                })
                                || app
                                    .review_policies(&decision, name, route, **mode)
                                    .iter()
                                    .any(Option::is_some))
                    })
                    .map(|(&route, _)| route)
                    .collect();
                AgentSummary {
                    name,
                    routes: modes
                        .iter()
                        .filter(|(_, mode)| **mode != super::policy::Mode::Deny)
                        .map(|(&route, _)| route)
                        .collect(),
                    modes,
                    reviewed_routes,
                    suspended: false,
                    has_key_capacity: None,
                }
            })
            .collect();
        agents.sort_unstable_by(|a, b| a.name.cmp(b.name));
        drop(policy);
        let keys_lock = app
            .keys
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let approvals_lock = app
            .approvals
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let db = app
            .accounts
            .as_ref()
            .map(|store| store.connection())
            .transpose()?;
        let mut operator_identities = Vec::new();
        if show_operations && let (Some(store), Some(db)) = (&app.accounts, db.as_deref()) {
            let mut names = store.identity_names(db)?;
            names.extend(keys_lock.values().filter_map(|grant| grant.issuer.clone()));
            names.sort_unstable();
            names.dedup();
            for name in names {
                let suspended = crate::governance::suspended(db, "operator", &name)?;
                operator_identities.push(OperatorIdentity { name, suspended });
            }
        }
        if let Some(db) = db.as_deref() {
            for agent in &mut agents {
                agent.suspended = crate::governance::suspended(db, "workload", agent.name)?;
            }
        }
        let now = Instant::now();
        let mut keys: Vec<_> = keys_lock
            .values()
            .filter(|k| show_operations && k.expires > now)
            .map(|k| {
                Ok(KeySummary {
                    task_scoped: k.task.is_some(),
                    id: &k.id,
                    agent: &k.agent,
                    routes: sorted_routes(&k.routes),
                    expires_in_seconds: k.expires.duration_since(now).as_secs(),
                    issuer: k.issuer.as_deref(),
                    suspended: match db.as_deref() {
                        Some(db) => crate::governance::grant_suspended(db, k)?,
                        None => false,
                    },
                })
            })
            .collect::<Result<_, StatusCode>>()?;
        if show_operations {
            // Admission counts every unexpired key, even when it cannot be used.
            let mut counts = HashMap::new();
            for key in &keys {
                *counts.entry(key.agent).or_insert(0) += 1;
            }
            for agent in &mut agents {
                let count = counts.get(agent.name).copied().unwrap_or(0);
                agent.has_key_capacity = Some(
                    app.check_key_capacity(agent.name, count, keys.len())
                        .is_ok(),
                );
            }
        }
        keys.sort_unstable_by(|a, b| a.id.cmp(b.id));
        let approvals = if show_operations {
            approvals_lock.summaries(now, (policy_revision, decision.revision()))
        } else {
            Vec::new()
        };
        Ok(no_store(
            Json(Inventory {
                policy_revision,
                routes,
                agents,
                keys,
                approvals,
                operator_identities,
            })
            .into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}

pub(crate) fn registration_page(grant: &str) -> Response {
    let page = include_str!("console/index.html").replacen(
        "<head>",
        &format!("<head><meta name=\"soulsteads-local-registration\" content=\"{grant}\">"),
        1,
    );
    asset(page, "text/html; charset=utf-8")
}

pub(crate) fn asset(body: impl IntoResponse, content_type: &'static str) -> Response {
    let mut response = no_store(([(header::CONTENT_TYPE, content_type)], body).into_response());
    let headers = response.headers_mut();
    if content_type.starts_with("text/html") {
        headers.insert("x-soulsteads-product", HeaderValue::from_static("gateway"));
    }
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route(
            "/console/dashboard.js",
            axum::routing::get(|| async {
                asset(
                    include_str!("console/dashboard.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/dashboard.css",
            axum::routing::get(|| async {
                asset(
                    include_str!("console/dashboard.css"),
                    "text/css; charset=utf-8",
                )
            }),
        )
        .route(
            "/console",
            get(|| async {
                asset(
                    include_str!("console/index.html"),
                    "text/html; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/style.css",
            get(|| async { asset(include_str!("console/style.css"), "text/css; charset=utf-8") }),
        )
        .route(
            "/console/app.js",
            get(|| async {
                asset(
                    include_str!("console/app.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/decision.js",
            get(|| async {
                asset(
                    include_str!("console/decision.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/operations.js",
            get(|| async {
                asset(
                    include_str!("console/operations.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/browsers.js",
            get(|| async {
                asset(
                    include_str!("console/browsers.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/enrollment.js",
            get(|| async {
                asset(
                    include_str!("console/enrollment.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/config-storage.js",
            get(|| async {
                asset(
                    include_str!("../vendor/soulsteads-platform/config-storage.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/config-storage.css",
            get(|| async {
                asset(
                    include_str!("../vendor/soulsteads-platform/config-storage.css"),
                    "text/css; charset=utf-8",
                )
            }),
        )
        .route("/v1/console/inventory", get(inventory))
}
