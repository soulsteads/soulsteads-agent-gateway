#[rustfmt::skip]
#[allow(dead_code)] // The standalone component also exposes APIs outside this embedding.
#[path = "../vendor/soulsteads-platform/config_cli.rs"]
mod config_cli;
#[rustfmt::skip]
#[allow(dead_code)] // The standalone component also exposes APIs outside this embedding.
#[path = "../vendor/soulsteads-platform/config_postgres.rs"]
mod config_postgres;
#[rustfmt::skip]
#[path = "../vendor/soulsteads-platform/config_reviews.rs"]
mod config_reviews;
#[rustfmt::skip]
#[allow(dead_code)] // The standalone component also exposes APIs outside this embedding.
#[path = "../vendor/soulsteads-platform/config_sqlite.rs"]
mod config_sqlite;
#[rustfmt::skip]
#[allow(dead_code)] // The standalone API also exposes the driver record type.
#[path = "../vendor/soulsteads-platform/config_store.rs"]
mod config_store;
#[rustfmt::skip]
#[path = "../vendor/soulsteads-platform/database.rs"]
mod database;
#[rustfmt::skip]
#[path = "../vendor/soulsteads-platform/product_settings.rs"]
mod product_settings;
#[rustfmt::skip]
#[path = "../vendor/soulsteads-platform/product_app.rs"]
mod product_app;
#[rustfmt::skip]
#[allow(dead_code)] // The standalone component also exposes APIs outside this embedding.
#[path = "../vendor/soulsteads-platform/strict_json.rs"]
mod strict_json;
#[rustfmt::skip]
#[path="../vendor/managed-sign-in/managed.rs"]
mod managed;
mod adapters;
mod admin_socket;
mod agent_client;
mod agent_tls;
mod approval;
mod audit;
mod autofill;
#[cfg(test)]
mod autofill_tests;
mod browser;
mod browser_access;
mod browser_route;
mod connections;
mod console;
mod credentials;
mod data_policy;
mod decision;
mod decision_settings;
mod desktop_browser;
mod manager_access;
#[rustfmt::skip]
#[path = "../vendor/soulsteads-platform/desktop_session.rs"]
mod desktop_session;
mod form_login;
mod governance;
mod limits;
mod local_setup;
mod oauth;
mod openbao;
#[cfg(test)]
mod operation_tests;
mod operations;
mod operators;
mod plugins;
mod policy;
mod posting;
mod provider_http;
#[cfg(test)]
mod provider_tests;
mod request_rules;
mod service_cli;
mod settings_storage;
mod storage_cli;
mod task;
#[cfg(test)]
mod tests;
mod wallet;
mod web;
mod web_broker;
mod workload_enrollment;

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, delete, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use decision::{MAX_REVIEW_BODY, Verdict};
use policy::{Agents, Config, PublicDns, Routes, valid_name};
#[cfg(test)]
use policy::{public_ipv4, validate_target};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    env,
    error::Error,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

const MAX_REQUEST: usize = 256 * 1024;
const MAX_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_KEYS: usize = 4096;
const MAX_TTL: u32 = 3600;
const INPUT_TIMEOUT: Duration = Duration::from_secs(5);
const USER_AGENT: &str = concat!("soulsteads-agent-gateway/", env!("CARGO_PKG_VERSION"));

type Fingerprint = [u8; 32];

struct Grant {
    task: Option<Arc<task::Task>>,
    id: String,
    agent: String,
    issuer: Option<String>,
    workload_leaf: Option<Fingerprint>,
    registration: Option<String>,
    routes: HashSet<String>,
    expires: Instant,
}

#[derive(Clone)]
struct App {
    managed_workloads: Option<Arc<managed::Managed>>,
    openbao: Option<Arc<openbao::Client>>,
    connections: Option<Arc<connections::Config>>,
    connection_lock: Arc<tokio::sync::Mutex<()>>,
    connection_selection: Arc<Mutex<connections::PendingSelection>>,
    oauth: Arc<oauth::Providers>,
    accounts: Option<Arc<operators::Store>>,
    checkouts: Arc<Mutex<wallet::Links>>,
    local_setup: Option<Arc<local_setup::LocalSetup>>,
    desktop_listener: desktop_browser::Listener,
    settings_storage: Option<Arc<settings_storage::Storage>>,
    autofill_gate: Arc<tokio::sync::RwLock<()>>,
    production: bool,
    request_rules: Arc<std::sync::RwLock<request_rules::Active>>,
    approvals: Arc<Mutex<approval::Approvals>>,
    decision_settings: Arc<decision_settings::Settings>,
    enrollments: Arc<workload_enrollment::Enrollments>,
    browser_policies: Arc<std::sync::OnceLock<serde_json::Value>>,
    domains: Arc<policy::DomainPolicy>,
    browser_access_gate: Arc<tokio::sync::RwLock<()>>,
    workload_tls: Arc<std::sync::OnceLock<Arc<agent_tls::Tls>>>,
    routes: Arc<Routes>,
    agents: Arc<Agents>,
    agent_modes: Arc<policy::AgentModes>,
    keys: Arc<Mutex<HashMap<Fingerprint, Grant>>>,
    admin: Fingerprint,
    client: reqwest::Client,
    slots: Arc<Semaphore>,
    budgets: Arc<HashMap<String, limits::Budget>>,
}

impl App {
    fn new(
        config: Config,
        admin: &[u8],
        get_secret: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, &'static str> {
        if admin.len() < 32 || !admin.iter().all(u8::is_ascii_graphic) {
            return Err(
                "GATEWAY_ADMIN_KEY must contain at least 32 non-space ASCII characters; generate it randomly",
            );
        }
        let mut config = config;
        let openbao = config
            .openbao
            .take()
            .map(|cfg| openbao::Client::new(cfg, &get_secret))
            .transpose()?
            .map(Arc::new);
        let connections = config
            .connections
            .take()
            .map(|config| {
                config.validate()?;
                if openbao.is_none() {
                    return Err("connections require an OpenBao client");
                }
                Ok(Arc::new(config))
            })
            .transpose()?;
        let limit_config = std::mem::take(&mut config.agent_limits);
        let oauth = config.take_oauth()?;
        let agent_reviews = std::mem::take(&mut config.agent_reviews);
        let decision_bindings = decision::Bindings::from_environment(&get_secret)?;
        let domains = Arc::new(config.domains.clone());
        let (routes, agents, agent_modes, model_config) = config.compile(get_secret)?;
        if routes.values().any(|route| {
            route.connection_operation.is_some_and(|operation| {
                !connections
                    .as_ref()
                    .is_some_and(|settings| settings.supports(operation))
            })
        }) {
            return Err("connection operations require the matching provider configuration");
        }
        for route in routes.values() {
            if let Some(alias) = &route.oauth_provider
                && !oauth
                    .get(alias)
                    .is_some_and(|provider| provider.permits(&route.url))
            {
                return Err("unknown OAuth provider or OAuth audience does not match route origin");
            }
        }
        if openbao.is_none()
            && routes
                .values()
                .any(|route| route.openbao_credential.is_some())
        {
            return Err("OpenBao credential references require a configured OpenBao client");
        }
        if openbao.is_none()
            && (!oauth.is_empty()
                || routes.values().any(|route| {
                    route
                        .managed_credential
                        .as_ref()
                        .is_some_and(|c| c.needs_openbao())
                        || route.web_broker.is_some()
                }))
        {
            return Err("managed API, OAuth, and web custody require an OpenBao client");
        }
        let decision_settings = Arc::new(decision_settings::Settings::new(
            decision_settings::Active::compile_initial(
                model_config,
                agent_reviews,
                &routes,
                &agents,
                &agent_modes,
                &decision_bindings,
            )?,
            decision_bindings,
        ));
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .dns_resolver(Arc::new(PublicDns))
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| "could not initialize upstream client")?;
        let budgets = Arc::new(limits::compile(&agents, limit_config)?);
        Ok(Self {
            budgets,
            decision_settings,
            enrollments: Default::default(),
            domains,
            browser_policies: Default::default(),
            browser_access_gate: Default::default(),
            managed_workloads: None,
            workload_tls: Default::default(),
            accounts: None,
            checkouts: Default::default(),
            local_setup: None,
            desktop_listener: desktop_browser::Listener(None),
            settings_storage: None,
            autofill_gate: Default::default(),
            production: false,
            connections,
            connection_lock: Default::default(),
            connection_selection: Default::default(),
            request_rules: Default::default(),
            routes: Arc::new(routes),
            agents: Arc::new(agents),
            openbao,
            oauth: Arc::new(oauth),
            agent_modes: Arc::new(agent_modes),
            keys: Default::default(),
            admin: fingerprint(admin),
            client,
            slots: Arc::new(Semaphore::new(32)),
            approvals: Default::default(),
        })
    }

    fn enable_accounts(mut self, path: &std::path::Path) -> Result<Self, &'static str> {
        let store = operators::Store::open(path)?;
        audit::initialize(&store)?;
        self.enrollments.load(&store, &self.agents)?;
        browser_access::initialize(&store)?;
        autofill::initialize(&store, &self.routes)?;
        operations::initialize(&store)?;
        connections::initialize(&store)?;
        let rules = request_rules::Active::load(&store, &self.agents)?;
        self.decision_settings
            .load(&store, &self.routes, &self.agents, &self.agent_modes)?;
        self.accounts = Some(Arc::new(store));
        self.settings_storage =
            settings_storage::Storage::from_operator_database(path).map(Arc::new);
        self.request_rules = Arc::new(std::sync::RwLock::new(rules));
        Ok(self)
    }

    fn authorize_provider_owner(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        self.accounts
            .as_ref()
            .ok_or(StatusCode::NOT_FOUND)?
            .require(headers, operators::Role::Owner)
    }

    fn authorize_role(&self, headers: &HeaderMap, role: operators::Role) -> Result<(), StatusCode> {
        if let Some(store) = &self.accounts {
            return store.require(headers, role);
        }
        let Some(token) = bearer(headers) else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        if fingerprint(token.as_bytes()).ct_eq(&self.admin).into() {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }

    fn authorize_admin(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        self.authorize_role(headers, operators::Role::Operator)
    }

    fn authorize_view(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        self.authorize_role(headers, operators::Role::Viewer)
    }

    fn check_key_capacity(
        &self,
        agent: &str,
        agent_keys: usize,
        total_keys: usize,
    ) -> Result<(), StatusCode> {
        if agent_keys >= self.budgets[agent].max_keys() {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if total_keys >= MAX_KEYS {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok(())
    }

    fn require_workload_active(&self, agent: &str) -> Result<(), StatusCode> {
        if let Some(store) = &self.accounts {
            let db = store.connection()?;
            if governance::suspended(&db, "workload", agent)? {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(())
    }

    fn authorize_route(&self, fingerprint: Fingerprint, route: &str) -> Result<String, StatusCode> {
        let keys = self
            .keys
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let grant = keys
            .get(&fingerprint)
            .filter(|g| g.expires > Instant::now())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if !grant.routes.contains(route) || self.mode(&grant.agent, route) == policy::Mode::Deny {
            return Err(StatusCode::FORBIDDEN);
        }
        if let Some(store) = &self.accounts {
            let db = store.connection()?;
            if governance::grant_suspended(&db, grant)? {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(grant.agent.clone())
    }
}

fn fingerprint(token: &[u8]) -> Fingerprint {
    Sha256::digest(token).into()
}

impl App {
    fn mode(&self, agent: &str, route: &str) -> policy::Mode {
        let Ok(rules) = self.request_rules.read() else {
            return policy::Mode::Deny;
        };
        self.mode_with_rules(agent, route, &rules)
    }

    fn review_policies<'a>(
        &'a self,
        decision: &'a decision_settings::Active,
        agent: &str,
        route: &str,
        mode: policy::Mode,
    ) -> [Option<&'a decision::ReviewPolicy>; 2] {
        let route_review = self
            .routes
            .get(route)
            .and_then(|config| config.review.as_ref());
        let agent_review = (mode == policy::Mode::Auto)
            .then(|| decision.review(agent, route))
            .flatten();
        [route_review, agent_review]
    }

    fn mode_with_rules(
        &self,
        agent: &str,
        route: &str,
        rules: &request_rules::Active,
    ) -> policy::Mode {
        let Ok(decision) = self.decision_settings.snapshot() else {
            return policy::Mode::Deny;
        };
        self.mode_with_settings(agent, route, rules, &decision)
    }

    fn mode_with_settings(
        &self,
        agent: &str,
        route: &str,
        rules: &request_rules::Active,
        decision: &decision_settings::Active,
    ) -> policy::Mode {
        let Some(config) = self.routes.get(route) else {
            return policy::Mode::Deny;
        };
        if !rules.permits(agent, config) {
            return policy::Mode::Deny;
        }
        if decision.automatic(agent, route) {
            return policy::Mode::Auto;
        }
        self.agent_modes
            .get(agent)
            .and_then(|rules| rules.get(route))
            .copied()
            .unwrap_or_else(|| config.default_mode())
    }
}

fn workload_fingerprint(headers: &HeaderMap) -> Result<Fingerprint, StatusCode> {
    bearer(headers)
        .filter(|key| key.starts_with("agk_") && key.len() == 47)
        .map(|key| fingerprint(key.as_bytes()))
        .ok_or(StatusCode::UNAUTHORIZED)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut all = headers.get_all(header::AUTHORIZATION).iter();
    let (scheme, token) = all.next()?.to_str().ok()?.split_once(' ')?;
    if all.next().is_some()
        || !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    Some(token)
}

fn no_store(mut res: Response) -> Response {
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

fn error_response(status: StatusCode) -> Response {
    let mut res = no_store(status.into_response());
    if status == StatusCode::UNAUTHORIZED {
        res.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    res
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    task: Option<String>,
    agent: String,
    routes: HashSet<String>,
    ttl_seconds: u32,
}

#[derive(Serialize)]
struct Issued {
    id: String,
    key: String,
    expires_in_seconds: u32,
}

fn unix_seconds() -> Result<i64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .as_secs()
        .try_into()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

fn random<const N: usize>() -> Result<String, StatusCode> {
    let mut data = [0; N];
    getrandom::fill(&mut data).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(URL_SAFE_NO_PAD.encode(data))
}

async fn read_body(body: Body, max: usize) -> Result<axum::body::Bytes, StatusCode> {
    let result = timeout(INPUT_TIMEOUT, to_bytes(body, max))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?;
    result.map_err(|err| {
        if err
            .source()
            .is_some_and(|e| e.is::<http_body_util::LengthLimitError>())
        {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        }
    })
}

fn is_json(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let first = values
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(';').next());
    values.next().is_none()
        && first.is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
}

async fn issue(State(app): State<App>, req: axum::extract::Request) -> Response {
    no_store(match create_grant(&app, req).await {
        Ok(data) => {
            let resource = audit::Resource(data.id.clone());
            let mut res = (StatusCode::CREATED, Json(data)).into_response();
            res.extensions_mut().insert(resource);
            res
        }
        Err(status) => error_response(status),
    })
}

async fn create_grant(app: &App, req: axum::extract::Request) -> Result<Issued, StatusCode> {
    let headers = req.headers().clone();
    app.authorize_admin(&headers)?;
    if !is_json(&headers) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let payload = read_body(req.into_body(), 16 * 1024).await?;
    let issue: Issue = serde_json::from_slice(&payload).map_err(|_| StatusCode::BAD_REQUEST)?;
    app.authorize_admin(&headers)?;
    let issuer = app
        .accounts
        .as_ref()
        .map(|store| store.operator_identity(&headers))
        .transpose()?;
    mint_grant(app, issue, issuer, None)
}

fn mint_grant(
    app: &App,
    issue: Issue,
    issuer: Option<(String, Option<Fingerprint>)>,
    identity: Option<&agent_tls::Identity>,
) -> Result<Issued, StatusCode> {
    if !valid_name(&issue.agent)
        || !(1..=MAX_TTL).contains(&issue.ttl_seconds)
        || issue.routes.is_empty()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if app.managed_workloads.is_some() {
        let (_, routes) = identity
            .and_then(|i| i.registration.as_ref())
            .ok_or(StatusCode::FORBIDDEN)?;
        if !issue.routes.iter().all(|route| routes.contains(route)) {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let allowed = app.agents.get(&issue.agent).ok_or(StatusCode::FORBIDDEN)?;
    if !issue.routes.is_subset(allowed)
        || issue
            .routes
            .iter()
            .any(|route| app.mode(&issue.agent, route) == policy::Mode::Deny)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let task = if let Some(purpose) = issue.task {
        if identity.is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
        let current = app.decision_settings.snapshot()?;
        if issue.routes.iter().any(|route| {
            current
                .plan(&issue.agent, route)
                .is_none_or(|p| p.event.is_none() && p.intent.questions.is_empty())
        }) {
            return Err(StatusCode::BAD_REQUEST);
        }
        Some(task::Task::new(purpose, current.revision())?)
    } else {
        None
    };
    let key = format!("agk_{}", random::<32>()?);
    let id = random::<16>()?;
    let fingerprint = fingerprint(key.as_bytes());
    let mut keys = app
        .keys
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let _identity = identity.map(|proof| proof.hold(&issue.agent)).transpose()?;
    let db = app
        .accounts
        .as_ref()
        .map(|store| store.connection())
        .transpose()?;
    if let Some(db) = &db
        && (governance::suspended(db, "workload", &issue.agent)?
            || match (&app.accounts, &issuer) {
                (Some(store), Some((actor, revision))) => {
                    !store.active_operator(db, actor, *revision)?
                }
                _ => false,
            })
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let now = Instant::now();
    keys.retain(|_, grant| grant.expires > now);
    app.check_key_capacity(
        &issue.agent,
        keys.values()
            .filter(|grant| grant.agent == issue.agent)
            .count(),
        keys.len(),
    )?;
    if keys.contains_key(&fingerprint) || keys.values().any(|g| g.id == id) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    tracing::info!(agent = %issue.agent, key_id = %id, ttl_seconds = issue.ttl_seconds, "key issued");
    keys.insert(
        fingerprint,
        Grant {
            task,
            id: id.clone(),
            agent: issue.agent,
            issuer: issuer.map(|(actor, _)| actor),
            workload_leaf: identity.and_then(agent_tls::Identity::enrolled_leaf),
            registration: identity.and_then(|i| i.registration.as_ref().map(|r| r.0.clone())),
            routes: issue.routes,
            expires: now + Duration::from_secs(issue.ttl_seconds.into()),
        },
    );
    Ok(Issued {
        id,
        key,
        expires_in_seconds: issue.ttl_seconds,
    })
}

async fn revoke(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let result = (|| {
        app.authorize_admin(&headers)?;
        let mut keys = app
            .keys
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let key = keys
            .iter()
            .find_map(|(fp, grant)| (grant.id == id).then_some(*fp))
            .ok_or(StatusCode::NOT_FOUND)?;
        let grant = keys.remove(&key).ok_or(StatusCode::NOT_FOUND)?;
        app.approvals
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .revoke(key);
        tracing::info!(agent = %grant.agent, key_id = %grant.id, "key revoked");
        Ok(StatusCode::NO_CONTENT)
    })();
    match result {
        Ok(status) => {
            let mut res = no_store(status.into_response());
            res.extensions_mut().insert(audit::Resource(id));
            res
        }
        Err(status) => error_response(status),
    }
}

async fn proxy(
    State(app): State<App>,
    Path(route): Path<String>,
    req: axum::extract::Request,
) -> Response {
    match forward(&app, &route, req).await {
        Ok(response) => no_store(response),
        Err(status) => error_response(status),
    }
}

async fn forward(
    app: &App,
    route_name: &str,
    req: axum::extract::Request,
) -> Result<Response, StatusCode> {
    let fp = workload_fingerprint(req.headers())?;
    let journal = req.extensions().get::<audit::Journal>().cloned();
    let identity = req.extensions().get::<agent_tls::Identity>().cloned();
    let browser_route = req.extensions().get::<browser_route::Permit>().cloned();
    let caller = app.authorize_route(fp, route_name)?;
    if let Some(store) = &app.accounts
        && operations::held(store)?
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let _agent_slot = app.budgets[&caller].admit()?;
    let decision = app.decision_settings.snapshot()?;
    let mode = {
        let rules = app
            .request_rules
            .read()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        app.mode_with_settings(&caller, route_name, &rules, &decision)
    };
    if mode == policy::Mode::Deny || (browser_route.is_some() && mode != policy::Mode::Auto) {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut approval_required = mode == policy::Mode::Approval;
    let review_policies = app.review_policies(&decision, &caller, route_name, mode);

    if req.uri().query().is_some()
        || req.uri().scheme().is_some()
        || req.uri().authority().is_some()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let route = app.routes.get(route_name).ok_or(StatusCode::FORBIDDEN)?;
    let plan = decision.plan(&caller, route_name);
    let event = plan.and_then(|p| p.event);
    let intent = plan.map_or(&[][..], |p| p.intent.questions.as_slice());
    let task = task::Session::begin(
        app,
        fp,
        decision.revision(),
        event.is_some() || !intent.is_empty(),
    )?;
    let screening = decision.effective(&caller, route_name, route);
    let questions = screening.map_or(&[][..], |s| s.questions.as_slice());
    let review_required = review_policies.iter().any(Option::is_some) || !questions.is_empty();
    let revision = if route.consequential.is_some() {
        if app.accounts.is_none() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Some((
            app.request_rules
                .read()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .revision(),
            decision.revision(),
        ))
    } else {
        None
    };
    if !route.domain_allowed {
        tracing::info!(route = route_name, "upstream domain denied");
        return Err(StatusCode::FORBIDDEN);
    }
    if req.method() != route.method {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let _slot = app
        .slots
        .try_acquire()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let json_type = is_json(req.headers());
    let operation_id = operations::id(req.headers())?;
    let approval_id = approval::header(req.headers())?;
    let typed = route.wallet.is_some() || route.posting.is_some();
    if route.wallet.is_some() && app.accounts.is_none() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let limit = if approval_required || typed {
        approval::MAX_APPROVAL_BODY
    } else if task.is_some()
        || plan.is_some_and(|p| p.outbound)
        || review_required
        || screening.is_some_and(|s| s.pii.is_some())
    {
        MAX_REVIEW_BODY
    } else {
        MAX_REQUEST
    };
    let limit = if route.web.is_some() || route.data_policy.request.is_some() {
        limit.min(data_policy::MAX_BODY)
    } else {
        limit
    };
    let payload = read_body(req.into_body(), limit).await?;
    if !payload.is_empty() {
        if route.method == Method::GET || route.web_broker.is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        if !json_type {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        if serde_json::from_slice::<serde_json::Value>(&payload).is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let input_hash = fingerprint(&payload);
    let mut payload = if let Some(contract) = &route.data_policy.request {
        if !json_type {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        contract
            .normalize(&payload)
            .ok_or_else(|| {
                tracing::info!(route = route_name, "request data policy denied");
                StatusCode::UNPROCESSABLE_ENTITY
            })?
            .into()
    } else {
        payload
    };
    if plan.is_some_and(|p| p.block_credentials) && decision::credentials(&payload)? {
        app.decision_settings
            .analytics
            .record(
                journal.as_ref(),
                route_name,
                decision.revision(),
                ("credentials", None),
                Verdict::Flagged,
                Instant::now(),
            )
            .await?;
        return Err(StatusCode::FORBIDDEN);
    }
    let mut needs_approval = approval_required;
    if let Some(action) = screening.and_then(|s| s.pii) {
        let started = Instant::now();
        let verdict = decision::scan(action, &mut payload)?;
        app.decision_settings
            .analytics
            .record(
                journal.as_ref(),
                route_name,
                decision.revision(),
                ("scan", None),
                verdict,
                started,
            )
            .await?;
        match verdict {
            Verdict::Flagged => return Err(StatusCode::FORBIDDEN),
            Verdict::Approval => needs_approval = true,
            Verdict::Redacted => {
                // The input and the actual outgoing representation must both satisfy the contract.
                if let Some(contract) = &route.data_policy.request {
                    payload = contract
                        .normalize(&payload)
                        .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?
                        .into();
                }
            }
            Verdict::Clear | Verdict::Audit => {}
            _ => return Err(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
    if let Some(plan) = plan {
        plan.validate_message(&payload)?;
    }
    if route
        .adapter
        .is_some_and(|adapter| !adapter.permits_input(&payload))
    {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    if let Some(controls) = &route.consequential {
        controls.check_payment(&payload)?;
    }
    let post = route
        .posting
        .as_ref()
        .map(|p| p.prepare(&payload))
        .transpose()?;
    let quote = route
        .wallet
        .as_ref()
        .map(|wallet| wallet.prepare(&payload, operation_id.as_deref()))
        .transpose()?;
    approval_required |= quote.is_some() || post.as_ref().is_some_and(|p| !p.automatic);
    needs_approval |= approval_required;
    if !approval_required
        && approval_id.is_some()
        && !screening.is_some_and(|s| s.may_require_approval())
        && !plan.is_some_and(|p| {
            p.intent.may_require_approval()
                || p.specialists.iter().any(|s| s.approval())
                || event == Some(task::Event::Export)
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Review and bind the server-selected destination details as well as the original bytes.
    let preview = post
        .as_ref()
        .map(serde_json::to_vec)
        .or_else(|| quote.as_ref().map(serde_json::to_vec))
        .transpose()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let input_hash = if let Some(preview) = &preview {
        if preview.len() > approval::MAX_APPROVAL_BODY {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Sha256::new()
            .chain_update(input_hash)
            .chain_update(preview)
            .finalize()
            .into()
    } else {
        input_hash
    };
    let web_input = route
        .web
        .as_ref()
        .map(|w| w.parse(&payload, &app.domains))
        .transpose()?;
    let connected = if let Some(operation) = route.connection_operation {
        let input = connections::Request::parse(operation, &payload)?;
        input.authorize(app, &caller)?;
        Some(input)
    } else {
        None
    };
    let mutation = if route.method == Method::GET || connected.is_some() || web_input.is_some() {
        if operation_id.is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        None
    } else if let Some(store) = &app.accounts {
        let id = operation_id.or_else(|| approval_id.clone());
        if id.is_none() && app.production && !approval_required {
            return Err(StatusCode::PRECONDITION_REQUIRED);
        }
        let mut mutation = operations::Mutation::new(
            match id {
                Some(id) => id,
                None => random::<16>()?,
            },
            route_name,
            route.method.as_str(),
            route.url.as_str(),
            &input_hash,
        );
        mutation.wallet_amount = quote.as_ref().map(|q| q.total_minor);
        if let Some(response) = mutation.existing(store, &caller)? {
            return Ok(response);
        }
        Some(mutation)
    } else if operation_id.is_some() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    } else {
        None
    };
    // Bind a prompted approval to the original input AND screening revision.
    // Receipts keep using the original input hash for idempotent replay.
    let transfer = task.as_ref().and_then(|session| session.transfer(event));
    if let Some(verdict) = transfer {
        needs_approval |= verdict == Verdict::Approval;
        if let Some(log) = &journal {
            log.review_versioned(
                format!("sequence.{}", verdict.label()),
                if needs_approval {
                    StatusCode::PRECONDITION_REQUIRED
                } else {
                    StatusCode::OK
                },
                "sensitive_read to export",
            )
            .await?;
        }
    }
    let approval_hash = if screening.is_some() || task.is_some() {
        Sha256::new()
            .chain_update(input_hash)
            .chain_update(fingerprint(&payload))
            .chain_update([u8::from(transfer.is_some())])
            .chain_update(decision.revision().to_be_bytes())
            .finalize()
            .into()
    } else {
        input_hash
    };
    let action = approval::Action {
        route: route_name,
        method: route.method.as_str(),
        destination: route.url.as_str(),
        body: preview.as_deref().unwrap_or(&payload),
        input_hash: approval_hash,
        revision,
    };
    let check_or_request = || -> Result<Option<Response>, StatusCode> {
        if let Some(permit) = &browser_route {
            permit.require(app, identity.as_ref())?;
            // A transient browser key cannot be reused for an approval retry.
            return Err(StatusCode::FORBIDDEN);
        }
        let keys = app
            .keys
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let grant = keys
            .get(&fp)
            .filter(|g| g.expires > Instant::now())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let mut approvals = app
            .approvals
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if let Some(identity) = &identity {
            identity.require(&grant.agent)?;
        }
        if let Some(store) = &app.accounts {
            let db = store.connection()?;
            if governance::grant_suspended(&db, grant)? {
                return Err(StatusCode::FORBIDDEN);
            }
            if let Some(id) = &approval_id
                && (action.revision.is_some() || typed)
            {
                approvals.check(id, fp, &action)?;
                approvals.check_approvers(id, store, &db)?;
            }
        }
        if let Some(id) = &approval_id {
            approvals.check(id, fp, &action)?;
        } else {
            return approvals
                .request(fp, &grant.agent, grant.expires, &action)
                .map(Some);
        }
        Ok(None)
    };
    if (needs_approval || approval_id.is_some())
        && let Some(pending) = check_or_request()?
    {
        return Ok(pending);
    }
    if let Some(session) = &task
        && !intent.is_empty()
    {
        if let Some(identity) = &identity {
            identity.require(&caller)?;
        }
        app.authorize_route(fp, route_name)?;
        if app.decision_settings.snapshot()?.revision() != decision.revision()
            || app.mode(&caller, route_name) != mode
        {
            return Err(StatusCode::CONFLICT);
        }
        let started = Instant::now();
        let verdict = session
            .check(&decision, route_name, &payload, intent)
            .await?;
        app.decision_settings
            .analytics
            .record(
                journal.as_ref(),
                route_name,
                decision.revision(),
                ("intent", decision.final_model(true)),
                verdict,
                started,
            )
            .await?;
        match verdict {
            Verdict::Approval if approval_id.is_none() => {
                return check_or_request()?.ok_or(StatusCode::FORBIDDEN);
            }
            Verdict::Flagged | Verdict::Uncertain => return Err(StatusCode::FORBIDDEN),
            Verdict::Clear | Verdict::Audit | Verdict::Approval => {}
            _ => return Err(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
    if let Some(plan) = plan
        && !plan.specialists.is_empty()
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        for stage in &plan.specialists {
            if let Some(permit) = &browser_route {
                permit.require(app, identity.as_ref())?;
            }
            if let Some(identity) = &identity {
                identity.require(&caller)?;
            }
            app.authorize_route(fp, route_name)?;
            if app.decision_settings.snapshot()?.revision() != decision.revision()
                || app.mode(&caller, route_name) != mode
            {
                return Err(StatusCode::CONFLICT);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            let model = decision
                .specialists
                .get(stage.id())
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            let started = Instant::now();
            let verdict = tokio::time::timeout_at(
                deadline,
                stage.review(model, route_name, route.method.as_str(), &payload),
            )
            .await
            .unwrap_or(Verdict::Unavailable);
            let label = format!("specialist.{}", stage.id());
            app.decision_settings
                .analytics
                .record(
                    journal.as_ref(),
                    route_name,
                    decision.revision(),
                    (&label, Some(model)),
                    verdict,
                    started,
                )
                .await?;
            match verdict {
                Verdict::Approval if approval_id.is_none() => {
                    return check_or_request()?.ok_or(StatusCode::FORBIDDEN);
                }
                Verdict::Flagged | Verdict::Uncertain => return Err(StatusCode::FORBIDDEN),
                Verdict::Clear | Verdict::Audit | Verdict::Approval => {}
                _ => return Err(StatusCode::SERVICE_UNAVAILABLE),
            }
        }
    }
    if review_required {
        let stages = decision.stages(screening.is_some_and(|s| s.local_only));
        if stages[1].is_none() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let body = if payload.is_empty() {
            None
        } else {
            Some(std::str::from_utf8(&payload).map_err(|_| StatusCode::BAD_REQUEST)?)
        };
        for (index, model) in stages.into_iter().enumerate() {
            let Some(model) = model else { continue };
            if let Some(permit) = &browser_route {
                permit.require(app, identity.as_ref())?;
            }
            if let Some(identity) = &identity {
                identity.require(&caller)?;
            }
            app.authorize_route(fp, route_name)?;
            if app.decision_settings.snapshot()?.revision() != decision.revision()
                || app.mode(&caller, route_name) != mode
            {
                return Err(StatusCode::CONFLICT);
            }
            let mut policies = review_policies;
            let mut local_guard;
            if index == 0 {
                // A local PII detection must never be forwarded to the second classifier.
                local_guard = decision::ReviewPolicy {
                    deny_on: [decision::Risk::Pii].into(),
                };
                if let Some(policy) = policies[0] {
                    local_guard.deny_on.extend(&policy.deny_on);
                }
                policies[0] = Some(&local_guard);
            }
            let started = Instant::now();
            let verdict = model
                .review(
                    policies,
                    route_name,
                    route.method.as_str(),
                    &route.url,
                    body,
                    if index == 0 { &[] } else { questions },
                )
                .await;
            app.decision_settings
                .analytics
                .record(
                    journal.as_ref(),
                    route_name,
                    decision.revision(),
                    (if model.local { "local" } else { "external" }, Some(model)),
                    verdict,
                    started,
                )
                .await?;
            match verdict {
                Verdict::Flagged | Verdict::Uncertain => return Err(StatusCode::FORBIDDEN),
                Verdict::Unavailable | Verdict::Redacted => {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
                Verdict::Approval if approval_id.is_none() => {
                    return check_or_request()?.ok_or(StatusCode::FORBIDDEN);
                }
                Verdict::Clear | Verdict::Audit | Verdict::Approval => {}
            }
        }
    }
    if !route.plugins.request.is_empty() {
        if let Some(identity) = &identity {
            identity.require(&caller)?;
        }
        app.authorize_route(fp, route_name)?;
        plugins::evaluate(
            &route.plugins.request,
            plugins::Stage::Request,
            &caller,
            route_name,
            route.method.as_str(),
            &payload,
            journal.as_ref(),
        )
        .await?;
    }
    let admission = app.decision_settings.admission.clone().read_owned().await;
    if app.decision_settings.snapshot()?.revision() != decision.revision() {
        return Err(StatusCode::CONFLICT);
    }
    let mut outbound = if let (Some(provider), Some(input)) = (&route.web, &web_input) {
        provider.request(&app.client, &route.url, input)
    } else {
        let mut outbound = app
            .client
            .request(route.method.clone(), route.url.clone())
            .header(header::ACCEPT, "application/json");
        if !payload.is_empty() && !typed {
            outbound = outbound
                .header(header::CONTENT_TYPE, "application/json")
                .body(payload.clone());
        }
        outbound
    };
    if let Some(authorization) = &route.authorization {
        outbound = outbound.header(header::AUTHORIZATION, authorization.clone());
    }
    if let Some(credential) = &route.credential {
        outbound = outbound.header(credential.header.clone(), credential.value.clone());
    }
    if let Some(reference) = &route.openbao_credential {
        if let Some(identity) = &identity {
            identity.require(&caller)?;
        }
        app.authorize_route(fp, route_name)?;
        let client = app
            .openbao
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let credential = reference.resolve(client).await.inspect_err(|_| {
            tracing::warn!(route = route_name, "OpenBao credential unavailable");
        })?;
        outbound = outbound.header(credential.header, credential.value);
    }
    let _autofill_lease = if let Some(binding) = route
        .managed_credential
        .as_ref()
        .and_then(|c| c.binding.as_ref())
    {
        let lease = app.autofill_gate.read().await;
        autofill::require(app, route_name, binding)?;
        Some(lease)
    } else {
        None
    };
    if let Some(managed) = &route.managed_credential {
        let check = || {
            if let Some(permit) = &browser_route {
                permit.require(app, identity.as_ref())?;
            }
            if let Some(id) = &identity {
                id.require(&caller)?;
            }
            app.authorize_route(fp, route_name)?;
            if app.mode(&caller, route_name) != mode {
                return Err(StatusCode::CONFLICT);
            }
            if let Some(id) = &approval_id {
                app.approvals
                    .lock()
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                    .check(id, fp, &action)?;
            }
            Ok(())
        };
        check()?;
        let credential = managed
            .resolve(
                app.openbao.as_deref(),
                route_name,
                &route.url,
                &app.client,
                check,
            )
            .await?;
        if let Some(identity) = &identity {
            identity.require(&caller)?;
        }
        app.authorize_route(fp, route_name)?;
        outbound = outbound.header(credential.header, credential.value);
    }
    let oauth = if let Some(alias) = &route.oauth_provider {
        let bao = app
            .openbao
            .as_deref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let provider = app
            .oauth
            .get(alias)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        Some(provider.credential(&app.client, bao, &route.url).await?)
    } else {
        None
    };
    if let Some(lease) = &oauth {
        if let Some(identity) = &identity {
            identity.require(&caller)?;
        }
        app.authorize_route(fp, route_name)?;
        outbound = outbound.header(
            lease.credential.header.clone(),
            lease.credential.value.clone(),
        );
    }
    let web;
    if let Some(broker) = &route.web_broker {
        let bao = app
            .openbao
            .as_deref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        web = broker.prepare(&app.client, bao, &route.url).await?;
        if let Some(identity) = &identity {
            identity.require(&caller)?;
        }
        app.authorize_route(fp, route_name)?;
        outbound = web.request;
    }
    let receipt = mutation
        .as_ref()
        .map(|op| (op, journal.as_ref().map(audit::Journal::id)));
    if let Some(client) = &app.managed_workloads {
        let proof = identity.as_ref().ok_or(StatusCode::FORBIDDEN)?;
        let pin = workload_enrollment::format_pin(&proof.fingerprint());
        let (id, routes) = client.workload_routes(&caller, &pin).await?;
        if !routes.iter().any(|route| route == route_name)
            || proof.registration.as_ref().is_none_or(|r| r.0 != id)
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let agent = admit_dispatch(
        app,
        fp,
        &action,
        approval_id.as_deref(),
        identity.as_ref(),
        receipt,
        journal.as_ref(),
    )?;
    let deliver = |response: Response| async {
        let recheck = || -> Result<(), StatusCode> {
            if let Some(permit) = &browser_route {
                permit.require(app, identity.as_ref())?;
            }
            if let Some(identity) = &identity {
                identity.require(&caller)?;
            }
            app.authorize_route(fp, route_name)?;
            if app.decision_settings.snapshot()?.revision() != decision.revision()
                || app.mode(&caller, route_name) != mode
            {
                return Err(StatusCode::CONFLICT);
            }
            Ok(())
        };
        let Some(inbound) = plan.map(|p| &p.inbound).filter(|s| !s.questions.is_empty()) else {
            if route.web.is_some() || event == Some(task::Event::SensitiveRead) {
                recheck()?;
            }
            return Ok(response);
        };
        let (parts, body) = response.into_parts();
        let bytes = axum::body::to_bytes(body, MAX_REVIEW_BODY)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| StatusCode::BAD_GATEWAY)?;
        recheck()?;
        let model = decision
            .final_model(true)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let start = Instant::now();
        let verdict = model
            .content("projected_response", text, &inbound.questions)
            .await;
        if let Some(log) = journal.as_ref() {
            let status = match verdict {
                Verdict::Clear | Verdict::Audit => StatusCode::OK,
                Verdict::Flagged => StatusCode::FORBIDDEN,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            log.review_versioned(
                format!("response.{}", verdict.label()),
                status,
                &format!(
                    "revision={} elapsed_ms={}",
                    decision.revision(),
                    start.elapsed().as_millis()
                ),
            )
            .await?;
        }
        recheck()?;
        match verdict {
            Verdict::Clear | Verdict::Audit => {
                Ok(Response::from_parts(parts, axum::body::Body::from(bytes)))
            }
            Verdict::Flagged => Err(StatusCode::FORBIDDEN),
            _ => Err(StatusCode::SERVICE_UNAVAILABLE),
        }
    };
    let compare = || {
        if plan.is_none_or(|p| p.shadow.is_none()) {
            return;
        }
        // The original request can finish before the comparison is polled.
        let gateway = app.clone();
        let permit = browser_route.clone();
        let proof = identity.clone();
        let expected = caller.clone();
        let route = route_name.to_owned();
        app.decision_settings.compare(
            &decision,
            (&caller, route_name),
            &payload,
            review_required,
            approval_id.is_some(),
            move || {
                permit
                    .as_ref()
                    .is_none_or(|p| p.require(&gateway, proof.as_ref()).is_ok())
                    && proof
                        .as_ref()
                        .is_none_or(|id| id.require(&expected).is_ok())
                    && gateway
                        .authorize_route(fp, &route)
                        .is_ok_and(|name| name == expected)
                    && gateway.mode(&expected, &route) == mode
            },
        )
    };
    if let Some(connected) = connected {
        let body = connected
            .execute(app, fp, route_name, &agent, identity.as_ref())
            .await?;
        drop(admission);
        compare();
        let projected = project_response(
            StatusCode::OK,
            "application/json",
            body,
            route,
            &agent,
            route_name,
            journal.as_ref(),
        )
        .await?;
        let response = deliver(projected).await?;
        if let Some(session) = &task {
            session.delivered(event);
        }
        return Ok(response);
    }
    let operation = mutation.as_ref().zip(app.accounts.as_deref());
    let _dispatch = operation.map(|(mutation, store)| operations::Dispatch {
        mutation,
        store,
        agent: &agent,
    });
    if let Some((op, _)) = operation
        && route.provider_idempotency_key
    {
        outbound = outbound.header("Idempotency-Key", op.upstream_key(&agent));
    }
    if let Some(permit) = &browser_route {
        permit.require(app, identity.as_ref())?;
    }
    let mut result = if typed {
        let sent = if let Some(post) = post {
            post.execute(outbound, &app.client, || {
                if let Some(identity) = &identity {
                    identity.require(&agent)?;
                }
                app.authorize_route(fp, route_name)?;
                if app.mode(&agent, route_name) != mode {
                    return Err(StatusCode::FORBIDDEN);
                }
                if let Some(store) = &app.accounts
                    && operations::held(store)?
                {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
                Ok(())
            })
            .await
            .map(|()| br#"{"posted":true}"#.to_vec())
        } else {
            let (op, _) = operation.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            let quote = quote.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            quote
                .execute(outbound, &op.upstream_key(&agent))
                .await
                .and_then(|link| {
                    app.checkouts
                        .lock()
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                        .save(&agent, &op.id, link)?;
                    Ok(br#"{"checkout_created":true}"#.to_vec())
                })
        };
        compare();
        drop(admission);
        match sent {
            Ok(body) => {
                project_response(
                    StatusCode::OK,
                    "application/json",
                    body,
                    route,
                    &agent,
                    route_name,
                    journal.as_ref(),
                )
                .await
            }
            Err(code) => Err(code),
        }
    } else {
        let response = outbound.send().await.map_err(upstream_error);
        compare();
        drop(admission);
        match response {
            Ok(response) => {
                read_upstream(
                    response,
                    route,
                    &agent,
                    route_name,
                    journal.as_ref(),
                    web_input.as_ref(),
                )
                .await
            }
            Err(code) => Err(code),
        }
    };
    if let Ok(response) = result {
        result = deliver(response).await;
        if let Some(session) = &task
            && result.as_ref().is_ok_and(|r| r.status().is_success())
        {
            session.delivered(event);
        }
    }
    if let Some((op, store)) = operation {
        let status = result
            .as_ref()
            .map_or_else(|status| *status, |r| r.status());
        op.finish(store, &agent, status)?;
        let mut response = result.unwrap_or_else(error_response);
        response.headers_mut().insert(
            operations::HEADER,
            HeaderValue::from_str(&op.id).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        );
        result = Ok(response);
    }
    let status = match &result {
        Ok(response) => response.status(),
        Err(status) => *status,
    };
    tracing::info!(%agent, route = %route_name, status = status.as_u16(), "proxy request");
    result
}

fn admit_dispatch(
    app: &App,
    fp: Fingerprint,
    action: &approval::Action<'_>,
    approval_id: Option<&str>,
    identity: Option<&agent_tls::Identity>,
    operation: Option<(&operations::Mutation, Option<&str>)>,
    journal: Option<&audit::Journal>,
) -> Result<String, StatusCode> {
    let keys = app
        .keys
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let grant = keys
        .get(&fp)
        .filter(|g| g.expires > Instant::now())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if grant.registration.as_ref() != identity.and_then(|i| i.registration.as_ref().map(|r| &r.0)) {
        return Err(StatusCode::FORBIDDEN);
    }
    if grant.workload_leaf.is_some()
        && grant.workload_leaf != identity.and_then(agent_tls::Identity::enrolled_leaf)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut approvals = app
        .approvals
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rules = app
        .request_rules
        .read()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mode = app.mode_with_rules(&grant.agent, action.route, &rules);
    if !grant.routes.contains(action.route)
        || mode == policy::Mode::Deny
        || (mode == policy::Mode::Approval && approval_id.is_none())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let _identity = identity.map(|proof| proof.hold(&grant.agent)).transpose()?;
    if let Some(id) = approval_id {
        approvals.check(id, fp, action)?;
    }
    if let Some(store) = &app.accounts {
        let mut db = store.connection()?;
        let tx = db
            .transaction()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if governance::grant_suspended(&tx, grant)? {
            return Err(StatusCode::FORBIDDEN);
        }
        if operations::held_db(&tx)? {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if let Some(controls) = &app.routes[action.route].consequential {
            if action.revision.map(|(revision, _)| revision) != Some(rules.revision()) {
                return Err(StatusCode::FORBIDDEN);
            }
            let id = approval_id.ok_or(StatusCode::FORBIDDEN)?;
            approvals.check_approvers(id, store, &tx)?;
            controls.charge(&tx, action.route, action.body)?;
        }
        let route = &app.routes[action.route];
        if route.consequential.is_none()
            && (route.wallet.is_some() || route.posting.is_some())
            && let Some(id) = approval_id
        {
            approvals.check_approvers(id, store, &tx)?;
        }
        if let Some((mutation, request_id)) = operation {
            mutation.reserve_db(&tx, &grant.agent, action.route, request_id)?;
            if let Some(wallet) = &route.wallet {
                wallet.reserve(&tx, mutation.wallet_amount.ok_or(StatusCode::FORBIDDEN)?)?;
            }
        }
        if let Some(journal) = journal {
            journal.admit(&tx, rules.revision())?;
        }
        tx.commit().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    }
    if let Some(id) = approval_id {
        approvals.consume_checked(id, action.route);
    }
    Ok(grant.agent.clone())
}

async fn read_upstream(
    mut response: reqwest::Response,
    route: &policy::Route,
    agent: &str,
    route_name: &str,
    journal: Option<&audit::Journal>,
    web_input: Option<&web::Input>,
) -> Result<Response, StatusCode> {
    let contract = route.data_policy.response.as_ref();
    let status = response.status();
    let limit = if contract.is_some() {
        data_policy::MAX_BODY
    } else {
        MAX_RESPONSE
    };
    if route.web.as_ref().is_some_and(|w| !w.accepts(&response))
        || status.is_redirection()
        || (contract.is_some() && (!status.is_success() || !is_json(response.headers())))
        || response
            .content_length()
            .is_some_and(|size| size > limit as u64)
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let content_type = if is_json(response.headers()) {
        "application/json"
    } else {
        "application/octet-stream"
    };
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(upstream_error)? {
        if chunk.len() > limit - body.len() {
            return Err(StatusCode::BAD_GATEWAY);
        }
        body.extend_from_slice(&chunk);
    }
    let (content_type, body) = if let Some(provider) = &route.web {
        (
            "application/json",
            provider
                .project(&body, web_input.ok_or(StatusCode::BAD_GATEWAY)?)
                .ok_or(StatusCode::BAD_GATEWAY)?,
        )
    } else {
        (content_type, body)
    };
    project_response(
        status,
        content_type,
        body,
        route,
        agent,
        route_name,
        journal,
    )
    .await
}

async fn project_response(
    status: StatusCode,
    content_type: &'static str,
    body: Vec<u8>,
    route: &policy::Route,
    agent: &str,
    route_name: &str,
    journal: Option<&audit::Journal>,
) -> Result<Response, StatusCode> {
    if route.data_policy.response.is_some() && body.len() > data_policy::MAX_BODY {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let contract = route.data_policy.response.as_ref();
    let body = match route.adapter {
        Some(adapter) => adapter
            .project(&route.url, &body)
            .ok_or(StatusCode::BAD_GATEWAY)?,
        None => body,
    };
    let body = match contract {
        Some(contract) => contract.normalize(&body).ok_or(StatusCode::BAD_GATEWAY)?,
        None => body,
    };
    plugins::evaluate(
        &route.plugins.response,
        plugins::Stage::Response,
        agent,
        route_name,
        route.method.as_str(),
        &body,
        journal,
    )
    .await?;
    Ok((status, [(header::CONTENT_TYPE, content_type)], body).into_response())
}

fn upstream_error(error: reqwest::Error) -> StatusCode {
    if error.is_timeout() {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    }
}

fn routers(app: App) -> (Router, Router) {
    (
        Router::new()
            .route("/v1/keys", post(issue))
            .route("/v1/keys/{id}", delete(revoke))
            .merge(approval::routes())
            .merge(governance::routes())
            .merge(workload_enrollment::owner_routes())
            .merge(browser_access::owner_routes())
            .merge(console::routes())
            .merge(local_setup::routes())
            .merge(connections::routes())
            .merge(operators::routes())
            .merge(request_rules::routes())
            .merge(decision_settings::routes())
            .merge(settings_storage::routes())
            .merge(oauth::routes())
            .merge(web_broker::routes())
            .merge(autofill::routes())
            .merge(operations::routes())
            .merge(audit::routes())
            .route_layer(axum::middleware::from_fn_with_state(
                app.clone(),
                audit::observe,
            ))
            .layer(axum::middleware::from_fn_with_state(
                app.desktop_listener,
                desktop_browser::authenticate,
            ))
            .with_state(app.clone()),
        Router::new()
            .route("/v1/proxy/{route}", any(proxy))
            .merge(agent_client::routes())
            .route_layer(axum::middleware::from_fn_with_state(
                app.clone(),
                audit::observe,
            ))
            .with_state(app),
    )
}

fn without_web_ui(app: Router) -> Router {
    app.layer(axum::middleware::from_fn(
        |request: axum::extract::Request, next: axum::middleware::Next| async move {
            let path = request.uri().path();
            if path == "/console" || path.starts_with("/console/") || path == "/setup/open" {
                StatusCode::NOT_FOUND.into_response()
            } else {
                next.run(request).await
            }
        },
    ))
}

fn server_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> (Option<std::path::PathBuf>, bool) {
    let mut config = None;
    let mut no_web_ui = false;
    for arg in args {
        if arg == "--no-web-ui" {
            no_web_ui = true;
        } else if config.is_none() {
            // The historical CLI treats the first unrecognised argument as
            // the config path and ignores subsequent arguments.
            config = Some(arg.into());
        }
    }
    (config, no_web_ui)
}

fn bootstrap_key(
    environment: Option<std::ffi::OsString>,
    file: Option<std::ffi::OsString>,
) -> Result<String, Box<dyn Error>> {
    use std::io::Read;

    match (environment, file) {
        (Some(key), None) => key
            .into_string()
            .map_err(|_| "invalid GATEWAY_ADMIN_KEY".into()),
        (None, Some(path)) => {
            if !std::fs::metadata(&path)?.is_file() {
                return Err("bootstrap credential must be a regular file".into());
            }
            let mut value = String::new();
            std::fs::File::open(path)?
                .take(515)
                .read_to_string(&mut value)?;
            if value.len() > 514 {
                return Err("bootstrap credential file exceeds the size limit".into());
            }
            value.truncate(value.trim_end_matches(['\r', '\n']).len());
            Ok(value)
        }
        (Some(_), Some(_)) => Err("configure only one bootstrap credential source".into()),
        (None, None) => Err("missing GATEWAY_ADMIN_KEY or GATEWAY_ADMIN_KEY_FILE".into()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    const USAGE: &str = "usage: soulsteads-agent-gateway [--no-web-ui] [config.json]";
    let config_path = env::args_os().nth(1);
    match config_path.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("-h" | "--help") => {
            println!(
                "{USAGE}\n       (default: ~/.soulsteads/gateway/gateway.json; system service: /etc/soulsteads/gateway/gateway.json)\n       soulsteads-agent-gateway app --help\n       soulsteads-agent-gateway service --help\n       soulsteads-agent-gateway storage --help\n       soulsteads-agent-gateway --version\n       soulsteads-agent-gateway -h | --help"
            );
            return Ok(());
        }
        Some("storage") => return storage_cli::run().await,
        Some("service") => return service_cli::run().map_err(Into::into),
        Some("app") => {
            use clap::Parser;
            #[derive(Parser)]
            #[command(
                name = "soulsteads-agent-gateway app",
                about = "Open the independently installed Gateway desktop app."
            )]
            struct AppArgs {
                #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
                port: Option<u16>,
                /// Open a fresh installation's private enrollment launcher.
                #[arg(long)]
                open_setup: Option<std::path::PathBuf>,
            }
            let args = AppArgs::parse_from(
                std::iter::once(std::ffi::OsString::from("soulsteads-agent-gateway app"))
                    .chain(env::args_os().skip(2)),
            );
            let preference = product_app::preferred_port("gateway", args.port)?;
            let directory = env::var_os("GATEWAY_LOCAL_REGISTRATION_DIR")
                .map(std::path::PathBuf::from)
                .filter(|path| path.is_absolute())
                .or_else(|| {
                    env::var_os("HOME")
                        .map(std::path::PathBuf::from)
                        .filter(|path| path.is_absolute())
                        .map(|home| home.join(".soulsteads/gateway"))
                });
            let pending = if let Some(path) = args.open_setup.as_deref() {
                path.parent()
                    .and_then(local_setup::pending_setup_app)
                    .filter(|(_, candidate)| candidate == path)
            } else {
                directory
                    .as_deref()
                    .and_then(local_setup::pending_setup_app)
            };
            let port = preference
                .or_else(|| pending.as_ref().map(|(port, _)| *port))
                .or_else(|| {
                    let bind: SocketAddr = env::var("GATEWAY_ADMIN_BIND").ok()?.parse().ok()?;
                    (bind.ip() == std::net::Ipv4Addr::LOCALHOST && bind.port() != 0)
                        .then_some(bind.port())
                });
            let open_setup = args.open_setup.or_else(|| {
                pending
                    .filter(|(setup_port, _)| Some(*setup_port) == port)
                    .map(|(_, path)| path)
            });
            return product_app::launch("gateway", port, open_setup.as_deref()).map_err(Into::into);
        }
        Some("--version") => {
            println!("soulsteads-agent-gateway {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }
    let (config_path, no_web_ui) = server_args(env::args_os().skip(1));
    let web_ui = if no_web_ui {
        false
    } else {
        match env::var("SOULSTEADS_WEB_UI").as_deref() {
            Ok("true" | "1") | Err(env::VarError::NotPresent) => true,
            Ok("false" | "0") => false,
            _ => return Err("SOULSTEADS_WEB_UI must be true, false, 1, or 0".into()),
        }
    };
    use tracing_subscriber::{
        Layer, filter::Targets, layer::SubscriberExt, util::SubscriberInitExt,
    };
    // The SDK can trace full MCP messages, including private page contents.
    let filter = Targets::new()
        .with_default(tracing::Level::INFO)
        .with_target("rmcp", tracing_subscriber::filter::LevelFilter::OFF);
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_filter(filter),
        )
        .init();
    let config_path = match config_path {
        Some(path) => path,
        None => {
            let home = std::path::PathBuf::from(env::var_os("HOME").ok_or(USAGE)?);
            if !home.is_absolute() {
                return Err(USAGE.into());
            }
            home.join(".soulsteads/gateway/gateway.json")
        }
    };
    let config: Config = serde_json::from_reader(std::fs::File::open(config_path)?)?;
    let admin = bootstrap_key(
        env::var_os("GATEWAY_ADMIN_KEY"),
        env::var_os("GATEWAY_ADMIN_KEY_FILE"),
    )?;
    let app = App::new(config, admin.as_bytes(), |name| env::var(name).ok())?;
    let managed_db = env::var_os("GATEWAY_OPERATOR_DB");
    let local_setup_directory =
        env::var_os("GATEWAY_LOCAL_REGISTRATION_DIR").map(std::path::PathBuf::from);
    let fresh_operator_store = local_setup_directory.is_some()
        && managed_db.as_ref().is_some_and(|path| {
            std::fs::symlink_metadata(path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        });
    let production = match env::var("GATEWAY_PRODUCTION").as_deref() {
        Ok("1") => true,
        Err(env::VarError::NotPresent) | Ok("0") => false,
        _ => return Err("GATEWAY_PRODUCTION must be 0 or 1".into()),
    };
    if managed_db.is_none() && app.routes.values().any(|r| r.wallet.is_some()) {
        return Err("wallet routes require GATEWAY_OPERATOR_DB".into());
    }
    if app.connections.is_some() && managed_db.is_none() {
        return Err("connections require GATEWAY_OPERATOR_DB".into());
    }
    if managed_db.is_none()
        && app
            .routes
            .values()
            .any(|route| route.consequential.is_some())
    {
        return Err("consequential routes require GATEWAY_OPERATOR_DB".into());
    }
    if production && (managed_db.is_none() || env::var_os("GATEWAY_TLS_CONFIG").is_none()) {
        return Err(
            "production requires a managed operator database and workload TLS configuration".into(),
        );
    }
    if production
        && app.routes.values().any(|r| {
            r.authorization.is_some() || r.credential.is_some() || r.openbao_credential.is_some()
        })
    {
        return Err("production credentials must use scoped managed custody".into());
    }
    let socket_path = env::var_os("GATEWAY_ADMIN_SOCKET").map(std::path::PathBuf::from);
    if managed_db.is_none()
        && (socket_path.is_some()
            || env::var_os("GATEWAY_OPERATOR_SSO_CONFIG").is_some()
            || env::var_os("GATEWAY_OPERATOR_SSO_KEY").is_some()
            || env::var_os("GATEWAY_OPERATOR_SSO_KEY_FILE").is_some())
    {
        return Err("operator SSO and socket ingress require GATEWAY_OPERATOR_DB".into());
    }
    let mut app = app;
    app.production = production;
    let origin = env::var("GATEWAY_HTTPS_ORIGIN").unwrap_or_default();
    let managed = if let Some(path) = &managed_db {
        let file = std::path::Path::new(path);
        let dir = file.parent().ok_or("invalid operator database directory")?;
        managed::Managed::load(dir, &origin, None)?
    } else {
        None
    };
    if (!origin.is_empty() && managed.is_none())
        || (managed.is_some() && (!web_ui || env::var_os("GATEWAY_OPERATOR_SSO_CONFIG").is_some()))
    {
        return Err("Manager sign-in requires a private operator database, managed profile and web console without header SSO".into());
    }
    let managed = managed.map(Arc::new);
    let workload_policy =
        manager_access::required(managed_db.as_deref().map(std::path::Path::new))?;
    let mut app = match managed_db {
        Some(path) => app.enable_accounts(std::path::Path::new(&path))?,
        None => app,
    };
    if let Some(store) = &app.accounts {
        store.configure_sso_from_env()?;
    }
    let approvals = app.approvals.clone();
    let connection_selection = app.connection_selection.clone();
    let tls = agent_tls::Tls::from_env(&app)?;
    if workload_policy {
        if tls.is_none() {
            return Err("Manager workload authorization requires GATEWAY_TLS_CONFIG".into());
        }
        app.managed_workloads = Some(
            managed
                .clone()
                .ok_or("Manager workload authorization requires a managed console")?,
        );
    }
    let browser = if tls.is_some() {
        env::var_os("GATEWAY_BROWSER_CONFIG")
            .map(|path| browser::BrowserConfig::load(std::path::Path::new(&path)))
            .transpose()
            .map_err(|_| "invalid browser configuration")?
    } else {
        None
    };
    if browser.is_some() && app.accounts.is_none() {
        return Err("browser access requires GATEWAY_OPERATOR_DB".into());
    }
    let admin_addr: SocketAddr = env::var("GATEWAY_ADMIN_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8081".into())
        .parse()?;
    if !admin_addr.ip().is_loopback() {
        return Err("admin listener must bind to loopback".into());
    }
    let agent_addr: SocketAddr = env::var("GATEWAY_AGENT_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()?;
    let admin_listener = TcpListener::bind(admin_addr).await?;
    let agent_listener = TcpListener::bind(agent_addr).await?;
    let local_admin = admin_listener.local_addr()?;
    if web_ui && local_admin.ip() == std::net::Ipv4Addr::LOCALHOST {
        app.desktop_listener = desktop_browser::Listener(Some(local_admin.port()));
    }
    let local_registration_eligible = web_ui
        && !production
        && !rustix::process::geteuid().is_root()
        && tls.is_none()
        && local_admin.ip() == std::net::Ipv4Addr::LOCALHOST
        && agent_addr.ip().is_loopback()
        && app
            .accounts
            .as_ref()
            .is_some_and(|store| store.local_setup_available())
        && [
            "GATEWAY_OPERATOR_SSO_CONFIG",
            "GATEWAY_OPERATOR_SSO_KEY",
            "GATEWAY_OPERATOR_SSO_KEY_FILE",
            "SSH_CONNECTION",
            "SSH_CLIENT",
            "SSH_TTY",
        ]
        .iter()
        .all(|name| env::var_os(name).is_none());
    if local_registration_eligible
        && let Some(directory) = local_setup_directory
            .as_deref()
            .filter(|path| path.is_absolute())
    {
        match local_setup::LocalSetup::load(directory, local_admin.port(), fresh_operator_store) {
            Ok(setup) => app.local_setup = setup.map(Arc::new),
            Err(error) => {
                tracing::warn!(%error, "local registration unavailable; use the host setup code")
            }
        }
    }
    let workload = app.clone();
    #[cfg(unix)]
    let mut reload_signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    #[cfg(unix)]
    {
        let app = app.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            while reload_signal.recv().await.is_some() {
                let app = app.clone();
                let tls = tls.clone();
                if let Err(error) = tokio::task::spawn_blocking(move || {
                    if let Some(tls) = tls {
                        match tls.reload(&app) {
                            Ok(()) => tracing::info!("workload TLS configuration reloaded"),
                            Err(_) => tracing::error!(
                                "workload TLS reload rejected; previous configuration is active"
                            ),
                        }
                    }
                    if let Some(store) = &app.accounts {
                        match store.configure_sso_from_env() {
                            Ok(()) => tracing::info!("operator SSO configuration checked"),
                            Err(_) => tracing::error!(
                                "operator SSO reload rejected; previous configuration is active"
                            ),
                        }
                    }
                })
                .await
                {
                    tracing::error!(%error, "identity reload task failed");
                }
            }
        });
    }
    let store = app.accounts.clone();
    let (admin, agent) = routers(app);
    let admin = match managed {
        Some(client) => {
            manager_access::attach(admin, client, store.ok_or("operator store required")?)
        }
        None => admin,
    };
    let admin = if web_ui { admin } else { without_web_ui(admin) };
    tracing::info!(admin = %local_admin, agent = %agent_listener.local_addr()?, "gateway listening");
    tokio::select! {
        result = axum::serve(admin_listener, admin.clone()) => result?,
        result = admin_socket::serve(socket_path, admin) => result?,
        result = agent_tls::serve(agent_listener, agent, workload, tls, browser) => result?,
        result = tokio::signal::ctrl_c() => result?,
        () = async move {
            let mut tick = tokio::time::interval(Duration::from_secs(15));
            loop {
                tick.tick().await;
                if let Ok(mut approvals) = approvals.lock() { approvals.prune(); }
                if let Ok(mut pending) = connection_selection.lock() { pending.prune(); }
            }
        } => unreachable!(),
    }
    Ok(())
}
