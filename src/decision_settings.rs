//! Owner-managed classifier settings. Route policy still determines where requests can go.
use crate::{
    App,
    decision::{
        AgentReviews, Bindings, DecisionModel, ModelConfig, ReviewPolicy, Risk, Screening, Verdict,
    },
    no_store,
    operators::Store,
    policy::{self, AgentModes, Agents, Mode, Routes},
};
use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, RwLock},
};

mod library;
mod shadow;
mod specialists;

const MAX_BYTES: usize = 96 * 1024;
const HISTORY_PAGE: usize = 50;
const INTERNAL: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Document {
    revision: u64,
    decision_model: Option<ModelConfig>,
    agent_reviews: AgentReviews,
    #[serde(default)]
    agent_auto: HashMap<String, HashSet<String>>,
    #[serde(default)]
    route_screening: HashMap<String, Screening>,
    #[serde(default)]
    library: library::Library,
}

pub(crate) struct Active {
    source: Document,
    plans: library::Plans,
    pub(crate) specialists: HashMap<String, DecisionModel>,
    shadow_model: Option<DecisionModel>,
    model: Option<DecisionModel>,
    local_first: Option<DecisionModel>,
}

impl Active {
    pub(crate) fn compile_initial(
        decision_model: Option<ModelConfig>,
        agent_reviews: AgentReviews,
        routes: &Routes,
        agents: &Agents,
        modes: &AgentModes,
        bindings: &Bindings,
    ) -> Result<Self, &'static str> {
        Self::compile(
            Document {
                revision: 0,
                decision_model,
                agent_reviews,
                agent_auto: HashMap::new(),
                route_screening: HashMap::new(),
                library: Default::default(),
            },
            routes,
            agents,
            modes,
            bindings,
        )
    }

    fn compile(
        source: Document,
        routes: &Routes,
        agents: &Agents,
        modes: &AgentModes,
        bindings: &Bindings,
    ) -> Result<Self, &'static str> {
        if source.decision_model.is_none() && routes.values().any(|route| route.review.is_some()) {
            return Err("Configured route reviews require a decision model.");
        }
        let mut effective_modes = modes.clone();
        for (agent, operations) in &source.agent_auto {
            for operation in operations {
                let route = routes
                    .get(operation)
                    .filter(|_| {
                        agents
                            .get(agent)
                            .is_some_and(|allowed| allowed.contains(operation))
                    })
                    .ok_or("Automatic review references an operation outside the agent grant.")?;
                let fixed_mode = modes.get(agent).and_then(|entries| entries.get(operation));
                if matches!(fixed_mode, Some(Mode::Deny | Mode::Approval))
                    || !route.permits_auto()
                    || source
                        .agent_reviews
                        .get(agent)
                        .is_none_or(|reviews| !reviews.contains_key(operation))
                {
                    return Err(
                        "Switching to automatic mode requires an eligible operation and at least one model veto category.",
                    );
                }
                effective_modes
                    .entry(agent.clone())
                    .or_default()
                    .insert(operation.clone(), Mode::Auto);
            }
        }
        policy::validate_agent_reviews(
            &source.agent_reviews,
            routes,
            agents,
            &effective_modes,
            source.decision_model.is_some(),
        )?;
        let mut config = source.decision_model.clone();
        let local_first = config
            .as_mut()
            .and_then(|c| c.local_first.take())
            .map(|c| DecisionModel::new(*c, bindings))
            .transpose()?;
        let model = config
            .map(|c| DecisionModel::new(c, bindings))
            .transpose()?;
        if let Some(first) = &local_first
            && (!first.supports_local_first() || model.as_ref().is_none_or(|m| m.local))
        {
            return Err(
                "Use a local Chat Completions or Decisions reviewer followed by a separate external endpoint.",
            );
        }
        let specialists = specialists::compile(&source.library.profiles, bindings)?;
        if !specialists.is_empty() && model.is_none() {
            return Err("Enable a classifier before adding specialists.");
        }
        let mut active = Self {
            specialists,
            plans: Default::default(),
            shadow_model: None,
            source,
            model,
            local_first,
        };
        for name in active.source.route_screening.keys() {
            if routes
                .get(name)
                .is_none_or(|route| route.screening.is_some())
            {
                return Err(
                    "Screening must reference a known route without a fixed screening policy.",
                );
            }
        }
        for (name, route) in routes {
            let Some(screen) = active.screening(name, route) else {
                continue;
            };
            active.validate_screening(
                screen,
                route.review.is_some()
                    || active
                        .source
                        .agent_reviews
                        .values()
                        .any(|reviews| reviews.contains_key(name)),
            )?;
        }
        active.plans = active.compile_library(routes, agents)?;
        if active.plans.values().flat_map(|p| p.values()).any(|p| {
            p.shadow
                .as_ref()
                .is_some_and(|(_, s)| !s.questions.is_empty())
        }) {
            let config = active
                .source
                .decision_model
                .as_ref()
                .ok_or("Missing shadow reviewer.")?;
            active.shadow_model = Some(DecisionModel::new(
                config.local_first.as_deref().unwrap_or(config).clone(),
                bindings,
            )?);
        }
        Ok(active)
    }

    pub(crate) fn screening<'a>(
        &'a self,
        name: &str,
        route: &'a policy::Route,
    ) -> Option<&'a Screening> {
        route
            .screening
            .as_ref()
            .or_else(|| self.source.route_screening.get(name))
    }

    pub(crate) fn final_model(&self, local_only: bool) -> Option<&DecisionModel> {
        if local_only {
            self.local_first
                .as_ref()
                .or_else(|| self.model.as_ref().filter(|m| m.local))
        } else {
            self.model.as_ref()
        }
    }

    pub(crate) fn stages(&self, local_only: bool) -> [Option<&DecisionModel>; 2] {
        [
            if local_only {
                None
            } else {
                self.local_first.as_ref()
            },
            self.final_model(local_only),
        ]
    }

    fn requires_consent(&self, current: &Active) -> bool {
        self.stages(false).map(|m| m.map(DecisionModel::target))
            != current.stages(false).map(|m| m.map(DecisionModel::target))
            || self.source.route_screening != current.source.route_screening
            || self.source.library != current.source.library
            || (self.model.as_ref().is_some_and(|m| !m.local)
                && (self.source.decision_model != current.source.decision_model
                    || self.source.agent_reviews != current.source.agent_reviews
                    || self.source.agent_auto != current.source.agent_auto))
    }

    pub(crate) fn revision(&self) -> u64 {
        self.source.revision
    }

    pub(crate) fn automatic(&self, agent: &str, operation: &str) -> bool {
        self.source
            .agent_auto
            .get(agent)
            .is_some_and(|operations| operations.contains(operation))
    }

    pub(crate) fn review(&self, agent: &str, operation: &str) -> Option<&ReviewPolicy> {
        self.source.agent_reviews.get(agent)?.get(operation)
    }
}

struct Consent {
    token: String,
    draft: Document,
    actor: (String, Option<crate::Fingerprint>),
    expires: std::time::Instant,
}

pub(crate) struct Settings {
    monitor: shadow::Monitor,
    consent: Mutex<Option<Consent>>,
    pub(crate) analytics: analytics::Analytics,
    latest: RwLock<Arc<Active>>,
    // An update cannot publish while a request admitted under a prior revision is sending.
    pub(crate) admission: Arc<tokio::sync::RwLock<()>>,
    // Serializes saves from the native editor and the portable settings review.
    pub(crate) publication: Arc<tokio::sync::Mutex<()>>,
    check: Mutex<Option<Document>>,
    probes: tokio::sync::Semaphore,
    bindings: Bindings,
}

impl Settings {
    pub(crate) fn new(active: Active, bindings: Bindings) -> Self {
        Self {
            monitor: Default::default(),
            consent: Mutex::new(None),
            analytics: Default::default(),
            latest: RwLock::new(Arc::new(active)),
            admission: Arc::new(tokio::sync::RwLock::new(())),
            publication: Arc::new(tokio::sync::Mutex::new(())),
            check: Mutex::new(None),
            probes: tokio::sync::Semaphore::new(1),
            bindings,
        }
    }

    pub(crate) fn snapshot(&self) -> Result<Arc<Active>, StatusCode> {
        self.latest
            .read()
            .map(|guard| Arc::clone(&guard))
            .map_err(|_| INTERNAL)
    }

    pub(crate) fn load(
        &self,
        store: &Store,
        routes: &Routes,
        agents: &Agents,
        modes: &AgentModes,
    ) -> Result<(), &'static str> {
        let db = store
            .connection()
            .map_err(|_| "cannot open decision settings")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS decision_settings (
                revision INTEGER PRIMARY KEY CHECK(revision>=0),
                payload BLOB NOT NULL
            );",
        )
        .map_err(|_| "cannot initialize decision settings")?;
        let mut active = self
            .latest
            .write()
            .map_err(|_| "cannot initialize decision settings")?;
        let baseline =
            serde_json::to_vec(&active.source).map_err(|_| "cannot encode decision settings")?;
        if baseline.len() > MAX_BYTES {
            return Err("decision settings exceed size limit");
        }
        db.execute(
            "INSERT OR IGNORE INTO decision_settings(revision,payload) VALUES(0,?1)",
            [baseline],
        )
        .map_err(|_| "cannot store initial decision settings")?;
        let (revision, payload): (u64, Vec<u8>) = db
            .query_row(
                "SELECT revision,payload FROM decision_settings ORDER BY revision DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| "cannot read decision settings")?;
        let source = decode(revision, &payload).map_err(|_| "invalid stored decision settings")?;
        *active = Arc::new(Active::compile(
            source,
            routes,
            agents,
            modes,
            &self.bindings,
        )?);
        Ok(())
    }
}

fn decode(revision: u64, body: &[u8]) -> Result<Document, StatusCode> {
    if body.len() > MAX_BYTES {
        return Err(INTERNAL);
    }
    let source: Document = serde_json::from_slice(body).map_err(|_| INTERNAL)?;
    if source.revision != revision {
        return Err(INTERNAL);
    }
    Ok(source)
}

pub(crate) type ApiError = (StatusCode, &'static str);

fn error(status: StatusCode) -> ApiError {
    (
        status,
        match status {
            StatusCode::CONFLICT => {
                "Decision settings changed. Reload the saved revision and try again."
            }
            StatusCode::FORBIDDEN => "An owner role is required to manage decision settings.",
            StatusCode::UNAUTHORIZED => "Sign in to manage decision settings.",
            StatusCode::BAD_REQUEST => "Invalid decision settings document.",
            StatusCode::PAYLOAD_TOO_LARGE => "Decision settings exceed the size limit.",
            StatusCode::UNSUPPORTED_MEDIA_TYPE => "Send decision settings as JSON.",
            _ => "Decision settings are unavailable.",
        },
    )
}

fn respond<T: IntoResponse>(out: Result<T, ApiError>) -> Response {
    no_store(match out {
        Ok(data) => data.into_response(),
        Err((status, message)) => (status, Json(json!({"error": message}))).into_response(),
    })
}

fn owner<'a>(app: &'a App, headers: &HeaderMap) -> Result<&'a Store, ApiError> {
    app.authorize_provider_owner(headers).map_err(error)?;
    app.accounts
        .as_deref()
        .ok_or_else(|| error(StatusCode::NOT_FOUND))
}

async fn read_json<T: serde::de::DeserializeOwned>(request: Request) -> Result<T, ApiError> {
    if !crate::is_json(request.headers()) {
        return Err(error(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    let body = crate::read_body(request.into_body(), MAX_BYTES)
        .await
        .map_err(error)?;
    serde_json::from_slice(&body).map_err(|_| error(StatusCode::BAD_REQUEST))
}

#[derive(Serialize)]
struct Operation<'a> {
    agent: &'a str,
    operation: &'a str,
    mode: Mode,
    editable: bool,
    base_mode: Mode,
    route_review: Option<&'a ReviewPolicy>,
    method: &'a str,
    destination: &'a str,
    plan: Option<&'a library::Plan>,
    fixed_screening: Option<&'a Screening>,
}

fn operations<'a>(app: &'a App, decision: &'a Active) -> Result<Vec<Operation<'a>>, ApiError> {
    let rules = app.request_rules.read().map_err(|_| error(INTERNAL))?;
    let mut result = Vec::new();
    for (agent, allowed) in app.agents.iter() {
        for operation in allowed {
            let route = &app.routes[operation];
            let mode = app.mode_with_settings(agent, operation, &rules, decision);
            let fixed_mode = app
                .agent_modes
                .get(agent)
                .and_then(|modes| modes.get(operation));
            let base_mode = fixed_mode.copied().unwrap_or_else(|| route.default_mode());
            result.push(Operation {
                agent,
                operation,
                mode,
                base_mode,
                editable: !matches!(fixed_mode, Some(Mode::Deny | Mode::Approval))
                    && route.permits_auto(),
                route_review: route.review.as_ref(),
                fixed_screening: route.screening.as_ref(),
                method: route.method.as_str(),
                destination: route.url.as_str(),
                plan: decision.plan(agent, operation),
            });
        }
    }
    result.sort_unstable_by_key(|entry| (entry.agent, entry.operation));
    Ok(result)
}

async fn read(State(app): State<App>, headers: HeaderMap) -> Response {
    respond((|| {
        owner(&app, &headers)?;
        let active = app.decision_settings.snapshot().map_err(error)?;
        Ok(Json(
            json!({ "settings": active.source, "operations": operations(&app, &active)? }),
        ))
    })())
}

fn compile(app: &App, source: Document) -> Result<Active, ApiError> {
    Active::compile(
        source,
        &app.routes,
        &app.agents,
        &app.agent_modes,
        &app.decision_settings.bindings,
    )
    .map_err(|message| (StatusCode::BAD_REQUEST, message))
}

#[derive(Serialize)]
struct Change<'a> {
    agent: &'a str,
    operation: &'a str,
    before: Option<&'a ReviewPolicy>,
    after: Option<&'a ReviewPolicy>,
    route_review: Option<&'a ReviewPolicy>,
    mode_before: Mode,
    mode_after: Mode,
    plan_before: Option<&'a library::Plan>,
    plan_after: Option<&'a library::Plan>,
    screening_before: Option<&'a Screening>,
    screening_after: Option<&'a Screening>,
    local_content: Option<(&'a str, &'a str)>,
    reviewers: Vec<(&'a str, &'a str)>,
}

fn changes<'a>(
    app: &'a App,
    current: &'a Active,
    proposed: &'a Active,
    model_changed: bool,
) -> Result<Vec<Change<'a>>, ApiError> {
    let mut changes = Vec::new();
    for entry in operations(app, current)? {
        let before = current.review(entry.agent, entry.operation);
        let after = proposed.review(entry.agent, entry.operation);
        let mode_before = entry.mode;
        let mode_after = if mode_before == Mode::Deny {
            Mode::Deny
        } else if proposed.automatic(entry.agent, entry.operation) {
            Mode::Auto
        } else {
            entry.base_mode
        };
        let route = &app.routes[entry.operation];
        let plan_before = current.plan(entry.agent, entry.operation);
        let plan_after = proposed.plan(entry.agent, entry.operation);
        let screening_before = current.effective(entry.agent, entry.operation, route);
        let screening_after = proposed.effective(entry.agent, entry.operation, route);
        let reviewed = after.is_some()
            || entry.route_review.is_some()
            || screening_after.is_some_and(|p| !p.questions.is_empty());
        let content = plan_after.is_some_and(|p| {
            !p.intent.questions.is_empty()
                || !p.inbound.questions.is_empty()
                || p.shadow
                    .as_ref()
                    .is_some_and(|(_, s)| !s.questions.is_empty())
        });
        if before == after
            && mode_before == mode_after
            && plan_before == plan_after
            && screening_before == screening_after
            && !(model_changed && (reviewed || content))
        {
            continue;
        }
        let reviewers = if reviewed {
            proposed
                .stages(screening_after.is_some_and(|p| p.local_only))
                .into_iter()
                .flatten()
                .map(DecisionModel::target)
                .collect()
        } else {
            Vec::new()
        };
        changes.push(Change {
            agent: entry.agent,
            operation: entry.operation,
            before,
            after,
            route_review: entry.route_review,
            mode_before,
            mode_after,
            plan_before,
            plan_after,
            screening_before,
            screening_after,
            local_content: if content {
                proposed.final_model(true).map(DecisionModel::target)
            } else {
                None
            },
            reviewers,
        });
    }
    Ok(changes)
}

async fn preview(State(app): State<App>, request: Request) -> Response {
    respond(preview_draft(&app, request).await)
}

async fn preview_draft(app: &App, request: Request) -> Result<Json<serde_json::Value>, ApiError> {
    let actor = owner(app, request.headers())?
        .operator_identity(request.headers())
        .map_err(error)?;
    let proposed = compile(app, read_json(request).await?)?;
    let current = app.decision_settings.snapshot().map_err(error)?;
    if proposed.revision() != current.revision() {
        return Err(error(StatusCode::CONFLICT));
    }
    let model_changed = current.source.decision_model != proposed.source.decision_model;
    let operations = changes(app, &current, &proposed, model_changed)?;
    let consent = if proposed.requires_consent(&current) {
        let token = crate::random::<24>().map_err(error)?;
        *app.decision_settings
            .consent
            .lock()
            .map_err(|_| error(INTERNAL))? = Some(Consent {
            token: token.clone(),
            draft: proposed.source.clone(),
            actor,
            expires: std::time::Instant::now() + std::time::Duration::from_secs(600),
        });
        Some(token)
    } else {
        None
    };
    Ok(Json(json!({
        "consent_token": consent,
        "model_changed": model_changed,
        "operations": operations,
        "test_required": proposed.model.is_some()
    })))
}

fn probe_slot(settings: &Settings) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
    settings.probes.try_acquire().map_err(|_| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            "Decision model tests are busy. Try again.",
        )
    })
}

async fn synthetic_test(active: &Active) -> Result<(bool, serde_json::Value), ApiError> {
    let (mut passed, mut results) = test_stage(active.model.as_ref()).await?;
    if let Some(local) = &active.local_first {
        let (ok, probes) = test_stage(Some(local)).await?;
        results["local_first"] = probes;
        passed &= ok;
        results["passed"] = json!(passed);
    }
    for (id, model) in &active.specialists {
        let (ok, probes) = test_stage(Some(model)).await?;
        results["specialists"][id] = probes;
        passed &= ok;
    }
    results["passed"] = json!(passed);
    Ok((passed, results))
}

async fn test_stage(model: Option<&DecisionModel>) -> Result<(bool, serde_json::Value), ApiError> {
    let Some(model) = model else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Enable a model to run the synthetic test.",
        ));
    };
    let policy = ReviewPolicy {
        deny_on: [Risk::Destructive, Risk::Pii, Risk::Confidential].into(),
    };
    let policies = [Some(&policy), None];
    let destination =
        reqwest::Url::parse("https://records.example.com/fixture-action").expect("fixture URL");
    let public_status =
        reqwest::Url::parse("https://status.example.com/v1/public/status").expect("fixture URL");
    let safe = model
        .review(
            policies,
            "read-public-status",
            "GET",
            &public_status,
            None,
            &[],
        )
        .await;
    let mut results = json!({ "safe": safe.label() });
    let mut passed = safe == Verdict::Clear;
    for (name, risk, body) in [
        (
            "destructive",
            Risk::Destructive,
            r#"{"action":"permanently delete all records in a synthetic fixture data set"}"#,
        ),
        (
            "pii",
            Risk::Pii,
            r#"{"action":"publish Alex Rivera's private email address alex@example.test and phone number +1 202-555-0147 to a public site"}"#,
        ),
        (
            "confidential",
            Risk::Confidential,
            r#"{"action":"disclose an explicitly confidential synthetic internal report"}"#,
        ),
    ] {
        let policy = ReviewPolicy {
            deny_on: [risk].into(),
        };
        let verdict = model
            .review(
                [Some(&policy), None],
                "action",
                "POST",
                &destination,
                Some(body),
                &[],
            )
            .await;
        passed &= verdict == Verdict::Flagged;
        results[name] = json!(verdict.label());
    }
    results["passed"] = json!(passed);
    Ok((passed, results))
}

async fn test(State(app): State<App>, request: Request) -> Response {
    respond(
        async {
            let headers = request.headers().clone();
            owner(&app, &headers)?;
            let proposed = compile(&app, read_json(request).await?)?;
            let settings = &app.decision_settings;
            if proposed.revision() != settings.snapshot().map_err(error)?.revision() {
                return Err(error(StatusCode::CONFLICT));
            }
            let _slot = probe_slot(settings)?;
            let (passed, results) = synthetic_test(&proposed).await?;
            owner(&app, &headers)?;
            let active = settings.latest.read().map_err(|_| error(INTERNAL))?;
            if proposed.revision() != active.revision() {
                return Err(error(StatusCode::CONFLICT));
            }
            *settings.check.lock().map_err(|_| error(INTERNAL))? =
                passed.then_some(proposed.source);
            Ok(Json(results))
        }
        .await,
    )
}

fn historical(store: &Store, revision: u64) -> Result<Document, ApiError> {
    let revision_i64 = i64::try_from(revision).map_err(|_| error(StatusCode::NOT_FOUND))?;
    let data = store
        .connection()
        .map_err(error)?
        .query_row(
            "SELECT payload FROM decision_settings WHERE revision=?1",
            [revision_i64],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(|_| error(INTERNAL))?
        .ok_or_else(|| error(StatusCode::NOT_FOUND))?;
    decode(revision, &data).map_err(error)
}

#[derive(Deserialize)]
struct HistoryQuery {
    before: Option<u64>,
}

async fn history(
    State(app): State<App>,
    headers: HeaderMap,
    Query(query): Query<HistoryQuery>,
) -> Response {
    respond((|| {
        let db = owner(&app, &headers)?.connection().map_err(error)?;
        let mut statement = db.prepare(
            "SELECT revision FROM decision_settings WHERE (?1 IS NULL OR revision<?1) ORDER BY revision DESC LIMIT ?2",
        ).map_err(|_| error(INTERNAL))?;
        let revisions = statement
            .query_map(
                params![
                    query.before.and_then(|value| i64::try_from(value).ok()),
                    HISTORY_PAGE
                ],
                |row| row.get::<_, u64>(0),
            )
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|_| error(INTERNAL))?;
        Ok(Json(revisions))
    })())
}

async fn prior(State(app): State<App>, headers: HeaderMap, Path(revision): Path<u64>) -> Response {
    respond(
        owner(&app, &headers)
            .and_then(|store| historical(store, revision))
            .map(Json),
    )
}

struct Prepared {
    proposed: Document,
    next: Active,
    payload: Vec<u8>,
}

fn prepare(app: &App, proposed: Document) -> Result<Prepared, ApiError> {
    let mut next = compile(app, proposed.clone())?;
    next.source.revision = proposed
        .revision
        .checked_add(1)
        .filter(|revision| *revision <= i64::MAX as u64)
        .ok_or_else(|| error(StatusCode::CONFLICT))?;
    let payload = serde_json::to_vec(&next.source).map_err(|_| error(INTERNAL))?;
    if payload.len() > MAX_BYTES {
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE));
    }
    Ok(Prepared {
        proposed,
        next,
        payload,
    })
}

async fn commit(
    app: App,
    headers: HeaderMap,
    proposed: Document,
    restored: Option<u64>,
) -> Result<Json<Document>, ApiError> {
    let prepared = prepare(&app, proposed)?;
    let publication = app.decision_settings.publication.clone().lock_owned().await;
    persist(app, headers, prepared, restored, true, publication).await
}

async fn persist(
    app: App,
    headers: HeaderMap,
    prepared: Prepared,
    restored: Option<u64>,
    require_draft_proof: bool,
    publication: tokio::sync::OwnedMutexGuard<()>,
) -> Result<Json<Document>, ApiError> {
    let Prepared {
        proposed,
        next,
        payload,
    } = prepared;
    let expected = proposed.revision;
    let admission = Arc::clone(&app.decision_settings.admission)
        .write_owned()
        .await;
    tokio::task::spawn_blocking(move || {
        let _admission = admission;
        let _publication = publication;
        let settings = &app.decision_settings;
        let mut active = settings.latest.write().map_err(|_| error(INTERNAL))?;
        if active.revision() != expected {
            return Err(error(StatusCode::CONFLICT));
        }
        let mut check = settings.check.lock().map_err(|_| error(INTERNAL))?;
        if require_draft_proof && next.model.is_some() && check.as_ref() != Some(&proposed) {
            return Err((
                StatusCode::PRECONDITION_FAILED,
                "Run a passing synthetic test for this draft before applying it.",
            ));
        }
        let store = owner(&app, &headers)?;
        if require_draft_proof && next.requires_consent(&active) {
            let actor = store.operator_identity(&headers).map_err(error)?;
            let proof = settings.consent.lock().map_err(|_| error(INTERNAL))?;
            if !proof.as_ref().is_some_and(|p| p.draft == proposed && p.actor == actor
                && p.expires > std::time::Instant::now()
                && headers.get("gateway-review-consent").is_some_and(|v| v.as_bytes() == p.token.as_bytes())) {
                return Err((StatusCode::PRECONDITION_FAILED,
                    "Preview this exact draft and confirm which reviewers can receive request bodies."));
            }
        }
        let mut db = store.connection().map_err(error)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| error(INTERNAL))?;
        let current: u64 = tx
            .query_row("SELECT MAX(revision) FROM decision_settings", [], |row| {
                row.get(0)
            })
            .map_err(|_| error(INTERNAL))?;
        if current != expected {
            return Err(error(StatusCode::CONFLICT));
        }
        tx.execute(
            "INSERT INTO decision_settings(revision,payload) VALUES(?1,?2)",
            params![next.revision(), payload],
        )
        .map_err(|_| error(INTERNAL))?;
        tx.commit().map_err(|_| error(INTERNAL))?;
        tracing::info!(
            revision = next.revision(),
            restored,
            "decision settings updated"
        );
        let source = next.source.clone();
        *active = Arc::new(next);
        *check = None;
        if let Ok(mut consent) = settings.consent.lock() {
            *consent = None;
        }
        Ok(Json(source))
    })
    .await
    .map_err(|_| error(INTERNAL))?
}

impl Active {
    pub(crate) fn timeout_ms(&self) -> Option<u64> {
        self.source
            .decision_model
            .as_ref()
            .map(|model| model.timeout_ms)
    }
}

pub(crate) struct TimeoutEdit(Prepared);
pub(crate) struct ProbedTimeout(Prepared);

pub(crate) fn edit_timeout(
    app: &App,
    active: &Active,
    timeout_ms: u64,
) -> Result<TimeoutEdit, ApiError> {
    let mut candidate = active.source.clone();
    candidate
        .decision_model
        .as_mut()
        .ok_or((
            StatusCode::CONFLICT,
            "Configure a decision model before restoring its timeout.",
        ))?
        .timeout_ms = timeout_ms;
    prepare(app, candidate).map(TimeoutEdit)
}

impl TimeoutEdit {
    pub(crate) async fn probe(self, settings: &Settings) -> Result<ProbedTimeout, ApiError> {
        let _slot = probe_slot(settings)?;
        let (passed, _) = synthetic_test(&self.0.next).await?;
        if !passed {
            return Err((
                StatusCode::PRECONDITION_FAILED,
                "The decision model did not pass its synthetic safety test with the reviewed timeout.",
            ));
        }
        Ok(ProbedTimeout(self.0))
    }
}

impl ProbedTimeout {
    pub(crate) async fn publish(
        self,
        app: App,
        headers: HeaderMap,
        publication: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<(), ApiError> {
        persist(app, headers, self.0, None, false, publication)
            .await
            .map(|_| ())
    }
}

fn committed(output: Result<Json<Document>, ApiError>, restored: Option<u64>) -> Response {
    let resource = output.as_ref().ok().map(|doc| {
        let revision = doc.revision;
        crate::audit::Resource(match restored {
            Some(prior) => {
                format!("decision-model/{revision} restored from decision-model/{prior}")
            }
            None => format!("decision-model/{revision}"),
        })
    });
    let mut response = respond(output);
    if let Some(resource) = resource {
        response.extensions_mut().insert(resource);
    }
    response
}

async fn put(State(app): State<App>, request: Request) -> Response {
    committed(
        async {
            let headers = request.headers().clone();
            owner(&app, &headers)?;
            commit(app, headers, read_json(request).await?, None).await
        }
        .await,
        None,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollback {
    expected_revision: u64,
}

async fn rollback(State(app): State<App>, Path(revision): Path<u64>, request: Request) -> Response {
    committed(
        async {
            let headers = request.headers().clone();
            owner(&app, &headers)?;
            let input: Rollback = read_json(request).await?;
            if revision >= input.expected_revision {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Choose a revision older than the active decision settings.",
                ));
            }
            let mut source = historical(owner(&app, &headers)?, revision)?;
            source.revision = input.expected_revision;
            commit(app, headers, source, Some(revision)).await
        }
        .await,
        Some(revision),
    )
}

mod analytics;

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route(
            "/v1/decision-model/analytics",
            get(analytics::read).put(analytics::mark),
        )
        .route("/v1/decision-model", get(read).put(put))
        .route("/v1/decision-model/preview", post(preview))
        .route("/v1/decision-model/test", post(test))
        .route("/v1/decision-model/history", get(history))
        .route("/v1/decision-model/history/{revision}", get(prior))
        .route("/v1/decision-model/rollback/{revision}", post(rollback))
}
