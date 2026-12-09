//! Additional restrictions on configured routes; these rules never choose an upstream.
use crate::{
    App, no_store,
    operators::Role,
    policy::{Agents, Route},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
};

const MAX_BYTES: usize = 96 * 1024;
const MAX_GROUPS: usize = 32;
const MAX_RULES_PER_GROUP: usize = 32;
const MAX_TOTAL_RULES: usize = 128;
const MAX_PATTERN: usize = 256;
const REGEX_LIMIT: usize = 64 * 1024;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    revision: u64,
    default: Option<RuleSet>,
    agents: BTreeMap<String, RuleSet>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Allowlist,
    Denylist,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuleSet {
    mode: Mode,
    rules: Vec<Rule>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Allow,
    Deny,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    action: Action,
    #[serde(default)]
    methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
}

struct CompiledRule {
    action: Action,
    methods: HashSet<Method>,
    host: Option<Regex>,
    path: Option<Regex>,
}

struct CompiledSet {
    mode: Mode,
    rules: Vec<CompiledRule>,
}

#[derive(Default)]
pub(crate) struct Active {
    source: Document,
    default: Option<CompiledSet>,
    agents: BTreeMap<String, CompiledSet>,
}

fn pattern(source: &Option<String>) -> Result<Option<Regex>, &'static str> {
    let Some(source) = source else {
        return Ok(None);
    };
    if source.is_empty() || source.len() > MAX_PATTERN || source.chars().any(char::is_control) {
        return Err("an invalid length or control characters. Use 1–256 bytes.");
    }
    let compile = |s: &str| {
        RegexBuilder::new(s)
            .size_limit(REGEX_LIMIT)
            .dfa_size_limit(REGEX_LIMIT)
            .nest_limit(32)
            .build()
            .map_err(|_| "an invalid or over-complex regex.")
    };
    // Validate the unwrapped expression so input cannot escape the full-match group.
    compile(source)?;
    compile(&format!(r"\A(?:{source})\z")).map(Some)
}

impl CompiledRule {
    fn compile(raw: &Rule) -> Result<Self, String> {
        let mut methods = HashSet::new();
        for token in &raw.methods {
            let method = match token.as_str() {
                "GET" => Method::GET,
                "POST" => Method::POST,
                "PUT" => Method::PUT,
                "PATCH" => Method::PATCH,
                "DELETE" => Method::DELETE,
                "HEAD" => Method::HEAD,
                "OPTIONS" => Method::OPTIONS,
                _ => return Err("unsupported HTTP method".into()),
            };
            if !methods.insert(method) {
                return Err("duplicate HTTP method".into());
            }
        }
        Ok(Self {
            action: raw.action,
            methods,
            host: pattern(&raw.host).map_err(|error| format!("Host pattern has {error}"))?,
            path: pattern(&raw.path).map_err(|error| format!("Path pattern has {error}"))?,
        })
    }

    fn matches(&self, method: &Method, host: &str, path: &str) -> bool {
        (self.methods.is_empty() || self.methods.contains(method))
            && self.host.as_ref().is_none_or(|p| p.is_match(host))
            && self.path.as_ref().is_none_or(|p| p.is_match(path))
    }
}

impl CompiledSet {
    fn compile(set: &RuleSet, label: &str) -> Result<Self, String> {
        if set.rules.len() > MAX_RULES_PER_GROUP {
            return Err(format!("{label} exceeds {MAX_RULES_PER_GROUP} rules."));
        }
        Ok(Self {
            mode: set.mode.clone(),
            rules: set
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| {
                    CompiledRule::compile(rule)
                        .map_err(|error| format!("{label}, rule {}. {error}", index + 1))
                })
                .collect::<Result<_, _>>()?,
        })
    }

    fn permits(&self, method: &Method, host: &str, path: &str) -> bool {
        let mut allowed = matches!(self.mode, Mode::Denylist);
        for rule in &self.rules {
            if rule.matches(method, host, path) {
                if rule.action == Action::Deny {
                    return false;
                }
                allowed = true;
            }
        }
        allowed
    }
}

impl Active {
    fn compile(source: Document, agents: &Agents) -> Result<Self, String> {
        if source.agents.len() > MAX_GROUPS {
            return Err("too many agent rule sets".into());
        }
        if source.agents.keys().any(|key| !agents.contains_key(key)) {
            return Err("agent rule set names an unknown agent".into());
        }
        if source
            .agents
            .values()
            .chain(&source.default)
            .map(|set| set.rules.len())
            .sum::<usize>()
            > MAX_TOTAL_RULES
        {
            return Err("too many rules overall".into());
        }
        Ok(Self {
            default: source
                .default
                .as_ref()
                .map(|set| CompiledSet::compile(set, "Default policy"))
                .transpose()?,
            agents: source
                .agents
                .iter()
                .map(|(name, set)| {
                    CompiledSet::compile(set, &format!("Agent {name}")).map(|v| (name.clone(), v))
                })
                .collect::<Result<_, _>>()?,
            source,
        })
    }

    pub(crate) fn load(
        store: &crate::operators::Store,
        agents: &Agents,
    ) -> Result<Self, &'static str> {
        let Some((revision, body)) = store
            .load_rules()
            .map_err(|_| "cannot read stored request rules")?
        else {
            return Ok(Self::default());
        };
        if body.len() > MAX_BYTES {
            return Err("stored request rules exceed size limit");
        }
        let source: Document =
            serde_json::from_slice(&body).map_err(|_| "invalid stored request rules")?;
        if revision == 0 || revision != source.revision {
            return Err("stored request rules revision mismatch");
        }
        Self::compile(source, agents)
            .map_err(|_| "stored request rules are incompatible with the configured agents")
    }

    pub(crate) fn revision(&self) -> u64 {
        self.source.revision
    }

    fn permits_target(&self, agent: &str, method: &Method, host: &str, path: &str) -> bool {
        self.default
            .as_ref()
            .is_none_or(|s| s.permits(method, host, path))
            && self
                .agents
                .get(agent)
                .is_none_or(|s| s.permits(method, host, path))
    }

    pub(crate) fn permits(&self, agent: &str, route: &Route) -> bool {
        route
            .url
            .host_str()
            .is_some_and(|host| self.permits_target(agent, &route.method, host, route.url.path()))
    }
}

type ApiError = (StatusCode, Cow<'static, str>);
fn error(status: StatusCode) -> ApiError {
    (
        status,
        match status {
            StatusCode::CONFLICT => "Rules changed since they were loaded. Refresh and try again.",
            StatusCode::FORBIDDEN => "An owner role is required to edit rules.",
            _ => "Request rules are unavailable.",
        }
        .into(),
    )
}
fn respond(out: Result<impl IntoResponse, ApiError>) -> Response {
    no_store(match out {
        Ok(data) => data.into_response(),
        Err((status, message)) => {
            (status, Json(serde_json::json!({"error":message}))).into_response()
        }
    })
}

async fn read(State(app): State<App>, headers: HeaderMap) -> Response {
    respond((|| {
        app.authorize_view(&headers).map_err(error)?;
        let active = app
            .request_rules
            .read()
            .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR))?;
        Ok(Json(active.source.clone()))
    })())
}

async fn put(State(app): State<App>, request: axum::extract::Request) -> Response {
    revision_reply(write(app, request).await, None)
}

fn revision_reply(output: Result<Json<Document>, ApiError>, restored: Option<u64>) -> Response {
    let resource = output.as_ref().ok().map(|doc| {
        let revision = doc.revision;
        crate::audit::Resource(match restored {
            Some(prior) => format!("rules/{revision} restored from rules/{prior}"),
            None => format!("rules/{revision}"),
        })
    });
    let mut response = respond(output);
    if let Some(resource) = resource {
        response.extensions_mut().insert(resource);
    }
    response
}

fn managed_owner<'a>(
    app: &'a App,
    headers: &HeaderMap,
) -> Result<&'a crate::operators::Store, ApiError> {
    let store = app
        .accounts
        .as_deref()
        .ok_or_else(|| error(StatusCode::NOT_FOUND))?;
    store.require(headers, Role::Owner).map_err(error)?;
    Ok(store)
}

async fn read_json<T: serde::de::DeserializeOwned>(
    request: axum::extract::Request,
) -> Result<T, ApiError> {
    if !crate::is_json(request.headers()) {
        return Err(error(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    let bytes = crate::read_body(request.into_body(), MAX_BYTES)
        .await
        .map_err(error)?;
    serde_json::from_slice(&bytes)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid rules document.".into()))
}

async fn write(app: App, request: axum::extract::Request) -> Result<Json<Document>, ApiError> {
    let headers = request.headers().clone();
    managed_owner(&app, &headers)?;
    let proposed: Document = read_json(request).await?;
    commit(app, headers, proposed).await
}

async fn commit(
    app: App,
    headers: HeaderMap,
    mut proposed: Document,
) -> Result<Json<Document>, ApiError> {
    let expected = proposed.revision;
    proposed.revision = expected
        .checked_add(1)
        .filter(|x| *x <= i64::MAX as u64)
        .ok_or_else(|| error(StatusCode::CONFLICT))?;
    let active = Active::compile(proposed, &app.agents)
        .map_err(|message| (StatusCode::BAD_REQUEST, message.into()))?;
    let payload =
        serde_json::to_vec(&active.source).map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR))?;
    if payload.len() > MAX_BYTES {
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE));
    }
    tokio::task::spawn_blocking(move || {
        let mut guard = app
            .request_rules
            .write()
            .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR))?;
        if guard.source.revision != expected {
            return Err(error(StatusCode::CONFLICT));
        }
        let store = managed_owner(&app, &headers)?;
        let committed = store.save_rules(expected, &payload).map_err(error)?;
        if committed != active.source.revision {
            return Err(error(StatusCode::INTERNAL_SERVER_ERROR));
        }
        let visible = active.source.clone();
        *guard = active;
        tracing::info!(revision = committed, "request rules updated");
        Ok(Json(visible))
    })
    .await
    .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR))?
}

#[derive(Serialize)]
struct Impact {
    agent: String,
    operation: String,
    rules_permit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    consequential: Option<crate::governance::Consequential>,
}

async fn validate(State(app): State<App>, request: axum::extract::Request) -> Response {
    respond(
        async {
            managed_owner(&app, request.headers())?;
            let proposed: Document = read_json(request).await?;
            let candidate = Active::compile(proposed, &app.agents)
                .map_err(|message| (StatusCode::BAD_REQUEST, message.into()))?;
            let current = app
                .request_rules
                .read()
                .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR))?;
            if current.revision() != candidate.revision() {
                return Err(error(StatusCode::CONFLICT));
            }
            let mut changes = Vec::new();
            for (agent, operations) in app.agents.iter() {
                for operation in operations {
                    let Some(route) = app.routes.get(operation) else {
                        continue;
                    };
                    let permitted = candidate.permits(agent, route);
                    if permitted != current.permits(agent, route) {
                        changes.push(Impact {
                            agent: agent.clone(),
                            operation: operation.clone(),
                            rules_permit: permitted,
                            consequential: route.consequential.clone(),
                        });
                    }
                }
            }
            changes
                .sort_unstable_by(|a, b| (&a.agent, &a.operation).cmp(&(&b.agent, &b.operation)));
            Ok(Json(changes))
        }
        .await,
    )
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
        let store = managed_owner(&app, &headers)?;
        let revisions = store.rule_revisions(query.before).map_err(error)?;
        Ok(Json(revisions))
    })())
}

fn load_historical(store: &crate::operators::Store, revision: u64) -> Result<Document, ApiError> {
    if revision == 0 {
        return Ok(Document::default());
    }
    let data = store.historical_rules(revision).map_err(error)?;
    let source: Document =
        serde_json::from_slice(&data).map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR))?;
    if source.revision != revision {
        return Err(error(StatusCode::INTERNAL_SERVER_ERROR));
    }
    Ok(source)
}

async fn historical(
    State(app): State<App>,
    headers: HeaderMap,
    Path(revision): Path<u64>,
) -> Response {
    respond((|| {
        let store = managed_owner(&app, &headers)?;
        load_historical(store, revision).map(Json)
    })())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollback {
    expected_revision: u64,
}

async fn rollback(
    State(app): State<App>,
    Path(revision): Path<u64>,
    request: axum::extract::Request,
) -> Response {
    revision_reply(
        async {
            let headers = request.headers().clone();
            managed_owner(&app, &headers)?;
            let input: Rollback = read_json(request).await?;
            if revision >= input.expected_revision {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Choose a revision older than the active policy.".into(),
                ));
            }
            let mut proposed = load_historical(managed_owner(&app, &headers)?, revision)?;
            proposed.revision = input.expected_revision;
            commit(app, headers, proposed).await
        }
        .await,
        Some(revision),
    )
}

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/v1/rules", get(read).put(put))
        .route("/v1/rules/validate", axum::routing::post(validate))
        .route("/v1/rules/history", get(history))
        .route("/v1/rules/history/{revision}", get(historical))
        .route(
            "/v1/rules/rollback/{revision}",
            axum::routing::post(rollback),
        )
        .layer(DefaultBodyLimit::max(MAX_BYTES))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn compile(data: serde_json::Value) -> Result<Active, String> {
        Active::compile(
            serde_json::from_value(data).unwrap(),
            &Agents::from([("reader".into(), HashSet::new())]),
        )
    }

    #[test]
    fn matches_exact_host_and_path_with_global_and_agent_deny_precedence() {
        let active = compile(json!({"revision":0,"default":{"mode":"allowlist","rules":[
            {"action":"allow","methods":["GET", "PUT"],"host":"api[.]example[.]com","path":"/v1/items/[0-9]+"},
            {"action":"deny","methods":["PUT"],"path":"/v1/items/42"}
        ]},"agents":{"reader":{"mode":"denylist","rules":[{"action":"deny","methods":["GET"],"path":"/v1/items/7"}]}}})).unwrap();
        let check = |method, host, path| active.permits_target("reader", &method, host, path);
        assert!(check(Method::GET, "api.example.com", "/v1/items/8"));
        assert!(check(Method::PUT, "api.example.com", "/v1/items/8"));
        assert!(!check(Method::POST, "api.example.com", "/v1/items/8"));
        assert!(!check(Method::PUT, "api.example.com", "/v1/items/42"));
        assert!(!check(Method::GET, "api.example.com", "/v1/items/7"));
        assert!(!check(
            Method::GET,
            "api.example.com.evil.test",
            "/v1/items/8"
        ));
        assert!(!check(Method::GET, "api.example.com", "/v1/items/8/extra"));
    }

    #[test]
    fn malformed_regex_methods_and_unknown_agents_fail_validation() {
        for rule in [
            json!({"action":"deny","path":"(/bad"}),
            json!({"action":"deny","methods":["CONNECT"]}),
            json!({"action":"allow","path":"a)|anything(?:b"}),
        ] {
            assert!(
                compile(
                    json!({"revision":0,"default":{"mode":"denylist","rules":[rule]},"agents":{}})
                )
                .is_err()
            );
        }
        assert!(compile(json!({"revision":0,"default":null,"agents":{"unknown":{"mode":"denylist","rules":[]}}})).is_err());
    }
}
