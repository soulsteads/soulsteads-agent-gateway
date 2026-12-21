use crate::agent_tls::Identity;
use base64::Engine;
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        CallToolResult, Content, Implementation, ListToolsResult, PaginatedRequestParam,
        ServerCapabilities, ServerInfo,
    },
    service::RequestContext,
    tool, tool_router,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

// Match the worker's serialized response cap, including element references.
const MAX_RESPONSE: usize = 32 * 1024;
const MAX_TEXT: usize = 12 * 1024;
const MAX_REF: usize = 128;
const MAX_REFS: usize = 80;
const MAX_INPUT: usize = 4 * 1024;
// Match the worker's body cap: JSON escapes can use six bytes per input byte,
// and the envelope also carries an operation and an element reference.
const MAX_WORKER_REQUEST: usize = 25 * 1024;
const BROWSER_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowserConfig {
    workloads: HashMap<String, Workload>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Workload {
    #[serde(deserialize_with = "deserialize_site_id")]
    site_id: String,
    worker_socket: Option<PathBuf>,
    signed_in_read: Option<String>,
    #[serde(default)]
    inspect_only: bool,
}

impl Workload {
    fn permits_tool(&self, tool: &str) -> bool {
        if self.signed_in_read.is_some() {
            tool == "signed_in_read"
        } else if self.inspect_only {
            matches!(tool, "open" | "snapshot" | "close")
        } else {
            matches!(tool, "open" | "snapshot" | "click" | "type" | "close")
        }
    }
}

fn deserialize_site_id<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    let site_id = String::deserialize(de)?;
    if site_id.is_empty()
        || site_id.len() > 64
        || !site_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(serde::de::Error::custom(
            "site_id must be a bounded opaque identifier",
        ));
    }
    Ok(site_id)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerRequest {
    op: WorkerOp,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkerOp {
    Open,
    Snapshot,
    Click,
    Type,
    Close,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerResponse {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    refs: Option<Vec<ElementRef>>,
    #[serde(default)]
    closed: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ElementRef {
    #[serde(rename = "ref")]
    reference: String,
    role: String,
    name: String,
}

#[derive(Clone)]
pub(crate) struct BrowserService {
    config: Arc<BrowserConfig>,
    app: Option<crate::App>,
    sessions: Arc<Mutex<HashMap<String, Binding>>>,
    worker_lock: Arc<tokio::sync::Mutex<()>>,
}

struct Binding {
    workload: String,
    fingerprint: [u8; 32],
    grant_revision: i64,
    expires: Instant,
    socket: PathBuf,
}

impl BrowserService {
    pub(crate) fn new(config: Arc<BrowserConfig>, app: Option<crate::App>) -> Self {
        Self {
            config,
            app,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            worker_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
    async fn admit(
        &self,
        identity: &Identity,
    ) -> Result<(tokio::sync::RwLockReadGuard<'_, ()>, i64), McpError> {
        let app = self.app.as_ref().ok_or_else(denied)?;
        let gate = app.browser_access_gate.read().await;
        let agent = identity.agent.as_ref();
        let _identity = identity.hold(agent).map_err(|_| denied())?;
        app.require_workload_active(agent).map_err(|_| denied())?;
        let store = app.accounts.as_deref().ok_or_else(denied)?;
        let site = self.config.site_for(agent).ok_or_else(denied)?;
        let revision =
            crate::browser_access::require(store, identity, site).map_err(|_| denied())?;
        Ok((gate, revision))
    }
    fn slot(&self) -> Result<tokio::sync::OwnedMutexGuard<()>, McpError> {
        self.worker_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| denied())
    }
    fn workload(&self, identity: &Identity) -> Result<Workload, McpError> {
        identity
            .hold(identity.agent.as_ref())
            .map_err(|_| denied())?;
        self.config
            .workloads
            .get(identity.agent.as_ref())
            .filter(|slot| slot.worker_socket.is_some())
            .cloned()
            .ok_or_else(denied)
    }
    async fn call_worker(
        &self,
        workload: &Workload,
        request: WorkerRequest,
    ) -> Result<WorkerResponse, McpError> {
        let body = serde_json::to_vec(&request).map_err(|_| denied())?;
        if body.len() > MAX_WORKER_REQUEST {
            return Err(denied());
        }
        let client = reqwest_unix::Client::builder()
            .unix_socket(workload.worker_socket.clone().ok_or_else(denied)?)
            .no_proxy()
            .redirect(reqwest_unix::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| denied())?;
        let response = client
            .post("http://localhost/v1/control")
            .header(reqwest_unix::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| denied())?;
        if !response.status().is_success() {
            return Err(denied());
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE as u64)
        {
            return Err(denied());
        }
        if response
            .headers()
            .get(reqwest_unix::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|v| v.split(';').next() != Some("application/json"))
        {
            return Err(denied());
        }
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
            let chunk = chunk.map_err(|_| denied())?;
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE {
                return Err(denied());
            }
            bytes.extend_from_slice(&chunk);
        }
        let parsed: WorkerResponse = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        if parsed.text.as_ref().is_some_and(|s| s.len() > MAX_TEXT)
            || parsed.refs.as_ref().is_some_and(|refs| {
                refs.len() > MAX_REFS
                    || refs.iter().any(|r| {
                        r.reference.len() > MAX_REF || r.role.len() > 64 || r.name.len() > 512
                    })
            })
        {
            return Err(denied());
        }
        match request.op {
            WorkerOp::Close
                if parsed.closed != Some(true)
                    || parsed.text.is_some()
                    || parsed.refs.is_some() =>
            {
                return Err(denied());
            }
            WorkerOp::Close => {}
            _ if parsed.closed.is_some() || parsed.text.is_none() || parsed.refs.is_none() => {
                return Err(denied());
            }
            _ => {}
        }
        Ok(parsed)
    }
    fn bind(
        &self,
        identity: &Identity,
        socket: PathBuf,
        grant_revision: i64,
    ) -> Result<String, McpError> {
        let mut id = [0u8; 24];
        getrandom::fill(&mut id).map_err(|_| denied())?;
        let browser_id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id);
        let mut sessions = self.sessions.lock().map_err(|_| denied())?;
        sessions.retain(|_, binding| {
            binding.expires > Instant::now()
                && (binding.fingerprint != identity.fingerprint()
                    || binding.grant_revision == grant_revision)
        });
        if sessions.len() >= 64
            || sessions
                .values()
                .any(|binding| binding.workload == identity.agent.as_ref())
        {
            return Err(denied());
        }
        sessions.insert(
            browser_id.clone(),
            Binding {
                workload: identity.agent.to_string(),
                fingerprint: identity.fingerprint(),
                grant_revision,
                expires: Instant::now() + BROWSER_TTL,
                socket,
            },
        );
        Ok(browser_id)
    }
    fn unbind(&self, id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(id);
        }
    }
    fn binding(
        &self,
        id: &str,
        identity: &Identity,
        grant_revision: i64,
        close_only: bool,
    ) -> Result<Binding, McpError> {
        if id.len() > 64 {
            return Err(denied());
        }
        identity
            .hold(identity.agent.as_ref())
            .map_err(|_| denied())?;
        let sessions = self.sessions.lock().map_err(|_| denied())?;
        let binding = sessions
            .get(id)
            .filter(|binding| {
                (close_only || binding.expires > Instant::now())
                    && binding.workload == identity.agent.as_ref()
                    && binding.fingerprint == identity.fingerprint()
                    && binding.grant_revision == grant_revision
            })
            .ok_or_else(denied)?;
        Ok(Binding {
            workload: binding.workload.clone(),
            fingerprint: binding.fingerprint,
            grant_revision: binding.grant_revision,
            expires: binding.expires,
            socket: binding.socket.clone(),
        })
    }
}

impl BrowserConfig {
    pub(crate) fn site_for(&self, workload: &str) -> Option<&str> {
        self.workloads
            .get(workload)
            .map(|slot| slot.site_id.as_str())
    }
    pub(crate) fn validate(&self, app: &crate::App) -> Result<(), &'static str> {
        for (workload, slot) in &self.workloads {
            let routes = app.agents.get(workload).ok_or("unknown browser workload")?;
            if let Some(name) = &slot.signed_in_read
                && (!routes.contains(name) || !app.routes.get(name).is_some_and(signed_in_route))
            {
                return Err(
                    "signed-in browser reads require an allowed fixed GET route with a vault login form and response contract",
                );
            }
        }
        Ok(())
    }
    pub(crate) fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file() || metadata.len() > 32 * 1024 {
            return Err("browser config must be a small regular file".into());
        }
        let config: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        if config.workloads.is_empty()
            || config.workloads.len() > 64
            || config
                .workloads
                .values()
                .any(|w| match (&w.worker_socket, &w.signed_in_read) {
                    (Some(socket), None) => !socket.is_absolute(),
                    (None, Some(route)) => w.inspect_only || !crate::valid_name(route),
                    _ => true,
                })
            || {
                let mut sockets = std::collections::HashSet::new();
                config
                    .workloads
                    .values()
                    .filter_map(|w| w.worker_socket.as_ref())
                    .any(|socket| !sockets.insert(socket))
            }
        {
            return Err("browser workloads require either a distinct absolute worker socket or one signed-in read".into());
        }
        Ok(config)
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct OpenInput {
    site_id: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct BrowserInput {
    browser_id: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ElementInput {
    browser_id: String,
    element_ref: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TypeInput {
    browser_id: String,
    element_ref: String,
    text: String,
}

fn signed_in_route(route: &crate::policy::Route) -> bool {
    route.method == axum::http::Method::GET
        && route.domain_allowed
        && route.data_policy.response.is_some()
        && route.data_policy.request.is_none()
        && route
            .managed_credential
            .as_ref()
            .is_some_and(crate::credentials::Managed::is_vault_form)
        && route.connection_operation.is_none()
        && route.web_broker.is_none()
        && route.oauth_provider.is_none()
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SignedInInput {}

#[derive(Clone)]
pub(crate) struct Tools {
    service: BrowserService,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl Tools {
    pub(crate) fn new(service: BrowserService) -> Self {
        Self {
            service,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        description = "Sign in privately and run the one approved read-only web operation. Returns only the route's contracted data, never a browser handle or credentials."
    )]
    async fn signed_in_read(
        &self,
        Parameters(_input): Parameters<SignedInInput>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let identity = caller(&ctx)?;
        let (_grant, revision) = self.service.admit(&identity).await?;
        let slot = self
            .service
            .config
            .workloads
            .get(identity.agent.as_ref())
            .ok_or_else(denied)?;
        let name = slot.signed_in_read.as_deref().ok_or_else(denied)?;
        let app = self.service.app.as_ref().ok_or_else(denied)?;
        if !app.routes.get(name).is_some_and(signed_in_route) {
            return Err(denied());
        }
        let value = crate::browser_read::execute(app, &identity, name, &slot.site_id, revision)
            .await
            .map_err(|_| denied())?;
        Ok(output(value))
    }

    #[tool(description = "Open the one preconfigured site for this workload")]
    async fn open(
        &self,
        Parameters(input): Parameters<OpenInput>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let identity = caller(&ctx)?;
        let _slot = self.service.slot()?;
        let (_grant, revision) = self.service.admit(&identity).await?;
        let workload = self.service.workload(&identity)?;
        if input.site_id != workload.site_id {
            return Err(denied());
        }
        let browser_id = self.service.bind(
            &identity,
            workload.worker_socket.clone().ok_or_else(denied)?,
            revision,
        )?;
        identity
            .hold(identity.agent.as_ref())
            .map_err(|_| denied())?;
        let result = match self
            .service
            .call_worker(
                &workload,
                WorkerRequest {
                    op: WorkerOp::Open,
                    reference: None,
                    text: None,
                },
            )
            .await
        {
            Ok(result) => result,
            Err(error) => {
                self.service.unbind(&browser_id);
                return Err(error);
            }
        };
        Ok(output(
            json!({"browser_id": browser_id, "text": result.text.unwrap_or_default(), "refs": result.refs.unwrap_or_default()}),
        ))
    }
    #[tool(description = "Read the bounded visible page snapshot")]
    async fn snapshot(
        &self,
        Parameters(input): Parameters<BrowserInput>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let identity = caller(&ctx)?;
        let _slot = self.service.slot()?;
        let (_grant, revision) = self.service.admit(&identity).await?;
        let binding = self
            .service
            .binding(&input.browser_id, &identity, revision, false)?;
        identity
            .hold(identity.agent.as_ref())
            .map_err(|_| denied())?;
        let result = self
            .service
            .call_worker(
                &Workload {
                    site_id: String::new(),
                    worker_socket: Some(binding.socket),
                    signed_in_read: None,
                    inspect_only: false,
                },
                WorkerRequest {
                    op: WorkerOp::Snapshot,
                    reference: None,
                    text: None,
                },
            )
            .await?;
        Ok(output(
            json!({"text": result.text.unwrap_or_default(), "refs": result.refs.unwrap_or_default()}),
        ))
    }
    #[tool(description = "Click a discovered element reference")]
    async fn click(
        &self,
        Parameters(input): Parameters<ElementInput>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        validate_ref(&input.element_ref)?;
        let identity = caller(&ctx)?;
        let _slot = self.service.slot()?;
        let (_grant, revision) = self.service.admit(&identity).await?;
        let binding = self
            .service
            .binding(&input.browser_id, &identity, revision, false)?;
        identity
            .hold(identity.agent.as_ref())
            .map_err(|_| denied())?;
        let result = self
            .service
            .call_worker(
                &Workload {
                    site_id: String::new(),
                    worker_socket: Some(binding.socket),
                    signed_in_read: None,
                    inspect_only: false,
                },
                WorkerRequest {
                    op: WorkerOp::Click,
                    reference: Some(input.element_ref),
                    text: None,
                },
            )
            .await?;
        Ok(output(
            json!({"text":result.text.unwrap_or_default(),"refs":result.refs.unwrap_or_default()}),
        ))
    }
    #[tool(
        name = "type",
        description = "Type bounded plain text into a discovered element reference"
    )]
    async fn type_text(
        &self,
        Parameters(input): Parameters<TypeInput>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        validate_ref(&input.element_ref)?;
        if input.text.len() > MAX_INPUT {
            return Err(denied());
        }
        let identity = caller(&ctx)?;
        let _slot = self.service.slot()?;
        let (_grant, revision) = self.service.admit(&identity).await?;
        let binding = self
            .service
            .binding(&input.browser_id, &identity, revision, false)?;
        identity
            .hold(identity.agent.as_ref())
            .map_err(|_| denied())?;
        let result = self
            .service
            .call_worker(
                &Workload {
                    site_id: String::new(),
                    worker_socket: Some(binding.socket),
                    signed_in_read: None,
                    inspect_only: false,
                },
                WorkerRequest {
                    op: WorkerOp::Type,
                    reference: Some(input.element_ref),
                    text: Some(input.text),
                },
            )
            .await?;
        Ok(output(
            json!({"text":result.text.unwrap_or_default(),"refs":result.refs.unwrap_or_default()}),
        ))
    }
    #[tool(description = "Close this workload browser slot")]
    async fn close(
        &self,
        Parameters(input): Parameters<BrowserInput>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let identity = caller(&ctx)?;
        let _slot = self.service.slot()?;
        let (_grant, revision) = self.service.admit(&identity).await?;
        let binding = self
            .service
            .binding(&input.browser_id, &identity, revision, true)?;
        identity
            .hold(identity.agent.as_ref())
            .map_err(|_| denied())?;
        let result = self
            .service
            .call_worker(
                &Workload {
                    site_id: String::new(),
                    worker_socket: Some(binding.socket),
                    signed_in_read: None,
                    inspect_only: false,
                },
                WorkerRequest {
                    op: WorkerOp::Close,
                    reference: None,
                    text: None,
                },
            )
            .await?;
        if result.closed != Some(true) {
            return Err(denied());
        }
        self.service
            .sessions
            .lock()
            .map_err(|_| denied())?
            .remove(&input.browser_id);
        Ok(output(json!({"closed":true})))
    }
}

impl ServerHandler for Tools {
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParam,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let identity = caller(&ctx)?;
        let workload = self
            .service
            .config
            .workloads
            .get(identity.agent.as_ref())
            .ok_or_else(denied)?;
        if !workload.permits_tool(&request.name) {
            return Err(denied());
        }
        let call = rmcp::handler::server::tool::ToolCallContext::new(self, request, ctx);
        self.tool_router.call(call).await
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParam>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let identity = caller(&ctx)?;
        let workload = self
            .service
            .config
            .workloads
            .get(identity.agent.as_ref())
            .ok_or_else(denied)?;
        let tools = self
            .tool_router
            .list_all()
            .into_iter()
            .filter(|tool| workload.permits_tool(&tool.name))
            .collect();
        Ok(ListToolsResult {
            tools,
            next_cursor: None,
        })
    }
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            protocol_version: rmcp::model::ProtocolVersion::V_2025_03_26,
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            server_info: Implementation {
                name: "soulsteads-gateway-browser".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                title: None,
                website_url: None,
                icons: None,
            },
            instructions: None,
        }
    }
}

fn caller(ctx: &RequestContext<RoleServer>) -> Result<Identity, McpError> {
    let parts = ctx
        .extensions
        .get::<axum::http::request::Parts>()
        .ok_or_else(denied)?;
    parts
        .extensions
        .get::<Identity>()
        .cloned()
        .ok_or_else(denied)
}
fn validate_ref(reference: &str) -> Result<(), McpError> {
    if reference.is_empty()
        || reference.len() > MAX_REF
        || !reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
    {
        Err(denied())
    } else {
        Ok(())
    }
}
fn output(value: Value) -> CallToolResult {
    CallToolResult::success(vec![Content::text(value.to_string())])
}
fn denied() -> McpError {
    McpError::invalid_request("browser request denied", None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn busy_browser_slot_fails_fast_without_queueing() {
        let service = BrowserService::new(
            Arc::new(BrowserConfig {
                workloads: HashMap::new(),
            }),
            None,
        );
        let held = service.slot().unwrap();
        assert!(service.slot().is_err());
        drop(held);
        assert!(service.slot().is_ok());
    }

    #[test]
    fn worker_wire_request_rejects_caller_supplied_urls_and_unknown_fields() {
        assert!(serde_json::from_value::<WorkerRequest>(json!({"op":"open"})).is_ok());
        assert!(
            serde_json::from_value::<WorkerRequest>(
                json!({"op":"open","url":"https://example.test"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<WorkerRequest>(
                json!({"op":"navigate","url":"https://example.test"})
            )
            .is_err()
        );
        assert_eq!(
            serde_json::to_value(WorkerRequest {
                op: WorkerOp::Click,
                reference: Some("r-1".into()),
                text: None
            })
            .unwrap(),
            json!({"op":"click","ref":"r-1"})
        );
    }

    #[test]
    fn browser_config_fails_closed_for_unknown_fields_and_bad_site_ids() {
        assert!(
            serde_json::from_value::<BrowserConfig>(json!({"workloads":{},"enabled":true}))
                .is_err()
        );
        assert!(serde_json::from_value::<BrowserConfig>(json!({"workloads":{"agent":{"site_id":"https://example.test","worker_socket":"/run/worker.sock"}}})).is_err());
    }

    #[test]
    fn inspect_only_hides_and_rejects_interactive_tools() {
        let config: BrowserConfig = serde_json::from_value(json!({"workloads": {
            "computer": {"site_id":"report","worker_socket":"/run/computer.sock","inspect_only":true},
            "interactive": {"site_id":"fixture","worker_socket":"/run/fixture.sock"},
            "signed-in": {"site_id":"private","signed_in_read":"read-status"}
        }})).unwrap();
        let inspect = &config.workloads["computer"];
        let interactive = &config.workloads["interactive"];
        let signed_in = &config.workloads["signed-in"];
        for tool in ["open", "snapshot", "close"] {
            assert!(inspect.permits_tool(tool));
            assert!(interactive.permits_tool(tool));
            assert!(!signed_in.permits_tool(tool));
        }
        for tool in ["click", "type"] {
            assert!(!inspect.permits_tool(tool));
            assert!(interactive.permits_tool(tool));
            assert!(!signed_in.permits_tool(tool));
        }
        for tool in ["signed_in_read", "guest_run", "browser_navigate"] {
            assert!(!inspect.permits_tool(tool));
            assert!(!interactive.permits_tool(tool));
        }
        assert!(signed_in.permits_tool("signed_in_read"));
    }

    #[tokio::test]
    async fn worker_control_uses_the_fixed_unix_http_protocol() {
        let socket =
            std::env::temp_dir().join(format!("gateway-browser-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let app = Router::new().route(
            "/v1/control",
            post(move |Json(request): Json<WorkerRequest>| {
                let observed = observed.clone();
                async move {
                    assert_eq!(
                        request,
                        WorkerRequest {
                            op: WorkerOp::Click,
                            reference: Some("submit-1".into()),
                            text: None
                        }
                    );
                    observed.fetch_add(1, Ordering::SeqCst);
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        Json(json!({"text":"Done","refs":[]})),
                    )
                }
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let service = BrowserService::new(
            Arc::new(BrowserConfig {
                workloads: HashMap::new(),
            }),
            None,
        );
        let result = service
            .call_worker(
                &Workload {
                    site_id: "pinned".into(),
                    worker_socket: Some(socket.clone()),
                    signed_in_read: None,
                    inspect_only: false,
                },
                WorkerRequest {
                    op: WorkerOp::Click,
                    reference: Some("submit-1".into()),
                    text: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(result.text.as_deref(), Some("Done"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        server.abort();
        let _ = std::fs::remove_file(socket);
    }
}
