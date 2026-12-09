use crate::{
    App, error_response, no_store,
    openbao::{Client as Bao, Reference},
    policy::{valid_name, validate_target},
    provider_http::{UNAVAILABLE, json, sensitive},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Form, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, MutexGuard};

const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
const BAD_REQUEST: StatusCode = StatusCode::BAD_REQUEST;
const PENDING_TTL: Duration = Duration::from_secs(300);
const MAX_ACCESS_TTL: u64 = 3600;
const MAX_PROVIDERS: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    introspection_endpoint: String,
    revocation_endpoint: String,
    redirect_uri: String,
    audience: String,
    scopes: HashSet<String>,
    client_id: String,
    client_secret: Reference,
}

pub(crate) type Providers = HashMap<String, Provider>;

pub(crate) struct Provider {
    issuer: Url,
    authorization_endpoint: Url,
    token_endpoint: Url,
    introspection_endpoint: Url,
    revocation_endpoint: Url,
    redirect_uri: Url,
    audience: Url,
    scopes: HashSet<String>,
    scope: String,
    client_id: String,
    client_secret: Reference,
    enrollment: Mutex<Enrollment>,
}

struct Pending {
    state: String,
    verifier: String,
    deadline: Instant,
}

#[derive(Default)]
struct Enrollment {
    pending: Option<Pending>,
    tokens: Option<Tokens>,
    revoking: Option<Tokens>,
}

pub(crate) struct Lease<'a> {
    pub(crate) credential: crate::credentials::Credential,
    _enrollment: MutexGuard<'a, Enrollment>,
}

struct Tokens {
    access: String,
    refresh: String,
    deadline: Instant,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: u64,
    token_type: String,
    scope: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn matches(&self, expected: &str) -> bool {
        match self {
            Self::One(value) => value == expected,
            Self::Many(values) => values.len() == 1 && values[0] == expected,
        }
    }
}

#[derive(Deserialize)]
struct Introspection {
    active: bool,
    iss: Option<String>,
    aud: Option<Audience>,
    scope: Option<String>,
    exp: Option<u64>,
    client_id: Option<String>,
}

#[derive(Deserialize)]
struct Callback {
    state: String,
    iss: String,
    code: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct Authorization {
    authorization_url: String,
}

fn opaque(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn scope_token(value: &str) -> bool {
    value.len() <= 128 && opaque(value) && !value.contains(['"', '\\'])
}

fn random_nonce() -> Result<String, StatusCode> {
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| UNAVAILABLE)?;
    Ok(URL_SAFE_NO_PAD.encode(nonce))
}

fn form(params: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish()
}

pub(crate) fn compile(
    configs: HashMap<String, Config>,
    permits: impl Fn(&Url) -> bool,
) -> Result<Providers, &'static str> {
    if configs.len() > MAX_PROVIDERS {
        return Err("too many OAuth providers");
    }
    configs
        .into_iter()
        .map(|(name, cfg)| {
            if !valid_name(&name) {
                return Err("invalid OAuth provider alias");
            }
            let provider = Provider::new(&name, cfg, &permits)?;
            Ok((name, provider))
        })
        .collect()
}

impl Provider {
    fn new(name: &str, cfg: Config, permits: &impl Fn(&Url) -> bool) -> Result<Self, &'static str> {
        let issuer = validate_target(&cfg.issuer)?;
        let endpoints = [
            validate_target(&cfg.authorization_endpoint)?,
            validate_target(&cfg.token_endpoint)?,
            validate_target(&cfg.introspection_endpoint)?,
            validate_target(&cfg.revocation_endpoint)?,
        ];
        let [
            authorization_endpoint,
            token_endpoint,
            introspection_endpoint,
            revocation_endpoint,
        ] = endpoints.clone();
        let redirect_uri = validate_target(&cfg.redirect_uri)?;
        let audience = validate_target(&cfg.audience)?;
        if issuer.as_str() != cfg.issuer
            || audience.as_str() != cfg.audience
            || audience.path() != "/"
            || redirect_uri.path() != format!("/v1/providers/oauth/callback/{name}")
            || endpoints.iter().collect::<HashSet<_>>().len() != endpoints.len()
            || endpoints
                .iter()
                .any(|endpoint| endpoint.origin() != issuer.origin() || !permits(endpoint))
            || !permits(&audience)
            || cfg.scopes.is_empty()
            || cfg.scopes.len() > 32
            || !cfg.scopes.iter().all(|scope| scope_token(scope))
            || !opaque(&cfg.client_id)
            || cfg.client_id.len() > 256
        {
            return Err("invalid OAuth provider configuration");
        }
        cfg.client_secret.validate_namespace("oauth")?;
        let mut scopes: Vec<_> = cfg.scopes.iter().map(String::as_str).collect();
        scopes.sort_unstable();
        let scope = scopes.join(" ");
        Ok(Self {
            issuer,
            authorization_endpoint,
            token_endpoint,
            introspection_endpoint,
            revocation_endpoint,
            redirect_uri,
            audience,
            scopes: cfg.scopes,
            scope,
            client_id: cfg.client_id,
            client_secret: cfg.client_secret,
            enrollment: Default::default(),
        })
    }

    pub(crate) fn permits(&self, route: &Url) -> bool {
        self.audience.origin() == route.origin()
    }

    async fn begin(&self) -> Result<Authorization, StatusCode> {
        let mut enrollment = self.enrollment.lock().await;
        if enrollment.tokens.is_some() || enrollment.revoking.is_some() {
            return Err(StatusCode::CONFLICT);
        }
        let state = random_nonce()?;
        let verifier = random_nonce()?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = self.authorization_endpoint.clone();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("response_mode", "form_post"),
            ("client_id", &self.client_id),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("scope", &self.scope),
            ("resource", self.audience.as_str()),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        enrollment.pending = Some(Pending {
            state,
            verifier,
            deadline: Instant::now() + PENDING_TTL,
        });
        Ok(Authorization {
            authorization_url: url.into(),
        })
    }

    async fn callback(
        &self,
        client: &reqwest::Client,
        bao: &Bao,
        returned: Callback,
    ) -> Result<(), StatusCode> {
        let mut enrollment = self.enrollment.lock().await;
        if returned.iss != self.issuer.as_str() {
            return Err(BAD_REQUEST);
        }
        let pending = enrollment
            .pending
            .as_ref()
            .filter(|p| {
                p.deadline > Instant::now()
                    && bool::from(p.state.as_bytes().ct_eq(returned.state.as_bytes()))
            })
            .ok_or(BAD_REQUEST)?;
        let verifier = pending.verifier.clone();
        enrollment.pending = None;
        let code = match (returned.code, returned.error) {
            (Some(code), None) if opaque(&code) => code,
            (None, Some(_)) => return Err(FORBIDDEN),
            _ => return Err(BAD_REQUEST),
        };
        let basic = self.client_auth(bao).await?;
        let tokens = self
            .exchange(
                client,
                basic.clone(),
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", self.redirect_uri.as_str()),
                    ("code_verifier", &verifier),
                    ("resource", self.audience.as_str()),
                ],
            )
            .await?;
        self.introspect(client, basic, &tokens.access).await?;
        enrollment.tokens = Some(tokens);
        Ok(())
    }

    async fn client_auth(&self, bao: &Bao) -> Result<axum::http::HeaderValue, StatusCode> {
        let secret = self.client_secret.value(bao).await?;
        if !opaque(&secret) || secret.len() > 1024 {
            return Err(UNAVAILABLE);
        }
        // OAuth HTTP Basic encodes each component separately before joining them.
        let encode = |value: &str| form(&[("", value)])[1..].to_owned();
        let credentials =
            STANDARD.encode(format!("{}:{}", encode(&self.client_id), encode(&secret)));
        sensitive(&format!("Basic {credentials}"))
    }

    fn exact_scopes(&self, scope: &str) -> bool {
        let mut seen = HashSet::new();
        scope
            .split(' ')
            .all(|value| self.scopes.contains(value) && seen.insert(value))
            && seen.len() == self.scopes.len()
    }

    async fn exchange(
        &self,
        client: &reqwest::Client,
        basic: axum::http::HeaderValue,
        params: &[(&str, &str)],
    ) -> Result<Tokens, StatusCode> {
        let response = post_form(client, self.token_endpoint.clone(), basic, params).await?;
        if response.status() == StatusCode::BAD_REQUEST
            || response.status() == StatusCode::UNAUTHORIZED
        {
            return Err(FORBIDDEN);
        }
        let issued: TokenResponse = json(response).await?;
        if !issued.token_type.eq_ignore_ascii_case("Bearer")
            || !opaque(&issued.access_token)
            || !opaque(&issued.refresh_token)
            || issued.access_token == issued.refresh_token
            || !self.exact_scopes(&issued.scope)
            || !(1..=MAX_ACCESS_TTL).contains(&issued.expires_in)
        {
            return Err(FORBIDDEN);
        }
        Ok(Tokens {
            access: issued.access_token,
            refresh: issued.refresh_token,
            deadline: Instant::now() + Duration::from_secs(issued.expires_in),
        })
    }

    async fn introspect(
        &self,
        client: &reqwest::Client,
        basic: axum::http::HeaderValue,
        token: &str,
    ) -> Result<(), StatusCode> {
        let response = post_form(
            client,
            self.introspection_endpoint.clone(),
            basic,
            &[("token", token), ("token_type_hint", "access_token")],
        )
        .await?;
        let info: Introspection = json(response).await?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| UNAVAILABLE)?
            .as_secs();
        if !info.active
            || info.iss.as_deref() != Some(self.issuer.as_str())
            || info.client_id.as_deref() != Some(self.client_id.as_str())
            || !info
                .aud
                .is_some_and(|aud| aud.matches(self.audience.as_str()))
            || !info.scope.is_some_and(|scope| self.exact_scopes(&scope))
            || !info
                .exp
                .is_some_and(|exp| exp > now && exp - now <= MAX_ACCESS_TTL)
        {
            return Err(FORBIDDEN);
        }
        Ok(())
    }

    pub(crate) async fn credential(
        &self,
        client: &reqwest::Client,
        bao: &Bao,
        target: &Url,
    ) -> Result<Lease<'_>, StatusCode> {
        if !self.permits(target) {
            return Err(FORBIDDEN);
        }
        let mut enrollment = self.enrollment.lock().await;
        let current = enrollment.tokens.as_ref().ok_or(FORBIDDEN)?;
        let basic = self.client_auth(bao).await?;
        if current.deadline <= Instant::now() {
            // Once refresh starts the previous refresh token has uncertain validity.
            let previous = enrollment.tokens.take().ok_or(FORBIDDEN)?;
            let next = self
                .exchange(
                    client,
                    basic.clone(),
                    &[
                        ("grant_type", "refresh_token"),
                        ("refresh_token", &previous.refresh),
                        ("scope", &self.scope),
                        ("resource", self.audience.as_str()),
                    ],
                )
                .await?;
            if next.refresh == previous.refresh || next.access == previous.access {
                return Err(FORBIDDEN);
            }
            self.introspect(client, basic, &next.access).await?;
            enrollment.tokens = Some(next);
        } else {
            self.introspect(client, basic, &current.access).await?;
        }
        let current = enrollment.tokens.as_ref().ok_or(FORBIDDEN)?;
        if current.deadline <= Instant::now() {
            return Err(FORBIDDEN);
        }
        let credential =
            crate::credentials::Credential::bearer(&current.access).map_err(|_| UNAVAILABLE)?;
        Ok(Lease {
            credential,
            _enrollment: enrollment,
        })
    }

    async fn revoke(&self, client: &reqwest::Client, bao: &Bao) -> Result<(), StatusCode> {
        let mut enrollment = self.enrollment.lock().await;
        enrollment.pending = None;
        if enrollment.revoking.is_none() {
            enrollment.revoking = enrollment.tokens.take();
        }
        let Some(tokens) = enrollment.revoking.as_ref() else {
            return Ok(());
        };
        let basic = self.client_auth(bao).await?;
        let revoke = |token, kind| {
            let params = [("token", token), ("token_type_hint", kind)];
            let basic = basic.clone();
            async move {
                let result =
                    post_form(client, self.revocation_endpoint.clone(), basic, &params).await?;
                (result.status() == StatusCode::OK)
                    .then_some(())
                    .ok_or(UNAVAILABLE)
            }
        };
        let (refresh, access) = tokio::join!(
            revoke(tokens.refresh.as_str(), "refresh_token"),
            revoke(tokens.access.as_str(), "access_token")
        );
        refresh.and(access)?;
        enrollment.revoking = None;
        Ok(())
    }
}

async fn post_form(
    client: &reqwest::Client,
    target: Url,
    auth: axum::http::HeaderValue,
    params: &[(&str, &str)],
) -> Result<reqwest::Response, StatusCode> {
    client
        .post(target)
        .header(header::AUTHORIZATION, auth)
        .header(header::ACCEPT, "application/json")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form(params))
        .send()
        .await
        .map_err(|_| UNAVAILABLE)
}

fn management_response<T: IntoResponse>(result: Result<T, StatusCode>) -> Response {
    match result {
        Ok(value) => no_store(value.into_response()),
        Err(status) => error_response(status),
    }
}

fn audited(mut response: Response, name: String) -> Response {
    if response.status().is_success() {
        response
            .extensions_mut()
            .insert(crate::audit::Resource(name));
    }
    response
}

fn owner_provider<'a>(
    app: &'a App,
    headers: &HeaderMap,
    name: &str,
) -> Result<&'a Provider, StatusCode> {
    app.authorize_provider_owner(headers)?;
    app.oauth.get(name).ok_or(StatusCode::NOT_FOUND)
}

async fn begin(State(app): State<App>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    let result = async {
        owner_provider(&app, &headers, &name)?
            .begin()
            .await
            .map(Json)
    }
    .await;
    audited(management_response(result), name)
}

async fn callback(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    form: Result<Form<Callback>, axum::extract::rejection::FormRejection>,
) -> Response {
    let result = async {
        let provider = app.oauth.get(&name).ok_or(StatusCode::NOT_FOUND)?;
        if headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            != Some(provider.issuer.origin().ascii_serialization().as_str())
        {
            return Err(BAD_REQUEST);
        }
        let Form(fields) = form.map_err(|_| BAD_REQUEST)?;
        let bao = app.openbao.as_deref().ok_or(UNAVAILABLE)?;
        provider.callback(&app.client, bao, fields).await?;
        Ok("Provider enrollment completed. You can close this window.")
    }
    .await;
    let mut response = management_response(result);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    audited(response, name)
}

async fn revoke(State(app): State<App>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    let result = async {
        let provider = owner_provider(&app, &headers, &name)?;
        provider
            .revoke(&app.client, app.openbao.as_deref().ok_or(UNAVAILABLE)?)
            .await?;
        Ok(StatusCode::NO_CONTENT)
    }
    .await;
    audited(management_response(result), name)
}

#[derive(Serialize)]
struct EnrollmentSummary<'a> {
    name: &'a str,
    enrolled: bool,
}

#[derive(Serialize)]
struct Inventory<'a> {
    oauth: Vec<EnrollmentSummary<'a>>,
    web: Vec<EnrollmentSummary<'a>>,
}

async fn inventory(State(app): State<App>, headers: HeaderMap) -> Response {
    management_response(
        async {
            app.authorize_provider_owner(&headers)?;
            let mut oauth = Vec::new();
            for (name, provider) in app.oauth.iter() {
                oauth.push(EnrollmentSummary {
                    name,
                    enrolled: provider.enrollment.lock().await.tokens.is_some(),
                });
            }
            oauth.sort_unstable_by_key(|item| item.name);
            let mut web: Vec<_> = app
                .routes
                .iter()
                .filter_map(|(name, route)| {
                    Some(EnrollmentSummary {
                        name,
                        enrolled: route.web_broker.as_ref()?.enrolled(),
                    })
                })
                .collect();
            web.sort_unstable_by_key(|item| item.name);
            Ok(Json(Inventory { oauth, web }))
        }
        .await,
    )
}

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/v1/providers", get(inventory))
        .route("/v1/providers/oauth/{name}/begin", post(begin))
        .route("/v1/providers/oauth/{name}", delete(revoke))
        .route(
            "/v1/providers/oauth/callback/{name}",
            post(callback).layer(DefaultBodyLimit::max(8192)),
        )
}
