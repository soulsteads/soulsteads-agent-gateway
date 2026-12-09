//! Operator-owned OAuth grants for typed provider operations.
use crate::{App, Fingerprint, openbao, operators::Store, provider_http};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};

const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
const GMAIL_SCOPE: &str = "https://www.googleapis.com/auth/gmail.metadata";
const GMAIL_URL: &str = "https://gmail.googleapis.com/gmail/v1/users/me/messages";
const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const GOOGLE_AUTHORIZE: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_USERINFO: &str = "https://openidconnect.googleapis.com/v1/userinfo";
const CALLBACK: &str = "/console/connections/callback";
#[path = "social_connections.rs"]
mod social;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Provider {
    Google,
    Facebook,
    Instagram,
}

const PROVIDERS: [Provider; 3] = [Provider::Google, Provider::Facebook, Provider::Instagram];

impl Provider {
    fn key(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Facebook => "facebook",
            Self::Instagram => "instagram",
        }
    }
    fn operation(self) -> Operation {
        match self {
            Self::Google => Operation::GmailInboxMetadata,
            Self::Facebook => Operation::FacebookPageProfile,
            Self::Instagram => Operation::InstagramProfileMedia,
        }
    }
    fn issuer(self) -> &'static str {
        match self {
            Self::Google => GOOGLE_ISSUER,
            Self::Facebook => "https://www.facebook.com",
            Self::Instagram => "https://www.instagram.com",
        }
    }
    fn scope(self) -> &'static str {
        match self {
            Self::Google => GMAIL_SCOPE,
            Self::Facebook => "pages_show_list",
            Self::Instagram => "instagram_business_basic",
        }
    }
    fn callback(self) -> &'static str {
        match self {
            Self::Google => CALLBACK,
            Self::Facebook => "/console/connections/facebook/callback",
            Self::Instagram => "/console/connections/instagram/callback",
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Operation {
    GmailInboxMetadata,
    FacebookPageProfile,
    InstagramProfileMedia,
}

impl Operation {
    fn policy(self) -> ServicePolicy {
        let (operation_label, scope_help) = match self {
            Self::GmailInboxMetadata => (
                "List inbox metadata",
                "Read selected headers from up to 10 inbox messages per request. No message bodies, attachments, or sending.",
            ),
            Self::FacebookPageProfile => (
                "Read Page name and ID",
                "Read the name and ID of this connected Page. No posting or Page changes.",
            ),
            Self::InstagramProfileMedia => (
                "Read professional profile and media",
                "Read the connected profile and up to 10 media references per request. No posting or account changes.",
            ),
        };
        ServicePolicy {
            version: 1,
            operation_label,
            scope_help,
        }
    }

    fn provider(self) -> Provider {
        match self {
            Self::GmailInboxMetadata => Provider::Google,
            Self::FacebookPageProfile => Provider::Facebook,
            Self::InstagramProfileMedia => Provider::Instagram,
        }
    }

    pub(crate) fn url(self) -> &'static str {
        match self {
            Self::FacebookPageProfile => social::FACEBOOK_PAGES,
            Self::InstagramProfileMedia => social::INSTAGRAM_PROFILE,
            Self::GmailInboxMetadata => GMAIL_URL,
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::FacebookPageProfile => "facebook_page_profile",
            Self::InstagramProfileMedia => "instagram_profile_media",
            Self::GmailInboxMetadata => "gmail_inbox_metadata",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    google: Option<ClientConfig>,
    facebook: Option<ClientConfig>,
    instagram: Option<ClientConfig>,
}
impl Config {
    fn client(&self, provider: Provider) -> Option<&ClientConfig> {
        match provider {
            Provider::Google => self.google.as_ref(),
            Provider::Facebook => self.facebook.as_ref(),
            Provider::Instagram => self.instagram.as_ref(),
        }
    }
    pub(crate) fn supports(&self, operation: Operation) -> bool {
        self.client(operation.provider()).is_some()
    }
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        for provider in PROVIDERS {
            if let Some(client) = self.client(provider) {
                client.validate(provider)?;
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientConfig {
    client_id: String,
    client_secret: openbao::Reference,
    redirect_uri: String,
    #[cfg(test)]
    #[serde(skip)]
    test_origin: Option<url::Url>,
}

impl ClientConfig {
    fn endpoint(&self, pinned: &str) -> url::Url {
        let url = url::Url::parse(pinned).expect("fixed provider endpoint");
        #[cfg(test)]
        if let Some(origin) = &self.test_origin {
            return origin.join(url.path()).expect("fixture provider endpoint");
        }
        url
    }

    fn validate(&self, provider: Provider) -> Result<(), &'static str> {
        self.client_secret.validate_namespace("connector-clients")?;
        let url =
            url::Url::parse(&self.redirect_uri).map_err(|_| "invalid connections redirect_uri")?;
        if url.scheme() != "https"
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != provider.callback()
            || url.query().is_some()
            || url.fragment().is_some()
            || !self
                .redirect_uri
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
            || self.client_id.is_empty()
            || self.client_id.len() > 512
            || !self.client_id.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err("connections require a client_id and HTTPS console callback URL");
        }
        Ok(())
    }
}

pub(crate) fn initialize(store: &Store) -> Result<(), &'static str> {
    store.connection().map_err(|_| "cannot open connections database")?.execute_batch(
        "CREATE TABLE IF NOT EXISTS connection_intents (
            state BLOB PRIMARY KEY, owner TEXT NOT NULL, session BLOB NOT NULL,
            browser BLOB NOT NULL, verifier TEXT NOT NULL, expires INTEGER NOT NULL,
            reconnect TEXT, provider TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS connections (
            id TEXT PRIMARY KEY, owner TEXT NOT NULL, issuer TEXT NOT NULL,
            subject TEXT NOT NULL, name TEXT NOT NULL, scope TEXT NOT NULL,
            active INTEGER NOT NULL, UNIQUE(owner, issuer, subject)
        );
        CREATE TABLE IF NOT EXISTS connection_grants (
            id TEXT NOT NULL REFERENCES connections(id), agent TEXT NOT NULL, operation TEXT NOT NULL,
            PRIMARY KEY(id, agent, operation)
        );"
    ).map_err(|_| "cannot initialize connections")
}

fn now() -> Result<u64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| UNAVAILABLE)
}

fn owner<'a>(
    app: &'a App,
    headers: &HeaderMap,
) -> Result<(&'a Store, String, Fingerprint), StatusCode> {
    app.authorize_provider_owner(headers)?;
    let store = app.accounts.as_deref().ok_or(StatusCode::NOT_FOUND)?;
    let owner = store.actor(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let session = crate::bearer(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    Ok((store, owner, crate::fingerprint(session.as_bytes())))
}

fn enabled(app: &App, provider: Provider) -> Result<(&ClientConfig, &openbao::Client), StatusCode> {
    Ok((
        app.connections
            .as_deref()
            .and_then(|settings| settings.client(provider))
            .ok_or(StatusCode::NOT_FOUND)?,
        app.openbao.as_deref().ok_or(UNAVAILABLE)?,
    ))
}

fn id_ok(id: &str) -> bool {
    id.len() == 22 && openbao::segment(id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    reconnect: Option<String>,
}

async fn begin(
    State(app): State<App>,
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    Json(input): Json<Begin>,
) -> Result<Response, StatusCode> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let (store, owner, session) = self::owner(&app, &headers)?;
    let (config, _) = enabled(&app, provider)?;
    let state = crate::random::<32>()?;
    let browser = crate::random::<32>()?;
    let verifier = crate::random::<32>()?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let now = now()?;
    {
        let db = store.connection()?;
        if let Some(id) = &input.reconnect {
            owned_provider(&db, &owner, id, provider)?;
        }
        db.execute(
            "DELETE FROM connection_intents WHERE expires <= ?1 OR session = ?2",
            params![now, &session[..]],
        )
        .map_err(|_| UNAVAILABLE)?;
        db.execute(
            "INSERT INTO connection_intents VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                &crate::fingerprint(state.as_bytes())[..],
                owner,
                &session[..],
                &crate::fingerprint(browser.as_bytes())[..],
                verifier,
                now + 600,
                input.reconnect,
                provider.key()
            ],
        )
        .map_err(|_| UNAVAILABLE)?;
    }
    let url = if provider == Provider::Google {
        let mut url = url::Url::parse(GOOGLE_AUTHORIZE).expect("fixed provider endpoint");
        url.query_pairs_mut().extend_pairs([
            ("client_id", config.client_id.as_str()),
            ("redirect_uri", config.redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", &format!("openid email {GMAIL_SCOPE}")),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("access_type", "offline"),
            ("prompt", "consent select_account"),
        ]);
        url
    } else {
        social::authorization_url(provider, config, &state)
    };
    let mut result = crate::no_store(
        Json(serde_json::json!({"authorization_url": url.as_str()})).into_response(),
    );
    result.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(
        &format!("__Host-gateway-connection={browser}; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Strict")
    ).map_err(|_| UNAVAILABLE)?);
    Ok(result)
}

fn browser(headers: &HeaderMap) -> Result<Fingerprint, StatusCode> {
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|cookie| cookie.trim().strip_prefix("__Host-gateway-connection="));
    match (matches.next(), matches.next()) {
        (Some(value), None) if value.len() == 43 => Ok(crate::fingerprint(value.as_bytes())),
        _ => Err(FORBIDDEN),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    state: String,
    code: Option<String>,
}

fn consume_intent(
    store: &Store,
    owner: &str,
    session: Fingerprint,
    browser: Fingerprint,
    state: &str,
    provider: Provider,
) -> Result<(String, Option<String>), StatusCode> {
    if state.len() != 43 || !openbao::segment(state) {
        return Err(FORBIDDEN);
    }
    store
        .connection()?
        .query_row(
            "DELETE FROM connection_intents WHERE state = ?1 AND owner = ?2 AND session = ?3
         AND browser = ?4 AND expires > ?5 AND provider = ?6 RETURNING verifier, reconnect",
            params![
                &crate::fingerprint(state.as_bytes())[..],
                owner,
                &session[..],
                &browser[..],
                now()?,
                provider.key()
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| UNAVAILABLE)?
        .ok_or(FORBIDDEN)
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    scope: Option<String>,
}

async fn exchange(
    app: &App,
    config: &ClientConfig,
    bao: &openbao::Client,
    refresh: bool,
    extra: &[(&str, &str)],
) -> Result<Token, StatusCode> {
    let secret = config.client_secret.value(bao).await?;
    let mut form = vec![
        ("client_id", config.client_id.as_str()),
        ("client_secret", secret.as_str()),
    ];
    form.extend_from_slice(extra);
    let response = app
        .client
        .post(config.endpoint(GOOGLE_TOKEN))
        .form(&form)
        .send()
        .await
        .map_err(|_| UNAVAILABLE)?;
    if matches!(
        response.status(),
        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED
    ) {
        return Err(FORBIDDEN);
    }
    let token: Token = provider_http::json(response).await?;
    if !token.token_type.eq_ignore_ascii_case("bearer")
        || !valid_token(&token.access_token)
        || !token.scope.as_deref().map_or(refresh, |scope| {
            let scopes = scope.split_ascii_whitespace().collect::<Vec<_>>();
            scopes.contains(&GMAIL_SCOPE)
                && scopes.iter().all(|scope| {
                    matches!(
                        *scope,
                        GMAIL_SCOPE
                            | "openid"
                            | "email"
                            | "https://www.googleapis.com/auth/userinfo.email"
                    )
                })
        })
        || token
            .refresh_token
            .as_deref()
            .is_some_and(|token| !valid_token(token))
    {
        return Err(FORBIDDEN);
    }
    Ok(token)
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 4096 && token.bytes().all(|byte| byte.is_ascii_graphic())
}

#[derive(Deserialize)]
struct GoogleProfile {
    sub: String,
    email: String,
    email_verified: bool,
}

struct Identity<'a> {
    issuer: &'a str,
    subject: &'a str,
    name: &'a str,
    scope: &'a str,
}

async fn finish(
    State(app): State<App>,
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    Json(input): Json<Finish>,
) -> Result<Response, StatusCode> {
    let (store, operator, session) = owner(&app, &headers)?;
    let (config, bao) = enabled(&app, provider)?;
    let (verifier, reconnect) = consume_intent(
        store,
        &operator,
        session,
        browser(&headers)?,
        &input.state,
        provider,
    )?;
    let code = input
        .code
        .filter(|code| valid_token(code))
        .ok_or(FORBIDDEN)?;
    if provider != Provider::Google {
        return social::finish(&app, headers, provider, config, bao, &code, reconnect).await;
    }
    let issued = exchange(
        &app,
        config,
        bao,
        false,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &config.redirect_uri),
            ("code_verifier", &verifier),
        ],
    )
    .await?;
    let profile: GoogleProfile = provider_http::json(
        app.client
            .get(config.endpoint(GOOGLE_USERINFO))
            .header(header::AUTHORIZATION, bearer_header(&issued.access_token)?)
            .send()
            .await
            .map_err(|_| UNAVAILABLE)?,
    )
    .await?;
    if !profile.email_verified
        || profile.sub.is_empty()
        || profile.sub.len() > 255
        || !profile.sub.bytes().all(|byte| byte.is_ascii_graphic())
        || profile.email.is_empty()
        || profile.email.len() > 320
        || profile.email.chars().any(char::is_control)
    {
        return Err(FORBIDDEN);
    }
    let identity = Identity {
        issuer: GOOGLE_ISSUER,
        subject: &profile.sub,
        name: &profile.email,
        scope: GMAIL_SCOPE,
    };
    let refresh = issued.refresh_token.as_deref().ok_or(FORBIDDEN)?;
    enroll(
        &app,
        &headers,
        bao,
        identity,
        reconnect.as_deref(),
        refresh,
        None,
    )
    .await
}

async fn enroll(
    app: &App,
    headers: &HeaderMap,
    bao: &openbao::Client,
    identity: Identity<'_>,
    reconnect: Option<&str>,
    secret: &str,
    expires_at: Option<u64>,
) -> Result<Response, StatusCode> {
    let _lock = app.connection_lock.lock().await;
    let (store, operator, _) = owner(app, headers)?;
    let id = select_id(store, &operator, &identity, reconnect)?;
    reserve_connection(store, &id, &operator, &identity)?;
    bao.write_connection(&id, secret, expires_at).await?;
    store
        .connection()?
        .execute(
            "UPDATE connections SET name = ?2, scope = ?3, active = 1 WHERE id = ?1",
            params![id, identity.name, identity.scope],
        )
        .map_err(|_| UNAVAILABLE)?;
    Ok(crate::no_store(
        Json(serde_json::json!({"id": id})).into_response(),
    ))
}

fn select_id(
    store: &Store,
    operator: &str,
    identity: &Identity<'_>,
    reconnect: Option<&str>,
) -> Result<String, StatusCode> {
    let db = store.connection()?;
    let existing: Option<String> = db
        .query_row(
            "SELECT id FROM connections WHERE owner = ?1 AND issuer = ?2 AND subject = ?3",
            params![operator, identity.issuer, identity.subject],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| UNAVAILABLE)?;
    match (reconnect, existing) {
        (Some(expected), Some(id)) if expected == id => Ok(id),
        (Some(_), _) | (None, Some(_)) => Err(StatusCode::CONFLICT),
        (None, None) => crate::random::<16>(),
    }
}

fn reserve_connection(
    store: &Store,
    id: &str,
    operator: &str,
    identity: &Identity<'_>,
) -> Result<(), StatusCode> {
    store
        .connection()?
        .execute(
            "INSERT INTO connections VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)
            ON CONFLICT(id) DO NOTHING",
            params![
                id,
                operator,
                identity.issuer,
                identity.subject,
                identity.name,
                identity.scope
            ],
        )
        .map(|_| ())
        .map_err(|_| UNAVAILABLE)
}

fn bearer_header(token: &str) -> Result<HeaderValue, StatusCode> {
    provider_http::sensitive(&format!("Bearer {token}"))
}

fn owned(db: &rusqlite::Connection, owner: &str, id: &str) -> Result<bool, StatusCode> {
    if !id_ok(id) {
        return Err(StatusCode::NOT_FOUND);
    }
    db.query_row(
        "SELECT active FROM connections WHERE id = ?1 AND owner = ?2",
        params![id, owner],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| UNAVAILABLE)?
    .ok_or(StatusCode::NOT_FOUND)
}

fn owned_provider(
    db: &rusqlite::Connection,
    owner: &str,
    id: &str,
    provider: Provider,
) -> Result<bool, StatusCode> {
    if !id_ok(id) {
        return Err(StatusCode::NOT_FOUND);
    }
    db.query_row(
        "SELECT active FROM connections WHERE id = ?1 AND owner = ?2 AND issuer = ?3",
        params![id, owner, provider.issuer()],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| UNAVAILABLE)?
    .ok_or(StatusCode::NOT_FOUND)
}

#[derive(Serialize)]
struct ServicePolicy {
    version: u32,
    operation_label: &'static str,
    scope_help: &'static str,
}

#[derive(Serialize)]
struct ConnectionInfo {
    id: String,
    name: String,
    scope: String,
    active: bool,
    grants: Vec<String>,
    provider: Provider,
    operation: Operation,
    policy: ServicePolicy,
}

async fn inventory(State(app): State<App>, headers: HeaderMap) -> Result<Response, StatusCode> {
    let (store, owner, _) = owner(&app, &headers)?;
    let db = store.connection()?;
    let mut items = db
        .prepare(
            "SELECT id, name, scope, active, issuer FROM connections WHERE owner = ?1 ORDER BY name, id",
        )
        .map_err(|_| UNAVAILABLE)?;
    let mut grants = db
        .prepare(
            "SELECT agent FROM connection_grants WHERE id = ?1 AND operation = ?2 ORDER BY agent",
        )
        .map_err(|_| UNAVAILABLE)?;
    let entries: Vec<_> = items
        .query_map([owner], |row| {
            let id: String = row.get(0)?;
            let issuer: String = row.get(4)?;
            let provider = PROVIDERS
                .into_iter()
                .find(|provider| provider.issuer() == issuer)
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let operation = provider.operation();
            let agents = grants
                .query_map(params![id, operation.key()], |grant| grant.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ConnectionInfo {
                id,
                name: row.get(1)?,
                scope: row.get(2)?,
                active: row.get(3)?,
                grants: agents,
                provider,
                operation,
                policy: operation.policy(),
            })
        })
        .map_err(|_| UNAVAILABLE)?
        .collect::<Result<_, _>>()
        .map_err(|_| UNAVAILABLE)?;
    let providers = PROVIDERS
        .into_iter()
        .filter(|provider| {
            app.connections
                .as_ref()
                .is_some_and(|settings| settings.supports(provider.operation()))
        })
        .map(|provider| {
            let operation = provider.operation();
            let agents = app
                .agents
                .iter()
                .filter(|(agent, routes)| {
                    routes.iter().any(|route| {
                        app.routes[route].connection_operation == Some(operation)
                            && app.mode(agent, route) != crate::policy::Mode::Deny
                    })
                })
                .map(|(agent, _)| agent.as_str())
                .collect::<std::collections::BTreeSet<_>>();
            (
                provider,
                serde_json::json!({"operation": operation, "agents": agents}),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    Ok(crate::no_store(
        Json(serde_json::json!({
            "providers": providers, "connections": entries,
        }))
        .into_response(),
    ))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Permission {
    agent: String,
    operation: Operation,
    allow: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<ExpectedPermission>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExpectedPermission {
    connection_id: String,
    policy_version: u32,
    allowed: bool,
}

async fn preview_grant(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut input): Json<Permission>,
) -> Result<Response, StatusCode> {
    let (store, operator, _) = owner(&app, &headers)?;
    let _lock = app.connection_lock.lock().await;
    owner(&app, &headers)?;
    let db = store.connection()?;
    validate_permission(&app, &db, &operator, &id, &input)?;
    let before = permission_exists(&db, &id, &input)?;
    let policy = input.operation.policy();
    input.expected = Some(ExpectedPermission {
        connection_id: id,
        policy_version: policy.version,
        allowed: before,
    });
    Ok(crate::no_store(
        Json(serde_json::json!({"before": before, "apply": input, "policy": policy}))
            .into_response(),
    ))
}

async fn grant(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Permission>,
) -> Result<StatusCode, StatusCode> {
    let (store, operator, _) = owner(&app, &headers)?;
    let _lock = app.connection_lock.lock().await;
    owner(&app, &headers)?;
    let mut db = store.connection()?;
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| UNAVAILABLE)?;
    validate_permission(&app, &tx, &operator, &id, &input)?;
    if let Some(expected) = &input.expected
        && (expected.connection_id != id
            || expected.policy_version != input.operation.policy().version
            || expected.allowed != permission_exists(&tx, &id, &input)?)
    {
        return Err(StatusCode::CONFLICT);
    }
    update_permission(&tx, &id, input)?;
    tx.commit().map_err(|_| UNAVAILABLE)?;
    Ok(StatusCode::NO_CONTENT)
}

fn validate_permission(
    app: &App,
    db: &rusqlite::Connection,
    owner: &str,
    id: &str,
    input: &Permission,
) -> Result<(), StatusCode> {
    let active = owned_provider(db, owner, id, input.operation.provider())?;
    if input.allow {
        if !active {
            return Err(FORBIDDEN);
        }
        enabled(app, input.operation.provider())?;
        if !app.agents.get(&input.agent).is_some_and(|routes| {
            routes.iter().any(|route| {
                app.routes[route].connection_operation == Some(input.operation)
                    && app.mode(&input.agent, route) != crate::policy::Mode::Deny
            })
        }) {
            return Err(FORBIDDEN);
        }
    }
    Ok(())
}

fn permission_exists(
    db: &rusqlite::Connection,
    id: &str,
    input: &Permission,
) -> Result<bool, StatusCode> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM connection_grants WHERE id = ?1 AND agent = ?2 AND operation = ?3)",
        params![id, input.agent, input.operation.key()], |row| row.get(0),
    ).map_err(|_| UNAVAILABLE)
}

fn update_permission(
    db: &rusqlite::Connection,
    id: &str,
    input: Permission,
) -> Result<(), StatusCode> {
    let command = if input.allow {
        "INSERT OR IGNORE INTO connection_grants VALUES (?1, ?2, ?3)"
    } else {
        "DELETE FROM connection_grants WHERE id = ?1 AND agent = ?2 AND operation = ?3"
    };
    db.execute(command, params![id, input.agent, input.operation.key()])
        .map(|_| ())
        .map_err(|_| UNAVAILABLE)
}

async fn disconnect(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    let (store, operator, _) = owner(&app, &headers)?;
    let bao = app.openbao.as_deref().ok_or(UNAVAILABLE)?;
    let _lock = app.connection_lock.lock().await;
    owner(&app, &headers)?;
    {
        let mut db = store.connection()?;
        owned(&db, &operator, &id)?;
        let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
        tx.execute("UPDATE connections SET active = 0 WHERE id = ?1", [&id])
            .map_err(|_| UNAVAILABLE)?;
        tx.execute("DELETE FROM connection_grants WHERE id = ?1", [&id])
            .map_err(|_| UNAVAILABLE)?;
        tx.commit().map_err(|_| UNAVAILABLE)?;
    }
    bao.delete_connection(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InboxRequest {
    connection_id: String,
    limit: u8,
    headers: Vec<MailHeader>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
enum MailHeader {
    From,
    To,
    Subject,
    Date,
    #[serde(rename = "Message-ID")]
    MessageId,
}

impl MailHeader {
    fn name(self) -> &'static str {
        match self {
            Self::From => "From",
            Self::To => "To",
            Self::Subject => "Subject",
            Self::Date => "Date",
            Self::MessageId => "Message-ID",
        }
    }
}

impl InboxRequest {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, StatusCode> {
        let input: Self =
            serde_json::from_slice(bytes).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
        if !id_ok(&input.connection_id)
            || !(1..=10).contains(&input.limit)
            || input.headers.is_empty()
            || input.headers.len() > 5
            || input
                .headers
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != input.headers.len()
        {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        Ok(input)
    }

    pub(crate) fn authorize(&self, app: &App, agent: &str) -> Result<(), StatusCode> {
        let db = app.accounts.as_ref().ok_or(UNAVAILABLE)?.connection()?;
        permitted(
            &db,
            &self.connection_id,
            agent,
            Operation::GmailInboxMetadata,
        )
        .map(|_| ())
    }

    fn authorize_dispatch(
        &self,
        app: &App,
        fp: Fingerprint,
        route: &str,
        agent: &str,
        identity: Option<&crate::agent_tls::Identity>,
    ) -> Result<(), StatusCode> {
        if let Some(identity) = identity {
            identity.require(agent)?;
        }
        app.authorize_route(fp, route)?;
        self.authorize(app, agent)
    }

    pub(crate) async fn execute(
        &self,
        app: &App,
        fp: Fingerprint,
        route: &str,
        agent: &str,
        identity: Option<&crate::agent_tls::Identity>,
    ) -> Result<Vec<u8>, StatusCode> {
        let lock = app.connection_lock.lock().await;
        self.authorize_dispatch(app, fp, route, agent, identity)?;
        let (config, bao) = enabled(app, Provider::Google)?;
        let fields = bao
            .read(&format!("connections/{}", self.connection_id))
            .await?;
        let refresh = fields
            .get("grant")
            .and_then(serde_json::Value::as_str)
            .filter(|value| valid_token(value))
            .ok_or(UNAVAILABLE)?;
        self.authorize_dispatch(app, fp, route, agent, identity)?;
        let token = exchange(
            app,
            config,
            bao,
            true,
            &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
        )
        .await?;
        if let Some(new_refresh) = token.refresh_token.as_deref().filter(|new| *new != refresh) {
            bao.write_connection(&self.connection_id, new_refresh, None)
                .await?;
        }
        drop(lock);
        self.messages(app, fp, route, agent, identity, &token.access_token)
            .await
    }

    async fn messages(
        &self,
        app: &App,
        fp: Fingerprint,
        route: &str,
        agent: &str,
        identity: Option<&crate::agent_tls::Identity>,
        access: &str,
    ) -> Result<Vec<u8>, StatusCode> {
        let mut lock = app.connection_lock.lock().await;
        self.authorize_dispatch(app, fp, route, agent, identity)?;
        let authorization = bearer_header(access)?;
        let endpoint = enabled(app, Provider::Google)?.0.endpoint(GMAIL_URL);
        let list: MessageList = gmail_json(
            app.client
                .get(endpoint.clone())
                .header(header::AUTHORIZATION, authorization.clone())
                .query(&[
                    ("labelIds", "INBOX"),
                    ("maxResults", &self.limit.to_string()),
                    ("fields", "messages(id,threadId)"),
                ]),
        )
        .await?;
        let mut results = Vec::new();
        for message in list.messages.into_iter().take(self.limit.into()) {
            drop(lock);
            lock = app.connection_lock.lock().await;
            if !openbao::segment(&message.id) || !openbao::segment(&message.thread_id) {
                return Err(StatusCode::BAD_GATEWAY);
            }
            self.authorize_dispatch(app, fp, route, agent, identity)?;
            let mut query = vec![
                ("format", "metadata"),
                ("fields", "id,threadId,payload(headers(name,value))"),
            ];
            query.extend(
                self.headers
                    .iter()
                    .map(|header| ("metadataHeaders", header.name())),
            );
            let mut url = endpoint.clone();
            url.path_segments_mut()
                .map_err(|_| UNAVAILABLE)?
                .push(&message.id);
            let detail: MessageMetadata = gmail_json(
                app.client
                    .get(url)
                    .header(header::AUTHORIZATION, authorization.clone())
                    .query(&query),
            )
            .await?;
            if detail.reference.id != message.id || detail.reference.thread_id != message.thread_id
            {
                return Err(StatusCode::BAD_GATEWAY);
            }
            let headers: HashMap<_, _> = self
                .headers
                .iter()
                .filter_map(|selected| {
                    let name = selected.name();
                    let found = detail
                        .payload
                        .headers
                        .iter()
                        .find(|header| header.name.eq_ignore_ascii_case(name))?;
                    let value: String = found
                        .value
                        .chars()
                        .filter(|character| !character.is_control())
                        .take(256)
                        .collect();
                    Some((name, value))
                })
                .collect();
            results.push(serde_json::json!({"id": message.id, "thread_id": message.thread_id, "headers": headers}));
        }
        self.authorize_dispatch(app, fp, route, agent, identity)?;
        serde_json::to_vec(&serde_json::json!({"messages": results}))
            .map_err(|_| StatusCode::BAD_GATEWAY)
    }
}

fn permitted(
    db: &rusqlite::Connection,
    id: &str,
    agent: &str,
    op: Operation,
) -> Result<String, StatusCode> {
    let subject: Option<String> = db.query_row(
        "SELECT c.subject FROM connection_grants AS g JOIN connections AS c ON g.id = c.id
            WHERE c.active = 1 AND g.id = ?1 AND g.agent = ?2 AND g.operation = ?3 AND c.issuer = ?4 AND c.scope = ?5",
        params![id, agent, op.key(), op.provider().issuer(), op.provider().scope()], |row| row.get(0)).optional().map_err(|_| UNAVAILABLE)?;
    subject.ok_or(FORBIDDEN)
}

#[derive(Deserialize)]
struct MessageList {
    #[serde(default)]
    messages: Vec<MessageRef>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageRef {
    id: String,
    thread_id: String,
}

#[derive(Deserialize)]
struct MessageMetadata {
    #[serde(flatten)]
    reference: MessageRef,
    payload: Headers,
}

#[derive(Deserialize)]
struct Headers {
    #[serde(default)]
    headers: Vec<MailField>,
}

#[derive(Deserialize)]
struct MailField {
    name: String,
    value: String,
}

async fn gmail_json<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
) -> Result<T, StatusCode> {
    let response = request.send().await.map_err(crate::upstream_error)?;
    if matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Err(FORBIDDEN);
    }
    provider_http::json(response)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)
}

async fn callback() -> Response {
    crate::console::asset(
        include_str!("console/connection-callback.html"),
        "text/html; charset=utf-8",
    )
}

pub(crate) enum Request {
    Inbox(InboxRequest),
    Social(social::ReadRequest),
}

impl Request {
    pub(crate) fn parse(operation: Operation, bytes: &[u8]) -> Result<Self, StatusCode> {
        match operation {
            Operation::GmailInboxMetadata => InboxRequest::parse(bytes).map(Self::Inbox),
            _ => social::ReadRequest::parse(operation, bytes).map(Self::Social),
        }
    }

    pub(crate) fn authorize(&self, app: &App, agent: &str) -> Result<(), StatusCode> {
        match self {
            Self::Inbox(inbox) => inbox.authorize(app, agent),
            Self::Social(read) => read.authorize(app, agent).map(|_| ()),
        }
    }

    pub(crate) async fn execute(
        &self,
        app: &App,
        fp: Fingerprint,
        route: &str,
        agent: &str,
        identity: Option<&crate::agent_tls::Identity>,
    ) -> Result<Vec<u8>, StatusCode> {
        match self {
            Self::Inbox(inbox) => inbox.execute(app, fp, route, agent, identity).await,
            Self::Social(read) => read.execute(app, fp, route, agent, identity).await,
        }
    }
}

pub(crate) use social::Pending as PendingSelection;

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/v1/connections", get(inventory))
        .route("/v1/connections/{provider}/begin", post(begin))
        .route("/v1/connections/{provider}/finish", post(finish))
        .route("/v1/connections/{id}", delete(disconnect))
        .route("/v1/connections/{id}/grants", post(grant))
        .route("/v1/connections/{id}/grants/preview", post(preview_grant))
        .route("/v1/connections/facebook/select", post(social::select))
        .route(Provider::Facebook.callback(), get(callback))
        .route(Provider::Instagram.callback(), get(callback))
        .route(CALLBACK, get(callback))
        .route(
            "/console/connection-callback.js",
            get(|| async {
                crate::console::asset(
                    include_str!("console/connection-callback.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
        .route(
            "/console/connections.js",
            get(|| async {
                crate::console::asset(
                    include_str!("console/connections.js"),
                    "text/javascript; charset=utf-8",
                )
            }),
        )
}

#[cfg(test)]
#[path = "connection_tests.rs"]
mod tests;
