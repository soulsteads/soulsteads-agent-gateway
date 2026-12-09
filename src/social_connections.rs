//! Read-only Meta provider adapters. No Page or Instagram publishing permissions are requested.
use super::*;
use std::time::{Duration, Instant};

pub(super) const FACEBOOK_PAGES: &str = "https://graph.facebook.com/v25.0/me/accounts";
const FACEBOOK_AUTH: &str = "https://www.facebook.com/v25.0/dialog/oauth";
const FACEBOOK_TOKEN: &str = "https://graph.facebook.com/v25.0/oauth/access_token";
const FACEBOOK_PERMISSIONS: &str = "https://graph.facebook.com/v25.0/me/permissions";
const INSTAGRAM_AUTH: &str = "https://www.instagram.com/oauth/authorize";
const INSTAGRAM_TOKEN: &str = "https://api.instagram.com/oauth/access_token";
const INSTAGRAM_EXCHANGE: &str = "https://graph.instagram.com/access_token";
const INSTAGRAM_REFRESH: &str = "https://graph.instagram.com/refresh_access_token";
pub(super) const INSTAGRAM_PROFILE: &str = "https://graph.instagram.com/v25.0/me";
const INSTAGRAM_GRAPH: &str = "https://graph.instagram.com/v25.0/";
const DAY: u64 = 86_400;
const GRAPH_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn authorization_url(
    provider: Provider,
    config: &ClientConfig,
    state: &str,
) -> url::Url {
    let endpoint = match provider {
        Provider::Facebook => FACEBOOK_AUTH,
        Provider::Instagram => INSTAGRAM_AUTH,
        Provider::Google => unreachable!("Google uses its PKCE authorization flow"),
    };
    let mut url = url::Url::parse(endpoint).expect("fixed provider endpoint");
    url.query_pairs_mut().extend_pairs([
        ("client_id", config.client_id.as_str()),
        ("redirect_uri", config.redirect_uri.as_str()),
        ("response_type", "code"),
        ("scope", provider.scope()),
        ("state", state),
    ]);
    if provider == Provider::Instagram {
        url.query_pairs_mut()
            .extend_pairs([("enable_fb_login", "false"), ("force_reauth", "true")]);
    }
    url
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct InstagramToken {
    access_token: String,
    user_id: String,
    permissions: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneRecord<T> {
    Wrapped { data: Vec<T> },
    Direct(T),
}

impl<T> OneRecord<T> {
    fn exactly_one(self) -> Result<T, StatusCode> {
        match self {
            Self::Wrapped { mut data } if data.len() == 1 => data.pop().ok_or(UNAVAILABLE),
            Self::Direct(record) => Ok(record),
            _ => Err(UNAVAILABLE),
        }
    }
}

impl Token {
    fn valid(&self) -> Result<(), StatusCode> {
        if valid_token(&self.access_token) {
            Ok(())
        } else {
            Err(FORBIDDEN)
        }
    }

    fn expiry(&self) -> Result<u64, StatusCode> {
        self.valid()?;
        let seconds = self
            .expires_in
            .filter(|seconds| (1..=90 * DAY).contains(seconds))
            .ok_or(UNAVAILABLE)?;
        Ok(now()? + seconds)
    }
}

#[derive(Deserialize)]
struct GraphData<T> {
    data: Vec<T>,
    paging: Option<Paging>,
}

#[derive(Deserialize)]
struct Paging {
    next: Option<String>,
    cursors: Option<Cursors>,
}

#[derive(Deserialize)]
struct Cursors {
    after: String,
}

#[derive(Clone, Deserialize, Serialize)]
struct Page {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct FacebookPermission {
    permission: String,
    status: String,
}

#[derive(Deserialize, Serialize)]
struct InstagramProfile {
    #[serde(skip_serializing)]
    id: String,
    user_id: String,
    username: String,
}

#[derive(Deserialize, Serialize)]
struct InstagramMedia {
    id: String,
    media_type: String,
}

#[derive(Default)]
pub(crate) struct Pending(HashMap<String, Selection>);

struct Selection {
    owner: String,
    session: Fingerprint,
    browser: Fingerprint,
    deadline: Instant,
    expires_at: u64,
    access_token: String,
    reconnect: Option<String>,
    pages: Vec<Page>,
}

pub(super) async fn finish(
    app: &App,
    headers: HeaderMap,
    provider: Provider,
    config: &ClientConfig,
    bao: &openbao::Client,
    code: &str,
    reconnect: Option<String>,
) -> Result<Response, StatusCode> {
    let secret = config.client_secret.value(bao).await?;
    if provider == Provider::Facebook {
        let initial: Token = json(app.client.get(config.endpoint(FACEBOOK_TOKEN)).query(&[
            ("client_id", config.client_id.as_str()),
            ("client_secret", &secret),
            ("redirect_uri", &config.redirect_uri),
            ("code", code),
        ]))
        .await?;
        initial.valid()?;
        let durable: Token = json(app.client.get(config.endpoint(FACEBOOK_TOKEN)).query(&[
            ("grant_type", "fb_exchange_token"),
            ("client_id", &config.client_id),
            ("client_secret", &secret),
            ("fb_exchange_token", &initial.access_token),
        ]))
        .await?;
        let expires_at = durable.expiry()?;
        let permissions: GraphData<FacebookPermission> = json(
            graph(app, config, FACEBOOK_PERMISSIONS, &durable.access_token)?
                .query(&[("fields", "permission,status")]),
        )
        .await?;
        if !permissions
            .data
            .iter()
            .any(|entry| entry.permission == provider.scope() && entry.status == "granted")
            || permissions.data.iter().any(|entry| {
                entry.status == "granted"
                    && !matches!(
                        entry.permission.as_str(),
                        "public_profile" | "pages_show_list"
                    )
            })
        {
            return Err(FORBIDDEN);
        }
        let (store, operator, session) = owner(app, &headers)?;
        let expected = reconnect
            .as_ref()
            .map(|id| -> Result<String, StatusCode> {
                let db = store.connection()?;
                owned_provider(&db, &operator, id, provider)?;
                db.query_row(
                    "SELECT subject FROM connections WHERE id = ?1",
                    [id],
                    |row| row.get(0),
                )
                .map_err(|_| UNAVAILABLE)
            })
            .transpose()?;
        let mut pages = facebook_pages(
            app,
            config,
            &durable.access_token,
            expected.as_deref(),
            || Ok(()),
        )
        .await?;
        if let Some(expected) = expected {
            pages.retain(|page| page.id == expected);
        }
        if pages.is_empty() {
            return Err(FORBIDDEN);
        }
        owner(app, &headers)?;
        let browser = browser(&headers)?;
        let key = crate::random::<32>()?;
        let selection = Selection {
            owner: operator,
            session,
            browser,
            deadline: Instant::now() + Duration::from_secs(180),
            expires_at,
            access_token: durable.access_token,
            reconnect,
            pages: pages.clone(),
        };
        let mut pending = app.connection_selection.lock().map_err(|_| UNAVAILABLE)?;
        pending.prune();
        pending.0.retain(|_, entry| entry.session != session);
        if pending.0.len() >= 32 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        pending.0.insert(key.clone(), selection);
        return Ok(crate::no_store(
            Json(serde_json::json!({"selection": key, "pages": pages})).into_response(),
        ));
    }
    let form = reqwest::multipart::Form::new()
        .text("client_id", config.client_id.clone())
        .text("client_secret", secret.clone())
        .text("grant_type", "authorization_code")
        .text("redirect_uri", config.redirect_uri.clone())
        .text("code", code.to_owned());
    let initial = json::<OneRecord<InstagramToken>>(
        app.client
            .post(config.endpoint(INSTAGRAM_TOKEN))
            .multipart(form),
    )
    .await?
    .exactly_one()?;
    if initial.permissions.trim() != provider.scope()
        || !numeric_id(&initial.user_id)
        || !valid_token(&initial.access_token)
    {
        return Err(FORBIDDEN);
    }
    let durable: Token = json(app.client.get(config.endpoint(INSTAGRAM_EXCHANGE)).query(&[
        ("grant_type", "ig_exchange_token"),
        ("client_secret", &secret),
        ("access_token", &initial.access_token),
    ]))
    .await?;
    let expires_at = durable.expiry()?;
    let profile = instagram_profile(app, config, &durable.access_token).await?;
    if profile.id != initial.user_id {
        return Err(FORBIDDEN);
    }
    enroll(
        app,
        &headers,
        bao,
        Identity {
            issuer: provider.issuer(),
            subject: &profile.user_id,
            name: &profile.username,
            scope: provider.scope(),
        },
        reconnect.as_deref(),
        &durable.access_token,
        Some(expires_at),
    )
    .await
}

impl Pending {
    pub(crate) fn prune(&mut self) {
        let now = Instant::now();
        self.0.retain(|_, selection| selection.deadline > now);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Select {
    selection: String,
    page_id: String,
}

pub(super) async fn select(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Select>,
) -> Result<Response, StatusCode> {
    let (_, operator, session) = owner(&app, &headers)?;
    let (config, bao) = enabled(&app, Provider::Facebook)?;
    let browser = browser(&headers)?;
    let selection = {
        let mut pending = app.connection_selection.lock().map_err(|_| UNAVAILABLE)?;
        pending.prune();
        if !pending.0.get(&input.selection).is_some_and(|entry| {
            entry.owner == operator
                && entry.session == session
                && entry.browser == browser
                && entry.pages.iter().any(|page| page.id == input.page_id)
        }) {
            return Err(FORBIDDEN);
        }
        pending.0.remove(&input.selection).ok_or(FORBIDDEN)?
    };
    let pages = facebook_pages(
        &app,
        config,
        &selection.access_token,
        Some(&input.page_id),
        || Ok(()),
    )
    .await?;
    let page = pages.first().ok_or(FORBIDDEN)?;
    let provider = Provider::Facebook;
    enroll(
        &app,
        &headers,
        bao,
        Identity {
            issuer: provider.issuer(),
            subject: &page.id,
            name: &page.name,
            scope: provider.scope(),
        },
        selection.reconnect.as_deref(),
        &selection.access_token,
        Some(selection.expires_at),
    )
    .await
}

fn graph(
    app: &App,
    config: &ClientConfig,
    endpoint: &str,
    token: &str,
) -> Result<reqwest::RequestBuilder, StatusCode> {
    Ok(app
        .client
        .get(config.endpoint(endpoint))
        .header(header::AUTHORIZATION, bearer_header(token)?))
}

async fn json<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
) -> Result<T, StatusCode> {
    let response = request
        .timeout(GRAPH_TIMEOUT)
        .send()
        .await
        .map_err(crate::upstream_error)?;
    if matches!(
        response.status(),
        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Err(FORBIDDEN);
    }
    provider_http::json(response).await
}

fn numeric_id(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_digit())
}

async fn facebook_pages(
    app: &App,
    config: &ClientConfig,
    access: &str,
    selected: Option<&str>,
    before_request: impl Fn() -> Result<(), StatusCode>,
) -> Result<Vec<Page>, StatusCode> {
    let mut cursor: Option<String> = None;
    let mut pages = Vec::new();
    for _ in 0..8 {
        before_request()?;
        let mut query = vec![("fields", "id,name"), ("limit", "25")];
        if let Some(cursor) = &cursor {
            query.push(("after", cursor));
        }
        let response: GraphData<Page> =
            json(graph(app, config, FACEBOOK_PAGES, access)?.query(&query)).await?;
        for page in response.data.into_iter().take(25) {
            if !numeric_id(&page.id)
                || page.name.is_empty()
                || page.name.len() > 512
                || page.name.chars().any(char::is_control)
            {
                return Err(UNAVAILABLE);
            }
            if selected == Some(page.id.as_str()) {
                return Ok(vec![page]);
            }
            if selected.is_none() && !pages.iter().any(|previous: &Page| previous.id == page.id) {
                pages.push(page);
            }
        }
        cursor = response
            .paging
            .filter(|paging| paging.next.is_some())
            .and_then(|paging| paging.cursors)
            .map(|cursor| cursor.after);
        if cursor.is_none() {
            break;
        }
        if !cursor.as_deref().is_some_and(valid_token) {
            return Err(UNAVAILABLE);
        }
    }
    Ok(pages)
}

async fn instagram_profile(
    app: &App,
    config: &ClientConfig,
    access: &str,
) -> Result<InstagramProfile, StatusCode> {
    let profile = json::<OneRecord<InstagramProfile>>(
        graph(app, config, INSTAGRAM_PROFILE, access)?.query(&[("fields", "id,user_id,username")]),
    )
    .await?
    .exactly_one()?;
    if !numeric_id(&profile.id)
        || !numeric_id(&profile.user_id)
        || profile.username.is_empty()
        || profile.username.len() > 64
        || !profile
            .username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
    {
        return Err(UNAVAILABLE);
    }
    Ok(profile)
}

pub(crate) struct ReadRequest {
    id: String,
    operation: Operation,
    limit: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageRead {
    connection_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstagramRead {
    connection_id: String,
    limit: u8,
}

impl ReadRequest {
    pub(super) fn parse(operation: Operation, body: &[u8]) -> Result<Self, StatusCode> {
        const INVALID: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
        let (id, limit) = match operation {
            Operation::FacebookPageProfile => {
                let request: PageRead = serde_json::from_slice(body).map_err(|_| INVALID)?;
                (request.connection_id, None)
            }
            Operation::InstagramProfileMedia => {
                let request: InstagramRead = serde_json::from_slice(body).map_err(|_| INVALID)?;
                if !(1..=10).contains(&request.limit) {
                    return Err(INVALID);
                }
                (request.connection_id, Some(request.limit))
            }
            Operation::GmailInboxMetadata => return Err(INVALID),
        };
        if !id_ok(&id) {
            return Err(INVALID);
        }
        Ok(Self {
            id,
            operation,
            limit,
        })
    }

    pub(super) fn authorize(&self, app: &App, agent: &str) -> Result<String, StatusCode> {
        let db = app.accounts.as_ref().ok_or(UNAVAILABLE)?.connection()?;
        permitted(&db, &self.id, agent, self.operation)
    }

    pub(super) async fn execute(
        &self,
        app: &App,
        fp: Fingerprint,
        route: &str,
        agent: &str,
        identity: Option<&crate::agent_tls::Identity>,
    ) -> Result<Vec<u8>, StatusCode> {
        let _lock = app.connection_lock.lock().await;
        let authorize = || {
            if let Some(identity) = identity {
                identity.require(agent)?;
            }
            app.authorize_route(fp, route)?;
            self.authorize(app, agent)
        };
        let subject = authorize()?;
        let provider = self.operation.provider();
        let (config, bao) = enabled(app, provider)?;
        let fields = bao.read(&format!("connections/{}", self.id)).await?;
        let access = fields
            .get("grant")
            .and_then(serde_json::Value::as_str)
            .filter(|token| valid_token(token))
            .ok_or(UNAVAILABLE)?;
        let expiry = fields
            .get("expires_at")
            .and_then(serde_json::Value::as_u64)
            .ok_or(UNAVAILABLE)?;
        let now = now()?;
        if expiry <= now {
            return Err(FORBIDDEN);
        }
        authorize()?;
        let output = if let Some(limit) = self.limit {
            let refreshed;
            let access = if expiry - now < 7 * DAY {
                refreshed = json::<Token>(
                    app.client
                        .get(config.endpoint(INSTAGRAM_REFRESH))
                        .query(&[("grant_type", "ig_refresh_token"), ("access_token", access)]),
                )
                .await?;
                let expiry = refreshed.expiry()?;
                bao.write_connection(&self.id, &refreshed.access_token, Some(expiry))
                    .await?;
                authorize()?;
                refreshed.access_token.as_str()
            } else {
                access
            };
            let profile = instagram_profile(app, config, access).await?;
            if profile.user_id != subject {
                return Err(FORBIDDEN);
            }
            authorize()?;
            let media: GraphData<InstagramMedia> = json(
                graph(
                    app,
                    config,
                    &format!("{INSTAGRAM_GRAPH}{subject}/media"),
                    access,
                )?
                .query(&[("fields", "id,media_type"), ("limit", &limit.to_string())]),
            )
            .await?;
            let media: Vec<_> = media
                .data
                .into_iter()
                .take(limit.into())
                .filter(|entry| {
                    numeric_id(&entry.id)
                        && matches!(
                            entry.media_type.as_str(),
                            "IMAGE" | "VIDEO" | "CAROUSEL_ALBUM"
                        )
                })
                .collect();
            serde_json::json!({"profile": profile, "media": media})
        } else {
            let pages = facebook_pages(app, config, access, Some(&subject), || {
                authorize().map(|_| ())
            })
            .await?;
            let page = pages.first().ok_or(FORBIDDEN)?;
            serde_json::json!({"page": page})
        };
        authorize()?;
        serde_json::to_vec(&output).map_err(|_| UNAVAILABLE)
    }
}
