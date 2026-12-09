use crate::{
    App, error_response, no_store,
    openbao::{Client as Bao, Reference},
    policy::{valid_name, validate_target},
    provider_http::{UNAVAILABLE, json, sensitive},
};
use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, MutexGuard};

const ACTION_PATH: &str = "/broker/account-status";
const CHALLENGE_PATH: &str = "/broker/challenge";
const WORKFLOW: &str = "fixture-portal-totp-v1";

#[derive(Deserialize)]
#[serde(tag = "adapter", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Config {
    FixturePortal {
        origin: String,
        account: String,
        session: Reference,
        totp: Reference,
    },
}

pub(crate) struct Broker {
    origin: Url,
    account: String,
    session: Reference,
    totp: Reference,
    active: AtomicBool,
    operation: Mutex<()>,
}

pub(crate) struct Lease<'a> {
    pub(crate) request: reqwest::RequestBuilder,
    _operation: MutexGuard<'a, ()>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    account: String,
    cookie: String,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    workflow: String,
    account: String,
    challenge: String,
}

#[derive(Serialize)]
struct Verification<'a> {
    workflow: &'a str,
    challenge: &'a str,
    code: &'a str,
}

impl Broker {
    pub(crate) fn compile(
        config: Config,
        method: &Method,
        route: &Url,
    ) -> Result<Self, &'static str> {
        let Config::FixturePortal {
            origin,
            account,
            session,
            totp,
        } = config;
        let origin = validate_target(&origin)?;
        if origin.path() != "/"
            || route.origin() != origin.origin()
            || route.path() != ACTION_PATH
            || *method != Method::POST
            || !valid_name(&account)
        {
            return Err("invalid Fixture Portal route, origin, or account");
        }
        session.validate_namespace("web")?;
        totp.validate_namespace("totp")?;
        Ok(Self {
            origin,
            account,
            session,
            totp,
            active: AtomicBool::new(false),
            operation: Mutex::new(()),
        })
    }

    pub(crate) fn enrolled(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    async fn secrets(&self, bao: &Bao) -> Result<(HeaderValue, Vec<u8>), StatusCode> {
        let (session, seed) =
            tokio::try_join!(self.session.json::<Session>(bao), self.totp.value(bao))?;
        if session.account != self.account
            || session.expires_at <= now()?
            || session.cookie.len() < 16
            || session.cookie.len() > 256
            || !session
                .cookie
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || seed.len() > 104
        {
            return Err(UNAVAILABLE);
        }
        let seed = BASE32_NOPAD
            .decode(seed.as_bytes())
            .map_err(|_| UNAVAILABLE)?;
        if !(20..=64).contains(&seed.len()) {
            return Err(UNAVAILABLE);
        }
        Ok((
            sensitive(&format!("fixture_portal_session={}", session.cookie))?,
            seed,
        ))
    }

    pub(crate) async fn prepare(
        &self,
        client: &reqwest::Client,
        bao: &Bao,
        route: &Url,
    ) -> Result<Lease<'_>, StatusCode> {
        let operation = self.operation.lock().await;
        if !self.enrolled() || self.origin.origin() != route.origin() || route.path() != ACTION_PATH
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let (cookie, seed) = self.secrets(bao).await?;
        let mut target = self.origin.clone();
        target.set_path(CHALLENGE_PATH);
        let response = client
            .get(target)
            .header(header::ACCEPT, "application/json")
            .header(header::COOKIE, cookie.clone())
            .send()
            .await
            .map_err(|_| UNAVAILABLE)?;
        let challenge: Challenge = json(response).await?;
        if challenge.workflow != WORKFLOW
            || challenge.account != self.account
            || !(16..=128).contains(&challenge.challenge.len())
            || !challenge
                .challenge
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let code = code(&seed, now()?)?;
        let body = serde_json::to_vec(&Verification {
            workflow: WORKFLOW,
            challenge: &challenge.challenge,
            code: &code,
        })
        .map_err(|_| UNAVAILABLE)?;
        let request = client
            .post(route.clone())
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .body(body);
        Ok(Lease {
            request,
            _operation: operation,
        })
    }
}

fn now() -> Result<u64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| UNAVAILABLE)
}

pub(crate) fn code(seed: &[u8], unix_seconds: u64) -> Result<String, StatusCode> {
    let mut mac = Hmac::<Sha1>::new_from_slice(seed).map_err(|_| UNAVAILABLE)?;
    mac.update(&(unix_seconds / 30).to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let offset = usize::from(bytes[19] & 0xf);
    let binary = u32::from_be_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .map_err(|_| UNAVAILABLE)?,
    ) & 0x7fff_ffff;
    Ok(format!("{:06}", binary % 1_000_000))
}

fn owner_broker<'a>(
    app: &'a App,
    headers: &HeaderMap,
    name: &str,
) -> Result<&'a Broker, StatusCode> {
    app.authorize_provider_owner(headers)?;
    app.routes
        .get(name)
        .and_then(|route| route.web_broker.as_ref())
        .ok_or(StatusCode::NOT_FOUND)
}

async fn enroll(State(app): State<App>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    let result = async {
        let broker = owner_broker(&app, &headers, &name)?;
        let _operation = broker.operation.lock().await;
        broker
            .secrets(app.openbao.as_deref().ok_or(UNAVAILABLE)?)
            .await?;
        broker.active.store(true, Ordering::Release);
        Ok::<_, StatusCode>(StatusCode::NO_CONTENT)
    }
    .await;
    match result {
        Ok(status) => audited(status, name),
        Err(status) => error_response(status),
    }
}

async fn disable(State(app): State<App>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    match owner_broker(&app, &headers, &name) {
        Ok(broker) => {
            let _operation = broker.operation.lock().await;
            broker.active.store(false, Ordering::Release);
            audited(StatusCode::NO_CONTENT, name)
        }
        Err(status) => error_response(status),
    }
}

fn audited(status: StatusCode, name: String) -> Response {
    let mut response = no_store(status.into_response());
    response
        .extensions_mut()
        .insert(crate::audit::Resource(name));
    response
}

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/v1/providers/web/{name}", post(enroll).delete(disable))
}

#[cfg(test)]
mod tests {
    use super::code;

    #[test]
    fn rfc6238_sha1_reference_vectors_truncated_to_six_digits() {
        let key = b"12345678901234567890";
        assert_eq!(code(key, 59).unwrap(), "287082");
        assert_eq!(code(key, 1_111_111_109).unwrap(), "081804");
        assert_eq!(code(key, 20_000_000_000).unwrap(), "353130");
    }
}
