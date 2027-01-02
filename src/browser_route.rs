//! Browser reads and publications use the regular Gateway forwarding path. Login material
//! stays in the route's vault form broker; neither Chromium nor MCP gets it.
use crate::{
    App, Fingerprint, Issue, agent_tls::Identity, audit::Journal, data_policy, fingerprint,
};
use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, Method, StatusCode, header},
};
use serde_json::Value;
use std::time::Duration;

const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const BUDGET: Duration = Duration::from_secs(20);

#[derive(Clone)]
pub(crate) struct Permit {
    site_id: String,
    revision: i64,
}

impl Permit {
    pub(crate) fn new(site_id: &str, revision: i64) -> Self {
        Self {
            site_id: site_id.to_owned(),
            revision,
        }
    }
    pub(crate) fn require(&self, app: &App, identity: Option<&Identity>) -> Result<(), StatusCode> {
        let identity = identity.ok_or(StatusCode::UNAUTHORIZED)?;
        let _identity = identity.hold(&identity.agent)?;
        let store = app.accounts.as_deref().ok_or(UNAVAILABLE)?;
        if crate::browser_access::require(store, identity, &self.site_id)? != self.revision {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }
}

struct PrivateKey<'a> {
    app: &'a App,
    fingerprint: Fingerprint,
}
impl Drop for PrivateKey<'_> {
    fn drop(&mut self) {
        if let Ok(mut keys) = self.app.keys.lock() {
            keys.remove(&self.fingerprint);
        }
    }
}

pub(crate) async fn execute(
    app: &App,
    identity: &Identity,
    route: &str,
    site_id: &str,
    revision: i64,
    publication: Option<(&str, Value)>,
) -> Result<Value, StatusCode> {
    let permit = Permit::new(site_id, revision);
    permit.require(app, Some(identity))?;
    if app.mode(&identity.agent, route) != crate::policy::Mode::Auto {
        return Err(StatusCode::FORBIDDEN);
    }
    let publishing = publication.is_some();
    let action = if publishing {
        "browser.publish"
    } else {
        "browser.signed_in_read"
    };
    let journal = Journal::begin_browser(action, app, identity, route, revision).await?;
    let result = tokio::time::timeout(BUDGET, async {
        let issued = crate::mint_grant(
            app,
            Issue {
                task: None,
                agent: identity.agent.to_string(),
                routes: [route.to_owned()].into(),
                ttl_seconds: 25,
            },
            None,
            Some(identity),
        )?;
        let _key = PrivateKey {
            app,
            fingerprint: fingerprint(issued.key.as_bytes()),
        };
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {}", issued.key)).map_err(|_| UNAVAILABLE)?;
        authorization.set_sensitive(true);
        let builder = Request::builder();
        let (builder, body) = match publication {
            Some((id, payload)) => (
                builder
                    .method(Method::POST)
                    .header(crate::operations::HEADER, id)
                    .header(header::CONTENT_TYPE, "application/json"),
                Body::from(serde_json::to_vec(&payload).map_err(|_| StatusCode::BAD_REQUEST)?),
            ),
            None => (builder.method(Method::GET), Body::empty()),
        };
        let request = builder
            .uri("/")
            .header(header::AUTHORIZATION, authorization)
            .extension(identity.clone())
            .extension(journal.clone())
            .extension(permit.clone())
            .body(body)
            .map_err(|_| UNAVAILABLE)?;
        let response = crate::forward(app, route, request).await?;
        // A provider conflict cannot supply a local response extension.
        if publishing
            && let Some(receipt) = response
                .extensions()
                .get::<crate::operations::ReplayReceipt>()
        {
            permit.require(app, Some(identity))?;
            app.require_workload_active(&identity.agent)?;
            return Ok(serde_json::json!({"receipt":receipt}));
        }
        if !response.status().is_success() || !crate::is_json(response.headers()) {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let bytes = crate::read_body(response.into_body(), data_policy::MAX_BODY).await?;
        permit.require(app, Some(identity))?;
        app.require_workload_active(&identity.agent)?;
        serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_GATEWAY)
    })
    .await
    .unwrap_or(Err(StatusCode::GATEWAY_TIMEOUT));
    journal
        .finish_browser(result.as_ref().err().copied().unwrap_or(StatusCode::OK))
        .await?;
    result
}
