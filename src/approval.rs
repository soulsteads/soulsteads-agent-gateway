use super::{App, Fingerprint, error_response, no_store, random};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub(crate) const APPROVAL_HEADER: &str = "gateway-approval";
pub(crate) const MAX_APPROVAL_BODY: usize = 16 * 1024;
const MAX_APPROVALS: usize = 256;
const MAX_PER_KEY: usize = 8;
const TTL: Duration = Duration::from_secs(120);

#[derive(Default)]
pub(crate) struct Approvals(HashMap<String, Approval>);

#[derive(Serialize)]
pub(crate) struct Summary<'a> {
    id: &'a str,
    agent: &'a str,
    route: &'a str,
    method: &'a str,
    destination: &'a str,
    approved: bool,
    approvals_recorded: usize,
    approvals_required: usize,
    stale_policy: bool,
    expires_in_seconds: u64,
}

struct Approval {
    key: Fingerprint,
    body_hash: Fingerprint,
    agent: String,
    route: String,
    method: String,
    destination: String,
    body: Option<String>,
    expires: Instant,
    approvers: Vec<(String, Option<Fingerprint>)>,
    revision: Option<(u64, u64)>,
}

impl Approval {
    fn required(&self) -> usize {
        if self.revision.is_some() { 2 } else { 1 }
    }

    fn approved(&self) -> bool {
        self.approvers.len() == self.required()
    }

    fn stale_policy(&self, current: (u64, u64)) -> bool {
        self.revision.is_some_and(|revision| revision != current)
    }
}

#[derive(Serialize)]
struct Pending {
    approval_id: String,
}

#[derive(Serialize)]
struct Preview<'a> {
    agent: &'a str,
    route: &'a str,
    method: &'a str,
    destination: &'a str,
    body: Option<&'a str>,
    approved: bool,
    approvals_recorded: usize,
    approvals_required: usize,
    already_voted: bool,
    stale_policy: bool,
}

pub(crate) struct Action<'a> {
    pub(crate) route: &'a str,
    pub(crate) method: &'a str,
    pub(crate) destination: &'a str,
    pub(crate) input_hash: Fingerprint,
    pub(crate) body: &'a [u8],
    pub(crate) revision: Option<(u64, u64)>,
}

impl Approvals {
    pub(crate) fn summaries(&self, now: Instant, revisions: (u64, u64)) -> Vec<Summary<'_>> {
        let mut items: Vec<_> = self
            .0
            .iter()
            .filter(|(_, a)| a.expires > now)
            .map(|(id, a)| Summary {
                id,
                agent: &a.agent,
                route: &a.route,
                method: &a.method,
                destination: &a.destination,
                approved: a.approved(),
                approvals_recorded: a.approvers.len(),
                approvals_required: a.required(),
                stale_policy: a.stale_policy(revisions),
                expires_in_seconds: a.expires.duration_since(now).as_secs(),
            })
            .collect();
        items.sort_unstable_by(|a, b| {
            a.approved
                .cmp(&b.approved)
                .then(a.expires_in_seconds.cmp(&b.expires_in_seconds))
                .then(a.id.cmp(b.id))
        });
        items
    }
    pub(crate) fn prune(&mut self) {
        self.0.retain(|_, a| a.expires > Instant::now());
    }

    pub(crate) fn revoke(&mut self, key: Fingerprint) {
        self.0.retain(|_, a| a.key != key);
    }

    pub(crate) fn suspend(&mut self, kind: &str, identity: &str) {
        self.0.retain(|_, approval| match kind {
            "workload" => approval.agent != identity,
            "operator" => !approval
                .approvers
                .iter()
                .any(|(actor, _)| actor == identity),
            _ => true,
        });
    }

    pub(crate) fn request(
        &mut self,
        key: Fingerprint,
        agent: &str,
        key_expiry: Instant,
        action: Action<'_>,
    ) -> Result<Response, StatusCode> {
        self.prune();
        if self.0.len() >= MAX_APPROVALS
            || self.0.values().filter(|a| a.key == key).count() >= MAX_PER_KEY
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let id = random::<16>()?;
        if self.0.contains_key(&id) {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let body = if action.body.is_empty() {
            None
        } else {
            Some(
                std::str::from_utf8(action.body)
                    .map_err(|_| StatusCode::BAD_REQUEST)?
                    .to_owned(),
            )
        };
        self.0.insert(
            id.clone(),
            Approval {
                key,
                body_hash: action.input_hash,
                agent: agent.to_owned(),
                route: action.route.to_owned(),
                method: action.method.to_owned(),
                destination: action.destination.to_owned(),
                body,
                expires: key_expiry.min(Instant::now() + TTL),
                approvers: Vec::new(),
                revision: action.revision,
            },
        );
        tracing::info!(
            agent,
            route = action.route,
            approval_id = id,
            "approval requested"
        );
        let resource = crate::audit::Resource(id.clone());
        let mut response = (
            StatusCode::PRECONDITION_REQUIRED,
            Json(Pending { approval_id: id }),
        )
            .into_response();
        response.extensions_mut().insert(resource);
        Ok(response)
    }

    pub(crate) fn check(
        &mut self,
        id: &str,
        key: Fingerprint,
        action: &Action<'_>,
    ) -> Result<(), StatusCode> {
        self.prune();
        self.0
            .get(id)
            .filter(|a| {
                a.approved()
                    && a.revision == action.revision
                    && a.key == key
                    && a.route == action.route
                    && a.method == action.method
                    && a.destination == action.destination
                    && a.body_hash == action.input_hash
            })
            .map(|_| ())
            .ok_or(StatusCode::FORBIDDEN)
    }

    pub(crate) fn check_approvers(
        &self,
        id: &str,
        store: &crate::operators::Store,
        db: &rusqlite::Connection,
    ) -> Result<(), StatusCode> {
        let approval = self.0.get(id).ok_or(StatusCode::FORBIDDEN)?;
        for (actor, revision) in &approval.approvers {
            if !store.active_operator(db, actor, *revision)? {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(())
    }

    pub(crate) fn consume_checked(&mut self, id: &str, route: &str) {
        self.0.remove(id);
        tracing::info!(route, approval_id = id, "approval consumed");
    }
}

pub(crate) fn header(headers: &HeaderMap) -> Result<Option<String>, StatusCode> {
    let mut values = headers.get_all(APPROVAL_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    let value = first.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if values.next().is_some()
        || value.len() != 22
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Some(value.to_owned()))
}

pub(crate) fn routes() -> Router<App> {
    Router::new().route(
        "/v1/approvals/{id}",
        get(preview).post(approve).delete(deny),
    )
}

async fn preview(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    admin(&app, &headers, |store| {
        let a = store.0.get(&id).ok_or(StatusCode::NOT_FOUND)?;
        Ok(Json(Preview {
            agent: &a.agent,
            route: &a.route,
            method: &a.method,
            destination: &a.destination,
            body: a.body.as_deref(),
            approved: a.approved(),
            approvals_recorded: a.approvers.len(),
            approvals_required: a.required(),
            stale_policy: a.revision.is_some() && a.stale_policy(policy_revisions(&app)?),
            already_voted: app
                .accounts
                .as_ref()
                .and_then(|accounts| accounts.actor(&headers))
                .is_some_and(|actor| a.approvers.iter().any(|(previous, _)| previous == &actor)),
        })
        .into_response())
    })
}

async fn approve(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    admin(&app, &headers, |store| {
        let a = store.0.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?;
        let (actor, revision) = if let Some(accounts) = &app.accounts {
            accounts.operator_identity(&headers)?
        } else if a.revision.is_none() {
            ("legacy".to_owned(), None)
        } else {
            return Err(StatusCode::FORBIDDEN);
        };
        if a.approved() || a.approvers.iter().any(|(previous, _)| previous == &actor) {
            return Err(StatusCode::CONFLICT);
        }
        if a.revision.is_some() && a.stale_policy(policy_revisions(&app)?) {
            return Err(StatusCode::CONFLICT);
        }
        a.approvers.push((actor, revision));
        if a.approved() {
            a.body = None;
        }
        tracing::info!(route = a.route, approval_id = id, "approval recorded");
        let mut res = StatusCode::NO_CONTENT.into_response();
        res.extensions_mut()
            .insert(crate::audit::Resource(id.clone()));
        Ok(res)
    })
}

async fn deny(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    admin(&app, &headers, |store| {
        let a = store.0.remove(&id).ok_or(StatusCode::NOT_FOUND)?;
        tracing::info!(route = a.route, approval_id = id, "approval denied");
        let mut res = StatusCode::NO_CONTENT.into_response();
        res.extensions_mut()
            .insert(crate::audit::Resource(id.clone()));
        Ok(res)
    })
}

fn policy_revisions(app: &App) -> Result<(u64, u64), StatusCode> {
    let rules = app
        .request_rules
        .read()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((
        rules.revision(),
        app.decision_settings.snapshot()?.revision(),
    ))
}

fn admin(
    app: &App,
    headers: &HeaderMap,
    action: impl FnOnce(&mut Approvals) -> Result<Response, StatusCode>,
) -> Response {
    let result = (|| {
        app.authorize_admin(headers)?;
        let mut store = app
            .approvals
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        store.prune();
        action(&mut store)
    })();
    match result {
        Ok(resp) => no_store(resp),
        Err(status) => error_response(status),
    }
}
