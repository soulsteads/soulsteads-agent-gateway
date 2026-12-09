//! Enrollment of a workload leaf that has already proven possession of its key over mTLS.
use crate::{
    App, Fingerprint,
    agent_tls::{EnrollmentPeer, decode_pin},
    audit, error_response, is_json,
    limits::Budget,
    no_store,
    operators::Store,
    read_body,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock, RwLockReadGuard},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const PATH: &str = "/v1/workload/enrollment";
const MAX_BODY: usize = 2048;
const MAX_RECORDS: usize = 1024;
const MAX_PENDING: usize = 64;
const PENDING_LIFETIME: i64 = 24 * 60 * 60;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

pub(crate) type Bindings = HashMap<Fingerprint, Arc<str>>;

pub(crate) struct Enrollments {
    active: RwLock<Bindings>,
    budget: Budget,
}

impl Default for Enrollments {
    fn default() -> Self {
        Self {
            active: RwLock::default(),
            budget: Budget::new(4, 60, 1),
        }
    }
}

impl Enrollments {
    pub(crate) fn admit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, StatusCode> {
        self.budget.admit()
    }

    pub(crate) fn read(&self) -> Result<RwLockReadGuard<'_, Bindings>, StatusCode> {
        self.active.read().map_err(|_| UNAVAILABLE)
    }

    pub(crate) fn load(&self, store: &Store, agents: &crate::Agents) -> Result<(), &'static str> {
        let mut db = store
            .connection()
            .map_err(|_| "cannot open enrollment database")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS workload_enrollments (
                fingerprint BLOB PRIMARY KEY CHECK(length(fingerprint)=32),
                agent TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','active','revoked')),
                revision INTEGER NOT NULL CHECK(revision>=1),
                requested_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );",
        )
        .map_err(|_| "cannot initialize workload enrollment")?;
        let tx = db
            .transaction()
            .map_err(|_| "cannot load workload enrollment")?;
        let rows = all(&tx).map_err(|_| "cannot load workload enrollment")?;
        if rows.len() > MAX_RECORDS {
            return Err("stored workload enrollment exceeds its capacity");
        }
        let mut active = Bindings::new();
        let now = now().map_err(|_| "cannot read system time")?;
        for entry in rows {
            if !crate::valid_name(&entry.agent) {
                return Err("invalid stored enrollment agent");
            }
            if entry.state == EnrolledState::Active {
                if agents.contains_key(&entry.agent) {
                    active.insert(entry.pin, Arc::from(entry.agent));
                } else {
                    tx.execute(
                        "UPDATE workload_enrollments SET state='revoked',revision=revision+1,updated_at=?1 WHERE fingerprint=?2",
                        params![now, entry.pin.as_slice()],
                    ).map_err(|_| "cannot retire enrollment for removed workload")?;
                }
            }
        }
        tx.commit().map_err(|_| "cannot load workload enrollment")?;
        *self
            .active
            .write()
            .map_err(|_| "cannot publish workload enrollment")? = active;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnrolledState {
    Pending,
    Active,
    Revoked,
}

impl EnrolledState {
    fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

struct Entry {
    pin: Fingerprint,
    agent: String,
    state: EnrolledState,
    revision: u64,
    requested_at: i64,
    updated_at: i64,
}

#[derive(Serialize)]
struct Summary<'a> {
    fingerprint: String,
    agent: &'a str,
    state: &'static str,
    revision: u64,
    requested_at: i64,
    updated_at: i64,
}

impl Entry {
    fn summary(&self, now: i64) -> Summary<'_> {
        let state = if self.expired(now) {
            "expired"
        } else {
            self.state.label()
        };
        Summary {
            fingerprint: format_pin(&self.pin),
            agent: &self.agent,
            state,
            revision: self.revision,
            requested_at: self.requested_at,
            updated_at: self.updated_at,
        }
    }

    fn expired(&self, now: i64) -> bool {
        self.state == EnrolledState::Pending && self.requested_at <= now - PENDING_LIFETIME
    }
}

fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    let pin = row
        .get::<_, Vec<u8>>(0)?
        .try_into()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let state = match row.get_ref(2)?.as_str()? {
        "pending" => EnrolledState::Pending,
        "active" => EnrolledState::Active,
        "revoked" => EnrolledState::Revoked,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(Entry {
        pin,
        agent: row.get(1)?,
        state,
        revision: row.get(3)?,
        requested_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

fn all(db: &Connection) -> Result<Vec<Entry>, StatusCode> {
    db.prepare(
        "SELECT fingerprint,agent,state,revision,requested_at,updated_at
         FROM workload_enrollments ORDER BY updated_at DESC, fingerprint LIMIT ?1",
    )
    .and_then(|mut stmt| stmt.query_map([MAX_RECORDS + 1], row)?.collect())
    .map_err(|_| UNAVAILABLE)
}

pub(crate) fn overlaps_static(
    store: &Store,
    mapped: &HashMap<Fingerprint, Arc<str>>,
) -> Result<bool, StatusCode> {
    if mapped.is_empty() {
        return Ok(false);
    }
    let db = store.connection()?;
    Ok(all(&db)?
        .iter()
        .any(|entry| mapped.contains_key(&entry.pin)))
}

fn fetch(db: &Connection, pin: &Fingerprint) -> Result<Option<Entry>, StatusCode> {
    db.query_row(
        "SELECT fingerprint,agent,state,revision,requested_at,updated_at
         FROM workload_enrollments WHERE fingerprint=?1",
        [pin.as_slice()],
        row,
    )
    .optional()
    .map_err(|_| UNAVAILABLE)
}

fn now() -> Result<i64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| UNAVAILABLE)?
        .as_secs()
        .try_into()
        .map_err(|_| UNAVAILABLE)
}

pub(crate) fn format_pin(pin: &Fingerprint) -> String {
    use std::fmt::Write;
    pin.iter()
        .fold(String::with_capacity(64), |mut digest, byte| {
            write!(digest, "{byte:02x}").expect("format into string");
            digest
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Requested {
    agent: String,
}

fn receipt(entry: &Entry, now: i64, status: StatusCode) -> Response {
    let resource = format!("workload-enrollment/{}", format_pin(&entry.pin));
    no_store(
        (
            status,
            Extension(audit::Resource(resource)),
            Json(entry.summary(now)),
        )
            .into_response(),
    )
}

async fn request_enrollment(
    State(app): State<App>,
    Extension(peer): Extension<EnrollmentPeer>,
    request: Request,
) -> Response {
    let result = async {
        if !is_json(request.headers()) {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let input: Requested = serde_json::from_slice(&read_body(request.into_body(), MAX_BODY).await?)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let _proof = peer.hold()?;
        if !app.agents.contains_key(&input.agent) {
            return Err(StatusCode::FORBIDDEN);
        }
        let store = app.accounts.as_deref().ok_or(StatusCode::NOT_FOUND)?;
        let mut db = store.connection()?;
        let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
        let pin = &peer.pin;
        let now = now()?;
        let prior = fetch(&tx, pin)?;
        if let Some(entry) = &prior {
            if entry.agent != input.agent || entry.state == EnrolledState::Revoked {
                return Err(StatusCode::CONFLICT);
            }
            if !entry.expired(now) {
                return Ok(receipt(entry, now, StatusCode::OK));
            }
        }
        let (total, pending): (usize, usize) = tx.query_row(
            "SELECT COUNT(*), COUNT(CASE WHEN state='pending' AND requested_at>?1 THEN 1 END) FROM workload_enrollments",
            [now - PENDING_LIFETIME], |row| Ok((row.get(0)?, row.get(1)?)),
        ).map_err(|_| UNAVAILABLE)?;
        if pending >= MAX_PENDING || (prior.is_none() && total >= MAX_RECORDS) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        tx.execute(
            "INSERT INTO workload_enrollments VALUES(?1,?2,'pending',1,?3,?3)
             ON CONFLICT(fingerprint) DO UPDATE SET
                revision=revision+1,requested_at=excluded.requested_at,updated_at=excluded.updated_at",
            params![pin.as_slice(), input.agent, now],
        ).map_err(|_| UNAVAILABLE)?;
        let entry = fetch(&tx, pin)?.ok_or(UNAVAILABLE)?;
        tx.commit().map_err(|_| UNAVAILABLE)?;
        Ok(receipt(&entry, now, StatusCode::CREATED))
    }.await;
    result.unwrap_or_else(error_response)
}

async fn status(State(app): State<App>, Extension(peer): Extension<EnrollmentPeer>) -> Response {
    let result = (|| {
        let _proof = peer.hold()?;
        let db = app
            .accounts
            .as_deref()
            .ok_or(StatusCode::NOT_FOUND)?
            .connection()?;
        let entry = fetch(&db, &peer.pin)?.ok_or(StatusCode::NOT_FOUND)?;
        Ok(receipt(&entry, now()?, StatusCode::OK))
    })();
    result.unwrap_or_else(error_response)
}

async fn read_owner(State(app): State<App>, headers: HeaderMap) -> Response {
    let result = (|| {
        app.authorize_provider_owner(&headers)?;
        let enabled = app
            .workload_tls
            .get()
            .is_some_and(|tls| tls.enrollment_enabled());
        let db = app
            .accounts
            .as_deref()
            .ok_or(StatusCode::NOT_FOUND)?
            .connection()?;
        let entries = all(&db)?;
        let now = now()?;
        let enrollments: Vec<_> = entries.iter().map(|entry| entry.summary(now)).collect();
        Ok(no_store(
            Json(serde_json::json!({ "enabled": enabled, "enrollments": enrollments }))
                .into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    revision: u64,
    verified_fingerprint: Option<String>,
}

async fn change(
    app: App,
    raw_pin: String,
    request: Request,
    activate: bool,
) -> Result<Response, StatusCode> {
    let headers = request.headers().clone();
    app.authorize_provider_owner(&headers)?;
    if !is_json(&headers) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let input: Update = serde_json::from_slice(&read_body(request.into_body(), MAX_BODY).await?)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let pin = decode_pin(&raw_pin).ok_or(StatusCode::NOT_FOUND)?;
    if activate && input.verified_fingerprint.as_deref().and_then(decode_pin) != Some(pin) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let tls_check = if activate {
        Some(
            app.workload_tls
                .get()
                .ok_or(StatusCode::NOT_FOUND)?
                .hold_enrollable(&pin)?,
        )
    } else {
        None
    };
    let mut active = app.enrollments.active.write().map_err(|_| UNAVAILABLE)?;
    app.authorize_provider_owner(&headers)?;
    let store = app.accounts.as_deref().ok_or(StatusCode::NOT_FOUND)?;
    let mut db = store.connection()?;
    let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
    let mut entry = fetch(&tx, &pin)?.ok_or(StatusCode::NOT_FOUND)?;
    let now = now()?;
    if entry.revision != input.revision {
        return Err(StatusCode::CONFLICT);
    }
    if activate && (entry.state != EnrolledState::Pending || entry.expired(now)) {
        return Err(StatusCode::CONFLICT);
    }
    if activate
        && (!app.agents.contains_key(&entry.agent)
            || crate::governance::suspended(&tx, "workload", &entry.agent)?)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if entry.state == EnrolledState::Revoked {
        return Ok(receipt(&entry, now, StatusCode::OK));
    }
    entry.state = if activate {
        EnrolledState::Active
    } else {
        EnrolledState::Revoked
    };
    entry.updated_at = now;
    entry.revision = entry.revision.checked_add(1).ok_or(UNAVAILABLE)?;
    tx.execute(
        "UPDATE workload_enrollments SET state=?1,revision=?2,updated_at=?3 WHERE fingerprint=?4",
        params![entry.state.label(), entry.revision, now, pin.as_slice()],
    )
    .map_err(|_| UNAVAILABLE)?;
    tx.commit().map_err(|_| UNAVAILABLE)?;
    if activate {
        active.insert(pin, Arc::from(entry.agent.as_str()));
    } else {
        active.remove(&pin);
    }
    drop(db);
    drop(active);
    drop(tls_check);
    if !activate {
        let mut keys = app.keys.lock().map_err(|_| UNAVAILABLE)?;
        let mut approvals = app.approvals.lock().map_err(|_| UNAVAILABLE)?;
        keys.retain(|key, grant| {
            if grant.workload_leaf == Some(pin) {
                approvals.revoke(*key);
                false
            } else {
                true
            }
        });
    }
    Ok(receipt(&entry, now, StatusCode::OK))
}

async fn approve(State(app): State<App>, Path(pin): Path<String>, request: Request) -> Response {
    change(app, pin, request, true)
        .await
        .unwrap_or_else(error_response)
}

async fn revoke(State(app): State<App>, Path(pin): Path<String>, request: Request) -> Response {
    change(app, pin, request, false)
        .await
        .unwrap_or_else(error_response)
}

pub(crate) fn workload_routes() -> Router<App> {
    Router::new().route(PATH, get(status).post(request_enrollment))
}

pub(crate) fn owner_routes() -> Router<App> {
    Router::new()
        .route("/v1/workload-enrollments", get(read_owner))
        .route(
            "/v1/workload-enrollments/{fingerprint}/approve",
            post(approve),
        )
        .route(
            "/v1/workload-enrollments/{fingerprint}/revoke",
            post(revoke),
        )
}
