//! Operator approval for an authenticated workload certificate and configured browser site.
use crate::{
    App, Fingerprint,
    agent_tls::{Identity, decode_pin},
    browser::BrowserConfig,
    error_response, is_json, no_store,
    operators::Store,
    read_body,
    workload_enrollment::format_pin,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const PENDING_SECONDS: i64 = 900;
const ACTIVE_SECONDS: i64 = 3600;
const MAX_RECORDS: i64 = 512;

pub(crate) fn initialize(store: &Store) -> Result<(), &'static str> {
    store
        .connection()
        .map_err(|_| "operator database unavailable")?
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS browser_access (
            fingerprint BLOB NOT NULL PRIMARY KEY CHECK(length(fingerprint)=32),
            workload TEXT NOT NULL, site_id TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','active','revoked')),
            revision INTEGER NOT NULL CHECK(revision>=1),
            expires_at INTEGER NOT NULL CHECK(expires_at>=0)
        ) STRICT;",
        )
        .map_err(|_| "cannot initialize browser access table")
}

fn now() -> Result<i64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| UNAVAILABLE)?
        .as_secs()
        .try_into()
        .map_err(|_| UNAVAILABLE)
}

#[derive(Serialize)]
struct Entry {
    fingerprint: String,
    workload: String,
    site_id: String,
    state: String,
    revision: i64,
    expires_at: i64,
}

fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    let pin: Fingerprint = row.get(0)?;
    Ok(Entry {
        fingerprint: format_pin(&pin),
        workload: row.get(1)?,
        site_id: row.get(2)?,
        state: row.get(3)?,
        revision: row.get(4)?,
        expires_at: row.get(5)?,
    })
}

const SELECT: &str =
    "SELECT fingerprint,workload,site_id,state,revision,expires_at FROM browser_access";

fn fetch(db: &Connection, pin: &Fingerprint) -> Result<Option<Entry>, StatusCode> {
    db.query_row(
        &format!("{SELECT} WHERE fingerprint=?1"),
        [pin.as_slice()],
        row,
    )
    .optional()
    .map_err(|_| UNAVAILABLE)
}

pub(crate) fn require(
    store: &Store,
    identity: &Identity,
    site_id: &str,
) -> Result<i64, StatusCode> {
    let db = store.connection()?;
    if crate::operations::held_db(&db)? {
        return Err(UNAVAILABLE);
    }
    let current = now()?;
    fetch(&db, &identity.fingerprint())?
        .filter(|entry| {
            entry.workload == identity.agent.as_ref()
                && entry.site_id == site_id
                && entry.state == "active"
                && entry.expires_at > current
        })
        .map(|entry| entry.revision)
        .ok_or(StatusCode::UNAUTHORIZED)
}

fn receipt(entry: Entry, status: StatusCode) -> Response {
    let resource = crate::audit::Resource(format!("browser-access/{}", entry.fingerprint));
    no_store((status, Extension(resource), Json(entry)).into_response())
}

async fn input<T: serde::de::DeserializeOwned>(request: Request) -> Result<T, StatusCode> {
    if !is_json(request.headers()) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        read_body(request.into_body(), 2048),
    )
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
    serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Requested {
    site_id: String,
}

async fn request_access(
    State(app): State<App>,
    Extension(config): Extension<Arc<BrowserConfig>>,
    Extension(identity): Extension<Identity>,
    request: Request,
) -> Response {
    let result = async {
        let requested: Requested = input(request).await?;
        let workload = identity.agent.as_ref();
        if config.site_for(workload) != Some(requested.site_id.as_str()) {
            return Err(StatusCode::FORBIDDEN);
        }
        let _gate = app.browser_access_gate.write().await;
        let _identity = identity.hold(workload)?;
        let store = app.accounts.as_deref().ok_or(StatusCode::NOT_FOUND)?;
        let mut db = store.connection()?;
        let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
        if crate::governance::suspended(&tx, "workload", workload)? {
            return Err(StatusCode::FORBIDDEN);
        }
        let pin = identity.fingerprint();
        let previous = fetch(&tx, &pin)?;
        let current = now()?;
        if let Some(entry) = previous.as_ref().filter(|entry| entry.state != "revoked" && entry.expires_at > current) {
            if entry.workload != workload || entry.site_id != requested.site_id {
                return Err(StatusCode::CONFLICT);
            }
            return Ok(receipt(fetch(&tx, &pin)?.ok_or(UNAVAILABLE)?, StatusCode::OK));
        }
        if previous.is_none() && tx.query_row("SELECT count(*) FROM browser_access", [], |r| r.get::<_, i64>(0))
            .map_err(|_| UNAVAILABLE)? >= MAX_RECORDS {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let revision = previous.map_or(0, |entry| entry.revision).checked_add(1).ok_or(UNAVAILABLE)?;
        tx.execute("INSERT INTO browser_access VALUES(?1,?2,?3,'pending',?4,?5)
            ON CONFLICT(fingerprint) DO UPDATE SET workload=excluded.workload, site_id=excluded.site_id,
            state=excluded.state,revision=excluded.revision,expires_at=excluded.expires_at",
            params![pin.as_slice(), workload, requested.site_id, revision, current + PENDING_SECONDS],
        ).map_err(|_| UNAVAILABLE)?;
        let entry = fetch(&tx, &pin)?.ok_or(UNAVAILABLE)?;
        tx.commit().map_err(|_| UNAVAILABLE)?;
        Ok(receipt(entry, StatusCode::CREATED))
    }.await;
    result.unwrap_or_else(error_response)
}

async fn list(State(app): State<App>, headers: axum::http::HeaderMap) -> Response {
    let result = (|| {
        app.authorize_provider_owner(&headers)?;
        let store = app.accounts.as_deref().ok_or(StatusCode::NOT_FOUND)?;
        let db = store.connection()?;
        let mut query = db
            .prepare(&format!(
                "{SELECT} ORDER BY fingerprint LIMIT {}",
                MAX_RECORDS + 1
            ))
            .map_err(|_| UNAVAILABLE)?;
        let entries = query
            .query_map([], row)
            .map_err(|_| UNAVAILABLE)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| UNAVAILABLE)?;
        if entries.len() > MAX_RECORDS as usize {
            return Err(UNAVAILABLE);
        }
        Ok(no_store(Json(entries).into_response()))
    })();
    result.unwrap_or_else(error_response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    revision: i64,
    decision: Decision,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Approve,
    Revoke,
}

async fn decide(State(app): State<App>, Path(raw): Path<String>, request: Request) -> Response {
    let result = async {
        let headers = request.headers().clone();
        app.authorize_provider_owner(&headers)?;
        let pin = decode_pin(&raw).ok_or(StatusCode::NOT_FOUND)?;
        let update: Update = input(request).await?;
        let _gate = app.browser_access_gate.write().await;
        app.authorize_provider_owner(&headers)?;
        let store = app.accounts.as_deref().ok_or(StatusCode::NOT_FOUND)?;
        let mut db = store.connection()?;
        let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
        let entry = fetch(&tx, &pin)?.ok_or(StatusCode::NOT_FOUND)?;
        if entry.revision != update.revision {
            return Err(StatusCode::CONFLICT);
        }
        let current = now()?;
        let (state, expires_at) = match update.decision {
            Decision::Approve if entry.state == "pending" && entry.expires_at > current => {
                if crate::operations::held_db(&tx)? {
                    return Err(UNAVAILABLE);
                }
                if !app.agents.contains_key(&entry.workload)
                    || crate::governance::suspended(&tx, "workload", &entry.workload)?
                {
                    return Err(StatusCode::FORBIDDEN);
                }
                ("active", current + ACTIVE_SECONDS)
            }
            Decision::Approve => return Err(StatusCode::CONFLICT),
            Decision::Revoke if entry.state == "revoked" => {
                return Ok(receipt(entry, StatusCode::OK));
            }
            Decision::Revoke => ("revoked", current),
        };
        let revision = entry.revision.checked_add(1).ok_or(UNAVAILABLE)?;
        tx.execute(
            "UPDATE browser_access SET state=?1,revision=?2,expires_at=?3 WHERE fingerprint=?4",
            params![state, revision, expires_at, pin.as_slice()],
        )
        .map_err(|_| UNAVAILABLE)?;
        let entry = fetch(&tx, &pin)?.ok_or(UNAVAILABLE)?;
        tx.commit().map_err(|_| UNAVAILABLE)?;
        Ok(receipt(entry, StatusCode::OK))
    }
    .await;
    result.unwrap_or_else(error_response)
}

pub(crate) fn workload_routes(config: Arc<BrowserConfig>) -> Router<App> {
    Router::new()
        .route("/v1/browser/access", post(request_access))
        .layer(Extension(config))
}

pub(crate) fn owner_routes() -> Router<App> {
    Router::new()
        .route("/v1/browser/access", get(list))
        .route("/v1/browser/access/{fingerprint}", post(decide))
}
