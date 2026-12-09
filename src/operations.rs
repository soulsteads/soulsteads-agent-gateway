//! Durable mutation receipts. A receipt can be dispatched at most once.
use crate::{App, error_response, no_store, operators::Store};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
pub(crate) const HEADER: &str = "gateway-operation-id";

pub(crate) fn initialize(store: &Store) -> Result<(), &'static str> {
    let db = store
        .connection()
        .map_err(|_| "operator database unavailable")?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS operations (
          agent TEXT NOT NULL, id TEXT NOT NULL, route TEXT NOT NULL, binding BLOB NOT NULL,
          state TEXT NOT NULL, status INTEGER, request_id TEXT, resolved_by TEXT, evidence TEXT,
          created INTEGER NOT NULL DEFAULT(unixepoch()), updated INTEGER NOT NULL DEFAULT(unixepoch()),
          PRIMARY KEY(agent,id));
         CREATE INDEX IF NOT EXISTS operations_recent ON operations(updated);
         UPDATE operations SET state='uncertain',updated=unixepoch() WHERE state='dispatching';
         CREATE TABLE IF NOT EXISTS recovery_hold (singleton INTEGER PRIMARY KEY CHECK(singleton=1));
         CREATE TABLE IF NOT EXISTS recovery_identity (
           singleton INTEGER PRIMARY KEY CHECK(singleton=1), database_id TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS recovery_origin (
           singleton INTEGER PRIMARY KEY CHECK(singleton=1), scope TEXT NOT NULL,
           snapshot_at INTEGER NOT NULL, restored_at INTEGER NOT NULL,
           usage_recovered INTEGER NOT NULL CHECK(usage_recovered IN (0,1))
         );
         CREATE TABLE IF NOT EXISTS recovery_imports (
           agent TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(agent,id),
           FOREIGN KEY(agent,id) REFERENCES operations(agent,id)
         );
         CREATE TABLE IF NOT EXISTS recovery_releases (
           id INTEGER PRIMARY KEY, actor TEXT NOT NULL, evidence TEXT NOT NULL,
           scope TEXT NOT NULL, snapshot_at INTEGER NOT NULL, imported INTEGER NOT NULL,
           access_review TEXT,
           released_at INTEGER NOT NULL DEFAULT(unixepoch())
         );"
    ).map_err(|_| "cannot initialize operation journal")?;
    let has_review: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('recovery_releases') WHERE name='access_review')",
        [],
        |row| row.get(0),
    ).map_err(|_| "cannot inspect recovery release schema")?;
    if !has_review {
        db.execute(
            "ALTER TABLE recovery_releases ADD COLUMN access_review TEXT",
            [],
        )
        .map_err(|_| "cannot upgrade recovery release schema")?;
    }
    let identity = crate::random::<16>().map_err(|_| "cannot initialize recovery identity")?;
    db.execute(
        "INSERT OR IGNORE INTO recovery_identity(singleton,database_id) VALUES(1,?1)",
        [identity],
    )
    .map_err(|_| "cannot persist recovery identity")?;
    Ok(())
}

pub(crate) fn held(store: &Store) -> Result<bool, StatusCode> {
    let db = store.connection()?;
    held_db(&db)
}

pub(crate) fn held_db(db: &rusqlite::Connection) -> Result<bool, StatusCode> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM recovery_hold)", [], |r| {
        r.get(0)
    })
    .map_err(|_| UNAVAILABLE)
}

pub(crate) fn id(headers: &HeaderMap) -> Result<Option<String>, StatusCode> {
    let mut values = headers.get_all(HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    let id = first.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if values.next().is_some() || !valid_id(id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Some(id.to_owned()))
}

fn valid_id(id: &str) -> bool {
    (16..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Serialize)]
struct Receipt {
    agent: String,
    id: String,
    route: String,
    state: String,
    status: Option<u16>,
    request_id: Option<String>,
    resolved_by: Option<String>,
    evidence: Option<String>,
    created: i64,
    updated: i64,
}
const FIELDS: &str = "agent,id,route,state,status,request_id,resolved_by,evidence,created,updated";
fn receipt(row: &rusqlite::Row<'_>) -> rusqlite::Result<Receipt> {
    Ok(Receipt {
        agent: row.get(0)?,
        id: row.get(1)?,
        route: row.get(2)?,
        state: row.get(3)?,
        status: row.get(4)?,
        request_id: row.get(5)?,
        resolved_by: row.get(6)?,
        evidence: row.get(7)?,
        created: row.get(8)?,
        updated: row.get(9)?,
    })
}

pub(crate) struct Mutation {
    pub(crate) id: String,
    binding: [u8; 32],
}
impl Mutation {
    pub(crate) fn new(
        id: String,
        route: &str,
        method: &str,
        destination: &str,
        body_hash: &[u8; 32],
    ) -> Self {
        let mut hash = Sha256::new();
        for part in [
            route.as_bytes(),
            method.as_bytes(),
            destination.as_bytes(),
            body_hash.as_slice(),
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        Self {
            id,
            binding: hash.finalize().into(),
        }
    }

    // Bind retries to the original upstream operation, including when a route is reconfigured.
    pub(crate) fn existing(
        &self,
        store: &Store,
        agent: &str,
    ) -> Result<Option<Response>, StatusCode> {
        let db = store.connection()?;
        let sql = format!("SELECT {FIELDS},binding FROM operations WHERE agent=? AND id=?");
        let result = db
            .query_row(&sql, params![agent, self.id], |r| {
                Ok((receipt(r)?, r.get::<_, Vec<u8>>(10)?))
            })
            .optional()
            .map_err(|_| UNAVAILABLE)?;
        match result {
            Some((record, binding)) if binding == self.binding => {
                // The workload sees the outcome only. Reconciliation evidence is operator-only.
                Ok(Some((StatusCode::CONFLICT,Json(serde_json::json!({"operation_id":self.id,"state":record.state,"status":record.status}))).into_response()))
            }
            Some(_) => Err(StatusCode::CONFLICT),
            None => Ok(None),
        }
    }
    pub(crate) fn reserve_db(
        &self,
        db: &rusqlite::Connection,
        agent: &str,
        route: &str,
        request_id: Option<&str>,
    ) -> Result<(), StatusCode> {
        let changes=db.execute(
            "INSERT INTO operations(agent,id,route,binding,state,request_id) VALUES(?,?,?,?,'dispatching',?) ON CONFLICT(agent,id) DO NOTHING",
            params![agent,self.id,route,self.binding.as_slice(),request_id]).map_err(|_|UNAVAILABLE)?;
        if changes == 1 {
            Ok(())
        } else {
            Err(StatusCode::CONFLICT)
        }
    }
    pub(crate) fn upstream_key(&self, agent: &str) -> String {
        let mut digest = Sha256::new();
        digest.update(agent);
        digest.update([0]);
        digest.update(&self.id);
        digest.update(self.binding);
        format!("{:x}", digest.finalize())
    }
    pub(crate) fn finish(
        &self,
        store: &Store,
        agent: &str,
        status: StatusCode,
    ) -> Result<(), StatusCode> {
        let outcome = if status.is_success() {
            "succeeded"
        } else {
            "uncertain"
        };
        let count=store.connection()?.execute("UPDATE operations SET state=?,status=?,updated=unixepoch() WHERE agent=? AND id=? AND state='dispatching'",
            params![outcome,status.as_u16(),agent,self.id]).map_err(|_|UNAVAILABLE)?;
        if count == 1 { Ok(()) } else { Err(UNAVAILABLE) }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    agent: Option<String>,
    id: Option<String>,
    state: Option<String>,
    before: Option<i64>,
}
async fn list(State(app): State<App>, headers: HeaderMap, Query(query): Query<Filter>) -> Response {
    let result = (|| {
        app.authorize_admin(&headers)?;
        let db = app
            .accounts
            .as_ref()
            .ok_or(StatusCode::NOT_FOUND)?
            .connection()?;
        let sql = format!(
            "SELECT {FIELDS},rowid FROM operations WHERE (?1 IS NULL OR agent=?1) AND (?2 IS NULL OR id=?2) AND (?3 IS NULL OR state=?3) AND (?4 IS NULL OR rowid<?4) ORDER BY rowid DESC LIMIT 101"
        );
        let mut stmt = db.prepare(&sql).map_err(|_| UNAVAILABLE)?;
        let mut rows = stmt
            .query_map(
                params![query.agent, query.id, query.state, query.before],
                |r| Ok((receipt(r)?, r.get::<_, i64>(10)?)),
            )
            .map_err(|_| UNAVAILABLE)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| UNAVAILABLE)?;
        let next_before = if rows.len() > 100 {
            rows.pop();
            rows.last().map(|r| r.1)
        } else {
            None
        };
        Ok(Json(
            serde_json::json!({"operations":rows.into_iter().map(|r|r.0).collect::<Vec<_>>(),"next_before":next_before}),
        ))
    })();
    match result {
        Ok(json) => no_store(json.into_response()),
        Err(e) => error_response(e),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolution {
    applied: bool,
    evidence: String,
}
fn evidence_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}
async fn reconcile(
    State(app): State<App>,
    headers: HeaderMap,
    Path((agent, id)): Path<(String, String)>,
    Json(input): Json<Resolution>,
) -> Response {
    let result = (|| {
        app.authorize_admin(&headers)?;
        let store = app.accounts.as_ref().ok_or(StatusCode::NOT_FOUND)?;
        let actor = store.actor(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
        if !evidence_id(&input.evidence) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let state = if input.applied {
            "confirmed_applied"
        } else {
            "confirmed_no_effect"
        };
        let changes=store.connection()?.execute("UPDATE operations SET state=?,resolved_by=?,evidence=?,updated=unixepoch() WHERE agent=? AND id=? AND state='uncertain'",params![state,actor,input.evidence,agent,id]).map_err(|_|UNAVAILABLE)?;
        if changes != 1 {
            return Err(StatusCode::CONFLICT);
        }
        Ok(no_store(
            (
                StatusCode::NO_CONTENT,
                axum::Extension(crate::audit::Resource(id)),
            )
                .into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalReceipt {
    agent: String,
    id: String,
    route: String,
    applied: bool,
    evidence: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    imported: u64,
    evidence: String,
    access_review: AccessReview,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AccessReview {
    policy: String,
    users: String,
    workloads: String,
    autofill: String,
    vendor_grants: String,
}

impl AccessReview {
    fn valid(&self) -> bool {
        [
            &self.policy,
            &self.users,
            &self.workloads,
            &self.autofill,
            &self.vendor_grants,
        ]
        .into_iter()
        .all(|item| evidence_id(item))
    }
}

fn recovery_owner<'a>(app: &'a App, headers: &HeaderMap) -> Result<&'a Store, StatusCode> {
    let store = app.accounts.as_deref().ok_or(StatusCode::NOT_FOUND)?;
    store.require(headers, crate::operators::Role::Owner)?;
    Ok(store)
}

fn recovery_counts(db: &rusqlite::Connection) -> Result<(u64, u64), StatusCode> {
    db.query_row(
        "SELECT (SELECT COUNT(*) FROM recovery_imports),
                (SELECT COUNT(*) FROM operations WHERE state IN ('uncertain','dispatching'))",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .map_err(|_| UNAVAILABLE)
}

async fn recovery_status(State(app): State<App>, headers: HeaderMap) -> Response {
    let result = (|| {
        let store = recovery_owner(&app, &headers)?;
        let db = store.connection()?;
        let held = held_db(&db)?;
        let (imported, unresolved) = recovery_counts(&db)?;
        Ok(no_store(
            Json(serde_json::json!({
                "held": held, "imported": imported, "unresolved": unresolved
            }))
            .into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}

async fn import_receipt(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<ExternalReceipt>,
) -> Response {
    let result = (|| {
        let store = recovery_owner(&app, &headers)?;
        if !crate::valid_name(&input.agent)
            || !crate::valid_name(&input.route)
            || !valid_id(&input.id)
            || !evidence_id(&input.evidence)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut db = store.connection()?;
        store.require(&headers, crate::operators::Role::Owner)?;
        let actor = store.actor(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
        if !held_db(&tx)? {
            return Err(StatusCode::CONFLICT);
        }
        let outcome = if input.applied {
            "confirmed_applied"
        } else {
            "confirmed_no_effect"
        };
        // External evidence may lack the original body. Reserve the ID with an
        // empty binding so no workload payload can match or reuse this receipt.
        let added = tx
            .execute(
                "INSERT INTO operations(agent,id,route,binding,state,resolved_by,evidence)
             VALUES(?1,?2,?3,X'',?4,?5,?6) ON CONFLICT(agent,id) DO NOTHING",
                params![
                    input.agent,
                    input.id,
                    input.route,
                    outcome,
                    actor,
                    input.evidence
                ],
            )
            .map_err(|_| UNAVAILABLE)?;
        if added != 1 {
            return Err(StatusCode::CONFLICT);
        }
        tx.execute(
            "INSERT INTO recovery_imports(agent,id) VALUES(?1,?2)",
            params![input.agent, input.id],
        )
        .map_err(|_| UNAVAILABLE)?;
        tx.commit().map_err(|_| UNAVAILABLE)?;
        Ok(no_store(
            (
                StatusCode::CREATED,
                axum::Extension(crate::audit::Resource(input.id)),
            )
                .into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}

async fn release_hold(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Coverage>,
) -> Response {
    let result = (|| {
        let store = recovery_owner(&app, &headers)?;
        if !evidence_id(&input.evidence) || !input.access_review.valid() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut db = store.connection()?;
        store.require(&headers, crate::operators::Role::Owner)?;
        let actor = store.actor(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let tx = db.transaction().map_err(|_| UNAVAILABLE)?;
        if !held_db(&tx)? {
            return Err(StatusCode::CONFLICT);
        }
        let (imported, unresolved) = recovery_counts(&tx)?;
        if imported != input.imported || unresolved != 0 {
            return Err(StatusCode::CONFLICT);
        }
        let origin: (String, u64, bool) = tx.query_row(
            "SELECT scope,snapshot_at, usage_recovered OR (unixepoch()/86400 > restored_at/86400)
             FROM recovery_origin WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional().map_err(|_| UNAVAILABLE)?.ok_or(StatusCode::CONFLICT)?;
        if !origin.2
            && app
                .routes
                .values()
                .any(|route| route.consequential.is_some())
        {
            return Err(StatusCode::CONFLICT);
        }
        let review = serde_json::to_string(&input.access_review).map_err(|_| UNAVAILABLE)?;
        tx.execute(
            "INSERT INTO recovery_releases(actor,evidence,scope,snapshot_at,imported,access_review) VALUES(?1,?2,?3,?4,?5,?6)",
            params![actor,input.evidence,origin.0,origin.1,imported,review],
        ).map_err(|_| UNAVAILABLE)?;
        tx.execute("DELETE FROM recovery_hold WHERE singleton=1", [])
            .map_err(|_| UNAVAILABLE)?;
        tx.commit().map_err(|_| UNAVAILABLE)?;
        tracing::info!(actor, imported, "recovery hold released");
        Ok(no_store(
            (
                StatusCode::NO_CONTENT,
                axum::Extension(crate::audit::Resource(input.evidence)),
            )
                .into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/v1/operations", get(list))
        .route("/v1/operations/{agent}/{id}/resolution", post(reconcile))
        .route("/v1/operations/recovery", get(recovery_status))
        .route("/v1/operations/recovery/import", post(import_receipt))
        .route("/v1/operations/recovery/release", post(release_hold))
}

// Cancellation can happen at either network await, including after the provider acted.
pub(crate) struct Dispatch<'a> {
    pub(crate) mutation: &'a Mutation,
    pub(crate) store: &'a Store,
    pub(crate) agent: &'a str,
}
impl Drop for Dispatch<'_> {
    fn drop(&mut self) {
        let updated = self.store.connection().and_then(|db| db.execute(
            "UPDATE operations SET state='uncertain', updated=unixepoch() WHERE agent=? AND id=? AND state='dispatching'",
            params![self.agent,self.mutation.id]).map_err(|_|UNAVAILABLE));
        if updated.is_err() {
            tracing::error!("could not mark interrupted dispatch; reconcile after restart");
        }
    }
}
