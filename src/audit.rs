//! Append an intent before admitting a request. A missing completion records an
//! interrupted request whose upstream outcome may need reconciliation.
use crate::{
    App, error_response, no_store,
    operators::{Role, Store},
};
use axum::{
    Json, Router,
    extract::{MatchedPath, Query, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub(crate) fn initialize(store: &Store) -> Result<(), &'static str> {
    let db = store
        .connection()
        .map_err(|_| "operator database unavailable")?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL DEFAULT(unixepoch()),
        actor TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL,
        status INTEGER NOT NULL, request_id TEXT NOT NULL, version TEXT
    )",
    )
    .map_err(|_| "cannot open audit journal")?;
    let has_version: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit_events') WHERE name='version')",
            [],
            |r| r.get(0),
        )
        .map_err(|_| "cannot inspect audit schema")?;
    if !has_version {
        db.execute("ALTER TABLE audit_events ADD COLUMN version TEXT", [])
            .map_err(|_| "cannot upgrade audit journal")?;
    }
    Ok(())
}

#[derive(Clone)]
struct Record {
    actor: String,
    action: String,
    resource: String,
    request_id: String,
    version: Option<String>,
}

async fn append(store: Arc<Store>, record: Record, status: u16) -> Result<(), StatusCode> {
    tokio::task::spawn_blocking(move || {
        store.connection()?.execute(
            "INSERT INTO audit_events(actor,action,resource,status,request_id,version) VALUES(?,?,?,?,?,?)",
            params![record.actor,record.action,record.resource,status,record.request_id,record.version],
        ).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(())
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

// Handlers may attach a server-generated identifier to a successful outcome.
// Never persist raw paths, unvalidated path parameters, query strings or bodies.
#[derive(Clone)]
pub(crate) struct Resource(pub(crate) String);
#[derive(Clone)]
pub(crate) struct Actor(pub(crate) String);

#[derive(Clone)]
pub(crate) struct Journal {
    store: Arc<Store>,
    record: Record,
}

impl Journal {
    pub(crate) async fn begin_browser_read(
        app: &App,
        identity: &crate::agent_tls::Identity,
        route: &str,
        revision: i64,
    ) -> Result<Self, StatusCode> {
        let store = app
            .accounts
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
            .clone();
        let record = Record {
            actor: format!("workload/{}", identity.agent),
            action: "browser.signed_in_read".into(),
            resource: route.to_owned(),
            request_id: crate::random::<16>()?,
            version: Some(format!("browser_grant={revision}")),
        };
        append(store.clone(), record.clone(), 0).await?;
        Ok(Self { store, record })
    }

    pub(crate) async fn finish_browser_read(&self, status: StatusCode) -> Result<(), StatusCode> {
        append(self.store.clone(), self.record.clone(), status.as_u16()).await
    }

    pub(crate) fn id(&self) -> &str {
        &self.record.request_id
    }

    pub(crate) async fn review_versioned(
        &self,
        action: String,
        status: StatusCode,
        version: &str,
    ) -> Result<(), StatusCode> {
        let mut record = self.record.clone();
        record.version = Some(version.to_owned());
        record.action = action;
        append(self.store.clone(), record, status.as_u16()).await
    }

    pub(crate) fn admit(&self, db: &rusqlite::Connection, revision: u64) -> Result<(), StatusCode> {
        db.execute("INSERT INTO audit_events(actor,action,resource,status,request_id,version) VALUES(?,'policy.admit',?,200,?,?)",
            params![self.record.actor,self.record.resource,self.record.request_id,revision.to_string()])
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(())
    }
}

pub(crate) async fn observe(State(app): State<App>, mut req: Request, next: Next) -> Response {
    let Some(store) = app.accounts.as_ref() else {
        return next.run(req).await;
    };
    let Some(path) = req
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
    else {
        return next.run(req).await;
    };
    if !path.starts_with("/v1/")
        || matches!(
            path,
            "/v1/audit" | "/v1/auth/status" | "/v1/console/inventory"
        )
    {
        return next.run(req).await;
    }
    let method = match req.method().as_str() {
        method @ ("GET" | "POST" | "PATCH" | "DELETE" | "PUT" | "HEAD") => method,
        _ => "OTHER",
    };
    let fp = crate::workload_fingerprint(req.headers()).ok();
    let workload_actor = fp.and_then(|fp| {
        let keys = app.keys.lock().ok()?;
        let grant = keys
            .get(&fp)
            .filter(|g| g.expires > std::time::Instant::now())?;
        Some(format!("workload/{}", grant.agent))
    });
    let cert_actor = req
        .extensions()
        .get::<crate::agent_tls::Identity>()
        .map(|id| format!("workload/{}", id.agent));
    let actor = cert_actor
        .or_else(|| req.extensions().get::<Actor>().map(|actor| actor.0.clone()))
        .or(workload_actor)
        .or_else(|| store.actor(req.headers()).map(|s| format!("operator/{s}")))
        .unwrap_or_else(|| "anonymous".into());
    let resource = req
        .uri()
        .path()
        .strip_prefix("/v1/proxy/")
        .and_then(|name| app.routes.get_key_value(name))
        .map(|(name, _)| name.clone())
        .unwrap_or_default();
    let Ok(request_id) = crate::random::<16>() else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    let mut record = Record {
        actor,
        action: format!("{method} {path}"),
        resource,
        request_id,
        version: None,
    };
    if append(store.clone(), record.clone(), 0).await.is_err() {
        return error_response(StatusCode::SERVICE_UNAVAILABLE);
    }
    let request_id =
        axum::http::HeaderValue::from_str(&record.request_id).expect("base64url request ID");
    req.extensions_mut().insert(Journal {
        store: store.clone(),
        record: record.clone(),
    });
    let mut response = next.run(req).await;
    response
        .headers_mut()
        .insert("x-request-id", request_id.clone());
    if let Some(resource) = response.extensions().get::<Resource>() {
        record.resource = resource.0.clone();
    }
    if let Some(actor) = response.extensions().get::<Actor>() {
        record.actor = actor.0.clone();
    }
    if append(store.clone(), record, response.status().as_u16())
        .await
        .is_err()
    {
        tracing::error!("audit completion unavailable; review pending requests before retry");
        let mut failure = error_response(StatusCode::SERVICE_UNAVAILABLE);
        failure.headers_mut().insert("x-request-id", request_id);
        return failure;
    }
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<i64>,
    before: Option<i64>,
    order: Option<Order>,
    limit: Option<usize>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Order {
    Asc,
    Desc,
}
#[derive(Serialize)]
struct Event {
    id: i64,
    timestamp: i64,
    actor: String,
    action: String,
    resource: String,
    status: u16,
    request_id: String,
    version: Option<String>,
}
#[derive(Serialize)]
struct Events {
    events: Vec<Event>,
    next_after: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_before: Option<i64>,
}

async fn export(
    State(app): State<App>,
    headers: axum::http::HeaderMap,
    Query(query): Query<Page>,
) -> Response {
    if let Err(status) = app.authorize_role(&headers, Role::Owner) {
        return error_response(status);
    }
    let Some(store) = app.accounts else {
        return error_response(StatusCode::NOT_FOUND);
    };
    let order = query.order.unwrap_or(Order::Asc);
    let after = query.after.unwrap_or(0);
    let limit = query.limit.unwrap_or(100);
    if after < 0
        || !(1..=500).contains(&limit)
        || match order {
            Order::Asc => query.before.is_some(),
            Order::Desc => query.after.is_some() || query.before.is_some_and(|id| id <= 0),
        }
    {
        return error_response(StatusCode::BAD_REQUEST);
    }
    let cursor = match order {
        Order::Asc => Some(after),
        Order::Desc => query.before,
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Events, StatusCode> {
        let db = store.connection()?;
        read_events(&db, order, cursor, limit).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await
    .unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE));
    match result {
        Ok(events) => no_store(Json(events).into_response()),
        Err(code) => error_response(code),
    }
}

fn read_events(
    db: &rusqlite::Connection,
    order: Order,
    cursor: Option<i64>,
    limit: usize,
) -> rusqlite::Result<Events> {
    let (sql, bound) = match (order, cursor) {
        (Order::Asc, after) => (
            "SELECT id,timestamp,actor,action,resource,status,request_id,version FROM audit_events WHERE id>? ORDER BY id LIMIT ?",
            after.unwrap_or(0),
        ),
        (Order::Desc, Some(before)) => (
            "SELECT id,timestamp,actor,action,resource,status,request_id,version FROM audit_events WHERE id<? ORDER BY id DESC LIMIT ?",
            before,
        ),
        (Order::Desc, None) => (
            "SELECT id,timestamp,actor,action,resource,status,request_id,version FROM audit_events WHERE id>? ORDER BY id DESC LIMIT ?",
            0,
        ),
    };
    let mut stmt = db.prepare(sql)?;
    let rows = stmt.query_map(params![bound, (limit + 1) as i64], |row| {
        Ok(Event {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            actor: row.get(2)?,
            action: row.get(3)?,
            resource: row.get(4)?,
            status: row.get(5)?,
            request_id: row.get(6)?,
            version: row.get(7)?,
        })
    })?;
    let mut events = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    let next = if events.len() > limit {
        events.pop();
        events.last().map(|event| event.id)
    } else {
        None
    };
    let (next_after, next_before) = match order {
        Order::Asc => (next, None),
        Order::Desc => (None, next),
    };
    Ok(Events {
        events,
        next_after,
        next_before,
    })
}

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/v1/audit", get(export))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_newest_and_export_pages_preserve_order_with_new_activity() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL DEFAULT(unixepoch()),
                actor TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL,
                status INTEGER NOT NULL, request_id TEXT NOT NULL, version TEXT
            );
            WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<146)
            INSERT INTO audit_events(id,actor,action,resource,status,request_id)
            SELECT x,'fixture','read','fixture',200,'fixture' FROM n;",
        )
        .unwrap();

        let latest = read_events(&db, Order::Desc, None, 100).unwrap();
        let ids = |page: &Events| page.events.iter().map(|event| event.id).collect::<Vec<_>>();
        assert_eq!(ids(&latest), (47..=146).rev().collect::<Vec<_>>());
        assert_eq!(latest.next_before, Some(47));
        db.execute(
            "INSERT INTO audit_events(actor,action,resource,status,request_id) VALUES('fixture','read','fixture',200,'new')",
            [],
        )
        .unwrap();
        let older = read_events(&db, Order::Desc, latest.next_before, 100).unwrap();
        assert_eq!(ids(&older), (1..=46).rev().collect::<Vec<_>>());
        assert_eq!(older.next_before, None);
        let refreshed = read_events(&db, Order::Desc, None, 100).unwrap();
        assert_eq!(refreshed.events[0].id, 147);

        let first = read_events(&db, Order::Asc, Some(0), 100).unwrap();
        assert_eq!(ids(&first), (1..=100).collect::<Vec<_>>());
        assert_eq!(first.next_after, Some(100));
        assert_eq!(first.next_before, None);
        let last = read_events(&db, Order::Asc, first.next_after, 100).unwrap();
        assert_eq!(ids(&last), (101..=147).collect::<Vec<_>>());
        assert_eq!(last.next_after, None);
        assert!(
            serde_json::to_value(first)
                .unwrap()
                .get("next_before")
                .is_none()
        );
    }
}
