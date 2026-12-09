//! Owner enrollment of fixed Bitwarden credential bindings.
use crate::{App, error_response, no_store, operators::Store, provider_http::UNAVAILABLE};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, put},
};
use rusqlite::params;
use serde::{Deserialize, Serialize};

pub(crate) struct Binding {
    pub(crate) id: String,
    pub(crate) authentication: &'static str,
}

pub(crate) fn initialize(
    store: &Store,
    routes: &crate::policy::Routes,
) -> Result<(), &'static str> {
    let mut db = store
        .connection()
        .map_err(|_| "autofill database unavailable")?;
    let tx = db.transaction().map_err(|_| "cannot initialize autofill")?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS vault_autofill (
        route TEXT PRIMARY KEY, binding TEXT NOT NULL, enabled INTEGER NOT NULL, revision INTEGER NOT NULL
    )").map_err(|_| "cannot create autofill settings")?;
    let current = |name: &str| {
        routes
            .get(name)
            .and_then(|r| r.managed_credential.as_ref()?.binding.as_ref())
    };
    let names = tx
        .prepare("SELECT route FROM vault_autofill")
        .and_then(|mut q| {
            q.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })
        .map_err(|_| "cannot inspect autofill settings")?;
    for name in names {
        if current(&name).is_none() {
            tx.execute("DELETE FROM vault_autofill WHERE route=?", [name])
                .map_err(|_| "cannot retire autofill setting")?;
        }
    }
    for name in routes.keys() {
        if let Some(binding) = current(name) {
            tx.execute("INSERT INTO vault_autofill VALUES(?,?,0,1) ON CONFLICT(route) DO UPDATE SET
                binding=excluded.binding,enabled=0,revision=revision+1 WHERE binding<>excluded.binding",
                params![name,binding.id]).map_err(|_| "cannot register autofill setting")?;
        }
    }
    tx.commit().map_err(|_| "cannot save autofill settings")
}

pub(crate) fn require(app: &App, route: &str, binding: &Binding) -> Result<(), StatusCode> {
    let db = app
        .accounts
        .as_ref()
        .ok_or(StatusCode::FORBIDDEN)?
        .connection()?;
    let enabled: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM vault_autofill WHERE route=? AND binding=? AND enabled=1)",
            params![route, binding.id],
            |r| r.get(0),
        )
        .map_err(|_| UNAVAILABLE)?;
    if enabled {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

#[derive(Serialize)]
struct Entry<'a> {
    name: &'a str,
    method: &'a str,
    host: &'a str,
    authentication: &'a str,
    enabled: bool,
    binding: &'a str,
    revision: u64,
}
async fn list(State(app): State<App>, headers: HeaderMap) -> Response {
    let result = (|| {
        app.authorize_provider_owner(&headers)?;
        let db = app.accounts.as_ref().ok_or(UNAVAILABLE)?.connection()?;
        let mut rows = Vec::new();
        for (name, route) in app.routes.iter() {
            if let Some(binding) = route
                .managed_credential
                .as_ref()
                .and_then(|c| c.binding.as_ref())
            {
                let (enabled, revision) = db
                    .query_row(
                        "SELECT enabled,revision FROM vault_autofill WHERE route=? AND binding=?",
                        params![name, binding.id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .map_err(|_| UNAVAILABLE)?;
                rows.push(Entry {
                    name,
                    method: route.method.as_str(),
                    host: route.url.host_str().ok_or(UNAVAILABLE)?,
                    authentication: binding.authentication,
                    enabled,
                    revision,
                    binding: &binding.id,
                });
            }
        }
        rows.sort_by_key(|r| r.name);
        Ok(no_store(
            Json(serde_json::json!({"routes":rows})).into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Setting {
    enabled: bool,
    binding: String,
    revision: u64,
}
async fn change(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Setting>,
) -> Response {
    if let Err(e) = app.authorize_provider_owner(&headers) {
        return error_response(e);
    }
    let _gate = app.autofill_gate.write().await;
    let result = (|| {
        app.authorize_provider_owner(&headers)?;
        let binding = app
            .routes
            .get(&name)
            .and_then(|r| r.managed_credential.as_ref()?.binding.as_ref())
            .ok_or(StatusCode::NOT_FOUND)?;
        if binding.id != input.binding {
            return Err(StatusCode::CONFLICT);
        }
        let db = app.accounts.as_ref().ok_or(UNAVAILABLE)?.connection()?;
        if db.execute("UPDATE vault_autofill SET enabled=?, revision=revision+1 WHERE route=? AND binding=? AND revision=?",params![input.enabled,name,input.binding,input.revision]).map_err(|_|UNAVAILABLE)?!=1 {return Err(StatusCode::CONFLICT);}
        let mut response = StatusCode::NO_CONTENT.into_response();
        response
            .extensions_mut()
            .insert(crate::audit::Resource(format!(
                "{}:{}",
                name,
                if input.enabled { "enabled" } else { "disabled" }
            )));
        Ok(no_store(response))
    })();
    result.unwrap_or_else(error_response)
}
pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/v1/providers/autofill", get(list))
        .route("/v1/providers/autofill/{name}", put(change))
}
