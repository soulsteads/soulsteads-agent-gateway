use super::{App, error_response, no_store, workload_fingerprint};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use std::{collections::BTreeMap, time::Instant};

const TEMPLATE: &str = include_str!("agent_client.py");

#[derive(Serialize)]
struct Operation<'a> {
    method: &'a str,
    approval_required: bool,
}

async fn download(State(app): State<App>, headers: HeaderMap) -> Response {
    let result: Result<_, StatusCode> = (|| {
        let fingerprint = workload_fingerprint(&headers)?;
        let keys = app
            .keys
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let grant = keys
            .get(&fingerprint)
            .filter(|g| g.expires > Instant::now())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if let Some(store) = &app.accounts {
            let db = store.connection()?;
            if crate::operations::held_db(&db)? {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            if crate::governance::grant_suspended(&db, grant)? {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        let ops: BTreeMap<_, _> = grant
            .routes
            .iter()
            .filter_map(|name| {
                let mode = app.mode(&grant.agent, name);
                let route = app
                    .routes
                    .get(name)
                    .filter(|r| r.domain_allowed && mode != crate::policy::Mode::Deny)?;
                Some((
                    name,
                    Operation {
                        method: route.method.as_str(),
                        approval_required: mode == crate::policy::Mode::Approval,
                    },
                ))
            })
            .collect();
        let json = serde_json::to_string(&ops).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        // All inserted values are validated ASCII route identifiers, fixed method names, and booleans.
        let literal =
            serde_json::to_string(&json).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let code = TEMPLATE.replace(
            "OPERATIONS = json.loads(\"{}\")  # generated snapshot",
            &format!("OPERATIONS = json.loads({literal})"),
        );
        Ok(no_store(
            (
                [
                    (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"soulsteads-client.py\"",
                    ),
                ],
                code,
            )
                .into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/v1/client.py", get(download))
}
