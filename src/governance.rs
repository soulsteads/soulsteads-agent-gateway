mod spending;
use crate::{App, audit, error_response, no_store, operators::Role};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::put,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Consequential {
    pub(crate) account: String,
    operation_daily_limit: u32,
    account_daily_limit: u32,
    #[serde(
        default,
        deserialize_with = "crate::data_policy::present",
        skip_serializing_if = "Option::is_none"
    )]
    spending: Option<spending::Spending>,
}

impl Consequential {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if let Some(spending) = &self.spending {
            spending.validate()?;
        }
        if !crate::valid_name(&self.account)
            || !(1..=1_000_000).contains(&self.operation_daily_limit)
            || !(1..=1_000_000).contains(&self.account_daily_limit)
        {
            return Err(
                "consequential operations require a valid account and positive daily limits",
            );
        }
        Ok(())
    }

    pub(crate) fn account_limit(&self) -> u32 {
        self.account_daily_limit
    }

    pub(crate) fn charge(
        &self,
        tx: &rusqlite::Transaction<'_>,
        route: &str,
        body: &[u8],
    ) -> Result<(), StatusCode> {
        let day = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(internal)?
            .as_secs()
            / 86_400;
        // A backwards clock adjustment must not open an extra budget window.
        let previous: Option<u64> = tx
            .query_row("SELECT MAX(day) FROM operation_usage", [], |row| row.get(0))
            .map_err(internal)?;
        let day = day.max(previous.unwrap_or(0));
        let (account_used, operation_used): (u32, u32) = tx
            .query_row(
                "SELECT COALESCE(SUM(used),0),
                        COALESCE(SUM(CASE WHEN operation=?3 THEN used ELSE 0 END),0)
                 FROM operation_usage WHERE day=?1 AND account=?2",
                params![day, self.account, route],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(internal)?;
        if operation_used >= self.operation_daily_limit || account_used >= self.account_daily_limit
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        tx.execute(
            "INSERT INTO operation_usage(day,account,operation,used) VALUES(?1,?2,?3,1)
             ON CONFLICT(day,account,operation) DO UPDATE SET used=used+1",
            params![day, self.account, route],
        )
        .map_err(internal)?;
        if let Some(spending) = &self.spending {
            spending.reserve(tx, &self.account, day, body)?;
        }
        tx.execute("DELETE FROM operation_usage WHERE day < ?1", [day])
            .map_err(internal)?;
        Ok(())
    }
}

pub(crate) fn initialize(db: &Connection) -> Result<(), &'static str> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS suspended_identities (
            kind TEXT NOT NULL CHECK(kind IN ('workload','operator')),
            identity TEXT NOT NULL,
            PRIMARY KEY(kind,identity)
        );
        CREATE TABLE IF NOT EXISTS spend_usage (
            day INTEGER NOT NULL,account TEXT NOT NULL,currency TEXT NOT NULL,
            spent INTEGER NOT NULL CHECK(spent>0),PRIMARY KEY(day,account)
        );
        CREATE TABLE IF NOT EXISTS operation_usage (
            day INTEGER NOT NULL,
            account TEXT NOT NULL,
            operation TEXT NOT NULL,
            used INTEGER NOT NULL CHECK(used > 0),
            PRIMARY KEY(day,account,operation)
        );",
    )
    .map_err(|_| "cannot initialize governance state")
}

pub(crate) fn suspended(db: &Connection, kind: &str, identity: &str) -> Result<bool, StatusCode> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM suspended_identities WHERE kind=?1 AND identity=?2)",
        params![kind, identity],
        |r| r.get(0),
    )
    .map_err(internal)
}

pub(crate) fn grant_suspended(db: &Connection, grant: &crate::Grant) -> Result<bool, StatusCode> {
    Ok(suspended(db, "workload", &grant.agent)?
        || match &grant.issuer {
            Some(issuer) => suspended(db, "operator", issuer)?,
            None => false,
        })
}

fn internal(_: impl std::fmt::Display) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suspension {
    suspended: bool,
}

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/v1/identities/{kind}/{identity}", put(change))
}

async fn change(
    State(app): State<App>,
    Path((kind, identity)): Path<(String, String)>,
    headers: HeaderMap,
    Json(change): Json<Suspension>,
) -> Response {
    let result = (|| {
        let store = app.accounts.as_ref().ok_or(StatusCode::NOT_FOUND)?;
        store.require(&headers, Role::Owner)?;
        let actor = store.actor(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let keys = app.keys.lock().map_err(internal)?;
        let mut approvals = app.approvals.lock().map_err(internal)?;
        let mut db = store.connection()?;
        store.require(&headers, Role::Owner)?;
        match kind.as_str() {
            "workload" if app.agents.contains_key(&identity) => {}
            "operator"
                if store.known_identity(&db, &identity)?
                    || suspended(&db, &kind, &identity)?
                    || keys
                        .values()
                        .any(|grant| grant.issuer.as_deref() == Some(&identity)) =>
            {
                if change.suspended
                    && (identity == actor || store.last_local_owner(&db, &identity)?)
                {
                    return Err(StatusCode::CONFLICT);
                }
            }
            "workload" | "operator" => return Err(StatusCode::NOT_FOUND),
            _ => return Err(StatusCode::BAD_REQUEST),
        }

        store.change_suspension(&mut db, &kind, &identity, change.suspended)?;
        drop(db);
        if change.suspended {
            approvals.suspend(&kind, &identity);
            if kind == "operator" {
                for (fingerprint, _) in keys
                    .iter()
                    .filter(|(_, grant)| grant.issuer.as_deref() == Some(&identity))
                {
                    approvals.revoke(*fingerprint);
                }
            }
        }
        Ok(no_store(
            (
                StatusCode::NO_CONTENT,
                Extension(audit::Resource(format!("{kind}/{identity}"))),
            )
                .into_response(),
        ))
    })();
    result.unwrap_or_else(error_response)
}
