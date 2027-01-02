//! Gate only the operator listener. Workload credentials stay on the agent listener.
use crate::{
    managed::{Managed, private_response},
    operators::Store,
};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Clone)]
struct Access(Arc<Managed>, Arc<Store>);

pub(crate) fn attach(router: Router, client: Arc<Managed>, store: Arc<Store>) -> Router {
    router.layer(middleware::from_fn_with_state(Access(client, store), gate))
}

async fn gate(
    State(Access(client, store)): State<Access>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let method = request.method();
    let status = path == "/v1/auth/status" && method == Method::GET;
    let logout = path == "/v1/auth/session" && method == Method::DELETE;
    if (path.starts_with("/v1/auth/") && !(status || logout)) || path == "/setup/open" {
        return StatusCode::FORBIDDEN.into_response();
    }
    let token = match client
        .enter(
            request.headers(),
            request.uri(),
            method,
            "/console",
            logout,
            |name| store.manager_session(name),
        )
        .await
    {
        Ok(token) => token,
        Err(response) => return private_response(response),
    };
    let binding = format!("manager.{:x}", Sha256::digest(token.as_bytes()));
    if status {
        return private_response(store.manager_status(&token, &binding).into_response());
    }
    // Pin operations to the session that rendered the console, including
    // across sign-out and subsequent sign-in by a different operator.
    if path.starts_with("/v1/") {
        if crate::bearer(request.headers()) != Some(binding.as_str())
            || request
                .headers()
                .get_all(header::AUTHORIZATION)
                .iter()
                .count()
                != 1
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let mut value =
            HeaderValue::from_str(&format!("Bearer {token}")).expect("generated operator session");
        value.set_sensitive(true);
        request.headers_mut().insert(header::AUTHORIZATION, value);
    } else if request.headers().contains_key(header::AUTHORIZATION) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let prior = logout.then(|| request.headers().clone());
    request.headers_mut().remove(header::COOKIE);
    let response = next.run(request).await;
    if let Some(headers) = prior {
        client.logout(&headers).await;
    }
    response
}

/// Keep the opt-in with the private operator database so losing an environment
/// setting cannot silently switch the agent listener back to local grants.
pub(crate) fn required(db: Option<&std::path::Path>) -> std::io::Result<bool> {
    let Some(dir) = db.and_then(std::path::Path::parent) else {
        return Ok(false);
    };
    let marker = dir.join("manager-workloads.required");
    match marker.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Ok(meta) if meta.is_file() && meta.len() == 0 => Ok(true),
        _ => Err(std::io::Error::other(
            "Invalid manager-workloads.required marker",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::required;
    use std::fs;

    #[test]
    fn workload_opt_in_requires_an_empty_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("operator.sqlite3");
        let marker = dir.path().join("manager-workloads.required");
        assert!(!required(None).unwrap());
        assert!(!required(Some(&db)).unwrap());
        fs::write(&marker, "").unwrap();
        assert!(required(Some(&db)).unwrap());
        fs::write(&marker, "false").unwrap();
        assert!(required(Some(&db)).is_err());
        fs::remove_file(&marker).unwrap();
        fs::create_dir(&marker).unwrap();
        assert!(required(Some(&db)).is_err());
    }
}
