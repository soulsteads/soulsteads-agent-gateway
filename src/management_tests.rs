use super::*;

const OWNER: &str = "owner";
const VIEWER: &str = "viewer";
const OPERATOR: &str = "operator";
const PASSWORD: &str = "test-only-correct-horse-battery-staple";
const RESET: &str = "test-only-reset-with-a-distinct-password";

struct FixtureDb(std::path::PathBuf);
impl FixtureDb {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("gateway-operator-test-{}", random::<16>().unwrap()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
    fn file(&self) -> std::path::PathBuf {
        self.0.join("accounts.sqlite3")
    }
}
impl Drop for FixtureDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
use std::os::unix::fs::DirBuilderExt;

fn managed(db: &FixtureDb, address: std::net::SocketAddr) -> (Router, Router) {
    let cfg = json!({
        "routes": {
            "read": {"method":"GET","url":"https://example.com/v1/items"},
            "write": {"method":"PUT","url":"https://example.com/v1/items","approval":"off"},
            "hidden": {"method":"GET","url":"https://example.com/v1/hidden"}
        },
        "agents": {"worker":["read", "write"]}
    });
    let mut app = App::new(
        serde_json::from_value(cfg).unwrap(),
        ADMIN.as_bytes(),
        |_| None,
    )
    .unwrap()
    .enable_accounts(&db.file())
    .unwrap();
    for route in Arc::get_mut(&mut app.routes).unwrap().values_mut() {
        route.url = format!("http://{address}{}", route.url.path())
            .parse()
            .unwrap();
    }
    routers(app)
}

async fn json_request(
    app: &Router,
    method: &str,
    path: &str,
    key: Option<&str>,
    data: Option<Value>,
) -> Response {
    let text = data.map(|v| v.to_string());
    request(app, method, path, key, text.as_deref()).await
}
async fn body(res: Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), 128 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}
async fn login(admin: &Router, username: &str, password: &str) -> String {
    let res = json_request(
        admin,
        "POST",
        "/v1/auth/login",
        None,
        Some(json!({"username":username,"password":password})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    body(res).await["token"].as_str().unwrap().into()
}

#[tokio::test]
async fn managed_onboarding_roles_live_rule_revocation_and_restart() {
    let db = FixtureDb::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits = upstream_hits.clone();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(any(move || {
                let count = hits.clone();
                async move {
                    count.fetch_add(1, Ordering::Relaxed);
                    Json(json!({"ok":true}))
                }
            })),
        )
        .await
        .unwrap();
    });
    let (admin, agent) = managed(&db, addr);
    assert_eq!(
        body(request(&admin, "GET", "/v1/auth/status", None, None).await).await["mode"],
        "setup"
    );
    assert_eq!(
        request(&agent, "GET", "/v1/auth/status", Some(ADMIN), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let credentials = json!({"username":OWNER,"password":PASSWORD});
    let bad = json_request(
        &admin,
        "POST",
        "/v1/auth/setup",
        None,
        Some(credentials.clone()),
    )
    .await;
    assert!(matches!(
        bad.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ));
    let base = json_request(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(credentials.clone()),
    )
    .await;
    assert!(matches!(
        base.status(),
        StatusCode::CREATED | StatusCode::OK
    ));
    let owner = body(base).await["token"].as_str().unwrap().to_owned();
    assert_ne!(owner, ADMIN);
    assert!(
        !json_request(
            &admin,
            "POST",
            "/v1/auth/setup",
            Some(ADMIN),
            Some(credentials)
        )
        .await
        .status()
        .is_success()
    );
    assert_eq!(
        request(&admin, "GET", "/v1/console/inventory", Some(ADMIN), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    for name in [VIEWER, OPERATOR] {
        assert!(
            json_request(
                &admin,
                "POST",
                "/v1/users",
                Some(&owner),
                Some(json!({"username":name,"password":PASSWORD,"role":name}))
            )
            .await
            .status()
            .is_success()
        );
    }
    let viewer = login(&admin, VIEWER, PASSWORD).await;
    let operator = login(&admin, OPERATOR, PASSWORD).await;
    assert_eq!(
        request(&admin, "GET", "/v1/rules", Some(&viewer), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(&admin, "GET", "/v1/users", Some(&operator), None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let issue = json!({"agent":"worker","routes":["read","write"],"ttl_seconds":120});
    assert_eq!(
        json_request(
            &admin,
            "POST",
            "/v1/keys",
            Some(&viewer),
            Some(issue.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let key_res = json_request(&admin, "POST", "/v1/keys", Some(&operator), Some(issue)).await;
    assert_eq!(key_res.status(), StatusCode::CREATED);
    let key = body(key_res).await["key"].as_str().unwrap().to_owned();
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/read", Some(&key), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(&agent, "PUT", "/v1/proxy/write", Some(&key), Some("{}"))
            .await
            .status(),
        StatusCode::OK
    );
    let desired = json!({"revision":0,"default":{"mode":"allowlist","rules":[{"action":"allow","methods":["GET"],"path":"/v1/.*"}]},"agents":{}});
    assert_eq!(
        json_request(
            &admin,
            "PUT",
            "/v1/rules",
            Some(&operator),
            Some(desired.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let validate = "/v1/rules/validate";
    let preview = json_request(
        &admin,
        "POST",
        validate,
        Some(&owner),
        Some(desired.clone()),
    )
    .await;
    assert_eq!(preview.status(), StatusCode::OK);
    assert_eq!(
        body(preview).await,
        json!([{
            "agent":"worker","operation":"write","rules_permit":false
        }])
    );
    let invalid = json!({"revision":0,"default":{"mode":"denylist","rules":[{"action":"deny","path":"("}]},"agents":{}});
    assert_eq!(
        json_request(&admin, "POST", validate, Some(&owner), Some(invalid))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        json_request(
            &admin,
            "POST",
            validate,
            Some(&viewer),
            Some(desired.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        body(request(&admin, "GET", "/v1/rules", Some(&owner), None).await).await["revision"],
        0
    );
    let won = json_request(
        &admin,
        "PUT",
        "/v1/rules",
        Some(&owner),
        Some(desired.clone()),
    )
    .await;
    assert_eq!(won.status(), StatusCode::OK);
    assert_eq!(body(won).await["revision"], 1);
    assert_eq!(
        json_request(&admin, "PUT", "/v1/rules", Some(&owner), Some(desired))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&agent, "PUT", "/v1/proxy/write", Some(&key), Some("{}"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/hidden", Some(&key), None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/read", Some(&key), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 3);
    let code = request(&agent, "GET", "/v1/client.py", Some(&key), None).await;
    let code = axum::body::to_bytes(code.into_body(), 128 * 1024)
        .await
        .unwrap();
    assert!(
        !std::str::from_utf8(&code)
            .unwrap()
            .contains("/v1/proxy/write")
    );
    assert!(
        !json_request(
            &admin,
            "PATCH",
            "/v1/users/owner",
            Some(&owner),
            Some(json!({"enabled":false}))
        )
        .await
        .status()
        .is_success()
    );
    assert_eq!(
        json_request(
            &admin,
            "PATCH",
            "/v1/users/operator",
            Some(&owner),
            Some(json!({"password":RESET}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&admin, "GET", "/v1/rules", Some(&operator), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    drop((admin, agent));
    let (admin, agent) = managed(&db, addr);
    assert_eq!(
        request(&admin, "GET", "/v1/rules", Some(&owner), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let owner = login(&admin, OWNER, PASSWORD).await;
    assert_eq!(
        body(request(&admin, "GET", "/v1/rules", Some(&owner), None).await).await["revision"],
        1
    );
    let denied = json!({"agent":"worker","routes":["write"],"ttl_seconds":120});
    assert_eq!(
        json_request(&admin, "POST", "/v1/keys", Some(&owner), Some(denied))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/read", Some(&key), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        body(request(&admin, "GET", "/v1/rules/history", Some(&owner), None).await).await,
        json!([1])
    );
    let rollback = "/v1/rules/rollback/0";
    let rollback_body = json!({"expected_revision":1});
    assert_eq!(
        json_request(
            &admin,
            "POST",
            rollback,
            Some(&viewer),
            Some(rollback_body.clone())
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let restored = json_request(
        &admin,
        "POST",
        rollback,
        Some(&owner),
        Some(rollback_body.clone()),
    )
    .await;
    assert_eq!(restored.status(), StatusCode::OK);
    assert_eq!(
        body(restored).await,
        json!({"revision":2,"default":null,"agents":{}})
    );
    assert_eq!(
        json_request(&admin, "POST", rollback, Some(&owner), Some(rollback_body))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        body(request(&admin, "GET", "/v1/rules/history", Some(&owner), None).await).await,
        json!([2, 1])
    );
    let response = json_request(
        &admin,
        "POST",
        "/v1/keys",
        Some(&owner),
        Some(json!({
            "agent":"worker","routes":["write"],"ttl_seconds":120
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    task.abort();
}

fn protected_gateway(db: &FixtureDb, address: std::net::SocketAddr) -> (Router, Router) {
    let controls = json!({
        "account": "billing-primary",
        "operation_daily_limit": 1,
        "account_daily_limit": 2
    });
    let protected =
        json!({"method":"POST","url":"https://example.com/change","consequential":controls});
    let cfg = json!({
        "routes":{"create": protected, "update": protected, "erase": protected},
        "agents":{"worker":["create", "update", "erase"]}
    });
    let mut app = App::new(
        serde_json::from_value(cfg).unwrap(),
        ADMIN.as_bytes(),
        |_| None,
    )
    .unwrap()
    .enable_accounts(&db.file())
    .unwrap();
    for route in Arc::get_mut(&mut app.routes).unwrap().values_mut() {
        route.url = format!("http://{address}/change").parse().unwrap();
    }
    routers(app)
}

async fn protected_write(
    agent: &Router,
    key: &str,
    operation: &str,
    approval: Option<&str>,
) -> Response {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/v1/proxy/{operation}"))
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(id) = approval {
        request = request.header(crate::approval::APPROVAL_HEADER, id);
    }
    agent
        .clone()
        .oneshot(request.body(Body::from(r#"{"action":"change"}"#)).unwrap())
        .await
        .unwrap()
}

async fn protected_key(admin: &Router, token: &str) -> String {
    let issued = json_request(
        admin,
        "POST",
        "/v1/keys",
        Some(token),
        Some(json!({"agent":"worker","routes":["create","update","erase"],"ttl_seconds":300})),
    )
    .await;
    assert_eq!(issued.status(), StatusCode::CREATED);
    body(issued).await["key"].as_str().unwrap().to_owned()
}

async fn protected_preview(agent: &Router, key: &str, operation: &str) -> String {
    let pending = protected_write(agent, key, operation, None).await;
    assert_eq!(pending.status(), StatusCode::PRECONDITION_REQUIRED);
    format!(
        "/v1/approvals/{}",
        body(pending).await["approval_id"].as_str().unwrap()
    )
}

async fn vote(admin: &Router, path: &str, token: &str) -> StatusCode {
    request(admin, "POST", path, Some(token), None)
        .await
        .status()
}

#[tokio::test]
async fn enterprise_suspension_distinct_votes_policy_revisions_and_durable_quotas() {
    let db = FixtureDb::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let upstream = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(any(move || {
                count.fetch_add(1, Ordering::Relaxed);
                async { Json(json!({"ok":true})) }
            })),
        )
        .await
        .unwrap();
    });
    let (admin, agent) = protected_gateway(&db, address);
    let response = json_request(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(json!({"username":OWNER,"password":PASSWORD})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let owner = body(response).await["token"].as_str().unwrap().to_owned();
    assert_eq!(
        json_request(
            &admin,
            "POST",
            "/v1/users",
            Some(&owner),
            Some(json!({"username":OPERATOR,"password":PASSWORD,"role":"operator"})),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let operator = login(&admin, OPERATOR, PASSWORD).await;
    let key = protected_key(&admin, &operator).await;
    let suspend_operator = "/v1/identities/operator/operator";
    assert_eq!(
        json_request(
            &admin,
            "PUT",
            suspend_operator,
            Some(&owner),
            Some(json!({"suspended":true}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        protected_write(&agent, &key, "create", None).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        json_request(
            &admin,
            "POST",
            "/v1/keys",
            Some(&operator),
            Some(json!({"agent":"worker","routes":["create"],"ttl_seconds":90}))
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let inventory =
        body(request(&admin, "GET", "/v1/console/inventory", Some(&owner), None).await).await;
    assert_eq!(inventory["keys"][0]["issuer"], OPERATOR);
    assert_eq!(inventory["keys"][0]["suspended"], true);
    assert_eq!(
        json_request(
            &admin,
            "PUT",
            suspend_operator,
            Some(&owner),
            Some(json!({"suspended":false}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let operator = login(&admin, OPERATOR, PASSWORD).await;
    let suspend_workload = "/v1/identities/workload/worker";
    assert_eq!(
        json_request(
            &admin,
            "PUT",
            suspend_workload,
            Some(&owner),
            Some(json!({"suspended":true}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        protected_write(&agent, &key, "create", None).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        json_request(
            &admin,
            "POST",
            "/v1/keys",
            Some(&owner),
            Some(json!({"agent":"worker","routes":["create"],"ttl_seconds":90}))
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        json_request(
            &admin,
            "PUT",
            suspend_workload,
            Some(&owner),
            Some(json!({"suspended":false}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );

    let stale = protected_preview(&agent, &key, "create").await;
    assert_eq!(vote(&admin, &stale, &owner).await, StatusCode::NO_CONTENT);
    let second_owner_session = login(&admin, OWNER, PASSWORD).await;
    assert_eq!(
        vote(&admin, &stale, &second_owner_session).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        protected_write(&agent, &key, "create", stale.split('/').next_back())
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let preview = body(request(&admin, "GET", &stale, Some(&operator), None).await).await;
    assert_eq!(preview["approvals_recorded"], 1);
    assert_eq!(preview["body"], r#"{"action":"change"}"#);
    assert_eq!(
        vote(&admin, &stale, &operator).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        json_request(
            &admin,
            "PUT",
            "/v1/rules",
            Some(&owner),
            Some(json!({"revision":0,"default":null,"agents":{}}))
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        protected_write(&agent, &key, "create", stale.split('/').next_back())
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(hits.load(Ordering::Relaxed), 0);

    let run = |first: Response, second: Response| {
        let statuses = [first.status(), second.status()];
        assert_eq!(
            statuses
                .iter()
                .filter(|&&status| status == StatusCode::OK)
                .count(),
            1
        );
        assert!(
            statuses
                .iter()
                .all(|status| matches!(*status, StatusCode::OK | StatusCode::TOO_MANY_REQUESTS))
        );
    };
    let first = protected_preview(&agent, &key, "create").await;
    let second = protected_preview(&agent, &key, "create").await;
    for path in [&first, &second] {
        assert_eq!(vote(&admin, path, &owner).await, StatusCode::NO_CONTENT);
        assert_eq!(vote(&admin, path, &operator).await, StatusCode::NO_CONTENT);
    }
    let concurrent = tokio::join!(
        protected_write(&agent, &key, "create", first.split('/').next_back()),
        protected_write(&agent, &key, "create", second.split('/').next_back()),
    );
    run(concurrent.0, concurrent.1);
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    drop(admin);
    drop(agent);

    let (admin, agent) = protected_gateway(&db, address);
    let owner = login(&admin, OWNER, PASSWORD).await;
    let operator = login(&admin, OPERATOR, PASSWORD).await;
    let key = protected_key(&admin, &owner).await;
    for (operation, expected) in [
        ("create", StatusCode::TOO_MANY_REQUESTS),
        ("update", StatusCode::OK),
        ("erase", StatusCode::TOO_MANY_REQUESTS),
    ] {
        let path = protected_preview(&agent, &key, operation).await;
        assert_eq!(vote(&admin, &path, &owner).await, StatusCode::NO_CONTENT);
        assert_eq!(vote(&admin, &path, &operator).await, StatusCode::NO_CONTENT);
        assert_eq!(
            protected_write(&agent, &key, operation, path.split('/').next_back())
                .await
                .status(),
            expected
        );
    }
    assert_eq!(hits.load(Ordering::Relaxed), 2);
    assert_eq!(
        json_request(
            &admin,
            "PUT",
            suspend_workload,
            Some(&owner),
            Some(json!({"suspended":true}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    drop(admin);
    drop(agent);
    let (admin, _) = protected_gateway(&db, address);
    let owner = login(&admin, OWNER, PASSWORD).await;
    let inventory =
        body(request(&admin, "GET", "/v1/console/inventory", Some(&owner), None).await).await;
    assert_eq!(inventory["agents"][0]["suspended"], true);
    upstream.abort();
}
