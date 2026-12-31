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
async fn desktop_operator_session_cannot_follow_a_replacement_cookie() {
    let database = FixtureDb::new();
    let mut app = App::new(
        serde_json::from_value(json!({
            "routes":{"status":{"method":"GET","url":"https://status.example.com/"}},
            "agents":{"fixture":["status"]},
        }))
        .unwrap(),
        ADMIN.as_bytes(),
        |_| None,
    )
    .unwrap()
    .enable_accounts(&database.file())
    .unwrap();
    app.desktop_listener = desktop_browser::Listener(Some(8211));
    let (admin, _) = routers(app);
    let setup = json_request(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(json!({"username":OWNER,"password":PASSWORD})),
    )
    .await;
    assert_eq!(setup.status(), StatusCode::CREATED);
    assert!(!setup.headers().contains_key("set-cookie"));

    let desktop = |method, path: &str| {
        Request::builder()
            .method(method)
            .uri(path)
            .header("host", "127.0.0.1:8211")
            .header("origin", "http://127.0.0.1:8211")
            .header(
                "user-agent",
                "AppleWebKit/605 Safari/605 SoulsteadsDesktop/gateway",
            )
            .header("x-soulsteads-desktop", "1")
    };
    let login = || async {
        let response = admin
            .clone()
            .oneshot(
                desktop("POST", "/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"username":OWNER,"password":PASSWORD}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()["set-cookie"].to_str().unwrap();
        assert!(cookie.contains("; Path=/v1; Max-Age=43200; HttpOnly; SameSite=Strict"));
        let cookie = cookie.split(';').next().unwrap().to_owned();
        let reply = body(response).await;
        assert!(reply.get("token").is_none());
        (
            cookie,
            reply["desktop_session"].as_str().unwrap().to_owned(),
        )
    };
    let (_, first) = login().await;
    let (cookie, second) = login().await;
    let request = |method, path: &str, binding: Option<&str>| {
        let mut request = desktop(method, path).header("cookie", &cookie);
        if let Some(binding) = binding {
            request = request.header("authorization", format!("DesktopSession {binding}"));
        }
        admin.clone().oneshot(request.body(Body::empty()).unwrap())
    };
    let response = request("GET", "/v1/auth/session", None).await.unwrap();
    assert!(!response.headers().contains_key("set-cookie"));
    assert_eq!(
        body(response).await,
        json!({"username":OWNER,"role":"owner","desktop_session":second})
    );
    assert_eq!(
        request("GET", "/v1/console/inventory", Some(&second))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        request("GET", "/v1/connections", Some(&second))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        request("GET", "/v1/console/inventory", None)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let raw = cookie.split_once('=').unwrap().1;
    assert_eq!(
        json_request(&admin, "GET", "/v1/console/inventory", Some(raw), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let stale = request("DELETE", "/v1/auth/session", Some(&first))
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);
    assert!(!stale.headers().contains_key("set-cookie"));
    let signed_out = request("DELETE", "/v1/auth/session", Some(&second))
        .await
        .unwrap();
    assert_eq!(signed_out.status(), StatusCode::NO_CONTENT);
    assert!(
        signed_out.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(
        request("GET", "/v1/auth/session", None)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

async fn password_change_fixture(db: &FixtureDb) -> (Router, Router, String) {
    let (admin, agent) = managed(db, "127.0.0.1:1".parse().unwrap());
    let setup = json_request(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(json!({"username":OWNER,"password":PASSWORD})),
    )
    .await;
    assert_eq!(setup.status(), StatusCode::CREATED);
    let owner = body(setup).await["token"].as_str().unwrap().to_owned();
    let create = json_request(
        &admin,
        "POST",
        "/v1/users",
        Some(&owner),
        Some(json!({"username":VIEWER,"role":"viewer","password":PASSWORD})),
    )
    .await;
    assert_eq!(create.status(), StatusCode::CREATED);
    (admin, agent, owner)
}

const CHANGE_PASSWORD: &str = "/v1/auth/password";

async fn change_password(router: &Router, key: Option<&str>, current: &str) -> Response {
    json_request(
        router,
        "POST",
        CHANGE_PASSWORD,
        key,
        Some(json!({"current_password":current,"new_password":RESET})),
    )
    .await
}

#[tokio::test]
async fn self_password_change_rotates_only_the_viewers_credentials_and_sessions() {
    let db = FixtureDb::new();
    let (admin, _, owner) = password_change_fixture(&db).await;
    let viewer = login(&admin, VIEWER, PASSWORD).await;
    let other_session = login(&admin, VIEWER, PASSWORD).await;
    assert!(viewer != other_session);

    let changed = change_password(&admin, Some(&viewer), PASSWORD).await;
    assert_eq!(changed.status(), StatusCode::NO_CONTENT);
    assert_eq!(changed.headers()[header::CACHE_CONTROL], "no-store");
    let request_id = changed.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        axum::body::to_bytes(changed.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );

    for old in [&viewer, &other_session] {
        assert_eq!(
            request(&admin, "GET", "/v1/rules", Some(old), None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let old_login = json_request(
        &admin,
        "POST",
        "/v1/auth/login",
        None,
        Some(json!({"username":VIEWER,"password":PASSWORD})),
    )
    .await;
    assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);
    let replacement = login(&admin, VIEWER, RESET).await;
    assert_eq!(
        request(&admin, "GET", "/v1/rules", Some(&replacement), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(&admin, "GET", "/v1/users", Some(&replacement), None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let users = request(&admin, "GET", "/v1/users", Some(&owner), None).await;
    assert_eq!(users.status(), StatusCode::OK);
    assert_eq!(
        body(users).await,
        json!([
            {"username":OWNER,"role":"owner","enabled":true},
            {"username":VIEWER,"role":"viewer","enabled":true}
        ])
    );
    login(&admin, OWNER, PASSWORD).await;

    let audit = body(request(&admin, "GET", "/v1/audit", Some(&owner), None).await).await;
    let events: Vec<_> = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["request_id"] == request_id)
        .collect();
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event["actor"], "operator/viewer");
        assert_eq!(event["action"], "POST /v1/auth/password");
        assert_eq!(event["resource"], "");
        assert!(event["version"].is_null());
    }
    assert!(events.iter().any(|event| event["status"] == 0));
    assert!(events.iter().any(|event| event["status"] == 204));
    let exported = audit.to_string();
    for secret in [
        PASSWORD,
        RESET,
        &viewer,
        &other_session,
        &replacement,
        "$argon2",
    ] {
        assert!(
            !exported.contains(secret),
            "audit export contained credential material"
        );
    }
}

#[tokio::test]
async fn self_password_change_with_wrong_current_password_leaves_verifier_and_session_unchanged() {
    let db = FixtureDb::new();
    let (admin, _, _) = password_change_fixture(&db).await;
    let viewer = login(&admin, VIEWER, PASSWORD).await;
    let conn = rusqlite::Connection::open(db.file()).unwrap();
    let verifier = || {
        conn.query_row(
            "SELECT password_hash FROM operators WHERE username=?1",
            [VIEWER],
            |row| row.get::<_, String>(0),
        )
        .unwrap()
    };
    let before = verifier();
    let rejected = change_password(&admin, Some(&viewer), "test-only-incorrect-password").await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert!(
        axum::body::to_bytes(rejected.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(verifier() == before, "denial modified the stored verifier");
    assert_eq!(
        request(&admin, "GET", "/v1/rules", Some(&viewer), None)
            .await
            .status(),
        StatusCode::OK
    );
    login(&admin, VIEWER, PASSWORD).await;
}

#[tokio::test]
async fn self_password_change_rejects_nonlocal_or_stale_sessions_and_target_overrides() {
    let db = FixtureDb::new();
    let (admin, agent, owner) = password_change_fixture(&db).await;
    let viewer = login(&admin, VIEWER, PASSWORD).await;
    let grant = json_request(
        &admin,
        "POST",
        "/v1/keys",
        Some(&owner),
        Some(json!({"agent":"worker","routes":["read"],"ttl_seconds":120})),
    )
    .await;
    assert_eq!(grant.status(), StatusCode::CREATED);
    let grant = body(grant).await;
    let workload = grant["key"].as_str().unwrap();
    for token in [None, Some(ADMIN), Some(workload)] {
        assert_eq!(
            change_password(&admin, token, PASSWORD).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        change_password(&agent, Some(&viewer), PASSWORD)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let legacy = App::new(
        serde_json::from_value(json!({
            "routes":{"read":{"method":"GET","url":"https://example.com/v1/items"}},
            "agents":{"worker":["read"]}
        }))
        .unwrap(),
        ADMIN.as_bytes(),
        |_| None,
    )
    .unwrap();
    let (legacy, _) = routers(legacy);
    assert_eq!(
        change_password(&legacy, Some(ADMIN), PASSWORD)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    // An unrecognized field name can itself contain a secret. Reject without echoing it.
    let invalid = json_request(&admin, "POST", CHANGE_PASSWORD, Some(&viewer),
        Some(json!({"username":OWNER,"current_password":PASSWORD,"new_password":RESET,(PASSWORD):RESET}))).await;
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(invalid.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        axum::body::to_bytes(invalid.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );

    let disabled = json_request(
        &admin,
        "PATCH",
        "/v1/users/viewer",
        Some(&owner),
        Some(json!({"enabled":false})),
    )
    .await;
    assert_eq!(disabled.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        change_password(&admin, Some(&viewer), PASSWORD)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn self_password_change_keeps_attempt_limits_separate_between_accounts_and_login() {
    let db = FixtureDb::new();
    let (admin, _, owner) = password_change_fixture(&db).await;
    let viewer = login(&admin, VIEWER, PASSWORD).await;
    for _ in 0..10 {
        assert_eq!(
            change_password(&admin, Some(&viewer), "fixture-incorrect")
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        change_password(&admin, Some(&viewer), PASSWORD)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    login(&admin, VIEWER, PASSWORD).await;
    assert_eq!(
        change_password(&admin, Some(&owner), PASSWORD)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn self_password_change_rejects_line_breaks_that_browser_password_fields_strip() {
    let db = FixtureDb::new();
    let (admin, _, _) = password_change_fixture(&db).await;
    let viewer = login(&admin, VIEWER, PASSWORD).await;
    for candidate in ["fixture-password\nline", "fixture-password\rline"] {
        let response = json_request(
            &admin,
            "POST",
            CHANGE_PASSWORD,
            Some(&viewer),
            Some(json!({"current_password":PASSWORD,"new_password":candidate})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    login(&admin, VIEWER, PASSWORD).await;
}

#[tokio::test]
async fn self_password_change_sign_in_parser_does_not_echo_malformed_credentials() {
    let db = FixtureDb::new();
    let (admin, _, _) = password_change_fixture(&db).await;
    let malformed = json_request(
        &admin,
        "POST",
        "/v1/auth/login",
        None,
        Some(json!({"username":VIEWER,"password":794236207923_i64})),
    )
    .await;
    assert_eq!(malformed.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        axum::body::to_bytes(malformed.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn self_password_change_at_escaped_input_limit_can_still_sign_in() {
    let db = FixtureDb::new();
    let (admin, _, owner) = password_change_fixture(&db).await;
    let username = "a".repeat(64);
    let created = json_request(
        &admin,
        "POST",
        "/v1/users",
        Some(&owner),
        Some(json!({"username":username,"password":PASSWORD,"role":"viewer"})),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let viewer = login(&admin, &username, PASSWORD).await;
    let escaped = "\u{0001}".repeat(1024);
    let changed = json_request(
        &admin,
        "POST",
        CHANGE_PASSWORD,
        Some(&viewer),
        Some(json!({"current_password":PASSWORD,"new_password":escaped})),
    )
    .await;
    assert_eq!(changed.status(), StatusCode::NO_CONTENT);
    let encoded_name = "\\u0061".repeat(64);
    let encoded_password = serde_json::to_string(&escaped).unwrap();
    let login_body = format!(r#"{{"username":"{encoded_name}","password":{encoded_password}}}"#);
    assert_eq!(
        request(&admin, "POST", "/v1/auth/login", None, Some(&login_body))
            .await
            .status(),
        StatusCode::OK
    );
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

#[tokio::test]
async fn two_approved_payments_cannot_race_past_the_daily_cap() {
    let db = FixtureDb::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(any(move || {
                count.fetch_add(1, Ordering::Relaxed);
                async { Json(json!({"ok":true})) }
            })),
        )
        .await
        .unwrap()
    });
    let cfg = json!({
        "agents":{"worker":["pay"]},
        "routes":{"pay":{"method":"POST","url":"https://example.com/pay",
          "data_policy":{"request":{"amount_minor":[60,120],"currency":["USD"],"payee":["fixture"],"recurring":[false,true]},"response":{"ok":[true]}},
          "consequential":{"account":"fixture","operation_daily_limit":5,"account_daily_limit":5,
            "spending":{"currency":"USD","per_payment":80,"daily":100,"payees":["fixture"]}}
        }}
    });
    let mut app = App::new(
        serde_json::from_value(cfg).unwrap(),
        ADMIN.as_bytes(),
        |_| None,
    )
    .unwrap()
    .enable_accounts(&db.file())
    .unwrap();
    Arc::get_mut(&mut app.routes)
        .unwrap()
        .get_mut("pay")
        .unwrap()
        .url = format!("http://{addr}/pay").parse().unwrap();
    let (admin, agent) = routers(app);
    let owner = body(
        json_request(
            &admin,
            "POST",
            "/v1/auth/setup",
            Some(ADMIN),
            Some(json!({"username":OWNER,"password":PASSWORD})),
        )
        .await,
    )
    .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        json_request(
            &admin,
            "POST",
            "/v1/users",
            Some(&owner),
            Some(json!({"username":OPERATOR,"password":PASSWORD,"role":"operator"}))
        )
        .await
        .status(),
        201
    );
    let operator = login(&admin, OPERATOR, PASSWORD).await;
    let key = body(
        json_request(
            &admin,
            "POST",
            "/v1/keys",
            Some(&owner),
            Some(json!({"agent":"worker","routes":["pay"],"ttl_seconds":90})),
        )
        .await,
    )
    .await["key"]
        .as_str()
        .unwrap()
        .to_owned();
    let pay = |amount: i64, recurring: bool, approval: Option<&str>| {
        let mut req = Request::builder()
            .method("POST")
            .uri("/v1/proxy/pay")
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(id) = approval {
            req = req.header(crate::approval::APPROVAL_HEADER, id);
        }
        agent.clone().oneshot(req.body(Body::from(json!({"amount_minor":amount,"currency":"USD","payee":"fixture","recurring":recurring}).to_string())).unwrap())
    };
    assert_eq!(pay(120, false, None).await.unwrap().status(), 403);
    assert_eq!(pay(60, true, None).await.unwrap().status(), 403);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let pending = pay(60, false, None).await.unwrap();
        assert_eq!(pending.status(), 428);
        let id = body(pending).await["approval_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let path = format!("/v1/approvals/{id}");
        for voter in [&owner, &operator] {
            assert_eq!(vote(&admin, &path, voter).await, 204);
        }
        ids.push(id);
    }
    let (left, right) = tokio::join!(pay(60, false, Some(&ids[0])), pay(60, false, Some(&ids[1])));
    let codes = [
        left.unwrap().status().as_u16(),
        right.unwrap().status().as_u16(),
    ];
    assert!(codes == [200, 429] || codes == [429, 200], "{codes:?}");
    for id in &ids {
        assert!(
            !pay(60, false, Some(id))
                .await
                .unwrap()
                .status()
                .is_success()
        );
    }
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    task.abort();
}
