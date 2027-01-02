use super::*;

#[path = "action_tests.rs"]
mod actions;
#[path = "agent_modes_tests.rs"]
mod agent_modes;
#[path = "auto_decision_tests.rs"]
mod auto_decision;
#[path = "management_tests.rs"]
mod management;
#[path = "production_tests.rs"]
mod production;
#[path = "web_tests.rs"]
mod web_research;
use axum::{Router, body::Body, http::Request, routing::any};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;

const ADMIN: &str = "testing-only-admin-credential-at-least-32-bytes";
const UPSTREAM_KEY: &str = "testing-only-upstream-credential";

async fn fixture() -> (
    Router,
    Router,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    fixture_with_review(None).await
}

async fn fixture_with_review(
    endpoint: Option<std::net::SocketAddr>,
) -> (
    Router,
    Router,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    fixture_with_policies(endpoint, None).await
}

async fn fixture_with_policies(
    endpoint: Option<std::net::SocketAddr>,
    domains: Option<Value>,
) -> (
    Router,
    Router,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    fixture_all(endpoint, domains, false).await
}

async fn fixture_all(
    endpoint: Option<std::net::SocketAddr>,
    domains: Option<Value>,
    guarded: bool,
) -> (
    Router,
    Router,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    fixture_with_data_policy(endpoint, domains, guarded, false).await
}

async fn fixture_with_data_policy(
    endpoint: Option<std::net::SocketAddr>,
    domains: Option<Value>,
    guarded: bool,
    contracts: bool,
) -> (
    Router,
    Router,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    fixture_with_agent_modes(endpoint, domains, guarded, contracts, false).await
}

async fn fixture_with_agent_modes(
    endpoint: Option<std::net::SocketAddr>,
    domains: Option<Value>,
    guarded: bool,
    contracts: bool,
    modes: bool,
) -> (
    Router,
    Router,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_inner = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upstream = Router::new().fallback(any(move |req: Request<Body>| {
        let calls = calls_inner.clone();
        async move {
            calls.fetch_add(1, Ordering::Relaxed);
            match req.uri().path() {
                "/read" | "/write" => {
                    assert_eq!(
                        req.headers()[header::AUTHORIZATION],
                        format!("Bearer {UPSTREAM_KEY}")
                    );
                    assert!(!req.headers().contains_key("x-untrusted"));
                    assert!(!req.headers().contains_key(header::COOKIE));
                    let body = axum::body::to_bytes(req.into_body(), 1024).await.unwrap();
                    if !body.is_empty() {
                        assert_eq!(body, "{\"value\":1}");
                    }
                    (
                        [
                            (header::SET_COOKIE, "secret=should-not-pass"),
                            (header::CONTENT_TYPE, "application/json"),
                        ],
                        "{\"ok\":true}",
                    )
                        .into_response()
                }
                "/redirect" => (StatusCode::FOUND, [(header::LOCATION, "/read")]).into_response(),
                "/large" => "a".repeat(MAX_RESPONSE + 1).into_response(),
                "/leak-extra" => {
                    Json(json!({"ok":true,"note":"fixture-confidential"})).into_response()
                }
                "/leak-value" => Json(json!({"ok":"fixture-secret"})).into_response(),
                "/leak-duplicate" => (
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"ok":"fixture-secret","ok":true}"#,
                )
                    .into_response(),
                "/leak-error" => {
                    (StatusCode::UNAUTHORIZED, Json(json!({"ok":true}))).into_response()
                }
                "/leak-nonjson" => r#"{"ok":true}"#.into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }));
    let task = tokio::spawn(async move {
        axum::serve(listener, upstream).await.unwrap();
    });
    let mut config_data = json!({
        "routes": {
            "read": {"method":"GET", "url":"https://example.com/read", "bearer_env":"TEST_PROVIDER_API_KEY"},
            "write": {"method":"POST", "url":"https://write.example.com/write", "bearer_env":"TEST_PROVIDER_API_KEY"},
            "redirect": {"method":"GET", "url":"https://nested.read.example.com/redirect"},
            "large": {"method":"GET", "url":"https://notexample.com/large"}
        },
        "agents": {"reader": ["read", "redirect", "large"], "writer": ["write"]}
    });
    if let Some(endpoint) = endpoint {
        config_data["decision_model"] = json!({
            "endpoint": format!("http://{endpoint}/v1/chat/completions"),
            "model": "test-classifier", "timeout_ms": 250
        });
        config_data["routes"]["write"]["review"] =
            json!({"deny_on":["destructive","pii","confidential"]});
    }
    if let Some(domains) = domains {
        config_data["domains"] = domains;
    }
    if !guarded {
        config_data["routes"]["write"]["approval"] = json!("off");
    }
    if contracts {
        config_data["credentials"] = json!({"provider": {"host":"write.example.com","auth":{"kind":"bearer","token_env":"GATEWAY_UPSTREAM_FIXTURE"}}});
        let write = config_data["routes"]["write"].as_object_mut().unwrap();
        write.remove("bearer_env");
        write.insert("credential".into(), json!("provider"));
        config_data["routes"]["write"]["data_policy"] =
            json!({"request":{"value":[1]},"response":{"ok":[true]}});
        for route in [
            "leak-extra",
            "leak-value",
            "leak-duplicate",
            "leak-error",
            "leak-nonjson",
        ] {
            config_data["routes"][route] = json!({"method":"GET","url":format!("https://example.com/{route}"),"data_policy":{"response":{"ok":[true]}}});
            config_data["agents"]["reader"]
                .as_array_mut()
                .unwrap()
                .push(json!(route));
        }
    }
    if modes {
        config_data["agents"]["supervised"] = json!(["write"]);
        config_data["agents"]["restricted"] = json!(["write"]);
        config_data["agent_modes"] = json!({"writer":{"write":"auto"},"supervised":{"write":"approval"},"restricted":{"write":"deny"}});
    }
    let config: Config = serde_json::from_value(config_data).unwrap();
    let mut state = App::new(config, ADMIN.as_bytes(), |name| {
        matches!(name, "TEST_PROVIDER_API_KEY" | "GATEWAY_UPSTREAM_FIXTURE")
            .then(|| UPSTREAM_KEY.to_owned())
    })
    .unwrap();
    // This rewiring exists only in the test. The production loader rejects HTTP/loopback upstreams.
    for route in Arc::get_mut(&mut state.routes).unwrap().values_mut() {
        route.url = format!("http://{addr}{}", route.url.path())
            .parse()
            .unwrap();
    }
    let (admin, agent) = routers(state);
    (admin, agent, calls, task)
}

async fn request(
    app: &Router,
    method: &str,
    url: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> Response {
    let mut req = Request::builder()
        .method(method)
        .uri(url)
        .header("x-untrusted", "never forward")
        .header(header::COOKIE, "never=forward");
    if let Some(bearer) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    if body.is_some() {
        req = req.header(header::CONTENT_TYPE, "application/json");
    }
    app.clone()
        .oneshot(req.body(Body::from(body.unwrap_or("").to_owned())).unwrap())
        .await
        .unwrap()
}

async fn issue(admin: &Router, agent: &str, scopes: &[&str], ttl: u32) -> (String, String) {
    let payload = json!({"agent":agent,"routes":scopes,"ttl_seconds":ttl}).to_string();
    let res = request(admin, "POST", "/v1/keys", Some(ADMIN), Some(&payload)).await;
    assert_eq!(res.status(), StatusCode::CREATED);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let data: Value =
        serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 4096).await.unwrap())
            .unwrap();
    (
        data["key"].as_str().unwrap().to_owned(),
        data["id"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn scoped_routes_inject_only_gateway_credential_and_support_rotation_and_revocation() {
    let (admin, agent, calls, _task) = fixture().await;
    let (key, id) = issue(&admin, "reader", &["read"], 120).await;
    let (replacement, _) = issue(&admin, "reader", &["read"], 120).await;
    assert_ne!(key, replacement);
    for (method, uri, auth, status) in [
        ("GET", "/v1/proxy/read", None, 401),
        ("GET", "/v1/proxy/read", Some(ADMIN), 401),
        ("POST", "/v1/keys", Some(ADMIN), 404),
        ("GET", "/v1/proxy/missing", Some(key.as_str()), 403),
        ("GET", "/v1/proxy/redirect", Some(key.as_str()), 403),
        ("POST", "/v1/proxy/write", Some(key.as_str()), 403),
        ("POST", "/v1/proxy/read", Some(key.as_str()), 405),
        (
            "GET",
            "/v1/proxy/read?host=example.com",
            Some(key.as_str()),
            400,
        ),
    ] {
        assert_eq!(
            request(&agent, method, uri, auth, None)
                .await
                .status()
                .as_u16(),
            status
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let res = request(&agent, "GET", "/v1/proxy/read", Some(&key), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/json");
    assert!(!res.headers().contains_key(header::SET_COOKIE));
    assert_eq!(
        axum::body::to_bytes(res.into_body(), 4096).await.unwrap(),
        "{\"ok\":true}"
    );
    assert_eq!(
        request(
            &admin,
            "DELETE",
            &format!("/v1/keys/{id}"),
            Some(ADMIN),
            None
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/read", Some(&key), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/read", Some(&replacement), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn admin_cannot_mint_excess_scopes_or_ttl_and_expired_key_fails() {
    let (admin, agent, calls, _task) = fixture().await;
    for (auth, body, status) in [
        (
            None,
            r#"{"agent":"reader","routes":["read"],"ttl_seconds":1}"#,
            401,
        ),
        (
            Some(ADMIN),
            r#"{"agent":"reader","routes":["write"],"ttl_seconds":1}"#,
            403,
        ),
        (
            Some(ADMIN),
            r#"{"agent":"missing","routes":["read"],"ttl_seconds":1}"#,
            403,
        ),
        (
            Some(ADMIN),
            r#"{"agent":"reader","routes":["read"],"ttl_seconds":3601}"#,
            400,
        ),
        (
            Some(ADMIN),
            r#"{"agent":"reader","routes":[],"ttl_seconds":1}"#,
            400,
        ),
    ] {
        assert_eq!(
            request(&admin, "POST", "/v1/keys", auth, Some(body))
                .await
                .status()
                .as_u16(),
            status
        );
    }
    let (key, _) = issue(&admin, "reader", &["read"], 1).await;
    tokio::time::sleep(Duration::from_millis(1050)).await;
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/read", Some(&key), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn honors_json_and_size_limits_without_following_redirects() {
    let (admin, agent, calls, _task) = fixture().await;
    let (writer, _) = issue(&admin, "writer", &["write"], 120).await;
    let (reader, _) = issue(&admin, "reader", &["redirect", "large"], 120).await;
    let huge = " ".repeat(MAX_REQUEST + 1);
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some(&huge)
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some("not json")
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some(r#"{"value":1}"#)
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/redirect", Some(&reader), None)
            .await
            .status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/large", Some(&reader), None)
            .await
            .status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[test]
fn production_targets_are_https_dns_names_with_public_ipv4_only() {
    for url in [
        "http://example.com",
        "https://localhost/",
        "https://example.com:444/",
        "https://example.com./",
        "https://user@example.com/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://example.com/#fragment",
        "https://example.com/?secret=none",
        "https://test.internal/",
    ] {
        assert!(validate_target(url).is_err(), "accepted {url}");
    }
    assert!(validate_target("https://api.github.com/repos/rust-lang/rust").is_ok());
    for address in [
        "0.0.0.0",
        "127.0.0.1",
        "10.1.2.3",
        "100.64.0.1",
        "169.254.169.254",
        "172.17.0.1",
        "192.168.1.1",
        "198.18.1.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        assert!(!public_ipv4(address.parse().unwrap()), "accepted {address}");
    }
    assert!(public_ipv4("1.1.1.1".parse().unwrap()));
    assert!(public_ipv4("8.8.8.8".parse().unwrap()));
}

#[tokio::test]
async fn decision_model_vetoes_before_dispatch_and_never_receives_auth_headers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let model_calls = Arc::new(AtomicUsize::new(0));
    let model_calls_inner = model_calls.clone();
    let backend = Router::new().route("/v1/chat/completions", post(move |headers: HeaderMap, Json(data): Json<Value>| {
        let tick = model_calls_inner.fetch_add(1, Ordering::Relaxed);
        async move {
            assert!(!headers.contains_key(header::AUTHORIZATION));
            assert!(!headers.contains_key(header::COOKIE));
            assert!(!headers.contains_key("x-untrusted"));
            assert_eq!(data["model"], "test-classifier");
            let message: Value = serde_json::from_str(data["messages"][1]["content"].as_str().unwrap()).unwrap();
            assert_eq!(message["body"], r#"{"value":1}"#);
            assert_eq!(message["route"], "write");
            assert_eq!(message["method"], "POST");
            assert!(!data.to_string().contains(UPSTREAM_KEY));
            let content = match tick {
                0 => r#"{"risks":["destructive"],"uncertain":false}"#,
                1 => r#"{"risks":["pii"],"uncertain":false}"#,
                2 => r#"{"risks":["confidential"],"uncertain":false}"#,
                3 => r#"{"risks":[],"uncertain":true}"#,
                4 => r#"{"risks":["unknown"],"uncertain":false}"#,
                5 => { tokio::time::sleep(Duration::from_secs(1)).await; "" },
                6 => return StatusCode::BAD_GATEWAY.into_response(),
                _ => r#"{"risks":[],"uncertain":false}"#,
            };
            Json(json!({"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":content}}]})).into_response()
        }
    }));
    let _model = tokio::spawn(async move {
        axum::serve(listener, backend).await.unwrap();
    });
    let (admin, agent, upstream_calls, _upstream) = fixture_with_review(Some(endpoint)).await;
    let (writer, _) = issue(&admin, "writer", &["write"], 30).await;
    let (reader, _) = issue(&admin, "reader", &["read"], 30).await;
    assert_eq!(
        request(&agent, "POST", "/v1/proxy/write", Some(&reader), None)
            .await
            .status(),
        403
    );
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some("not json")
        )
        .await
        .status(),
        400
    );
    let too_large = format!("{{\"value\":\"{}\"}}", "a".repeat(20_000));
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some(&too_large)
        )
        .await
        .status(),
        413
    );
    assert_eq!(model_calls.load(Ordering::Relaxed), 0);
    for status in [403, 403, 403, 403, 503, 503, 503] {
        let response = request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some(r#"{"value":1}"#),
        )
        .await;
        assert_eq!(response.status(), status);
        assert_eq!(upstream_calls.load(Ordering::Relaxed), 0);
        assert!(
            to_bytes(response.into_body(), 128)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some(r#"{"value":1}"#)
        )
        .await
        .status(),
        200
    );
    assert_eq!(upstream_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/read", Some(&reader), None)
            .await
            .status(),
        200
    );
    assert_eq!(upstream_calls.load(Ordering::Relaxed), 2);
    assert_eq!(model_calls.load(Ordering::Relaxed), 8);
}

#[tokio::test]
async fn revocation_during_model_review_prevents_dispatch() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (entered_model, release_model) = (entered.clone(), release.clone());
    let backend = Router::new().route("/v1/chat/completions", post(move || {
        let (entered, release) = (entered_model.clone(), release_model.clone());
        async move {
            entered.notify_one();
            release.notified().await;
            Json(json!({"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"risks\":[],\"uncertain\":false}"}}]}))
        }
    }));
    let _model = tokio::spawn(async move {
        axum::serve(listener, backend).await.unwrap();
    });
    let (admin, agent, upstream_calls, _upstream) = fixture_with_review(Some(endpoint)).await;
    let (writer, id) = issue(&admin, "writer", &["write"], 30).await;
    let proxied = tokio::spawn(async move {
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some(r#"{"value":1}"#),
        )
        .await
    });
    timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    assert_eq!(
        request(
            &admin,
            "DELETE",
            &format!("/v1/keys/{id}"),
            Some(ADMIN),
            None
        )
        .await
        .status(),
        204
    );
    release.notify_one();
    assert_eq!(proxied.await.unwrap().status(), 401);
    assert_eq!(upstream_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn review_rejects_remote_classifier_and_incomplete_policy() {
    for (model, review) in [
        (Value::Null, json!({"deny_on":["pii"]})),
        (
            json!({"endpoint":"https://example.com/v1/chat/completions", "model":"some-model"}),
            json!({"deny_on":["pii"]}),
        ),
        (
            json!({"endpoint":"http://127.0.0.1:8000/v1/chat/completions", "model":"some-model"}),
            json!({"deny_on":[]}),
        ),
    ] {
        let cfg = json!({"decision_model":model,
            "agents":{"reader":["read"]},
            "routes":{"read":{"url":"https://example.com","method":"GET","review":review}}});
        assert!(
            serde_json::from_value::<Config>(cfg).is_ok_and(|cfg| App::new(
                cfg,
                ADMIN.as_bytes(),
                |_| None
            )
            .is_err())
        );
    }
}

#[test]
fn decision_api_key_is_reserved_for_the_classifier() {
    let cfg = json!({"agents":{"reader":["read"]},"routes":{"read":{
        "url":"https://example.com","method":"GET","bearer_env":"GATEWAY_DECISION_API_KEY"
    }}});
    assert!(
        serde_json::from_value::<Config>(cfg)
            .unwrap()
            .compile(|_| Some("synthetic-decision-key".into()))
            .is_err()
    );
}

#[tokio::test]
async fn domain_lists_are_optional_case_insensitive_and_deny_takes_precedence() {
    for (domains, read, write) in [
        (json!({}), 200, 200),
        (json!({"allow":["EXAMPLE.COM"]}), 200, 403),
        (json!({"allow":["*.example.com"]}), 403, 200),
        (json!({"deny":["*.EXAMPLE.COM"]}), 200, 403),
        (
            json!({"allow":["*.example.com"],"deny":["write.example.com"]}),
            403,
            403,
        ),
        (json!({"allow":[]}), 403, 403),
        (json!({"deny":[]}), 200, 200),
    ] {
        let (admin, agent, calls, task) = fixture_with_policies(None, Some(domains.clone())).await;
        let (reader, _) = issue(&admin, "reader", &["read", "redirect", "large"], 120).await;
        let (writer, _) = issue(&admin, "writer", &["write"], 120).await;
        assert_eq!(
            request(&agent, "GET", "/v1/proxy/read", Some(&reader), None)
                .await
                .status(),
            read,
            "{domains}"
        );
        assert_eq!(
            request(
                &agent,
                "POST",
                "/v1/proxy/write",
                Some(&writer),
                Some(r#"{"value":1}"#)
            )
            .await
            .status(),
            write,
            "{domains}"
        );
        assert_eq!(
            calls.load(Ordering::Relaxed),
            usize::from(read == 200) + usize::from(write == 200)
        );
        if domains == json!({"allow":["*.example.com"]}) {
            assert_eq!(
                request(&agent, "GET", "/v1/proxy/large", Some(&reader), None)
                    .await
                    .status(),
                403
            );
            assert_eq!(
                calls.load(Ordering::Relaxed),
                1,
                "substring lookalike must not reach upstream"
            );
            assert_eq!(
                request(&agent, "GET", "/v1/proxy/redirect", Some(&reader), None)
                    .await
                    .status(),
                502
            );
            assert_eq!(
                calls.load(Ordering::Relaxed),
                2,
                "wildcard must cover nested subdomains"
            );
        }
        task.abort();
    }
}

#[tokio::test]
async fn domain_policy_denial_precedes_body_and_model_review() {
    // The socket is bound but nothing handles requests. Reaching it would time out (503), not 403.
    let model = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (admin, agent, upstream, _task) = fixture_with_policies(
        Some(model.local_addr().unwrap()),
        Some(json!({"deny":["write.example.com"]})),
    )
    .await;
    let (writer, _) = issue(&admin, "writer", &["write"], 120).await;
    for (key, body, status) in [
        (None, "{}", 401),
        (Some(writer.as_str()), "{}", 403),
        (Some(writer.as_str()), "not json", 403),
    ] {
        let reply = request(&agent, "POST", "/v1/proxy/write", key, Some(body)).await;
        assert_eq!(reply.status(), status);
    }
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
}

#[test]
fn malformed_domain_policies_fail_config_loading() {
    for policy in [
        Value::Null,
        json!({"allow":null}),
        json!({"deny":null}),
        json!({"alllow":[]}),
    ]
    .into_iter()
    .chain(
        [
            "",
            "*",
            "*.com",
            "*.example.com.",
            "https://example.com",
            "example.com/a",
            "example.com:443",
            "example..com",
            "foo*example.com",
            " example.com",
            "fixture@example.test",
            "127.0.0.1",
            "0x7f.1",
            "example.com%2e",
            "café.example.com",
        ]
        .into_iter()
        .map(|entry| json!({"deny":[entry]})),
    ) {
        let cfg = json!({"domains":policy, "agents":{"reader":["read"]},
            "routes":{"read":{"url":"https://example.com","method":"GET"}}});
        assert!(
            serde_json::from_value::<Config>(cfg).is_err(),
            "accepted {policy}"
        );
    }
}

#[tokio::test]
async fn approval_is_operator_only_bound_to_exact_request_and_single_use() {
    let (admin, agent, upstream, _task) = fixture_all(None, None, true).await;
    let (writer, _) = issue(&admin, "writer", &["write"], 120).await;
    let (other, _) = issue(&admin, "writer", &["write"], 120).await;
    let res = request(
        &agent,
        "POST",
        "/v1/proxy/write",
        Some(&writer),
        Some(r#"{"value":1}"#),
    )
    .await;
    assert_eq!(res.status(), 428);
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
    let pending: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512).await.unwrap()).unwrap();
    let id = pending["approval_id"].as_str().unwrap();
    let admin_path = format!("/v1/approvals/{id}");
    let approved_request = |key: &str, body: &'static str| {
        Request::builder()
            .method("POST")
            .uri("/v1/proxy/write")
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("gateway-approval", id)
            .body(Body::from(body))
            .unwrap()
    };
    assert_eq!(
        request(&agent, "POST", &admin_path, Some(&writer), None)
            .await
            .status(),
        404
    );
    assert_eq!(
        request(&admin, "GET", &admin_path, Some(&writer), None)
            .await
            .status(),
        401
    );
    let preview = request(&admin, "GET", &admin_path, Some(ADMIN), None).await;
    assert_eq!(preview.status(), 200);
    assert_eq!(preview.headers()[header::CACHE_CONTROL], "no-store");
    let preview: Value =
        serde_json::from_slice(&to_bytes(preview.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(preview["body"], r#"{"value":1}"#);
    assert_eq!(preview["method"], "POST");
    assert_eq!(
        agent
            .clone()
            .oneshot(approved_request(&writer, r#"{"value":1}"#))
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        request(&admin, "POST", &admin_path, Some(ADMIN), None)
            .await
            .status(),
        204
    );
    assert_eq!(
        agent
            .clone()
            .oneshot(approved_request(&other, r#"{"value":1}"#))
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        agent
            .clone()
            .oneshot(approved_request(&writer, r#"{"value":2}"#))
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
    let (a, b) = tokio::join!(
        agent
            .clone()
            .oneshot(approved_request(&writer, r#"{"value":1}"#)),
        agent
            .clone()
            .oneshot(approved_request(&writer, r#"{"value":1}"#))
    );
    let mut statuses = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 403]);
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    assert_eq!(
        request(&admin, "POST", &admin_path, Some(ADMIN), None)
            .await
            .status(),
        404
    );
}

#[tokio::test]
async fn approval_preview_is_removed_on_rejection_revocation_and_key_expiry() {
    let (admin, agent, upstream, _task) = fixture_all(None, None, true).await;
    for (cause, ttl) in [("deny", 60), ("revoke", 60), ("expire", 1)] {
        let (writer, key_id) = issue(&admin, "writer", &["write"], ttl).await;
        let pending = request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some(r#"{"value":1}"#),
        )
        .await;
        assert_eq!(pending.status(), 428);
        let pending: Value =
            serde_json::from_slice(&to_bytes(pending.into_body(), 512).await.unwrap()).unwrap();
        let id = pending["approval_id"].as_str().unwrap();
        let path = format!("/v1/approvals/{id}");
        let expected = match cause {
            "deny" => {
                assert_eq!(
                    request(&admin, "DELETE", &path, Some(ADMIN), None)
                        .await
                        .status(),
                    204
                );
                403
            }
            "revoke" => {
                assert_eq!(
                    request(&admin, "POST", &path, Some(ADMIN), None)
                        .await
                        .status(),
                    204
                );
                assert_eq!(
                    request(
                        &admin,
                        "DELETE",
                        &format!("/v1/keys/{key_id}"),
                        Some(ADMIN),
                        None
                    )
                    .await
                    .status(),
                    204
                );
                401
            }
            _ => {
                tokio::time::sleep(Duration::from_millis(1050)).await;
                401
            }
        };
        assert_eq!(
            request(&admin, "GET", &path, Some(ADMIN), None)
                .await
                .status(),
            404
        );
        let replay = Request::builder()
            .method("POST")
            .uri("/v1/proxy/write")
            .header(header::AUTHORIZATION, format!("Bearer {writer}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("gateway-approval", id)
            .body(Body::from(r#"{"value":1}"#))
            .unwrap();
        assert_eq!(
            agent.clone().oneshot(replay).await.unwrap().status(),
            expected
        );
        assert_eq!(upstream.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn operator_console_is_admin_only_and_inventory_keeps_secrets_out() {
    let (admin, agent, _upstream, _task) = fixture_all(None, None, true).await;
    let shell = request(&admin, "GET", "/console", None, None).await;
    assert_eq!(shell.status(), 200);
    assert_eq!(shell.headers()[header::CACHE_CONTROL], "no-store");
    let csp = shell.headers()["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("connect-src 'self'"));
    assert_eq!(
        request(&agent, "GET", "/console", None, None)
            .await
            .status(),
        404
    );
    assert_eq!(
        request(&admin, "GET", "/v1/console/inventory", None, None)
            .await
            .status(),
        401
    );
    assert_eq!(
        request(&agent, "GET", "/v1/console/inventory", Some(ADMIN), None)
            .await
            .status(),
        404
    );
    let (writer, id) = issue(&admin, "writer", &["write"], 90).await;
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&writer),
            Some(r#"{"marker":"not-for-listing"}"#)
        )
        .await
        .status(),
        428
    );
    let res = request(&admin, "GET", "/v1/console/inventory", Some(ADMIN), None).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!res.headers().contains_key("access-control-allow-origin"));
    let body = to_bytes(res.into_body(), 65536).await.unwrap();
    let text = std::str::from_utf8(&body).unwrap();
    for secret in [&writer, ADMIN, UPSTREAM_KEY, "not-for-listing"] {
        assert!(!text.contains(secret));
    }
    let data: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(data["keys"][0]["id"], id);
    assert_eq!(data["approvals"][0]["route"], "write");
}

#[tokio::test]
async fn request_policy_blocks_unlisted_data_before_approval_model_or_upstream() {
    let model = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (admin, agent, upstream, _task) =
        fixture_with_data_policy(Some(model.local_addr().unwrap()), None, true, true).await;
    let (writer, _) = issue(&admin, "writer", &["write"], 90).await;
    for body in [
        r#"{"value":1,"note":"fixture-sensitive"}"#,
        r#"{"value":"fixture-sensitive"}"#,
        r#"{"value":"fixture-sensitive","value":1}"#,
        r#"{"value":1,"v\u0061lue":1}"#,
        r#"{"value":[1]}"#,
        r#"{}"#,
    ] {
        let response = request(&agent, "POST", "/v1/proxy/write", Some(&writer), Some(body)).await;
        assert_eq!(response.status(), 422);
        assert!(
            to_bytes(response.into_body(), 512)
                .await
                .unwrap()
                .is_empty()
        );
    }
    let inventory = request(&admin, "GET", "/v1/console/inventory", Some(ADMIN), None).await;
    let inventory: Value =
        serde_json::from_slice(&to_bytes(inventory.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(inventory["approvals"], json!([]));
    let write = inventory["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "write")
        .unwrap();
    assert_eq!(write["request_contract"], true);
    assert_eq!(write["response_contract"], true);
    assert!(
        timeout(Duration::from_millis(30), model.accept())
            .await
            .is_err()
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
    let response = request(
        &agent,
        "POST",
        "/v1/proxy/write",
        Some(&writer),
        Some(" { \"value\" : 1 } "),
    )
    .await;
    assert_eq!(response.status(), 428);
    let pending: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap()).unwrap();
    let approval = format!("/v1/approvals/{}", pending["approval_id"].as_str().unwrap());
    let preview = request(&admin, "GET", &approval, Some(ADMIN), None).await;
    let preview: Value =
        serde_json::from_slice(&to_bytes(preview.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(preview["body"], r#"{"value":1}"#);
}

#[tokio::test]
async fn response_policy_blocks_extra_fields_wrong_values_duplicates_and_error_bodies() {
    let (admin, agent, upstream, _task) = fixture_with_data_policy(None, None, false, true).await;
    let (writer, _) = issue(&admin, "writer", &["write"], 90).await;
    let ok = request(
        &agent,
        "POST",
        "/v1/proxy/write",
        Some(&writer),
        Some("{ \"value\": 1 }"),
    )
    .await;
    assert_eq!(ok.status(), 200);
    assert_eq!(
        to_bytes(ok.into_body(), 1024).await.unwrap(),
        r#"{"ok":true}"#
    );
    let routes = [
        "leak-extra",
        "leak-value",
        "leak-duplicate",
        "leak-error",
        "leak-nonjson",
    ];
    let (reader, _) = issue(&admin, "reader", &routes, 90).await;
    for route in routes {
        let response = request(
            &agent,
            "GET",
            &format!("/v1/proxy/{route}"),
            Some(&reader),
            None,
        )
        .await;
        assert_eq!(response.status(), 502, "{route}");
        assert!(
            to_bytes(response.into_body(), 512)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(upstream.load(Ordering::Relaxed), 1 + routes.len());
}

#[test]
fn invalid_or_ambiguous_data_contracts_fail_configuration() {
    for (method, policy) in [
        ("POST", Value::Null),
        ("POST", json!({})),
        ("POST", json!({"request":null})),
        ("POST", json!({"request":{"value":[]}})),
        ("POST", json!({"request":{"value":[null]}})),
        ("POST", json!({"request":{"value":[1.5]}})),
        ("POST", json!({"request":{"value":[{}]}})),
        ("GET", json!({"request":{"value":[1]}})),
        ("GET", json!({"response":{"bad key":[true]}})),
    ] {
        let cfg = json!({"agents":{"reader":["read"]},"routes":{"read":{"method":method,"url":"https://example.com","data_policy":policy}}});
        assert!(
            serde_json::from_value::<Config>(cfg)
                .map(|c| App::new(c, ADMIN.as_bytes(), |_| None).is_err())
                .unwrap_or(true)
        );
    }
    assert!(
        serde_json::from_str::<data_policy::Contract>(r#"{"ok":[true],"ok":[false]}"#).is_err()
    );
}

#[tokio::test]
async fn generated_client_is_scoped_and_never_embeds_credentials() {
    let domains = json!({"deny":["notexample.com"]});
    let (admin, agent, upstream, _task) = fixture_all(None, Some(domains), false).await;
    let (key, id) = issue(&admin, "reader", &["read", "large"], 90).await;
    let url = "/v1/client.py";
    assert_eq!(request(&agent, "GET", url, None, None).await.status(), 401);
    assert_eq!(
        request(&agent, "GET", url, Some(ADMIN), None)
            .await
            .status(),
        401
    );
    assert_eq!(
        request(&admin, "GET", url, Some(ADMIN), None)
            .await
            .status(),
        404
    );
    let res = request(&agent, "GET", url, Some(&key), None).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        res.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    let body = to_bytes(res.into_body(), 65536).await.unwrap();
    let source = std::str::from_utf8(&body).unwrap();
    let encoded = source
        .lines()
        .find_map(|l| {
            l.strip_prefix("OPERATIONS = json.loads(")
                .and_then(|l| l.strip_suffix(')'))
        })
        .unwrap();
    let json: String = serde_json::from_str(encoded).unwrap();
    let ops: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        ops,
        json!({"read":{"method":"GET","approval_required":false}})
    );
    for secret in [
        key.as_str(),
        ADMIN,
        UPSTREAM_KEY,
        "example.com",
        "notexample.com",
        "bearer_env",
    ] {
        assert!(!source.contains(secret));
    }
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
    assert_eq!(
        request(
            &admin,
            "DELETE",
            &format!("/v1/keys/{id}"),
            Some(ADMIN),
            None
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        request(&agent, "GET", url, Some(&key), None).await.status(),
        401
    );
}

#[tokio::test]
async fn named_api_key_and_basic_credentials_are_delivered_only_upstream() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let mock = Router::new().fallback(any(move |req: Request<Body>| {
        let seen = seen.clone();
        async move {
            assert!(!req.headers().contains_key(header::COOKIE));
            if req.uri().path() == "/api" {
                assert_eq!(req.headers()["x-api-key"], "fixture-api-key");
                assert!(!req.headers().contains_key(header::AUTHORIZATION));
            } else {
                assert_eq!(
                    req.headers()[header::AUTHORIZATION],
                    "Basic dGVzdC11c2VyOnRlc3QtcGFzcw=="
                );
                assert!(!req.headers().contains_key("x-api-key"));
            }
            seen.fetch_add(1, Ordering::Relaxed);
            Json(json!({"ok":true})).into_response()
        }
    }));
    let _task = tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });
    let config = json!({"credentials":{
        "one":{"host":"API.EXAMPLE.COM","auth":{"kind":"api_key","header":"x-api-key","key_env":"GATEWAY_UPSTREAM_API"}},
        "two":{"host":"web.example.com","auth":{"kind":"basic","username_env":"GATEWAY_UPSTREAM_USER","password_env":"GATEWAY_UPSTREAM_PASSWORD"}}},
        "routes":{"api":{"method":"GET","url":"https://api.example.com/api","credential":"one","data_policy":{"response":{"ok":[true]}}},
                   "web":{"method":"GET","url":"https://web.example.com/web","credential":"two","data_policy":{"response":{"ok":[true]}}}},
        "agents":{"reader":["api","web"]}});
    let mut app = App::new(
        serde_json::from_value(config).unwrap(),
        ADMIN.as_bytes(),
        |name| match name {
            "GATEWAY_UPSTREAM_API" => Some("fixture-api-key".into()),
            "GATEWAY_UPSTREAM_USER" => Some("test-user".into()),
            "GATEWAY_UPSTREAM_PASSWORD" => Some("test-pass".into()),
            _ => None,
        },
    )
    .unwrap();
    for route in Arc::get_mut(&mut app.routes).unwrap().values_mut() {
        assert!(route.credential.as_ref().unwrap().value.is_sensitive());
        route.url = format!("http://{addr}{}", route.url.path())
            .parse()
            .unwrap();
    }
    let (admin, agent) = routers(app);
    let (key, _) = issue(&admin, "reader", &["api", "web"], 60).await;
    for path in ["api", "web"] {
        let req = Request::builder()
            .uri(format!("/v1/proxy/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .header("x-api-key", "untrusted-agent-value")
            .header(header::COOKIE, "should-not-forward=1")
            .body(Body::empty())
            .unwrap();
        let response = agent.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            to_bytes(response.into_body(), 1024).await.unwrap(),
            r#"{"ok":true}"#
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
fn credential_config_rejects_host_mismatch_admin_secret_references_unsafe_headers_and_absent_contracts()
 {
    let config = json!({"credentials":{"one":{"host":"api.example.com","auth":{"kind":"api_key","header":"x-api-key","key_env":"GATEWAY_UPSTREAM_API"}}},"routes":{"api":{"method":"GET","url":"https://api.example.com/api","credential":"one","data_policy":{"response":{"ok":[true]}}}},"agents":{"reader":["api"]}});
    for (ptr, value) in [
        ("/credentials/one/host", json!("example.com")),
        ("/credentials/one/host", json!("*.example.com")),
        ("/credentials/one/auth/key_env", json!("GATEWAY_ADMIN_KEY")),
        ("/credentials/one/auth/header", json!("cookie")),
        ("/routes/api/credential", json!("unknown")),
        ("/routes/api/data_policy", json!(null)),
    ] {
        let mut candidate = config.clone();
        *candidate.pointer_mut(ptr).unwrap() = value;
        assert!(
            serde_json::from_value::<Config>(candidate)
                .map(|c| App::new(c, ADMIN.as_bytes(), |name| matches!(
                    name,
                    "GATEWAY_UPSTREAM_API" | "LEGACY_ENV"
                )
                .then(|| "fixture-only".into()))
                .is_err())
                .unwrap_or(true),
            "accepted unsafe configuration at {ptr}"
        );
    }
    let mut conflicting = config.clone();
    conflicting["routes"]["api"]["bearer_env"] = json!("LEGACY_ENV");
    assert!(
        App::new(
            serde_json::from_value(conflicting).unwrap(),
            ADMIN.as_bytes(),
            |name| matches!(name, "GATEWAY_UPSTREAM_API" | "LEGACY_ENV")
                .then(|| "fixture-only".into())
        )
        .is_err()
    );
    let mut unguarded = config.clone();
    unguarded["routes"]["api"]
        .as_object_mut()
        .unwrap()
        .remove("data_policy");
    assert!(
        App::new(
            serde_json::from_value(unguarded).unwrap(),
            ADMIN.as_bytes(),
            |name| matches!(name, "GATEWAY_UPSTREAM_API" | "LEGACY_ENV")
                .then(|| "fixture-only".into())
        )
        .is_err()
    );
    assert!(
        App::new(
            serde_json::from_value(config).unwrap(),
            ADMIN.as_bytes(),
            |_| None
        )
        .is_err()
    );
}

#[test]
fn bootstrap_credentials_accept_one_bounded_file_source() {
    let path = std::env::temp_dir().join(format!(
        "gateway-bootstrap-test-{}",
        random::<16>().unwrap()
    ));
    std::fs::write(&path, format!("{ADMIN}\r\n")).unwrap();
    let file = || Some(path.as_os_str().to_owned());

    assert_eq!(bootstrap_key(None, file()).unwrap(), ADMIN);
    assert_eq!(bootstrap_key(Some(ADMIN.into()), None).unwrap(), ADMIN);
    assert!(bootstrap_key(Some(ADMIN.into()), file()).is_err());
    assert!(bootstrap_key(None, None).is_err());

    std::fs::write(&path, "x".repeat(515)).unwrap();
    assert!(bootstrap_key(None, file()).is_err());
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn no_web_ui_hides_console_but_keeps_admin_api() {
    let (admin, _agent, hits, task) = fixture().await;
    let app = without_web_ui(admin);
    for (method, path) in [
        ("GET", "/console"),
        ("GET", "/console/app.js"),
        ("GET", "/console/dashboard.css"),
        ("POST", "/setup/open"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
    let response = request(&app, "GET", "/v1/console/inventory", None, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = request(&app, "GET", "/v1/console/inventory", Some(ADMIN), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = request(&app, "POST", "/v1/keys", None, Some("{}")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (_key, _id) = issue(&app, "reader", &["read"], 120).await;
    assert_eq!(hits.load(Ordering::Relaxed), 0);
    task.abort();
}

#[test]
fn server_arguments_support_ui_opt_out_before_or_after_config() {
    for args in [
        vec!["--no-web-ui", "gateway.json"],
        vec!["gateway.json", "--no-web-ui"],
    ] {
        let (config, disabled) = server_args(args.into_iter().map(Into::into));
        assert_eq!(config.unwrap(), std::path::PathBuf::from("gateway.json"));
        assert!(disabled);
    }
    let (config, disabled) = server_args(["--unknown".into(), "--help".into()]);
    assert_eq!(config.unwrap(), std::path::PathBuf::from("--unknown"));
    assert!(!disabled);
}
