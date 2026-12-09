use super::*;
use crate::provider_tests::{TempDir, api, body, serve_tls_fixture};
use axum::{body::Body, http::Request};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;

#[tokio::test]
async fn concurrent_mutation_and_retry_share_one_receipt_and_provider_key() {
    let dir = TempDir::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let provider = Router::new().route(
        "/change",
        post(move |headers: HeaderMap| async move {
            assert_eq!(headers["idempotency-key"].as_bytes().len(), 64);
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(40)).await;
            Json(json!({"ok":true}))
        }),
    );
    let (addr, ca, server) = serve_tls_fixture(provider).await;
    let cfg = json!({"routes":{"change":{"url":"https://providers.example.com/change","method":"POST","approval":"off",
        "provider_idempotency_key":true,"data_policy":{"request":{"value":[1,2]},"response":{"ok":[true]}}}},"agents":{"worker":["change"]}});
    let setup_key = "synthetic-operation-receipt-setup-only";
    let mut app = App::new(
        serde_json::from_value(cfg).unwrap(),
        setup_key.as_bytes(),
        |_| None,
    )
    .unwrap()
    .enable_accounts(&dir.0.join("managed.sqlite"))
    .unwrap();
    app.production = true;
    app.client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .resolve("providers.example.com", addr)
        .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap())
        .build()
        .unwrap();
    let (admin, agent) = routers(app);
    let setup = api(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(setup_key),
        Some(json!({"username":"owner","password":"synthetic-operator-password"})),
    )
    .await;
    let owner = body(setup).await["token"].as_str().unwrap().to_owned();
    let keys = api(
        &admin,
        "POST",
        "/v1/keys",
        Some(&owner),
        Some(json!({"agent":"worker","routes":["change"],"ttl_seconds":60})),
    )
    .await;
    let key = body(keys).await["key"].as_str().unwrap().to_owned();
    let id = "fixture-operation-id-01";
    let call = |id: Option<&str>, value: i32| {
        let mut r = Request::post("/v1/proxy/change")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {key}"));
        if let Some(id) = id {
            r = r.header(operations::HEADER, id);
        }
        agent.clone().oneshot(
            r.body(Body::from(json!({"value":value}).to_string()))
                .unwrap(),
        )
    };
    assert_eq!(call(None, 1).await.unwrap().status(), 428);
    let (a, b) = tokio::join!(call(Some(id), 1), call(Some(id), 1));
    let mut statuses = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    let retry = call(Some(id), 1).await.unwrap();
    assert_eq!(retry.status(), 409);
    assert_eq!(body(retry).await["state"], "succeeded");
    assert_eq!(call(Some(id), 2).await.unwrap().status(), 409);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let receipts = body(api(&admin, "GET", "/v1/operations", Some(&owner), None).await).await;
    assert_eq!(receipts["operations"][0]["id"], id);
    server.abort();
}
