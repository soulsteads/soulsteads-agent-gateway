use super::*;
use crate::provider_tests::{TempDir, api, body, serve_tls_fixture};
use axum::{body::Body, http::Request};
use serde_json::{Value, json};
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

#[tokio::test]
async fn uncertain_operations_require_independent_evidence_and_cannot_replay() {
    let dir = TempDir::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let effects = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let observed_effects = effects.clone();
    let provider = Router::new().route(
        "/change",
        post(move |Json(input): Json<Value>| {
            let counter = counter.clone();
            let observed_effects = observed_effects.clone();
            async move {
                counter.fetch_add(1, Ordering::Relaxed);
                match input["value"].as_i64().unwrap() {
                    1 => {} // Synthetic provider records that the change had no effect.
                    2 => {
                        // Independently observable effect, but unusable reply.
                        observed_effects.fetch_add(1, Ordering::Relaxed);
                    }
                    3 => tokio::time::sleep(Duration::from_secs(3)).await,
                    _ => unreachable!(),
                }
                Json(json!({"unqualified_response": true}))
            }
        }),
    );
    let (addr, ca, server) = serve_tls_fixture(provider).await;
    let cfg = json!({"routes":{"change":{"url":"https://providers.example.com/change","method":"POST","approval":"off",
        "provider_idempotency_key":true,"data_policy":{"request":{"value":[1,2,3]},"response":{"ok":[true]}}}},"agents":{"worker":["change"]}});
    let setup_key = "synthetic-uncertain-receipt-setup-only";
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
        .timeout(Duration::from_secs(1))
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
    let call = |id: &str, value: i32| {
        let r = Request::post("/v1/proxy/change")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .header(operations::HEADER, id);
        agent.clone().oneshot(
            r.body(Body::from(json!({"value":value}).to_string()))
                .unwrap(),
        )
    };
    let untouched = "fixture-uncertain-none";
    let applied = "fixture-uncertain-effect";
    let unknown = "fixture-uncertain-timeout";
    for (id, value) in [(untouched, 1), (applied, 2), (unknown, 3)] {
        assert_eq!(
            call(id, value).await.unwrap().status(),
            if value == 3 { 504 } else { 502 }
        );
        let retry = call(id, value).await.unwrap();
        assert_eq!(retry.status(), 409);
        let receipt = body(retry).await;
        assert_eq!(receipt["state"], "uncertain");
        assert!(receipt.get("evidence").is_none());
    }
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    assert_eq!(effects.load(Ordering::Relaxed), 1);

    let unresolved = body(
        api(
            &admin,
            "GET",
            "/v1/operations?state=uncertain",
            Some(&owner),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(unresolved["operations"].as_array().unwrap().len(), 3);
    let resolution_path = format!("/v1/operations/worker/{untouched}/resolution");
    assert_eq!(
        api(
            &admin,
            "POST",
            &resolution_path,
            Some(&owner),
            Some(json!({"applied":false,"evidence":""}))
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        api(
            &agent,
            "POST",
            &resolution_path,
            Some(&key),
            Some(json!({"applied":false,"evidence":"fixture/no-effect"}))
        )
        .await
        .status(),
        404
    );
    for (id, value, expected, evidence) in [
        (untouched, false, "confirmed_no_effect", "fixture/no-effect"),
        (applied, true, "confirmed_applied", "fixture/effect"),
    ] {
        let path = format!("/v1/operations/worker/{id}/resolution");
        assert_eq!(
            api(
                &admin,
                "POST",
                &path,
                Some(&owner),
                Some(json!({"applied":value,"evidence":evidence}))
            )
            .await
            .status(),
            204
        );
        // An opposite, later statement is not an authoritative correction.
        assert_eq!(
            api(
                &admin,
                "POST",
                &path,
                Some(&owner),
                Some(json!({"applied":!value,"evidence":"fixture/conflicting"}))
            )
            .await
            .status(),
            409
        );
        let retry = call(id, if value { 2 } else { 1 }).await.unwrap();
        assert_eq!(retry.status(), 409);
        let receipt = body(retry).await;
        assert_eq!(receipt["state"], expected);
        assert!(receipt.get("evidence").is_none());
    }
    // No independent evidence for the timed-out request; retain uncertainty.
    let unresolved = body(
        api(
            &admin,
            "GET",
            "/v1/operations?state=uncertain",
            Some(&owner),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(unresolved["operations"].as_array().unwrap().len(), 1);
    assert_eq!(unresolved["operations"][0]["id"], unknown);
    assert_eq!(call(unknown, 3).await.unwrap().status(), 409);
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    server.abort();
}
