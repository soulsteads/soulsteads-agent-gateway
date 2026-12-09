use super::*;

#[tokio::test]
async fn agent_modes_split_same_operation_without_bypassing_request_contract() {
    let (admin, agent, calls, _task) = fixture_with_agent_modes(None, None, true, true, true).await;
    let (automatic, _) = issue(&admin, "writer", &["write"], 90).await;
    let (supervised, _) = issue(&admin, "supervised", &["write"], 90).await;
    let denied = request(
        &admin,
        "POST",
        "/v1/keys",
        Some(ADMIN),
        Some(r#"{"agent":"restricted","routes":["write"],"ttl_seconds":90}"#),
    )
    .await;
    assert_eq!(denied.status(), 403);
    let body = r#"{"value":1}"#;
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&supervised),
            Some(body)
        )
        .await
        .status(),
        428
    );
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&automatic),
            Some(r#"{"value":1,"private":"synthetic"}"#)
        )
        .await
        .status(),
        422
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&automatic),
            Some(body)
        )
        .await
        .status(),
        200
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    for (key, required) in [(automatic, false), (supervised, true)] {
        let client = request(&agent, "GET", "/v1/client.py", Some(&key), None).await;
        let bytes = to_bytes(client.into_body(), 65536).await.unwrap();
        let source = std::str::from_utf8(&bytes).unwrap();
        let literal = source
            .lines()
            .find_map(|l| {
                l.strip_prefix("OPERATIONS = json.loads(")
                    .and_then(|l| l.strip_suffix(')'))
            })
            .unwrap();
        let json: String = serde_json::from_str(literal).unwrap();
        let ops: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(ops["write"]["approval_required"], required);
    }
}

#[tokio::test]
async fn auto_cannot_bypass_model_or_domain_checks() {
    let model = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for (domains, expected) in [
        (None, 503),
        (Some(json!({"deny":["write.example.com"]})), 403),
    ] {
        let (admin, agent, calls, _task) =
            fixture_with_agent_modes(Some(model.local_addr().unwrap()), domains, true, true, true)
                .await;
        let (key, _) = issue(&admin, "writer", &["write"], 90).await;
        let res = request(
            &agent,
            "POST",
            "/v1/proxy/write",
            Some(&key),
            Some(r#"{"value":1}"#),
        )
        .await;
        assert_eq!(res.status(), expected);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn invalid_auto_overrides_fail_closed() {
    let base = json!({"agent_modes":{"runner":{"write":"auto"}},"agents":{"runner":["write"]},
        "routes":{"write":{"method":"POST","url":"https://example.com/write","data_policy":{"request":{"op":["noop"]},"response":{"ok":[true]}}}}});
    for (path, value) in [
        ("/routes/write/approval", json!("required")),
        ("/routes/write/method", json!("DELETE")),
        (
            "/routes/write/data_policy",
            json!({"response":{"ok":[true]}}),
        ),
        (
            "/routes/write/data_policy",
            json!({"request":{"op":["noop"]}}),
        ),
        ("/agent_modes", json!({"unknown":{"write":"auto"}})),
        ("/agent_modes", json!({"runner":{"other":"auto"}})),
    ] {
        let mut cfg = base.clone();
        if path == "/routes/write/approval" {
            cfg["routes"]["write"]["approval"] = value;
        } else {
            *cfg.pointer_mut(path).unwrap() = value;
        }
        assert!(
            App::new(
                serde_json::from_value(cfg).unwrap(),
                ADMIN.as_bytes(),
                |_| None
            )
            .is_err(),
            "accepted {path}"
        );
    }
}
