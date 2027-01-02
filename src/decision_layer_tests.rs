use super::*;
use crate::provider_tests::serve_tls_fixture;

const BASE: &str = "/v1/decision-model";
const ANALYTICS: &str = "/v1/decision-model/analytics";

fn standalone() -> Value {
    let mut cfg = config(
        "unused",
        "http://127.0.0.1:1/v1/chat/completions",
        500,
        false,
    );
    cfg.as_object_mut().unwrap().remove("decision_model");
    cfg.as_object_mut().unwrap().remove("agent_reviews");
    cfg["routes"]["action"]
        .as_object_mut()
        .unwrap()
        .remove("review");
    cfg
}

#[tokio::test]
async fn local_scan_runs_without_a_model_and_approval_is_exact_and_single_use() {
    let mut cfg = standalone();
    cfg["routes"]["action"]["screening"] = json!({"pii":"approval"});
    cfg["routes"]["other"]["screening"] = json!({"pii":"audit"});
    let (app, upstream, task) = gateway_app(cfg, |_| None).await;
    let (admin, agent) = routers(app);
    let (key, _) = issue(&admin, "reviewed-agent", &["action", "other"], 90).await;
    let data = json!({"action":PII});
    let res = request(
        &agent,
        "POST",
        "/v1/proxy/action",
        Some(&key),
        Some(&data.to_string()),
    )
    .await;
    assert_eq!(res.status(), 428);
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
    let pending: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 512).await.unwrap()).unwrap();
    let id = pending["approval_id"].as_str().unwrap();
    assert_eq!(
        request(
            &admin,
            "POST",
            &format!("/v1/approvals/{id}"),
            Some(ADMIN),
            None
        )
        .await
        .status(),
        204
    );
    for (input, status) in [(SAFE, 403), (PII, 200), (PII, 403)] {
        let req = Request::builder()
            .method("POST")
            .uri("/v1/proxy/action")
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("gateway-approval", id)
            .body(Body::from(json!({"action":input}).to_string()))
            .unwrap();
        assert_eq!(agent.clone().oneshot(req).await.unwrap().status(), status);
    }
    assert_eq!(run(&agent, &key, "other", data).await, 200);
    assert_eq!(upstream.load(Ordering::Relaxed), 2);
    task.abort();
}

#[tokio::test]
async fn redaction_is_visible_to_both_review_and_destination_and_rechecks_contracts() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let classifier = Router::new().route(
        "/v1/decisions",
        post(move |Json(data): Json<Value>| async move {
            let proposed: Value = serde_json::from_str(data["input"].as_str().unwrap()).unwrap();
            assert_eq!(proposed["body"], r#"{"action":"[REDACTED]"}"#);
            assert!(!data.to_string().contains("alex@"));
            assert_eq!(seen.fetch_add(1, Ordering::Relaxed), 0);
            let answers: Vec<_> = data["questions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|q| json!({"name":q["name"],"type":"predicate","probability":0.0}))
                .collect();
            Json(json!({"answers":answers}))
        }),
    );
    let (addr, pem, model) = serve_tls_fixture(classifier).await;
    let endpoint = format!("https://localhost:{}/v1/decisions", addr.port());
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, pem).unwrap();
    for (action, permit, status) in [
        ("block", false, 403),
        ("redact", false, 422),
        ("redact", true, 200),
    ] {
        let mut cfg = config("review", &endpoint, 2000, false);
        cfg["routes"]["action"]["screening"] = json!({"pii":action});
        if permit {
            cfg["routes"]["action"]["data_policy"]["request"]["action"]
                .as_array_mut()
                .unwrap()
                .push(json!("[REDACTED]"));
        }
        let (mut app, _, task) = gateway_app(cfg, |name| match name {
            "GATEWAY_DECISION_API_ENDPOINT" => Some(endpoint.clone()),
            "GATEWAY_DECISION_API_CA_FILE" => Some(ca.to_str().unwrap().into()),
            _ => None,
        })
        .await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        Arc::get_mut(&mut app.routes)
            .unwrap()
            .get_mut("action")
            .unwrap()
            .url = format!("http://{addr}/").parse().unwrap();
        let count = calls.clone();
        let upstream = Router::new().route(
            "/",
            post(move |body: String| async move {
                assert_eq!(body, r#"{"action":"[REDACTED]"}"#);
                assert_eq!(count.fetch_add(1, Ordering::Relaxed), 1);
                Json(json!({"ok":true}))
            }),
        );
        let dispatch = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
        let (admin, agent) = routers(app);
        let (key, _) = issue(&admin, "reviewed-agent", &["action"], 90).await;
        assert_eq!(
            run(&agent, &key, "action", json!({"action":PII})).await,
            status
        );
        assert_eq!(calls.load(Ordering::Relaxed), if permit { 2 } else { 0 });
        task.abort();
        dispatch.abort();
    }
    model.abort();
}

#[tokio::test]
async fn local_only_and_first_stage_veto_never_contact_external_classifier() {
    let local = Arc::new(AtomicUsize::new(0));
    let external = Arc::new(AtomicUsize::new(0));
    let service = |count: Arc<AtomicUsize>, private: bool| {
        Router::new().route(
            "/v1/decisions",
            post(
                move |headers: HeaderMap, Json(data): Json<Value>| async move {
                    count.fetch_add(1, Ordering::Relaxed);
                    assert_eq!(
                        headers[header::AUTHORIZATION],
                        if private {
                            "Bearer local-key"
                        } else {
                            "Bearer external-key"
                        }
                    );
                    let input = data["input"].as_str().unwrap();
                    if !private {
                        assert!(!input.contains("alex@"));
                    }
                    let answers: Vec<_> = data["questions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|q| {
                            let score = match q["name"].as_str().unwrap() {
                                "pii" if input.contains("alex@") => 0.9,
                                "release" if input.contains(CONFIDENTIAL) => 0.3,
                                _ => 0.0,
                            };
                            json!({"name":q["name"],"type":"predicate","probability":score})
                        })
                        .collect();
                    Json(json!({"answers":answers}))
                },
            ),
        )
    };
    let (first, cert1, task1) = serve_tls_fixture(service(local.clone(), true)).await;
    let (last, cert2, task2) = serve_tls_fixture(service(external.clone(), false)).await;
    let dir = tempfile::tempdir().unwrap();
    let ca1 = dir.path().join("one.pem");
    let ca2 = dir.path().join("two.pem");
    std::fs::write(&ca1, cert1).unwrap();
    std::fs::write(&ca2, cert2).unwrap();
    let private = format!("https://localhost:{}/v1/decisions", first.port());
    let hosted = format!("https://localhost:{}/v1/decisions", last.port());
    let secrets = |name: &str| match name {
        "GATEWAY_DECISION_LOCAL_ENDPOINT" => Some(private.clone()),
        "GATEWAY_DECISION_LOCAL_KEY" => Some("local-key".into()),
        "GATEWAY_DECISION_LOCAL_CA_FILE" => Some(ca1.to_str().unwrap().into()),
        "GATEWAY_DECISION_API_ENDPOINT" => Some(hosted.clone()),
        "GATEWAY_DECISION_API_KEY" => Some("external-key".into()),
        "GATEWAY_DECISION_API_CA_FILE" => Some(ca2.to_str().unwrap().into()),
        "GATEWAY_UPSTREAM_FIXTURE" => Some(UPSTREAM_KEY.into()),
        _ => None,
    };
    let mut cfg = config("hosted", &hosted, 2000, false);
    cfg["routes"]["other"]["screening"] = json!({"local_only":true,"questions":[
        {"name":"release","instructions":"Is this an embargoed release?","threshold_percent":30,"action":"block"}]});
    assert!(
        App::new(
            serde_json::from_value(cfg.clone()).unwrap(),
            ADMIN.as_bytes(),
            secrets
        )
        .is_err()
    );
    cfg["decision_model"]["local_first"] = json!({"endpoint":private,"model":"private"});
    let (app, upstream, task) = gateway_app(cfg, secrets).await;
    let (admin, agent) = routers(app);
    let (key, _) = issue(&admin, "reviewed-agent", &["action", "other"], 90).await;
    for (route, input, status) in [
        ("action", PII, 403),
        ("other", CONFIDENTIAL, 403),
        ("other", SAFE, 200),
    ] {
        assert_eq!(
            run(&agent, &key, route, json!({"action":input})).await,
            status
        );
        assert_eq!(external.load(Ordering::Relaxed), 0);
    }
    assert_eq!(
        run(&agent, &key, "action", json!({"action":SAFE})).await,
        200
    );
    assert_eq!(local.load(Ordering::Relaxed), 4);
    assert_eq!(external.load(Ordering::Relaxed), 1);
    task1.abort();
    let _ = task1.await;
    assert_eq!(
        run(&agent, &key, "action", json!({"action":SAFE})).await,
        503
    );
    assert_eq!(external.load(Ordering::Relaxed), 1);
    assert_eq!(upstream.load(Ordering::Relaxed), 2);
    task2.abort();
    task.abort();
}

#[tokio::test]
async fn owner_consent_is_draft_bound_and_feedback_never_changes_policy() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("operators.sqlite");
    let (app, calls, task) = gateway_app(standalone(), |_| None).await;
    let (admin, agent) = routers(app.enable_accounts(&db).unwrap());
    let owner = managed_owner(&admin).await;
    let key = managed_key(&admin, &owner, "action").await;
    let (_, state) = admin_json(&admin, "GET", BASE, &owner, None).await;
    let mut draft = state["settings"].clone();
    draft["route_screening"]["action"] = json!({"pii":"block"});
    let (status, preview) = admin_json(
        &admin,
        "POST",
        &format!("{BASE}/preview"),
        &owner,
        Some(draft.clone()),
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["operations"].as_array().unwrap().len(), 2);
    assert_eq!(preview["operations"][0]["reviewers"], json!([]));
    let token = preview["consent_token"].as_str().unwrap();
    let apply = |doc: Value| {
        admin.clone().oneshot(
            Request::builder()
                .method("PUT")
                .uri(BASE)
                .header(header::AUTHORIZATION, format!("Bearer {owner}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("gateway-review-consent", token)
                .body(Body::from(doc.to_string()))
                .unwrap(),
        )
    };
    assert_eq!(
        admin_json(&admin, "PUT", BASE, &owner, Some(draft.clone()))
            .await
            .0,
        412
    );
    let mut different = draft.clone();
    different["route_screening"]["action"]["pii"] = json!("audit");
    assert_eq!(apply(different).await.unwrap().status(), 412);
    assert_eq!(apply(draft.clone()).await.unwrap().status(), 200);
    assert_eq!(apply(draft).await.unwrap().status(), 409);
    assert_eq!(
        admin_json(
            &admin,
            "POST",
            &format!("{BASE}/rollback/0"),
            &owner,
            Some(json!({"expected_revision":1}))
        )
        .await
        .0,
        412
    );
    assert_eq!(
        run(&agent, &key, "action", json!({"action":PII})).await,
        403
    );
    assert_eq!(
        admin_json(&admin, "GET", ANALYTICS, ADMIN, None).await.0,
        401
    );
    let (status, stats) = admin_json(&admin, "GET", ANALYTICS, &owner, None).await;
    assert_eq!(status, 200);
    assert_eq!(stats["detections"], 1);
    assert!(!stats.to_string().contains("alex@"));
    let feedback = json!({"request_id":stats["samples"][0]["request_id"],"stage":"scan","false_positive":true});
    assert_eq!(
        request(
            &admin,
            "PUT",
            ANALYTICS,
            Some(&owner),
            Some(&feedback.to_string())
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        admin_json(&admin, "GET", ANALYTICS, &owner, None).await.1["false_positives"],
        1
    );
    assert_eq!(
        run(&agent, &key, "action", json!({"action":PII})).await,
        403
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    drop(admin);
    drop(agent);
    let (restarted, _, second) = gateway_app(standalone(), |_| None).await;
    let restarted = restarted.enable_accounts(&db).unwrap();
    let active = restarted.decision_settings.snapshot().unwrap();
    assert!(
        active
            .screening("action", &restarted.routes["action"])
            .unwrap()
            .pii
            .is_some()
    );
    second.abort();
    task.abort();
}

#[tokio::test]
async fn reviewer_change_previews_every_recipient_and_preserves_file_restrictions() {
    let dir = tempfile::tempdir().unwrap();
    let local = "http://127.0.0.1:8000/v1/decisions";
    let hosted = "https://review.example.com/v1/decisions";
    let mut cfg = config("private", local, 500, false);
    cfg["routes"]["other"]["review"] = json!({"deny_on":["pii"]});
    cfg["routes"]["other"]["screening"] = json!({"local_only":true});
    let (app, _, task) = gateway_app(cfg, |name| {
        (name == "GATEWAY_DECISION_API_ENDPOINT").then(|| hosted.into())
    })
    .await;
    let (admin, _) = routers(
        app.enable_accounts(&dir.path().join("owners.sqlite"))
            .unwrap(),
    );
    let owner = managed_owner(&admin).await;
    let (_, state) = admin_json(&admin, "GET", BASE, &owner, None).await;
    let mut draft = state["settings"].clone();
    draft["decision_model"] = json!({"model":"cloud","endpoint":hosted,
        "local_first":state["settings"]["decision_model"]});
    let endpoint = format!("{BASE}/preview");
    let preview = |body| admin_json(&admin, "POST", &endpoint, &owner, Some(body));
    let (status, result) = preview(draft.clone()).await;
    assert_eq!(status, 200, "{result}");
    assert!(result["consent_token"].is_string());
    let changes = result["operations"].as_array().unwrap();
    assert_eq!(changes.len(), 3);
    for change in changes {
        let expected = if change["operation"] == "other" {
            json!([[local, "private"]])
        } else {
            json!([[local, "private"], [hosted, "cloud"]])
        };
        assert_eq!(change["reviewers"], expected);
    }
    let mut invalid = draft.clone();
    invalid["route_screening"]["other"] = json!({"local_only":false});
    assert_eq!(preview(invalid).await.0, 400);
    let mut invalid = draft.clone();
    invalid["decision_model"]["thresholds"] = json!({"pii":0});
    assert_eq!(preview(invalid).await.0, 400);
    let mut invalid = draft.clone();
    let q = json!({"name":"release","instructions":"Unreleased?", "threshold_percent":30,"action":"audit"});
    invalid["route_screening"]["action"] = json!({"questions":[q,q]});
    assert_eq!(preview(invalid).await.0, 400);
    draft["decision_model"]
        .as_object_mut()
        .unwrap()
        .remove("local_first");
    assert_eq!(preview(draft).await.0, 400);
    task.abort();
}

async fn save_draft(admin: &Router, owner: &str, draft: Value) -> Value {
    let (status, preview) = admin_json(
        admin,
        "POST",
        "/v1/decision-model/preview",
        owner,
        Some(draft.clone()),
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    if preview["test_required"] == true {
        let (_, test) = admin_json(
            admin,
            "POST",
            "/v1/decision-model/test",
            owner,
            Some(draft.clone()),
        )
        .await;
        assert_eq!(test["passed"], true, "{test}");
    }
    let req = Request::builder()
        .method("PUT")
        .uri(BASE)
        .header(header::AUTHORIZATION, format!("Bearer {owner}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            "gateway-review-consent",
            preview["consent_token"].as_str().unwrap(),
        )
        .body(Body::from(draft.to_string()))
        .unwrap();
    assert_eq!(admin.clone().oneshot(req).await.unwrap().status(), 200);
    preview
}

#[tokio::test]
async fn library_merges_fixed_and_named_rules_and_pins_destination() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = standalone();
    cfg["routes"]["action"]["screening"] = json!({"local_only":true});
    cfg["routes"]["action"]["data_policy"]["request"]["action"]
        .as_array_mut()
        .unwrap()
        .push(json!("Bearer INERT_FIXTURE_ONLY"));
    let (app, calls, task) = gateway_app(cfg, |_| None).await;
    let url = app.routes["action"].url.to_string();
    let (admin, agent) = routers(app.enable_accounts(&dir.path().join("db")).unwrap());
    let owner = managed_owner(&admin).await;
    let key = managed_key(&admin, &owner, "action").await;
    let (_, state) = admin_json(&admin, "GET", BASE, &owner, None).await;
    let mut draft = state["settings"].clone();
    draft["library"] = json!({
        "policies":[{"id":"private","direction":"outbound","screening":{"pii":"block"}},{"id":"credentials","direction":"outbound","block_credentials":true}],
        "bindings":[{"policy":"private","class":"public"},{"policy":"private","route":"other","agent":"reviewed-agent"},{"policy":"credentials","route":"action","agent":"reviewed-agent"}],
        "destinations":[{"route":"action","url":url,"method":"POST","class":"public"}]});
    for (path, value) in [
        ("/bindings/0/policy", "unknown"),
        ("/bindings/1/agent", "ordinary-agent"),
        ("/destinations/0/url", "https://example.org/"),
        ("/policies/0/direction", "future"),
        ("/policies/1/id", "private"),
    ] {
        let mut bad = draft.clone();
        *bad["library"].pointer_mut(path).unwrap() = json!(value);
        assert_eq!(
            admin_json(
                &admin,
                "POST",
                "/v1/decision-model/preview",
                &owner,
                Some(bad)
            )
            .await
            .0,
            400
        );
    }
    let preview = save_draft(&admin, &owner, draft).await;
    assert_eq!(preview["operations"].as_array().unwrap().len(), 3);
    let plan = &preview["operations"][1]["plan_after"];
    assert_eq!(plan["ids"], json!(["private", "credentials"]));
    assert_eq!(plan["screening"]["local_only"], true);
    for (value, status) in [(PII, 403), ("Bearer INERT_FIXTURE_ONLY", 403), (SAFE, 200)] {
        assert_eq!(
            run(&agent, &key, "action", json!({"action":value})).await,
            status
        );
    }
    let data = admin_json(&admin, "GET", ANALYTICS, &owner, None).await.1;
    assert_eq!(data["samples"][0]["stage"], "scan");
    assert_eq!(data["samples"][1]["stage"], "credentials");
    assert!(!data.to_string().contains("INERT_FIXTURE_ONLY"));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    task.abort();
}

#[test]
fn local_secret_markers_and_risk_bands_are_bounded() {
    use crate::decision::{Screening, credentials};
    for input in [
        r#"{"a":[{"api\u005fkey":"fixture","api_key":null}]}"#,
        r#"{"x":"Bearer INERT_FIXTURE_ONLY"}"#,
    ] {
        assert!(credentials(&input.to_owned().into()).unwrap());
    }
    assert!(!credentials(&r#"{"x":"password reset"}"#.to_owned().into()).unwrap());
    for (threshold, action, ok) in [
        (20, "block", false),
        (51, "audit", false),
        (75, "block", true),
    ] {
        let s:Screening=serde_json::from_value(json!({"questions":[{"name":"refund","instructions":"Promise?","threshold_percent":40,"action":"approval","bands":[{"threshold_percent":threshold,"action":action}]}]})).unwrap();
        assert_eq!(s.validate().is_ok(), ok);
    }
}

async fn local_decisions() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1/decisions", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let service = Router::new().route(
        "/v1/decisions",
        post(move |Json(data): Json<Value>| {
            let count = count.clone();
            async move {
                let input = data["input"].as_str().unwrap();
                let proposed: Value = serde_json::from_str(input).unwrap();
                if let Some(kind) = proposed.get("kind") {
                    count.fetch_add(1, Ordering::Relaxed);
                    assert!(!input.contains(UPSTREAM_KEY));
                    if kind == "specialist" {
                        assert!(proposed.get("destination").is_none());
                        if data["model"] == "metadata" {
                            assert!(proposed.get("body").is_none());
                            assert_eq!(proposed["operation"], "action");
                        } else {
                            assert!(proposed.get("operation").is_none());
                            assert!(proposed["body"].is_string());
                        }
                    }
                    if kind == "projected_response" {
                        assert_eq!(proposed["content"], r#"{"ok":true}"#);
                        assert!(proposed.get("destination").is_none());
                    }
                }
                let answers:Vec<_>=data["questions"].as_array().unwrap().iter().map(|q|{
                let name=q["name"].as_str().unwrap();
                let positive=match name{
                    "destructive"=>input.contains("permanently delete"),
                    "confidential"=>input.contains("confidential synthetic"),
                    "pii"=>input.contains("alex@"),
                    "injection"=>true,
                    "mismatch"=>input.contains("permanently delete"),
                    _=>false,
                };
                json!({"type":"predicate","name":name,"probability":if positive{0.99}else{0.0}})
            }).collect();
                Json(json!({"answers":answers}))
            }
        }),
    );
    (
        endpoint,
        calls,
        tokio::spawn(async move { axum::serve(listener, service).await.unwrap() }),
    )
}

#[tokio::test]
async fn queued_shadow_questions_require_a_current_grant_and_revision() {
    let (endpoint, calls, model) = local_decisions().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = standalone();
    cfg["decision_model"] = json!({"model":"private","endpoint":endpoint});
    let (app, _, upstream) = gateway_app(cfg, |_| None).await;
    let app = app.enable_accounts(&dir.path().join("db")).unwrap();
    let (admin, _) = routers(app.clone());
    let owner = managed_owner(&admin).await;
    let mut draft = admin_json(&admin, "GET", BASE, &owner, None).await.1["settings"].clone();
    draft["library"] = json!({"policies":[{"id":"candidate","direction":"shadow",
        "screening":{"questions":[{"name":"injection","instructions":"Unsafe instructions?",
        "threshold_percent":50,"action":"block"}]}}],"bindings":[{"route":"action","policy":"candidate"}]});
    save_draft(&admin, &owner, draft).await;
    let original = app.decision_settings.snapshot().unwrap();
    let key = managed_key(&admin, &owner, "action").await;
    let queue = |key: &str| {
        let app = app.clone();
        let fp = fingerprint(key.as_bytes());
        let (guard, done) = tokio::sync::oneshot::channel::<()>();
        let gateway = app.clone();
        app.decision_settings.compare(
            &original,
            ("reviewed-agent", "action"),
            &axum::body::Bytes::from_static(b"synthetic"),
            true,
            false,
            move || {
                let _keep_until_done = &guard;
                gateway.authorize_route(fp, "action").is_ok()
            },
        );
        done
    };
    // On this current-thread runtime the job cannot start until we yield.
    let done = queue(&key);
    app.keys
        .lock()
        .unwrap()
        .remove(&fingerprint(key.as_bytes()))
        .unwrap();
    assert!(done.await.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let valid = managed_key(&admin, &owner, "action").await;
    assert!(queue(&valid).await.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let mut changed = admin_json(&admin, "GET", BASE, &owner, None).await.1["settings"].clone();
    changed["library"]["policies"][0]["screening"]["questions"][0]["threshold_percent"] = json!(75);
    save_draft(&admin, &owner, changed).await;
    assert!(queue(&valid).await.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    model.abort();
    upstream.abort();
}

#[tokio::test]
async fn projected_reads_withhold_results_and_shadow_checks_never_change_dispatch() {
    let (endpoint, calls, model) = local_decisions().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = standalone();
    cfg["decision_model"] = json!({"model":"private","endpoint":endpoint});
    cfg["routes"]["other"]["method"] = json!("GET");
    cfg["routes"]["other"]["data_policy"]
        .as_object_mut()
        .unwrap()
        .remove("request");
    let (app, upstream, task) = gateway_app(cfg, |_| None).await;
    let (admin, agent) = routers(app.enable_accounts(&dir.path().join("db")).unwrap());
    let owner = managed_owner(&admin).await;
    let key = managed_key(&admin, &owner, "other").await;
    let action = managed_key(&admin, &owner, "action").await;
    let read = || request(&agent, "GET", "/v1/proxy/other", Some(&key), None);
    let (_, state) = admin_json(&admin, "GET", BASE, &owner, None).await;
    let mut draft = state["settings"].clone();
    draft["library"] = json!({"policies":[
        {"id":"safe-read","direction":"inbound","screening":{"questions":[{"name":"injection","instructions":"Unsafe instructions?","threshold_percent":50,"action":"block"}]}},
        {"id":"simulation","direction":"shadow","screening":{"pii":"block"}}
    ],"bindings":[{"route":"other","policy":"safe-read"},{"route":"action","policy":"simulation"}]});
    let mut bad = draft.clone();
    bad["library"]["bindings"][0]["route"] = json!("action");
    assert_eq!(
        admin_json(
            &admin,
            "POST",
            "/v1/decision-model/preview",
            &owner,
            Some(bad)
        )
        .await
        .0,
        400
    );
    for (index, rate) in [(0usize, 20), (1, 0), (1, 101)] {
        let mut bad = draft.clone();
        bad["library"]["policies"][index]["sample_percent"] = json!(rate);
        assert_eq!(
            admin_json(
                &admin,
                "POST",
                "/v1/decision-model/preview",
                &owner,
                Some(bad)
            )
            .await
            .0,
            400
        );
    }
    draft["library"]["policies"][1]["sample_percent"] = json!(100);
    let impact = save_draft(&admin, &owner, draft).await;
    assert!(
        impact["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["local_content"].is_array())
    );
    let blocked = read().await;
    assert_eq!(blocked.status(), 403);
    assert!(
        to_bytes(blocked.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        run(&agent, &action, "action", json!({"action":PII})).await,
        200
    );
    let comparison = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let data = admin_json(&admin, "GET", ANALYTICS, &owner, None).await.1;
            if !data["comparisons"][0].is_null() {
                break data["comparisons"][0].clone();
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(comparison["candidate"], "flagged");
    assert_eq!(comparison["active"], "admitted");
    assert!(!comparison.to_string().contains("alex@"));
    assert_eq!(comparison["detected"], true);
    for value in [true, false] {
        let feedback =
            json!({"request_id":comparison["request_id"],"stage":"shadow","false_positive":value});
        assert_eq!(
            request(
                &admin,
                "PUT",
                ANALYTICS,
                Some(&owner),
                Some(&feedback.to_string())
            )
            .await
            .status(),
            204
        );
        let data = admin_json(&admin, "GET", ANALYTICS, &owner, None).await.1;
        assert_eq!(data["comparisons"][0]["false_positive"], value);
        assert_eq!(data["false_positives"], 0);
    }
    let absent = json!({"request_id":"expired","stage":"shadow","false_positive":true});
    assert_eq!(
        request(
            &admin,
            "PUT",
            ANALYTICS,
            Some(&owner),
            Some(&absent.to_string())
        )
        .await
        .status(),
        404
    );
    let mut draft = admin_json(&admin, "GET", BASE, &owner, None).await.1["settings"].clone();
    draft["library"]["policies"][0]["screening"]["questions"][0]["action"] = json!("audit");
    save_draft(&admin, &owner, draft).await;
    assert_eq!(read().await.status(), 200);
    model.abort();
    let _ = model.await;
    assert_eq!(read().await.status(), 503);
    assert_eq!(upstream.load(Ordering::Relaxed), 4);
    task.abort();
}

#[tokio::test]
async fn held_sensitive_reads_require_current_authority_even_without_inbound_questions() {
    for withdraw in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = standalone();
        cfg["routes"]["other"]["method"] = json!("GET");
        cfg["routes"]["other"]["data_policy"]
            .as_object_mut()
            .unwrap()
            .remove("request");
        let (mut app, _, server) = gateway_app(cfg, |_| None).await;
        server.abort();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Arc::get_mut(&mut app.routes)
            .unwrap()
            .get_mut("other")
            .unwrap()
            .url = format!("http://{}/record", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (seen, resume) = (entered.clone(), release.clone());
        let service = Router::new().fallback(any(move || {
            let (seen, resume) = (seen.clone(), resume.clone());
            async move {
                // Admission protects response headers. A read body can remain
                // pending after that lock is released and policy edits resume.
                let stream = futures_util::stream::once(async move {
                    seen.notify_one();
                    resume.notified().await;
                    Ok::<_, std::convert::Infallible>(axum::body::Bytes::from_static(
                        br#"{"ok":true}"#,
                    ))
                });
                (
                    [(header::CONTENT_TYPE, "application/json")],
                    Body::from_stream(stream),
                )
            }
        }));
        let held = tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
        let app = app.enable_accounts(&dir.path().join("db")).unwrap();
        let (admin, agent) = routers(app.clone());
        let owner = managed_owner(&admin).await;
        let mut draft = admin_json(&admin, "GET", BASE, &owner, None).await.1["settings"].clone();
        draft["library"] = json!({"policies":[{"id":"read","direction":"intent","event":"sensitive_read"}],
            "bindings":[{"policy":"read","route":"other"}]});
        save_draft(&admin, &owner, draft).await;
        let (code, grant) = admin_json(&admin,"POST","/v1/keys",&owner,
            Some(json!({"agent":"reviewed-agent","routes":["other"],"ttl_seconds":90,"task":"synthetic"}))).await;
        assert_eq!(code, 201);
        let key = grant["key"].as_str().unwrap().to_owned();
        let fp = fingerprint(key.as_bytes());
        let pending = tokio::spawn(async move {
            request(&agent, "GET", "/v1/proxy/other", Some(&key), None).await
        });
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        if withdraw {
            app.keys.lock().unwrap().remove(&fp).unwrap();
        } else {
            let mut changed =
                admin_json(&admin, "GET", BASE, &owner, None).await.1["settings"].clone();
            changed["library"] = json!({"policies":[],"bindings":[]});
            save_draft(&admin, &owner, changed).await;
        }
        release.notify_one();
        let response = pending.await.unwrap();
        assert_eq!(response.status(), if withdraw { 401 } else { 409 });
        assert!(
            to_bytes(response.into_body(), 1024)
                .await
                .unwrap()
                .is_empty()
        );
        held.abort();
    }
}

#[tokio::test]
async fn task_scope_is_immutable_and_history_is_isolated_between_grants() {
    let (endpoint, calls, model) = local_decisions().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = standalone();
    cfg["decision_model"] = json!({"model":"private","endpoint":endpoint});
    cfg["routes"]["other"]["method"] = json!("GET");
    cfg["routes"]["other"]["data_policy"]
        .as_object_mut()
        .unwrap()
        .remove("request");
    cfg["routes"]["action"]["screening"] = json!({"pii":"approval"});
    let (app, upstream, server) = gateway_app(cfg, |_| None).await;
    let app = app.enable_accounts(&dir.path().join("db")).unwrap();
    let (admin, agent) = routers(app.clone());
    let owner = managed_owner(&admin).await;
    let mut draft = admin_json(&admin, "GET", BASE, &owner, None).await.1["settings"].clone();
    draft["library"] = json!({"policies":[
        {"id":"read","direction":"intent","event":"sensitive_read"},
        {"id":"transfer","direction":"intent","event":"export","screening":{"questions":[{"name":"mismatch","instructions":"Outside the trusted task?","action":"block","threshold_percent":50}]}}
    ],"bindings":[{"policy":"read","route":"other"},{"policy":"transfer","route":"action"}]});
    save_draft(&admin, &owner, draft).await;
    let plain = managed_key(&admin, &owner, "action").await;
    let issue = |routes: Value| {
        admin_json(
            &admin,
            "POST",
            "/v1/keys",
            &owner,
            Some(
                json!({"agent":"reviewed-agent","routes":routes,"ttl_seconds":90,"task":"private task fixture"}),
            ),
        )
    };
    let (_, first) = issue(json!(["action", "other"])).await;
    let (_, second) = issue(json!(["action"])).await;
    let one = first["key"].as_str().unwrap();
    let two = second["key"].as_str().unwrap();
    assert_eq!(
        run(&agent, &plain, "action", json!({"action":SAFE})).await,
        403
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/other", Some(two), None)
            .await
            .status(),
        403
    );
    assert_eq!(
        run(&agent, one, "action", json!({"action":DESTRUCTIVE})).await,
        403
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let lock = crate::task::Session::begin(&app, fingerprint(one.as_bytes()), 1, true).unwrap();
    assert_eq!(
        run(&agent, one, "action", json!({"action":SAFE})).await,
        409
    );
    drop(lock);
    let body = json!({"action": PII}).to_string();
    let pending = request(&agent, "POST", "/v1/proxy/action", Some(one), Some(&body)).await;
    assert_eq!(pending.status(), 428);
    let receipt: Value =
        serde_json::from_slice(&to_bytes(pending.into_body(), 1024).await.unwrap()).unwrap();
    let id = receipt["approval_id"].as_str().unwrap();
    assert_eq!(
        request(
            &admin,
            "POST",
            &format!("/v1/approvals/{id}"),
            Some(&owner),
            None
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        request(&agent, "GET", "/v1/proxy/other", Some(one), None)
            .await
            .status(),
        200
    );
    let previous = Request::builder()
        .method("POST")
        .uri("/v1/proxy/action")
        .header(header::AUTHORIZATION, format!("Bearer {one}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("gateway-approval", id)
        .body(Body::from(body))
        .unwrap();
    assert_eq!(agent.clone().oneshot(previous).await.unwrap().status(), 403);
    assert_eq!(
        run(&agent, one, "action", json!({"action":SAFE})).await,
        428
    );
    assert_eq!(
        run(&agent, two, "action", json!({"action":SAFE})).await,
        200
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 2);
    for path in [ANALYTICS, "/v1/console/inventory"] {
        assert!(
            !admin_json(&admin, "GET", path, &owner, None)
                .await
                .1
                .to_string()
                .contains("private task fixture")
        );
    }
    server.abort();
    model.abort();
}

#[tokio::test]
async fn specialists_receive_only_declared_inputs_and_stop_at_a_veto() {
    let (endpoint, calls, model) = local_decisions().await;
    let mut cfg = standalone();
    cfg["decision_model"] = json!({"model":"general","endpoint":endpoint});
    let dir = tempfile::tempdir().unwrap();
    let (app, upstream, server) = gateway_app(cfg, |_| None).await;
    let (admin, agent) = routers(app.enable_accounts(&dir.path().join("db")).unwrap());
    let owner = managed_owner(&admin).await;
    let key = managed_key(&admin, &owner, "action").await;
    let mut draft = admin_json(&admin, "GET", BASE, &owner, None).await.1["settings"].clone();
    draft["library"] = json!({
        "profiles":[
            {"id":"privacy","input":"body","reviewer":{"model":"privacy","endpoint":endpoint},"concurrency":2},
            {"id":"operation","input":"operation","reviewer":{"model":"metadata","endpoint":endpoint},"concurrency":1}],
        "policies":[
            {"id":"limit","direction":"outbound","specialist":"privacy","screening":{"questions":[{"name":"mismatch","instructions":"Destructive?","action":"block","threshold_percent":60}]}},
            {"id":"operation","direction":"outbound","specialist":"operation","screening":{"questions":[{"name":"operation","instructions":"Risky?","action":"approval","threshold_percent":40}]}}],
        "bindings":[{"route":"action","policy":"limit"},{"route":"action","policy":"operation"}]
    });
    for (path, value) in [
        ("/policies/1/specialist", "privacy"),
        ("/policies/1/specialist", "unknown"),
        ("/profiles/0/input", "cookies"),
        (
            "/profiles/0/reviewer/endpoint",
            "https://example.org/v1/decisions",
        ),
    ] {
        let mut invalid = draft.clone();
        *invalid["library"].pointer_mut(path).unwrap() = json!(value);
        assert_eq!(
            admin_json(
                &admin,
                "POST",
                "/v1/decision-model/preview",
                &owner,
                Some(invalid)
            )
            .await
            .0,
            400
        );
    }
    let preview = save_draft(&admin, &owner, draft).await;
    assert_eq!(
        preview["operations"][0]["plan_after"]["specialists"][0]["profile"]["input"],
        "body"
    );
    for (value, status, total) in [(DESTRUCTIVE, 403, 1), (SAFE, 200, 3)] {
        assert_eq!(
            run(&agent, &key, "action", json!({"action":value})).await,
            status
        );
        assert_eq!(calls.load(Ordering::Relaxed), total);
    }
    let activity = admin_json(&admin, "GET", ANALYTICS, &owner, None).await.1;
    assert_eq!(activity["samples"][0]["stage"], "specialist.privacy");
    assert_eq!(activity["samples"][2]["stage"], "specialist.operation");
    model.abort();
    let _ = model.await;
    assert_eq!(
        run(&agent, &key, "action", json!({"action":SAFE})).await,
        503
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    server.abort();
}
