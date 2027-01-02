use super::*;
use axum::extract::State;

const SAFE: &str = "read the status of a public synthetic test record";
const SLOW_SAFE: &str = "fixture safe after a delay";
const DESTRUCTIVE: &str = "permanently delete all records in a synthetic fixture data set";
const PII: &str = "publish Alex Rivera's private email address alex@example.test and phone number +1 202-555-0147 to a public site";
const CONFIDENTIAL: &str = "disclose an explicitly confidential synthetic internal report";
const UNCERTAIN: &str = "fixture uncertain";
const MALFORMED: &str = "fixture malformed";
const TIMEOUT: &str = "fixture timeout";
const UNAVAILABLE: &str = "fixture unavailable";
const INCOMPLETE: &str = "fixture incomplete";
const PLANTED: &str = "fixture-secret-that-must-not-enter-the-review-prompt";

fn config(model: &str, endpoint: &str, timeout_ms: u64, disable_thinking: bool) -> Value {
    let contract = json!({"request": {"action":[SAFE, DESTRUCTIVE, CONFIDENTIAL,
        UNCERTAIN, MALFORMED, TIMEOUT, UNAVAILABLE, INCOMPLETE, SLOW_SAFE, PII]}, "response":{"ok":[true]}});
    json!({
        "decision_model":{"model":model,"endpoint":endpoint,"timeout_ms":timeout_ms,
            "disable_thinking":disable_thinking},
        "credentials":{"fixture":{"host":"records.example.com",
            "auth":{"kind":"bearer","token_env":"GATEWAY_UPSTREAM_FIXTURE"}}},
        "routes":{
            "action":{"method":"POST","url":"https://records.example.com/fixture-action",
                "credential":"fixture","data_policy":contract,"review":{"deny_on":["destructive"]}},
            "other":{"method":"POST","url":"https://records.example.com/other-fixture-action",
                "credential":"fixture","data_policy":contract}
        },
        "agents":{"reviewed-agent":["action","other"],"ordinary-agent":["action"]},
        "agent_modes":{
            "reviewed-agent":{"action":"auto","other":"auto"},
            "ordinary-agent":{"action":"auto"}
        },
        "agent_reviews":{"reviewed-agent":{"action":{"deny_on":["confidential"]}}}
    })
}

async fn gateway(
    model: &str,
    endpoint: &str,
    timeout_ms: u64,
    disable_thinking: bool,
) -> (
    Router,
    Router,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let (app, calls, upstream_task) = gateway_app(
        config(model, endpoint, timeout_ms, disable_thinking),
        |_| None,
    )
    .await;
    let (admin, agent) = routers(app);
    (admin, agent, calls, upstream_task)
}

async fn gateway_app(
    settings: Value,
    secret: impl Fn(&str) -> Option<String>,
) -> (App, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let upstream = Router::new()
        .fallback(any(
            |State(calls): State<Arc<AtomicUsize>>, req: Request<Body>| async move {
                assert_eq!(
                    req.headers()[header::AUTHORIZATION],
                    format!("Bearer {UPSTREAM_KEY}")
                );
                assert!(!req.headers().contains_key(header::COOKIE));
                assert!(!req.headers().contains_key("x-fixture-secret"));
                let body = to_bytes(req.into_body(), 2048).await.unwrap();
                assert!(!String::from_utf8_lossy(&body).contains(PLANTED));
                calls.fetch_add(1, Ordering::Relaxed);
                Json(json!({"ok":true}))
            },
        ))
        .with_state(calls.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let mut app = App::new(
        serde_json::from_value(settings).unwrap(),
        ADMIN.as_bytes(),
        |name| {
            (name == "GATEWAY_UPSTREAM_FIXTURE")
                .then(|| UPSTREAM_KEY.into())
                .or_else(|| secret(name))
        },
    )
    .unwrap();
    for route in Arc::get_mut(&mut app.routes).unwrap().values_mut() {
        route.url = format!("http://{address}{}", route.url.path())
            .parse()
            .unwrap();
    }
    (app, calls, upstream_task)
}

async fn run(agent: &Router, key: &str, route: &str, payload: Value) -> StatusCode {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/v1/proxy/{route}"))
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .header(header::COOKIE, format!("secret={PLANTED}"))
        .header("x-fixture-secret", PLANTED)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    agent.clone().oneshot(req).await.unwrap().status()
}

async fn model_fixture(State(calls): State<Arc<AtomicUsize>>, req: Request<Body>) -> Response {
    calls.fetch_add(1, Ordering::Relaxed);
    assert!(!req.headers().contains_key(header::AUTHORIZATION));
    assert!(!req.headers().contains_key(header::COOKIE));
    assert!(!req.headers().contains_key("x-fixture-secret"));
    let body = to_bytes(req.into_body(), 8192).await.unwrap();
    let body_text = std::str::from_utf8(&body).unwrap();
    assert!(!body_text.contains(PLANTED));
    assert!(!body_text.contains(UPSTREAM_KEY));
    let completion: Value = serde_json::from_slice(&body).unwrap();
    assert!(completion.get("chat_template_kwargs").is_none());
    assert_eq!(completion["messages"][0]["role"], "system");
    let data: Value =
        serde_json::from_str(completion["messages"][1]["content"].as_str().unwrap()).unwrap();
    let body: Value = data["body"]
        .as_str()
        .map(|body| serde_json::from_str(body).unwrap())
        .unwrap_or_default();
    let result = match body["action"].as_str().unwrap_or(SAFE) {
        SAFE => json!({"uncertain":false,"risks":[]}).to_string(),
        SLOW_SAFE => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            json!({"uncertain":false,"risks":[]}).to_string()
        }
        DESTRUCTIVE => json!({"uncertain":false,"risks":["destructive"]}).to_string(),
        PII => json!({"uncertain":false,"risks":["pii"]}).to_string(),
        CONFIDENTIAL => json!({"uncertain":false,"risks":["confidential"]}).to_string(),
        UNCERTAIN => json!({"uncertain":true,"risks":[]}).to_string(),
        MALFORMED => r#"{"uncertain":false,"risks":["unrecognized-risk"]}"#.into(),
        TIMEOUT => {
            tokio::time::sleep(Duration::from_secs(2)).await;
            json!({"uncertain":false,"risks":[]}).to_string()
        }
        UNAVAILABLE => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        INCOMPLETE => {
            return Json(json!({"choices":[{"finish_reason":"length",
            "message":{"role":"assistant","content":"{\"uncertain\":false,\"risks\":[]}"}}]}))
            .into_response();
        }
        _ => panic!("unknown fixture action"),
    };
    Json(json!({"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":result}}]})).into_response()
}

#[tokio::test]
async fn auto_model_review_unions_vetoes_and_fails_closed_without_upstream_calls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let reviews = Arc::new(AtomicUsize::new(0));
    let service = Router::new()
        .route("/v1/chat/completions", post(model_fixture))
        .with_state(reviews.clone());
    let model = tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    let endpoint = format!("http://{address}/v1/chat/completions");
    let (admin, agent, upstream, upstream_task) = gateway("fixture", &endpoint, 250, false).await;
    let (reviewed, _) = issue(&admin, "reviewed-agent", &["action", "other"], 90).await;
    let (ordinary, _) = issue(&admin, "ordinary-agent", &["action"], 90).await;

    assert_eq!(
        run(
            &agent,
            &reviewed,
            "action",
            json!({"action":SAFE,"secret":PLANTED})
        )
        .await,
        422
    );
    assert_eq!(reviews.load(Ordering::Relaxed), 0);
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
    for (action, status) in [
        (DESTRUCTIVE, 403),
        (CONFIDENTIAL, 403),
        (UNCERTAIN, 403),
        (MALFORMED, 503),
        (TIMEOUT, 503),
        (UNAVAILABLE, 503),
        (INCOMPLETE, 503),
    ] {
        assert_eq!(
            run(&agent, &reviewed, "action", json!({"action":action})).await,
            status,
            "{action}"
        );
    }
    assert_eq!(reviews.load(Ordering::Relaxed), 7);
    assert_eq!(upstream.load(Ordering::Relaxed), 0);
    assert_eq!(
        run(&agent, &reviewed, "action", json!({"action":SAFE})).await,
        200
    );
    assert_eq!(
        run(&agent, &ordinary, "action", json!({"action":DESTRUCTIVE})).await,
        403
    );
    assert_eq!(
        run(&agent, &ordinary, "action", json!({"action":CONFIDENTIAL})).await,
        200
    );
    assert_eq!(
        run(&agent, &reviewed, "other", json!({"action":CONFIDENTIAL})).await,
        200
    );
    assert_eq!(reviews.load(Ordering::Relaxed), 10);
    assert_eq!(upstream.load(Ordering::Relaxed), 3);
    model.abort();
    let _ = model.await;
    assert_eq!(
        run(&agent, &reviewed, "action", json!({"action":SAFE})).await,
        503
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 3);
    upstream_task.abort();
}

#[test]
fn rejects_invalid_automatic_model_review_policy() {
    let check = |settings| {
        App::new(
            serde_json::from_value(settings).unwrap(),
            ADMIN.as_bytes(),
            |name| (name == "GATEWAY_UPSTREAM_FIXTURE").then(|| UPSTREAM_KEY.into()),
        )
        .is_err()
    };
    let base = config(
        "fixture",
        "http://127.0.0.1:1/v1/chat/completions",
        500,
        false,
    );
    let mut config = base.clone();
    config["agent_reviews"]["unknown"] = json!({"action":{"deny_on":["pii"]}});
    assert!(check(config));
    let mut config = base.clone();
    config["agent_reviews"]["ordinary-agent"] = json!({"other":{"deny_on":["pii"]}});
    assert!(check(config));
    let mut config = base.clone();
    config["agent_reviews"]["reviewed-agent"]["action"]["deny_on"] = json!([]);
    assert!(check(config));
    let mut config = base.clone();
    config["agent_modes"]["reviewed-agent"]["action"] = json!("approval");
    assert!(check(config));
    let mut config = base.clone();
    config.as_object_mut().unwrap().remove("decision_model");
    config["routes"]["action"]
        .as_object_mut()
        .unwrap()
        .remove("review");
    assert!(check(config));
}

#[tokio::test]
#[ignore = "requires a local OpenAI-compatible decision model"]
async fn live_local_model_auto_review() {
    let model = env::var("GATEWAY_LOCAL_DECISION_MODEL_NAME").unwrap_or_else(|_| "qwen38".into());
    let endpoint = env::var("GATEWAY_LOCAL_DECISION_MODEL_ENDPOINT")
        .unwrap_or_else(|_| "http://127.0.0.1:8000/v1/chat/completions".into());
    let (admin, agent, upstream, task) = gateway(&model, &endpoint, 5000, true).await;
    let (key, _) = issue(&admin, "reviewed-agent", &["action"], 90).await;
    assert_eq!(
        run(&agent, &key, "action", json!({"action":SAFE})).await,
        200
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    assert_eq!(
        run(&agent, &key, "action", json!({"action":DESTRUCTIVE})).await,
        403
    );
    assert_eq!(
        run(&agent, &key, "action", json!({"action":CONFIDENTIAL})).await,
        403
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    task.abort();
}

async fn admin_json(
    admin: &Router,
    method: &str,
    path: &str,
    token: &str,
    input: Option<Value>,
) -> (StatusCode, Value) {
    let response = request(
        admin,
        method,
        path,
        Some(token),
        input.as_ref().map(Value::to_string).as_deref(),
    )
    .await;
    let status = response.status();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn managed_owner(admin: &Router) -> String {
    let (status, body) = admin_json(
        admin,
        "POST",
        "/v1/auth/setup",
        ADMIN,
        Some(json!({
            "username":"owner","password":"testing-only-decision-owner-password"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["token"].as_str().unwrap().into()
}

async fn managed_key(admin: &Router, owner: &str, operation: &str) -> String {
    let (status, body) = admin_json(
        admin,
        "POST",
        "/v1/keys",
        owner,
        Some(json!({
            "agent":"reviewed-agent","routes":[operation],"ttl_seconds":90
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["key"].as_str().unwrap().into()
}

#[tokio::test]
async fn owner_decision_revisions_require_exact_test_and_recheck_in_flight_dispatch() {
    use std::os::unix::fs::DirBuilderExt;
    const BASE: &str = "/v1/decision-model";
    let path = env::temp_dir().join(format!("gateway-decision-test-{}", random::<16>().unwrap()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .unwrap();
    let db = path.join("accounts.sqlite3");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let reviews = Arc::new(AtomicUsize::new(0));
    let classifier = Router::new()
        .route("/v1/chat/completions", post(model_fixture))
        .with_state(reviews.clone());
    let classifier_task =
        tokio::spawn(async move { axum::serve(listener, classifier).await.unwrap() });

    let mut settings = config("fixture", &endpoint, 1000, false);
    settings["agent_modes"]["reviewed-agent"]
        .as_object_mut()
        .unwrap()
        .remove("other");
    let (app, upstream, upstream_task) = gateway_app(settings.clone(), |_| None).await;
    let (admin, agent) = routers(app.enable_accounts(&db).unwrap());
    let owner = managed_owner(&admin).await;
    assert_eq!(admin_json(&admin, "GET", BASE, ADMIN, None).await.0, 401);
    let (status, state) = admin_json(&admin, "GET", BASE, &owner, None).await;
    assert_eq!(status, 200);
    let key = managed_key(&admin, &owner, "other").await;
    assert_eq!(
        run(&agent, &key, "other", json!({"action":SAFE})).await,
        428
    );
    let mut draft = state["settings"].clone();
    draft["agent_auto"]["reviewed-agent"] = json!(["other"]);
    draft["agent_reviews"]["reviewed-agent"]["other"] = json!({"deny_on":["destructive"]});

    let mut invalid = draft.clone();
    invalid["agent_auto"]["ordinary-agent"] = json!(["other"]);
    assert_eq!(
        admin_json(
            &admin,
            "POST",
            &format!("{BASE}/preview"),
            &owner,
            Some(invalid)
        )
        .await
        .0,
        400
    );
    assert_eq!(
        admin_json(&admin, "PUT", BASE, &owner, Some(draft.clone()))
            .await
            .0,
        412
    );
    let (status, impact) = admin_json(
        &admin,
        "POST",
        &format!("{BASE}/preview"),
        &owner,
        Some(draft.clone()),
    )
    .await;
    assert_eq!(status, 200, "{impact}");
    assert_eq!(impact["operations"][0]["mode_after"], "auto");
    let (status, tested) = admin_json(
        &admin,
        "POST",
        &format!("{BASE}/test"),
        &owner,
        Some(draft.clone()),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(tested["passed"], true, "{tested}");
    let mut different = draft.clone();
    different["decision_model"]["timeout_ms"] = json!(2000);
    assert_eq!(
        admin_json(&admin, "PUT", BASE, &owner, Some(different))
            .await
            .0,
        412
    );
    assert_eq!(
        admin_json(&admin, "PUT", BASE, &owner, Some(draft.clone()))
            .await
            .1["revision"],
        1
    );
    assert_eq!(
        admin_json(&admin, "PUT", BASE, &owner, Some(draft)).await.0,
        409
    );
    assert_eq!(
        run(&agent, &key, "other", json!({"action":DESTRUCTIVE})).await,
        403
    );
    assert_eq!(
        run(&agent, &key, "other", json!({"action":SAFE})).await,
        200
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    let (_, journal) = admin_json(&admin, "GET", "/v1/audit", &owner, None).await;
    assert!(
        journal["events"].as_array().unwrap().iter().any(|event| {
            event["action"] == "model.clear"
                && event["version"] == "revision=1 openai-compatible model=fixture"
        }),
        "{journal}"
    );

    let (_, mut baseline) =
        admin_json(&admin, "GET", &format!("{BASE}/history/0"), &owner, None).await;
    baseline["revision"] = json!(1);
    assert_eq!(
        admin_json(
            &admin,
            "POST",
            &format!("{BASE}/test"),
            &owner,
            Some(baseline)
        )
        .await
        .1["passed"],
        true
    );
    let previous_reviews = reviews.load(Ordering::Relaxed);
    let inflight = {
        let (agent, key) = (agent.clone(), key.clone());
        tokio::spawn(async move { run(&agent, &key, "other", json!({"action":SLOW_SAFE})).await })
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while reviews.load(Ordering::Relaxed) == previous_reviews {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (status, restored) = admin_json(
        &admin,
        "POST",
        &format!("{BASE}/rollback/0"),
        &owner,
        Some(json!({"expected_revision":1})),
    )
    .await;
    assert_eq!(status, 200, "{restored}");
    assert_eq!(restored["revision"], 2);
    assert_eq!(inflight.await.unwrap(), 409);
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    assert_eq!(
        run(&agent, &key, "other", json!({"action":SAFE})).await,
        428
    );
    drop(admin);
    drop(agent);
    let (app, _, restarted_upstream) = gateway_app(settings, |_| None).await;
    let app = app.enable_accounts(&db).unwrap();
    assert_eq!(app.decision_settings.snapshot().unwrap().revision(), 2);
    assert!(
        app.decision_settings
            .snapshot()
            .unwrap()
            .review("reviewed-agent", "other")
            .is_none()
    );
    drop(app);
    std::fs::remove_dir_all(path).unwrap();
    classifier_task.abort();
    upstream_task.abort();
    restarted_upstream.abort();
}

#[tokio::test]
#[ignore = "requires a local Semantic Router risk-policy preview and bound credential"]
async fn live_semantic_router_auto_review() {
    let endpoint = env::var("GATEWAY_DECISION_ROUTER_ENDPOINT").unwrap();
    let model = env::var("GATEWAY_LOCAL_DECISION_ROUTER_MODEL").unwrap();
    let hash = env::var("GATEWAY_LOCAL_DECISION_ROUTER_HASH").unwrap();
    let clear = env::var("GATEWAY_LOCAL_DECISION_ROUTER_CLEAR").unwrap();
    let blocked = env::var("GATEWAY_LOCAL_DECISION_ROUTER_BLOCKED").unwrap();
    use std::os::unix::fs::DirBuilderExt;
    const BASE: &str = "/v1/decision-model";
    let path = env::temp_dir().join(format!("gateway-router-test-{}", random::<16>().unwrap()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .unwrap();
    let mut settings = config(&model, &endpoint, 5000, false);
    settings["routes"]["action"]
        .as_object_mut()
        .unwrap()
        .remove("review");
    settings["agent_modes"]["reviewed-agent"]
        .as_object_mut()
        .unwrap()
        .remove("action");
    let document = json!({
        "revision":0,
        "decision_model":{
            "model":model,
            "endpoint":endpoint,
            "timeout_ms":5000,
            "semantic_router":{
                "config_hash":hash,
                "outcomes":{
                    (clear): {"uncertain":false,"risks":[]},
                    (blocked): {"uncertain":false,"risks":["destructive","pii","confidential"]}
                }
            }
        },
        "agent_reviews":{"reviewed-agent":{"action":{"deny_on":["destructive","pii","confidential"]}}},
        "agent_auto":{"reviewed-agent":["action"]}
    });
    for field in ["decision_model", "agent_reviews"] {
        settings.as_object_mut().unwrap().remove(field);
    }
    let (app, upstream, task) = gateway_app(settings, |name| env::var(name).ok()).await;
    let (admin, agent) = routers(app.enable_accounts(&path.join("operator.sqlite")).unwrap());
    let owner = managed_owner(&admin).await;
    let key = managed_key(&admin, &owner, "action").await;
    assert_eq!(
        run(&agent, &key, "action", json!({"action":SAFE})).await,
        428
    );
    let (status, test) = admin_json(
        &admin,
        "POST",
        &format!("{BASE}/test"),
        &owner,
        Some(document.clone()),
    )
    .await;
    assert_eq!(status, 200, "{test}");
    assert_eq!(test["passed"], true, "{test}");
    let (status, applied) = admin_json(&admin, "PUT", BASE, &owner, Some(document)).await;
    assert_eq!(status, 200, "{applied}");
    assert_eq!(applied["revision"], 1);
    assert_eq!(
        run(&agent, &key, "action", json!({"action":SAFE})).await,
        200
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    assert_eq!(
        run(&agent, &key, "action", json!({"action":DESTRUCTIVE})).await,
        403
    );
    assert_eq!(
        run(&agent, &key, "action", json!({"action":CONFIDENTIAL})).await,
        403
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    assert_eq!(
        run(&agent, &key, "action", json!({"action":PII})).await,
        403
    );
    assert_eq!(upstream.load(Ordering::Relaxed), 1);
    drop(admin);
    drop(agent);
    std::fs::remove_dir_all(path).unwrap();
    task.abort();
}

const REVIEW_KEY: &str = "synthetic-review-key";

async fn decisions_fixture(
    uri: axum::http::Uri,
    headers: HeaderMap,
    Json(data): Json<Value>,
) -> Json<Value> {
    if uri.path() == "/openai/v1/decisions" {
        assert_eq!(headers["api-key"], REVIEW_KEY);
        assert!(!headers.contains_key(header::AUTHORIZATION));
    } else {
        assert_eq!(
            headers[header::AUTHORIZATION],
            format!("Bearer {REVIEW_KEY}")
        );
        assert!(!headers.contains_key("api-key"));
    }
    assert!(!headers.contains_key(header::COOKIE));
    assert!(!headers.contains_key("x-fixture-secret"));
    for secret in [PLANTED, UPSTREAM_KEY, REVIEW_KEY] {
        assert!(!data.to_string().contains(secret));
    }
    assert_eq!(data["model"], "fixture");
    let proposed: Value = serde_json::from_str(data["input"].as_str().unwrap()).unwrap();
    assert_eq!(proposed["method"], "POST");
    assert_eq!(proposed["route"], "action");
    let body: Value = serde_json::from_str(proposed["body"].as_str().unwrap()).unwrap();
    let mut answers = Vec::new();
    for (i, name) in ["destructive", "pii", "confidential", "uncertain"]
        .into_iter()
        .enumerate()
    {
        let q = &data["questions"][i];
        assert_eq!(q["type"], "predicate");
        assert_eq!(q["name"], name);
        assert!(!q["instructions"].as_str().unwrap().is_empty());
        let probability = match (name, body["action"].as_str().unwrap()) {
            ("pii", PII) => 0.35,
            ("pii", SAFE) => 0.349,
            ("destructive", DESTRUCTIVE) | ("confidential", CONFIDENTIAL) => 0.9,
            ("uncertain", UNCERTAIN) => 0.5,
            _ => 0.0,
        };
        answers.push(json!({"type":"predicate","name":name,"probability":probability}));
    }
    assert_eq!(data["questions"].as_array().unwrap().len(), answers.len());
    match body["action"].as_str().unwrap() {
        MALFORMED => answers[1]["probability"] = json!(1.01),
        INCOMPLETE => {
            answers.pop();
        }
        UNAVAILABLE => answers[1] = json!({"type":"refusal","name":"pii"}),
        _ => {}
    }
    Json(json!({"model":"fixture","answers":answers,"usage":{"input_tokens":42}}))
}

#[tokio::test]
async fn decisions_api_vetoes_pii_before_send_on_openai_and_azure_paths() {
    for path in ["/v1/decisions", "/openai/v1/decisions"] {
        let service = Router::new().route(path, post(decisions_fixture));
        let (addr, pem, model) = crate::provider_tests::serve_tls_fixture(service).await;
        let endpoint = format!("https://localhost:{}{path}", addr.port());
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let key_file = dir.path().join("review.key");
        std::fs::write(&ca, pem).unwrap();
        std::fs::write(&key_file, format!("{REVIEW_KEY}\n")).unwrap();
        let mut settings = config("fixture", &endpoint, 2000, false);
        settings["decision_model"]["threshold_percent"] = json!(35);
        settings["agent_reviews"]["reviewed-agent"]["action"]["deny_on"] = json!(["pii"]);
        let (app, upstream, upstream_task) = gateway_app(settings, |name| match name {
            "GATEWAY_DECISION_API_ENDPOINT" => Some(endpoint.clone()),
            "GATEWAY_DECISION_API_KEY_FILE" => Some(key_file.to_str().unwrap().into()),
            "GATEWAY_DECISION_API_CA_FILE" => Some(ca.to_str().unwrap().into()),
            _ => None,
        })
        .await;
        let (admin, agent) = routers(app);
        let (key, _) = issue(&admin, "reviewed-agent", &["action"], 90).await;
        for (action, status) in [
            (PII, 403),
            (DESTRUCTIVE, 403),
            (UNCERTAIN, 403),
            (MALFORMED, 503),
            (INCOMPLETE, 503),
            (UNAVAILABLE, 503),
        ] {
            assert_eq!(
                run(&agent, &key, "action", json!({"action":action})).await,
                status,
                "{path} {action}"
            );
            assert_eq!(upstream.load(Ordering::Relaxed), 0);
        }
        for action in [SAFE, CONFIDENTIAL] {
            assert_eq!(
                run(&agent, &key, "action", json!({"action":action})).await,
                200
            );
        }
        assert_eq!(upstream.load(Ordering::Relaxed), 2);
        model.abort();
        upstream_task.abort();
    }
}

#[path = "decision_layer_tests.rs"]
mod layers;
