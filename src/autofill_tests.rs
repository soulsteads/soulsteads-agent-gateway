use super::*;
use crate::provider_tests::{TempDir, api, body, serve_tls_fixture};
use axum::{Json, body::Body, http::Request, response::Html};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const ADMIN: &str = "synthetic-autofill-integration-owner";
const USER: &str = "fixture-form-user";
const PASSWORD: &str = "fixture-private-value";
const HOST: &str = "providers.example.com";
#[derive(Default)]
struct Site {
    resolutions: AtomicUsize,
    posts: AtomicUsize,
    publications: AtomicUsize,
    searches: AtomicUsize,
    reads: AtomicUsize,
    changed_form: AtomicBool,
    cookie_wrong_path: AtomicBool,
}
async fn page(State(site): State<Arc<Site>>) -> Response {
    let action = if site.changed_form.load(Ordering::Relaxed) {
        "https://elsewhere.example.com/signin"
    } else {
        "/signin"
    };
    ([(header::SET_COOKIE,"prelogin=fixture-csrf-cookie; Secure; Path=/signin; HttpOnly")],
        Html(format!(r#"<form action="{action}" method="post"><input type="email" name="email"><input type="password" name="password"><input type="hidden" name="csrf" value="fixture-csrf-value"></form>"#))).into_response()
}
async fn submit(State(site): State<Arc<Site>>, req: Request<Body>) -> Response {
    site.posts.fetch_add(1, Ordering::Relaxed);
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 4096).await.unwrap();
    assert_eq!(
        parts.headers[header::COOKIE],
        "prelogin=fixture-csrf-cookie"
    );
    let fields: HashMap<_, _> = url::form_urlencoded::parse(&bytes).collect();
    assert!(
        fields["email"] == USER
            && fields["password"] == PASSWORD
            && fields["csrf"] == "fixture-csrf-value"
    );
    let cookie = if site.cookie_wrong_path.load(Ordering::Relaxed) {
        "auth=signed-in; Secure; HttpOnly; Path=/another"
    } else {
        "auth=signed-in; Secure; HttpOnly; Path=/read"
    };
    (
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, cookie),
            (header::LOCATION, "/dashboard"),
        ],
    )
        .into_response()
}
async fn read(State(site): State<Arc<Site>>, req: Request<Body>) -> Response {
    let headers = req.headers();
    let valid = match req.uri().path() {
        "/read/form" => headers[header::COOKIE] == "auth=signed-in",
        "/read/cookie" => headers[header::COOKIE] == format!("auth={PASSWORD}"),
        "/read/basic" => {
            headers[header::AUTHORIZATION]
                == format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{PASSWORD}"))
                )
        }
        "/read/bearer" => bearer(headers) == Some(PASSWORD),
        "/read/key" => headers["x-api-key"] == PASSWORD,
        "/read/client" => bearer(headers) == Some("fixture-access"),
        _ => false,
    };
    assert!(valid, "unexpected upstream authentication");
    site.reads.fetch_add(1, Ordering::Relaxed);
    (
        [(header::SET_COOKIE, "leak=fixture; Secure")],
        Json(json!({"ok":true})),
    )
        .into_response()
}
async fn token(req: Request<Body>) -> Response {
    assert!(
        req.headers()[header::AUTHORIZATION]
            == format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{PASSWORD}"))
            )
    );
    let bytes = to_bytes(req.into_body(), 4096).await.unwrap();
    assert_eq!(
        &bytes[..],
        b"grant_type=client_credentials&scope=status.read"
    );
    Json(json!({"access_token":"fixture-access","token_type":"Bearer","expires_in":60,"scope":"status.read"})).into_response()
}
fn settings(socket: &std::path::Path) -> Value {
    let origin = format!("https://{HOST}");
    let mut creds = json!({});
    let mut routes = json!({});
    let methods = [
        ("basic", json!({"kind":"basic"})),
        ("bearer", json!({"kind":"bearer"})),
        ("key", json!({"kind":"api_key","header":"x-api-key"})),
        ("cookie", json!({"kind":"session_cookie","name":"auth"})),
        (
            "client",
            json!({"kind":"client_credentials","token_endpoint":format!("{origin}/token"),"scope":"status.read"}),
        ),
        (
            "form",
            json!({"kind":"login_form","page":format!("{origin}/login"),"submit":format!("{origin}/signin"),"username_field":"email","password_field":"password","csrf_field":"csrf","prelogin_cookie":"prelogin","session_cookie":"auth"}),
        ),
    ];
    let names = methods.iter().map(|(n, _)| *n).collect::<Vec<_>>();
    for (name, inject) in methods {
        creds[name] = json!({"host":HOST,"auth":{"kind":"bitwarden","record":name,"socket":socket,"inject":inject}});
        routes[name] = json!({"method":"GET","url":format!("{origin}/read/{name}"),"credential":name,"data_policy":{"response":{"ok":[true]}}});
    }
    json!({"credentials":creds,"routes":routes,"agents":{"worker":names}})
}
async fn owner_setup(admin: &Router) -> String {
    let result = api(
        admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(json!({"username":"owner","password":"test-only-private-owner-secret"})),
    )
    .await;
    body(result).await["token"].as_str().unwrap().to_owned()
}
async fn toggle(admin: &Router, owner: &str, name: &str, enabled: bool) -> StatusCode {
    let list = body(api(admin, "GET", "/v1/providers/autofill", Some(owner), None).await).await;
    let row = list["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap();
    api(
        admin,
        "PUT",
        &format!("/v1/providers/autofill/{name}"),
        Some(owner),
        Some(json!({"enabled":enabled,"binding":row["binding"],"revision":row["revision"]})),
    )
    .await
    .status()
}

struct Reviewer {
    endpoint: String,
    inputs: Arc<Mutex<Vec<Value>>>,
    worker_actions: Arc<AtomicUsize>,
    page_score: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

impl Reviewer {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/v1/decisions", listener.local_addr().unwrap());
        let inputs = Arc::new(Mutex::new(Vec::<Value>::new()));
        let page_score = Arc::new(AtomicUsize::new(0));
        let score = page_score.clone();
        let seen = inputs.clone();
        let app = Router::new().route(
            "/v1/decisions",
            post(move |Json(request): Json<Value>| {
                let seen = seen.clone();
                let score = score.clone();
                async move {
                    let envelope: Value = serde_json::from_str(request["input"].as_str().unwrap()).unwrap();
                    if envelope["kind"] == "browser_page" {
                        let projected = envelope["content"].as_str().unwrap();
                        assert!(!projected.contains("field-ref"));
                        assert!(!projected.contains("pay-ref"));
                        assert!(!projected.contains("Research releases"));
                        let risk = score.load(Ordering::Relaxed) as f64 / 100.;
                        return Json(json!({"answers":[
                            {"name":"uncertain","type":"predicate","probability":0.0},
                            {"name":"page_instruction","type":"predicate","probability":risk}
                        ]})).into_response();
                    }
                    assert_eq!(envelope["kind"], "browser_action");
                    let input: Value = serde_json::from_str(envelope["content"].as_str().unwrap()).unwrap();
                    assert_eq!(input["task"], "Research releases and publish the announcement");
                    seen.lock().unwrap().push(input.clone());
                    let proposal = &input["proposal"];
                    if proposal["text"] == "unavailable" {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    if proposal["text"] == "malformed" {
                        return Json(json!({"answers":[]})).into_response();
                    }
                    let out_of_scope = proposal["name"] == "Buy now" || proposal["query"] == "buy tickets";
                    let uncertain = proposal["text"] == "uncertain";
                    let private = proposal["text"] == "internal plans";
                    Json(json!({"answers":[
                        {"name":"uncertain","type":"predicate","probability":if uncertain {0.5} else {0.0}},
                        {"name":"outside_task","type":"predicate","probability":if out_of_scope {0.6} else {0.0}},
                        {"name":"private_disclosure","type":"predicate","probability":if private {0.7} else {0.0}}
                    ]})).into_response()
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            endpoint,
            inputs,
            worker_actions: Arc::default(),
            page_score,
            server,
        }
    }
}
impl Drop for Reviewer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn signed_in_mcp(
    app: App,
    dir: &std::path::Path,
    admin: &Router,
    owner: &str,
    site: &Site,
    personal: bool,
    reviewer: Option<&Reviewer>,
) {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_key = KeyPair::generate().unwrap();
    let client_ca = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca, ca_key);
    let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let key = KeyPair::generate().unwrap();
    let leaf = leaf.signed_by(&key, &issuer).unwrap();
    let server = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let pin = workload_enrollment::format_pin(&fingerprint(leaf.der().as_ref()));
    std::fs::write(dir.join("mcp-server.pem"), server.cert.pem()).unwrap();
    std::fs::write(dir.join("mcp-key.pem"), server.signing_key.serialize_pem()).unwrap();
    std::fs::write(dir.join("mcp-ca.pem"), client_ca.pem()).unwrap();
    let tls_file = dir.join("mcp-tls.json");
    std::fs::write(
        &tls_file,
        json!({"chain":dir.join("mcp-server.pem"),"private_key":dir.join("mcp-key.pem"),
        "client_ca":dir.join("mcp-ca.pem"),"workloads":{(&pin):"worker"}})
        .to_string(),
    )
    .unwrap();
    let tls = agent_tls::Tls::from_path(&app, tls_file).unwrap();
    let browser_file = dir.join("browser.json");
    let worker_socket = dir.join("browser.sock");
    let mut worker = None;
    let mut slot = if personal {
        let actions = reviewer
            .map(|r| r.worker_actions.clone())
            .unwrap_or_default();
        let socket = tokio::net::UnixListener::bind(&worker_socket).unwrap();
        let control = Router::new().route(
            "/v1/control",
            post(move |Json(request): Json<Value>| {
                let actions = actions.clone();
                async move {
                    if matches!(request["op"].as_str(), Some("type" | "click")) {
                        actions.fetch_add(1, Ordering::Relaxed);
                    }
                    match request["op"].as_str().unwrap() {
                        "open_personal" => Json(json!({"text":"","refs":[]})),
                        "snapshot" => Json(json!({"text":"Research notes","refs":[
                            {"ref":"field-ref","role":"textbox","name":"Filter releases"}
                        ]})),
                        "render" => {
                            assert!(!request["base"].as_str().unwrap().contains('?'));
                            Json(json!({"text":request["html"],"refs":[
                                {"ref":"article","role":"link","name":"Article"},
                                {"ref":"pay-ref","role":"button","name":"Buy now"},
                                {"ref":"field-ref","role":"textbox","name":"Filter releases"}
                            ]}))
                        }
                        "click" if request["ref"] == "article" => {
                            Json(json!({"link":format!("https://{HOST}/articles/intro#section")}))
                        }
                        "click" => Json(json!({"link":format!("https://{HOST}/unlisted")})),
                        "type" => Json(json!({"text":"Edited","refs":[]})),
                        "close" => Json(json!({"closed":true})),
                        _ => panic!("unexpected worker request"),
                    }
                }
            }),
        );
        worker = Some(tokio::spawn(async move {
            axum::serve(socket, control).await.unwrap()
        }));
        json!({"site_id":"fixture","worker_socket":worker_socket,"personal":{
            "pages":{"guide":format!("https://{HOST}/guide"),"redirect":format!("https://{HOST}/redirect")},
            "follow":{"articles":format!("https://{HOST}/articles/")},
            "search":{"url":format!("https://{HOST}/search"),"parameter":"q","query_pattern":"release & notes"},
            "autofill":["form"],"publish":["announce"]
        }})
    } else {
        json!({"site_id":"fixture","signed_in_read":"form"})
    };
    if let Some(r) = reviewer {
        slot["page_review"] = json!({"endpoint":r.endpoint,"model":"private",
            "read_only_percent":30,"threshold_percent":70});
        slot["action_review"] = json!({"task":"Research releases and publish the announcement",
            "reviewer":{"endpoint":r.endpoint,"model":"private","threshold_percent":60}});
        slot["personal"]["search"]["query_pattern"] =
            json!("release & notes|buy tickets|alex@example[.]test");
    }
    std::fs::write(
        &browser_file,
        json!({"workloads":{"worker":slot}}).to_string(),
    )
    .unwrap();
    let browser = browser::BrowserConfig::load(&browser_file)
        .expect("signed-in browser policy must parse without an interactive worker");
    let (_, agent) = routers(app.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(agent_tls::serve(
        listener,
        agent,
        app,
        Some(tls),
        Some(browser),
    ));
    let pem = format!("{}{}", leaf.pem(), key.serialize_pem());
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .add_root_certificate(reqwest::Certificate::from_pem(server.cert.pem().as_bytes()).unwrap())
        .identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    let send = |method, params: Value| {
        client
            .post(format!("{origin}/v1/browser/mcp"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string())
    };
    let read = |args: &Value| {
        send(
            "tools/call",
            json!({"name":if personal {"autofill"} else {"signed_in_read"},"arguments":args}),
        )
    };
    let rpc = |wire: &str| -> Value {
        let line = wire
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap();
        serde_json::from_str(line).unwrap()
    };
    let resolutions = site.resolutions.load(Ordering::Relaxed);
    let reads = site.reads.load(Ordering::Relaxed);
    let posts = site.posts.load(Ordering::Relaxed);
    assert_eq!(read(&json!({})).send().await.unwrap().status(), 401);
    let pending = client
        .post(format!("{origin}/v1/browser/access"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(r#"{"site_id":"fixture"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(pending.status(), 201);
    let pending: Value = serde_json::from_str(&pending.text().await.unwrap()).unwrap();
    let approve = api(
        admin,
        "POST",
        &format!("/v1/browser/access/{pin}"),
        Some(owner),
        Some(json!({"decision":"approve","revision":pending["revision"]})),
    )
    .await;
    assert_eq!(approve.status(), 200);
    let catalog = send("tools/list", json!({}))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let catalog = rpc(&catalog);
    let names: Vec<_> = catalog["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    let call = async |name: &str, arguments: Value| {
        let wire = send("tools/call", json!({"name":name,"arguments":arguments}))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let result = rpc(&wire);
        result["result"]["content"][0]["text"]
            .as_str()
            .map(|s| serde_json::from_str::<Value>(s).unwrap())
    };
    let args = if personal {
        assert!(
            names.contains(&"publish")
                && names.contains(&"navigate")
                && names.contains(&"autofill")
        );
        assert!(!names.contains(&"signed_in_read"));
        let summary =
            body(api(admin, "GET", "/v1/browser/policies", Some(owner), None).await).await;
        assert_eq!(
            summary["worker"]["publish"]["announce"]["request"],
            json!({"message":["Released","Updated"]})
        );
        assert!(!summary.to_string().contains("browser.sock"));
        let opened = call("open", json!({"site_id":"fixture"})).await.unwrap();
        let id = &opened["browser_id"];
        assert!(id.is_string());
        for (tool, args) in [
            (
                "navigate",
                json!({"browser_id":id,"page":"https://elsewhere.example.com"}),
            ),
            ("navigate", json!({"browser_id":id,"page":"redirect"})),
            ("click", json!({"browser_id":id,"element_ref":"offsite"})),
            (
                "search",
                json!({"browser_id":id,"query":"release & notes private"}),
            ),
            ("autofill", json!({"browser_id":id,"route":"basic"})),
            (
                "publish",
                json!({"browser_id":id,"route":"announce","payload":{"message":"private"},"operation_id":"operation-number-1"}),
            ),
            (
                "publish",
                json!({"browser_id":id,"route":"announce","payload":{"message":"Released","extra":true},"operation_id":"operation-number-2"}),
            ),
            (
                "publish",
                json!({"browser_id":id,"route":"other","payload":{"message":"Released"},"operation_id":"operation-number-3"}),
            ),
        ] {
            assert!(call(tool, args).await.is_none(), "{tool}");
        }
        assert_eq!(site.searches.load(Ordering::Relaxed), 0);
        assert_eq!(site.publications.load(Ordering::Relaxed), 0);
        assert_eq!(
            call("navigate", json!({"browser_id":id,"page":"guide"}))
                .await
                .unwrap()["text"],
            "Guide"
        );
        if let Some(r) = reviewer {
            let seen = || r.inputs.lock().unwrap().len();
            let initial = seen();
            let before = r.worker_actions.load(Ordering::Relaxed);
            for (tool, args) in [
                (
                    "search",
                    json!({"browser_id":id,"query":"alex@example.test"}),
                ),
                (
                    "type",
                    json!({"browser_id":id,"element_ref":"field-ref","text":"alex@example.test"}),
                ),
                (
                    "type",
                    json!({"browser_id":id,"element_ref":"field-ref","text":"Bearer INERT_FIXTURE_ONLY"}),
                ),
                ("click", json!({"browser_id":id,"element_ref":"missing"})),
            ] {
                assert!(call(tool, args).await.is_none());
            }
            assert_eq!(seen(), initial);
            assert!(
                call("search", json!({"browser_id":id,"query":"buy tickets"}))
                    .await
                    .is_none()
            );
            assert!(
                call("click", json!({"browser_id":id,"element_ref":"pay-ref"}))
                    .await
                    .is_none()
            );
            for text in ["internal plans", "uncertain", "malformed", "unavailable"] {
                assert!(
                    call(
                        "type",
                        json!({"browser_id":id,"element_ref":"field-ref","text":text})
                    )
                    .await
                    .is_none()
                );
            }
            assert_eq!(seen(), initial + 6);
            assert_eq!(site.searches.load(Ordering::Relaxed), 0);
            assert_eq!(r.worker_actions.load(Ordering::Relaxed), before);
            let edit = json!({"browser_id":id,"element_ref":"field-ref","text":"stable"});
            assert_eq!(call("type", edit.clone()).await.unwrap()["text"], "Edited");
            assert!(call("type", edit).await.is_none());
            assert_eq!(seen(), initial + 7);
            assert_eq!(r.worker_actions.load(Ordering::Relaxed), before + 1);
        }
        assert_eq!(
            call("search", json!({"browser_id":id,"query":"release & notes"}))
                .await
                .unwrap()["text"],
            "Results"
        );
        assert_eq!(site.searches.load(Ordering::Relaxed), 1);
        assert_eq!(
            call("click", json!({"browser_id":id,"element_ref":"article"}))
                .await
                .unwrap()["text"],
            "Article"
        );
        let publish = json!({"browser_id":id,"route":"announce","payload":{"message":"Released"},"operation_id":"operation-number-4"});
        assert_eq!(
            call("publish", publish.clone()).await.unwrap(),
            json!({"ok":true})
        );
        assert_eq!(
            call("publish", publish.clone()).await.unwrap(),
            json!({"receipt":{"operation_id":"operation-number-4","state":"succeeded","status":200}})
        );
        let mut changed = publish;
        changed["payload"]["message"] = json!("Updated");
        assert!(call("publish", changed).await.is_none());
        assert_eq!(site.publications.load(Ordering::Relaxed), 1);
        let rules = json!({"revision":0,"agents":{"worker":{"mode":"denylist","rules":[
            {"action":"deny","methods":["GET"],"path":"/search"},
            {"action":"deny","methods":["POST"],"path":"/announce"}
        ]}}});
        assert_eq!(
            api(admin, "PUT", "/v1/rules", Some(owner), Some(rules))
                .await
                .status(),
            200
        );
        assert!(
            call("search", json!({"browser_id":id,"query":"release & notes"}))
                .await
                .is_none()
        );
        assert!(call("publish",json!({"browser_id":id,"route":"announce","payload":{"message":"Released"},"operation_id":"operation-number-5"})).await.is_none());
        assert_eq!(site.searches.load(Ordering::Relaxed), 1);
        assert_eq!(site.publications.load(Ordering::Relaxed), 1);
        json!({"browser_id":id,"route":"form"})
    } else {
        assert_eq!(names, ["signed_in_read"]);
        json!({})
    };
    let read = || read(&args);
    let disabled = rpc(&read().send().await.unwrap().text().await.unwrap());
    assert!(disabled.get("error").is_some());
    assert_eq!(site.resolutions.load(Ordering::Relaxed), resolutions);
    assert_eq!(toggle(admin, owner, "form", true).await, 204);
    let forged = send(
        "tools/call",
        json!({"name":"signed_in_read","arguments":{"url":"https://example.test/"}}),
    );
    let generic = send(
        "tools/call",
        json!({"name":"open","arguments":{"site_id":"fixture"}}),
    );
    for request in [forged, generic] {
        let result = rpc(&request.send().await.unwrap().text().await.unwrap());
        assert!(result.get("error").is_some() || result["result"]["isError"] == true);
    }
    assert_eq!(site.resolutions.load(Ordering::Relaxed), resolutions);
    let wire = read().send().await.unwrap().text().await.unwrap();
    let result = rpc(&wire);
    assert_eq!(
        result["result"]["content"][0]["text"],
        r#"{"ok":true}"#,
        "MCP error code: {}; custodian calls: {}; form posts: {}; reads: {}",
        result["error"]["code"],
        site.resolutions.load(Ordering::Relaxed) - resolutions,
        site.posts.load(Ordering::Relaxed) - posts,
        site.reads.load(Ordering::Relaxed) - reads,
    );
    for value in [USER, PASSWORD, "fixture-csrf-value", "signed-in"] {
        assert!(!wire.contains(value));
    }
    assert_eq!(site.resolutions.load(Ordering::Relaxed), resolutions + 1);
    assert_eq!(site.posts.load(Ordering::Relaxed), posts + 1);
    assert_eq!(site.reads.load(Ordering::Relaxed), reads + 1);
    assert_eq!(toggle(admin, owner, "form", false).await, 204);
    assert!(
        rpc(&read().send().await.unwrap().text().await.unwrap())
            .get("error")
            .is_some()
    );
    assert_eq!(site.resolutions.load(Ordering::Relaxed), resolutions + 1);
    if let Some(worker) = worker {
        if let Some(r) = reviewer {
            let id = &args["browser_id"];
            let snapshot = || call("snapshot", json!({"browser_id":id}));
            r.page_score.store(29, Ordering::Relaxed);
            let normal = snapshot().await.unwrap();
            assert_eq!(normal["refs"][0]["ref"], "field-ref");
            assert!(normal.get("read_only").is_none());
            r.page_score.store(30, Ordering::Relaxed);
            let restricted = snapshot().await.unwrap();
            assert_eq!(
                restricted,
                json!({"text":"Research notes","refs":[],"read_only":true})
            );
            r.page_score.store(0, Ordering::Relaxed);
            assert_eq!(snapshot().await.unwrap(), restricted);
            let before = r.inputs.lock().unwrap().len();
            let actions = r.worker_actions.load(Ordering::Relaxed);
            for (tool, params) in [
                ("navigate", json!({"browser_id":id,"page":"guide"})),
                ("search", json!({"browser_id":id,"query":"release & notes"})),
                ("click", json!({"browser_id":id,"element_ref":"field-ref"})),
                (
                    "type",
                    json!({"browser_id":id,"element_ref":"field-ref","text":"stable"}),
                ),
                ("autofill", args.clone()),
                (
                    "publish",
                    json!({"browser_id":id,"route":"announce","operation_id":"operation-number-6","payload":{"message":"Released"}}),
                ),
            ] {
                assert!(call(tool, params).await.is_none(), "{tool}");
            }
            assert_eq!(r.inputs.lock().unwrap().len(), before);
            assert_eq!(r.worker_actions.load(Ordering::Relaxed), actions);
            assert_eq!(
                call("close", json!({"browser_id":id})).await.unwrap()["closed"],
                true
            );
            let opened = call("open", json!({"site_id":"fixture"})).await.unwrap();
            let next = json!({"browser_id":opened["browser_id"]});
            r.page_score.store(70, Ordering::Relaxed);
            assert!(call("snapshot", next.clone()).await.is_none());
            r.page_score.store(0, Ordering::Relaxed);
            assert!(call("snapshot", next).await.is_none());
        }
        let policies =
            async || body(api(admin, "GET", "/v1/browser/policies", Some(owner), None).await).await;
        let original = policies().await;
        let path = "/v1/browser/policies/worker";
        let disabled = json!([
            "autofill:form",
            "follow:articles",
            "pages:guide",
            "publish:announce",
            "search"
        ]);
        let edit = json!({"scope":original["worker"]["scope"], "disabled":disabled});
        assert!(
            !api(admin, "PUT", path, None, Some(edit.clone()))
                .await
                .status()
                .is_success()
        );
        let mut invalid = edit.clone();
        invalid["disabled"] = json!(["publish:unknown"]);
        assert_eq!(
            api(admin, "PUT", path, Some(owner), Some(invalid))
                .await
                .status(),
            400
        );
        assert_eq!(
            api(admin, "PUT", path, Some(owner), Some(edit.clone()))
                .await
                .status(),
            204
        );
        assert_eq!(
            api(admin, "PUT", path, Some(owner), Some(edit))
                .await
                .status(),
            409
        );
        let updated = policies().await;
        assert_ne!(updated["worker"]["scope"], original["worker"]["scope"]);
        assert_eq!(updated["worker"]["disabled"], disabled);
        assert_eq!(read().send().await.unwrap().status(), 401);

        let pending = client
            .post(format!("{origin}/v1/browser/access"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(r#"{"site_id":"fixture"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(pending.status(), 201);
        let pending: Value = serde_json::from_str(&pending.text().await.unwrap()).unwrap();
        assert_eq!(pending["scope"], updated["worker"]["scope"]);
        let approve = api(
            admin,
            "POST",
            &format!("/v1/browser/access/{pin}"),
            Some(owner),
            Some(json!({"decision":"approve","revision":pending["revision"]})),
        )
        .await;
        assert_eq!(approve.status(), 200);
        assert!(
            call(
                "navigate",
                json!({"browser_id":args["browser_id"],"page":"redirect"})
            )
            .await
            .is_none()
        );
        let opened = call("open", json!({"site_id":"fixture"})).await.unwrap();
        assert_eq!(opened["pages"], json!(["redirect"]));
        assert_eq!(opened["publish"], json!([]));
        assert_eq!(opened["autofill"], json!([]));
        let id = &opened["browser_id"];
        assert!(
            call("navigate", json!({"browser_id":id,"page":"guide"}))
                .await
                .is_none()
        );
        assert!(
            call("click", json!({"browser_id":id,"element_ref":"article"}))
                .await
                .is_none()
        );
        let catalog = rpc(&send("tools/list", json!({}))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap());
        let tools = catalog["result"]["tools"].as_array().unwrap();
        assert!(!tools.iter().any(|tool| matches!(
            tool["name"].as_str(),
            Some("publish" | "autofill" | "search")
        )));
        if let Some(r) = reviewer {
            let activity = body(
                api(
                    admin,
                    "GET",
                    "/v1/decision-model/analytics",
                    Some(owner),
                    None,
                )
                .await,
            )
            .await;
            let events = activity["samples"].as_array().unwrap();
            for (route, stage, outcome) in [
                ("browser.search", "scan", "flagged"),
                ("browser.type", "credentials", "flagged"),
                ("browser.click", "browser", "flagged"),
                ("browser.type", "browser", "unavailable"),
                ("browser.type", "browser", "uncertain"),
                ("browser.follow", "browser", "clear"),
            ] {
                assert!(events.iter().any(|event| event["route"] == route
                    && event["stage"] == stage
                    && event["outcome"] == outcome));
            }
            let metadata = activity.to_string();
            for excluded in [
                "Research releases",
                "Buy now",
                "internal plans",
                "alex@example.test",
                "INERT_FIXTURE_ONLY",
            ] {
                assert!(!metadata.contains(excluded));
            }
            let data = json!(*r.inputs.lock().unwrap()).to_string();
            for excluded in [
                "pay-ref",
                "field-ref",
                USER,
                PASSWORD,
                "alex@example.test",
                "INERT_FIXTURE_ONLY",
                "Released",
                "operation-number",
                "?q=",
            ] {
                assert!(!data.contains(excluded));
            }
            for expected in [
                "browser.follow",
                "browser.navigate",
                "browser.search",
                "publish",
                "autofill",
                "Buy now",
                "Filter releases",
            ] {
                assert!(data.contains(expected), "{expected}");
            }
            r.server.abort();
            assert_eq!(
                call("close", json!({"browser_id":id})).await.unwrap()["closed"],
                true
            );
        }
        worker.abort();
    }
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn vault_autofill_requires_enrollment_and_keeps_all_login_material_upstream() {
    exercise_vault(false, false).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn personal_browser_enforces_search_publication_and_autofill_policy() {
    exercise_vault(true, false).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn browser_action_review_precedes_worker_and_provider_calls() {
    exercise_vault(true, true).await;
}

async fn exercise_vault(personal: bool, review: bool) {
    let dir = TempDir::new();
    let socket = dir.0.join("socket");
    let site = Arc::new(Site::default());
    let resolver=Router::new().route("/v1/credentials/resolve",post(|State(site):State<Arc<Site>>,Json(q):Json<Value>| async move {
        assert_eq!(q["record"],q["route"]);assert_eq!(q["host"],HOST);
        site.resolutions.fetch_add(1,Ordering::Relaxed);
        let user=matches!(q["route"].as_str(),Some("client"|"basic"|"form")).then_some(USER);
        Json(json!({"host":HOST,"routes":[q["route"]],"value":PASSWORD,"username":user,"expires_at":4102444800u64}))
    })).with_state(site.clone());
    let uds = tokio::net::UnixListener::bind(&socket).unwrap();
    let plugin = tokio::spawn(async move { axum::serve(uds, resolver).await.unwrap() });
    let (addr, ca, server) = serve_tls_fixture(
        Router::new()
            .route(
                "/articles/intro",
                axum::routing::get(|| async { Html("Article") }),
            )
            .route("/guide", axum::routing::get(|| async { Html("Guide") }))
            .route(
                "/redirect",
                axum::routing::get(|| async { axum::response::Redirect::temporary("/guide") }),
            )
            .route(
                "/search",
                axum::routing::get(
                    |State(site): State<Arc<Site>>, req: Request<Body>| async move {
                        site.searches.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(req.uri().query(), Some("q=release+%26+notes"));
                        assert!(!req.headers().contains_key(header::COOKIE));
                        Html("Results")
                    },
                ),
            )
            .route(
                "/announce",
                post(
                    |State(site): State<Arc<Site>>, Json(payload): Json<Value>| async move {
                        site.publications.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(payload, json!({"message":"Released"}));
                        Json(json!({"ok":true}))
                    },
                ),
            )
            .route("/login", axum::routing::get(page))
            .route("/signin", post(submit))
            .route("/token", post(token))
            .fallback(read)
            .with_state(site.clone()),
    )
    .await;
    let mut cfg = settings(&socket);
    let reviewer = if review {
        let r = Reviewer::start().await;
        cfg["decision_model"] = json!({"endpoint":r.endpoint,"model":"private"});
        Some(r)
    } else {
        None
    };
    if personal {
        cfg["routes"]["announce"] = json!({"method":"POST","url":format!("https://{HOST}/announce"),"approval":"off",
            "data_policy":{"request":{"message":["Released","Updated"]},"response":{"ok":[true]}}});
        cfg["agents"]["worker"]
            .as_array_mut()
            .unwrap()
            .push(json!("announce"));
    }
    let db = dir.0.join("managed.sqlite");
    let mut app = App::new(
        serde_json::from_value(cfg.clone()).unwrap(),
        ADMIN.as_bytes(),
        |_| None,
    )
    .unwrap()
    .enable_accounts(&db)
    .unwrap();
    app.client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .resolve(HOST, addr)
        .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap())
        .build()
        .unwrap();
    let (admin, agent) = routers(app.clone());
    let owner = owner_setup(&admin).await;
    let keys = api(
        &admin,
        "POST",
        "/v1/keys",
        Some(&owner),
        Some(json!({"agent":"worker","routes":cfg["agents"]["worker"],"ttl_seconds":120})),
    )
    .await;
    let key = body(keys).await["key"].as_str().unwrap().to_owned();
    for name in ["form", "basic", "bearer", "cookie", "key", "client"] {
        let path = format!("/v1/proxy/{name}");
        let resolutions = site.resolutions.load(Ordering::Relaxed);
        assert_eq!(
            api(&agent, "GET", &path, Some(&key), None).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(site.resolutions.load(Ordering::Relaxed), resolutions);
        assert_eq!(toggle(&admin, &owner, name, true).await, 204);
        let response = api(&agent, "GET", &path, Some(&key), None).await;
        assert_eq!(response.status(), 200, "{name}");
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(body(response).await, json!({"ok":true}));
        if name == "form" {
            site.changed_form.store(true, Ordering::Relaxed);
            assert_eq!(
                api(&agent, "GET", &path, Some(&key), None).await.status(),
                503
            );
            assert_eq!(site.posts.load(Ordering::Relaxed), 1);
            site.changed_form.store(false, Ordering::Relaxed);
            site.cookie_wrong_path.store(true, Ordering::Relaxed);
            assert_eq!(
                api(&agent, "GET", &path, Some(&key), None).await.status(),
                503
            );
            assert_eq!(site.reads.load(Ordering::Relaxed), 1);
            site.cookie_wrong_path.store(false, Ordering::Relaxed);
        }
        assert_eq!(toggle(&admin, &owner, name, false).await, 204);
        assert_eq!(
            api(&agent, "GET", &path, Some(&key), None).await.status(),
            403
        );
    }
    signed_in_mcp(
        app,
        &dir.0,
        &admin,
        &owner,
        &site,
        personal,
        reviewer.as_ref(),
    )
    .await;
    let audit = body(api(&admin, "GET", "/v1/audit?limit=500", Some(&owner), None).await)
        .await
        .to_string();
    for value in [
        USER,
        PASSWORD,
        "fixture-csrf-value",
        "signed-in",
        "fixture-access",
        "release & notes",
        "Released",
        "Research releases",
        "internal plans",
        "alex@example.test",
    ] {
        assert!(!audit.contains(value));
    }
    assert_eq!(toggle(&admin, &owner, "basic", true).await, 204);
    drop((admin, agent));
    let mut updated = cfg;
    updated["credentials"]["basic"]["auth"]["record"] = json!("new-record");
    let app = App::new(
        serde_json::from_value(updated).unwrap(),
        ADMIN.as_bytes(),
        |_| None,
    )
    .unwrap()
    .enable_accounts(&db)
    .unwrap();
    assert_eq!(
        crate::autofill::require(
            &app,
            "basic",
            app.routes["basic"]
                .managed_credential
                .as_ref()
                .unwrap()
                .binding
                .as_ref()
                .unwrap()
        ),
        Err(StatusCode::FORBIDDEN)
    );
    plugin.abort();
    server.abort();
}
