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
#[tokio::test]
async fn vault_autofill_requires_enrollment_and_keeps_all_login_material_upstream() {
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
            .route("/login", axum::routing::get(page))
            .route("/signin", post(submit))
            .route("/token", post(token))
            .fallback(read)
            .with_state(site.clone()),
    )
    .await;
    let cfg = settings(&socket);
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
    let (admin, agent) = routers(app);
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
        }
        assert_eq!(toggle(&admin, &owner, name, false).await, 204);
        assert_eq!(
            api(&agent, "GET", &path, Some(&key), None).await.status(),
            403
        );
    }
    let audit = body(api(&admin, "GET", "/v1/audit?limit=500", Some(&owner), None).await)
        .await
        .to_string();
    for value in [
        USER,
        PASSWORD,
        "fixture-csrf-value",
        "signed-in",
        "fixture-access",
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
