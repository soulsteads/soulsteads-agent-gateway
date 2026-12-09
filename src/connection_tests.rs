use super::*;
use crate::provider_tests::{TempDir, serve_tls_fixture};
use axum::{body::Body, extract::Request, http::Method};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::{Arc, Mutex},
};
use tower::ServiceExt;

const ADMIN: &str = "synthetic-test-only-connections-admin-key";
const PASSWORD: &str = "synthetic-test-only-connections-password";
const BAO: &str = "synthetic-test-only-custody-token";
const SECRET: &str = "synthetic-test-only-client-secret";

#[derive(Default)]
struct Fixture {
    grants: Mutex<HashMap<String, Value>>,
    challenges: Mutex<HashMap<String, String>>,
    token_requests: AtomicUsize,
    reads: AtomicUsize,
    revoked_one: AtomicBool,
    facebook_role_removed: AtomicBool,
    social_calls: AtomicUsize,
}

async fn upstream(State(state): State<Arc<Fixture>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let body = axum::body::to_bytes(body, 4096).await.unwrap();
    let grant = |account: &str| format!("refresh-{account}");
    let account = || {
        crate::bearer(&parts.headers)
            .unwrap()
            .strip_prefix("access-")
            .unwrap()
    };
    let response = match path {
        path if path.starts_with("/v1/secret/data/connector-clients/") => {
            assert_eq!(parts.headers["x-vault-token"], BAO);
            json!({"data":{"data":{"secret":SECRET}}})
        }
        "/token" => {
            state.token_requests.fetch_add(1, Ordering::Relaxed);
            let fields: HashMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            assert_eq!(fields["client_secret"], SECRET);
            assert_eq!(fields["client_id"], "fixture-gmail");
            if fields["grant_type"] == "authorization_code" {
                let account = fields["code"].strip_prefix("synthetic-code-").unwrap();
                let challenge = state.challenges.lock().unwrap().remove(account).unwrap();
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(Sha256::digest(fields["code_verifier"].as_bytes())),
                    challenge
                );
                assert_eq!(
                    fields["redirect_uri"],
                    "https://admin.example.com/console/connections/callback"
                );
                json!({"access_token":format!("access-{account}"),"refresh_token":grant(account),
                    "scope":format!("openid https://www.googleapis.com/auth/userinfo.email {GMAIL_SCOPE}"),"token_type":"Bearer","expires_in":0})
            } else {
                let account = fields["refresh_token"].strip_prefix("refresh-").unwrap();
                if account == "one" && state.revoked_one.load(Ordering::Relaxed) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error":"invalid_grant"})),
                    )
                        .into_response();
                }
                // Google refresh responses may omit both the refresh token and the unchanged scope.
                json!({"access_token":format!("access-{account}"),"token_type":"Bearer","expires_in":3600})
            }
        }
        "/v1/userinfo" => json!({"sub":format!("subject-{}", account()),
            "email":format!("{}@test.example", account()),"email_verified":true}),
        "/gmail/v1/users/me/messages" => {
            state.reads.fetch_add(1, Ordering::Relaxed);
            let query: HashMap<_, _> =
                url::form_urlencoded::parse(parts.uri.query().unwrap().as_bytes()).collect();
            assert_eq!(query["labelIds"], "INBOX");
            assert_eq!(query["maxResults"], "1");
            assert_eq!(query["fields"], "messages(id,threadId)");
            json!({"messages":[{"id":account(),"threadId":"thread-fixture"}]})
        }
        path if path.starts_with("/gmail/v1/users/me/messages/") => {
            assert_eq!(path.rsplit('/').next().unwrap(), account());
            let query: HashMap<_, _> =
                url::form_urlencoded::parse(parts.uri.query().unwrap().as_bytes()).collect();
            assert_eq!(query["format"], "metadata");
            assert_eq!(query["metadataHeaders"], "Subject");
            json!({"id":account(),"threadId":"thread-fixture",
                "payload":{"headers":[{"name":"Subject","value":format!("fixture for {}",account())},
                    {"name":"To","value":"excluded-header@example.test"}]},"snippet":"excluded-body"})
        }
        "/v25.0/oauth/access_token" => {
            assert_eq!(parts.method, Method::GET);
            let query: HashMap<_, _> =
                url::form_urlencoded::parse(parts.uri.query().unwrap().as_bytes()).collect();
            assert_eq!(query["client_secret"], SECRET);
            if let Some(grant) = query.get("grant_type") {
                assert_eq!(grant, "fb_exchange_token");
                assert_eq!(query["fb_exchange_token"], "fb-short");
                json!({"access_token":"fb-durable","expires_in":3600})
            } else {
                assert_eq!(query["code"], "social-facebook-code");
                assert!(query["redirect_uri"].ends_with("/facebook/callback"));
                json!({"access_token":"fb-short"})
            }
        }
        "/v25.0/me/permissions" => {
            assert_eq!(crate::bearer(&parts.headers), Some("fb-durable"));
            json!({"data":[{"permission":"pages_show_list","status":"granted"},
                {"permission":"public_profile","status":"granted"}]})
        }
        "/v25.0/me/accounts" => {
            state.social_calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(crate::bearer(&parts.headers), Some("fb-durable"));
            let query: HashMap<_, _> =
                url::form_urlencoded::parse(parts.uri.query().unwrap().as_bytes()).collect();
            assert_eq!(query["fields"], "id,name");
            if !query.contains_key("after") {
                json!({"data":[{"id":"122","name":"Other Page","access_token":"excluded-token"}],
                    "paging":{"cursors":{"after":"first-fixture-cursor"},"next":"https://should-not-follow.test"}})
            } else {
                assert_eq!(query["after"], "first-fixture-cursor");
                if state.facebook_role_removed.load(Ordering::Relaxed) {
                    json!({"data":[]})
                } else {
                    json!({"data":[{"id":"123","name":"Selected Page"}]})
                }
            }
        }
        "/oauth/access_token" => {
            assert_eq!(parts.method, Method::POST);
            let content_type = parts.headers[header::CONTENT_TYPE].to_str().unwrap();
            assert!(content_type.starts_with("multipart/form-data; boundary="));
            let form = std::str::from_utf8(&body).unwrap();
            for (name, value) in [
                ("client_secret", SECRET),
                ("code", "social-instagram-code"),
                ("grant_type", "authorization_code"),
                (
                    "redirect_uri",
                    "https://admin.example.com/console/connections/instagram/callback",
                ),
            ] {
                assert!(form.contains(&format!("name=\"{name}\"\r\n\r\n{value}\r\n")));
            }
            json!({"data":[{"access_token":"ig-short","user_id":"555","permissions":"instagram_business_basic"}]})
        }
        "/access_token" => {
            let fields: HashMap<_, _> =
                url::form_urlencoded::parse(parts.uri.query().unwrap().as_bytes()).collect();
            assert_eq!(fields["grant_type"], "ig_exchange_token");
            assert_eq!(fields["access_token"], "ig-short");
            json!({"access_token":"ig-durable","expires_in":3600})
        }
        "/refresh_access_token" => {
            let fields: HashMap<_, _> =
                url::form_urlencoded::parse(parts.uri.query().unwrap().as_bytes()).collect();
            assert_eq!(fields["grant_type"], "ig_refresh_token");
            assert_eq!(fields["access_token"], "ig-durable");
            json!({"access_token":"ig-refreshed","expires_in":5184000})
        }
        "/v25.0/me" => {
            assert!(matches!(
                crate::bearer(&parts.headers),
                Some("ig-durable" | "ig-refreshed")
            ));
            json!({"data":[{"id":"555","user_id":"456","username":"professional_subject"}]})
        }
        "/v25.0/456/media" => {
            state.social_calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(crate::bearer(&parts.headers), Some("ig-refreshed"));
            let query: HashMap<_, _> =
                url::form_urlencoded::parse(parts.uri.query().unwrap().as_bytes()).collect();
            assert_eq!(query["fields"], "id,media_type");
            assert_eq!(query["limit"], "1");
            json!({"data":[{"id":"789","media_type":"IMAGE","caption":"excluded-caption"},
                {"id":"790","media_type":"VIDEO"}]})
        }
        path if path.starts_with("/v1/secret/data/connections/") => {
            assert_eq!(parts.headers["x-vault-token"], BAO);
            let id = path.rsplit('/').next().unwrap();
            if parts.method == Method::POST {
                let data: Value = serde_json::from_slice(&body).unwrap();
                state
                    .grants
                    .lock()
                    .unwrap()
                    .insert(id.to_owned(), data["data"].clone());
                json!({"data":{"version":1}})
            } else {
                let grants = state.grants.lock().unwrap();
                json!({"data":{"data":grants[id]}})
            }
        }
        path if path.starts_with("/v1/secret/metadata/connections/") => {
            assert_eq!(parts.method, Method::DELETE);
            assert_eq!(parts.headers["x-vault-token"], BAO);
            state
                .grants
                .lock()
                .unwrap()
                .remove(path.rsplit('/').next().unwrap());
            return StatusCode::NO_CONTENT.into_response();
        }
        _ => panic!("unexpected mock provider route {path}"),
    };
    Json(response).into_response()
}

async fn api(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    cookie: Option<&str>,
    body: Value,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn body(response: Response) -> Value {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 32 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        panic!(
            "expected JSON, got {status}: {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

async fn begin_consent(
    router: &Router,
    owner: &str,
    provider: Provider,
) -> (String, String, String) {
    let response = api(
        router,
        "POST",
        &format!("/v1/connections/{}/begin", provider.key()),
        Some(owner),
        None,
        json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.contains("Secure; HttpOnly; SameSite=Strict"));
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let response = body(response).await;
    let url = url::Url::parse(response["authorization_url"].as_str().unwrap()).unwrap();
    assert_eq!(url.origin().ascii_serialization(), provider.issuer());
    let args: HashMap<_, _> = url.query_pairs().into_owned().collect();
    if provider == Provider::Google {
        assert_eq!(args["code_challenge_method"], "S256");
    } else {
        assert_eq!(args["scope"], provider.scope());
    }
    (
        args["state"].clone(),
        cookie,
        args.get("code_challenge").cloned().unwrap_or_default(),
    )
}

async fn finish_consent(
    router: &Router,
    owner: &str,
    state: &str,
    cookie: &str,
    code: Option<&str>,
) -> Response {
    api(
        router,
        "POST",
        "/v1/connections/google/finish",
        Some(owner),
        Some(cookie),
        json!({"state":state,"code":code}),
    )
    .await
}

async fn issue(router: &Router, owner: &str, workload: &str, routes: &[&str]) -> String {
    let response = api(
        router,
        "POST",
        "/v1/keys",
        Some(owner),
        None,
        json!({"agent":workload,"routes":routes,"ttl_seconds":60}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    body(response).await["key"].as_str().unwrap().into()
}

async fn inbox(router: &Router, key: &str, account: &str) -> Response {
    api(
        router,
        "POST",
        "/v1/proxy/metadata",
        Some(key),
        None,
        json!({"connection_id":account,"limit":1,"headers":["Subject"]}),
    )
    .await
}

#[tokio::test]
async fn google_consent_and_gmail_workload_isolation_survive_restart() {
    let state = Arc::new(Fixture::default());
    let router = Router::new()
        .fallback(axum::routing::any(upstream))
        .with_state(state.clone());
    let (address, pem, task) = serve_tls_fixture(router).await;
    let dir = TempDir::new();
    let ca = dir.0.join("provider.pem");
    std::fs::write(&ca, &pem).unwrap();
    let origin = format!("https://localhost:{}", address.port());
    let config = json!({
        "openbao":{"address":origin,"mount":"secret","ca_pem_file": ca},
        "connections":{"google":{"client_id":"fixture-gmail",
            "client_secret":{"path":"connector-clients/google","field":"secret"},
            "redirect_uri":"https://admin.example.com/console/connections/callback"}},
        "routes":{"metadata":{"method":"POST","url":GMAIL_URL,"approval":"off","connection_operation":"gmail_inbox_metadata"}},
        "agents":{"worker-one":["metadata"],"worker-two":["metadata"]}
    });
    let start = || {
        let mut app = App::new(
            serde_json::from_value(config.clone()).unwrap(),
            ADMIN.as_bytes(),
            |name| (name == "GATEWAY_OPENBAO_TOKEN").then(|| BAO.into()),
        )
        .unwrap()
        .enable_accounts(&dir.0.join("operators.sqlite"))
        .unwrap();
        Arc::get_mut(app.connections.as_mut().unwrap())
            .unwrap()
            .google
            .as_mut()
            .unwrap()
            .test_origin = Some(url::Url::parse(&origin).unwrap());
        app.client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
            .build()
            .unwrap();
        crate::routers(app)
    };
    let (admin, agent) = start();
    let setup = api(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        None,
        json!({"username":"owner","password":PASSWORD}),
    )
    .await;
    assert_eq!(setup.status(), StatusCode::CREATED);
    let login = |router: Router| async move {
        let result = api(
            &router,
            "POST",
            "/v1/auth/login",
            None,
            None,
            json!({"username":"owner","password":PASSWORD}),
        )
        .await;
        body(result).await["token"].as_str().unwrap().to_owned()
    };
    let owner = login(admin.clone()).await;
    let alternate_session = login(admin.clone()).await;
    let (denied_state, cookie, _) = begin_consent(&admin, &owner, Provider::Google).await;
    for (operator, browser) in [
        (&alternate_session, cookie.as_str()),
        (&owner, "__Host-gateway-connection=wrong"),
    ] {
        assert_eq!(
            finish_consent(&admin, operator, &denied_state, browser, None)
                .await
                .status(),
            FORBIDDEN
        );
    }
    assert_eq!(
        finish_consent(&admin, &owner, &denied_state, &cookie, None)
            .await
            .status(),
        FORBIDDEN
    );
    assert_eq!(
        finish_consent(&admin, &owner, &denied_state, &cookie, Some("replay"))
            .await
            .status(),
        FORBIDDEN
    );
    assert_eq!(state.token_requests.load(Ordering::Relaxed), 0);

    let mut ids = Vec::new();
    for account in ["one", "two"] {
        let (pending, cookie, challenge) = begin_consent(&admin, &owner, Provider::Google).await;
        state
            .challenges
            .lock()
            .unwrap()
            .insert(account.into(), challenge);
        let response = finish_consent(
            &admin,
            &owner,
            &pending,
            &cookie,
            Some(&format!("synthetic-code-{account}")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let id = body(response).await["id"].as_str().unwrap().to_owned();
        let response = api(&admin, "POST", &format!("/v1/connections/{id}/grants"), Some(&owner), None,
            json!({"agent":format!("worker-{account}"),"operation":"gmail_inbox_metadata","allow":true})).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        ids.push(id);
    }
    let one = issue(&admin, &owner, "worker-one", &["metadata"]).await;
    let two = issue(&admin, &owner, "worker-two", &["metadata"]).await;
    let inventory = body(
        api(
            &admin,
            "GET",
            "/v1/connections",
            Some(&owner),
            None,
            Value::Null,
        )
        .await,
    )
    .await;
    let routes = body(
        api(
            &admin,
            "GET",
            "/v1/console/inventory",
            Some(&owner),
            None,
            Value::Null,
        )
        .await,
    )
    .await;
    assert_eq!(
        routes["routes"][0]["connection_operation"],
        "gmail_inbox_metadata"
    );
    assert!(routes["routes"][0].get("grants").is_none());
    assert_eq!(
        inventory["connections"][0]["policy"]["operation_label"],
        "List inbox metadata"
    );
    let grants = format!("/v1/connections/{}/grants", ids[0]);
    let preview_url = format!("{grants}/preview");
    let change = json!({"agent":"worker-one","operation":"gmail_inbox_metadata","allow":false});
    assert_eq!(
        api(&admin, "POST", &preview_url, None, None, change.clone())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let preview = api(&admin, "POST", &preview_url, Some(&owner), None, change).await;
    assert_eq!(preview.status(), StatusCode::OK);
    let draft = body(preview).await;
    assert_eq!(draft["before"], true);
    assert_eq!(draft["apply"]["allow"], false);
    let saved = |value: Value| api(&admin, "POST", &grants, Some(&owner), None, value);
    for (field, value) in [
        ("connection_id", json!(ids[1])),
        ("policy_version", json!(0)),
    ] {
        let mut stale = draft["apply"].clone();
        stale["expected"][field] = value;
        assert_eq!(saved(stale).await.status(), StatusCode::CONFLICT);
    }
    assert_eq!(state.reads.load(Ordering::Relaxed), 0);
    assert_eq!(
        saved(draft["apply"].clone()).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(inbox(&agent, &one, &ids[0]).await.status(), FORBIDDEN);
    assert_eq!(
        saved(draft["apply"].clone()).await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        saved(json!({"agent":"worker-one","operation":"gmail_inbox_metadata","allow":true}))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(inbox(&agent, &two, &ids[0]).await.status(), FORBIDDEN);
    assert_eq!(inbox(&agent, &one, &ids[1]).await.status(), FORBIDDEN);
    assert_eq!(state.reads.load(Ordering::Relaxed), 0);
    assert_eq!(
        body(inbox(&agent, &one, &ids[0]).await).await,
        json!({"messages":[{"id":"one","thread_id":"thread-fixture","headers":{"Subject":"fixture for one"}}]})
    );
    assert_eq!(
        state.grants.lock().unwrap()[&ids[0]]["grant"],
        "refresh-one"
    );
    drop(admin);
    drop(agent);

    let (admin, agent) = start();
    let owner = login(admin.clone()).await;
    let one = issue(&admin, &owner, "worker-one", &["metadata"]).await;
    let two = issue(&admin, &owner, "worker-two", &["metadata"]).await;
    assert_eq!(inbox(&agent, &one, &ids[0]).await.status(), StatusCode::OK);
    state.revoked_one.store(true, Ordering::Relaxed);
    assert_eq!(inbox(&agent, &one, &ids[0]).await.status(), FORBIDDEN);
    let response = api(
        &admin,
        "DELETE",
        &format!("/v1/connections/{}", ids[0]),
        Some(&owner),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(!state.grants.lock().unwrap().contains_key(&ids[0]));
    state.revoked_one.store(false, Ordering::Relaxed);
    assert_eq!(inbox(&agent, &one, &ids[0]).await.status(), FORBIDDEN);
    assert_eq!(inbox(&agent, &two, &ids[1]).await.status(), StatusCode::OK);
    task.abort();
}

#[tokio::test]
async fn facebook_and_instagram_read_bound_assets_and_deny_lost_access() {
    let fixture = Arc::new(Fixture::default());
    let (address, pem, server) = serve_tls_fixture(
        Router::new()
            .fallback(axum::routing::any(upstream))
            .with_state(fixture.clone()),
    )
    .await;
    let dir = TempDir::new();
    let ca = dir.0.join("provider.pem");
    std::fs::write(&ca, &pem).unwrap();
    let origin = url::Url::parse(&format!("https://localhost:{}", address.port())).unwrap();
    let config = json!({
        "openbao":{"address":origin.as_str(),"mount":"secret","ca_pem_file":ca},
        "connections":{
            "facebook":{"client_id":"fixture-fb","client_secret":{"path":"connector-clients/facebook","field":"secret"},
                "redirect_uri":"https://admin.example.com/console/connections/facebook/callback"},
            "instagram":{"client_id":"fixture-ig","client_secret":{"path":"connector-clients/instagram","field":"secret"},
                "redirect_uri":"https://admin.example.com/console/connections/instagram/callback"}
        },
        "routes":{
            "facebook-page":{"method":"POST","url":social::FACEBOOK_PAGES,"approval":"off","connection_operation":"facebook_page_profile"},
            "instagram-media":{"method":"POST","url":social::INSTAGRAM_PROFILE,"approval":"off","connection_operation":"instagram_profile_media"}
        },
        "agents":{"worker":["facebook-page","instagram-media"]}
    });
    let mut app = App::new(
        serde_json::from_value(config).unwrap(),
        ADMIN.as_bytes(),
        |name| (name == "GATEWAY_OPENBAO_TOKEN").then(|| BAO.into()),
    )
    .unwrap()
    .enable_accounts(&dir.0.join("operators.sqlite"))
    .unwrap();
    let clients = Arc::get_mut(app.connections.as_mut().unwrap()).unwrap();
    clients.facebook.as_mut().unwrap().test_origin = Some(origin.clone());
    clients.instagram.as_mut().unwrap().test_origin = Some(origin);
    app.client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    let (admin, agent) = crate::routers(app);
    let setup = api(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        None,
        json!({"username":"owner","password":PASSWORD}),
    )
    .await;
    assert_eq!(setup.status(), StatusCode::CREATED);
    let login = api(
        &admin,
        "POST",
        "/v1/auth/login",
        None,
        None,
        json!({"username":"owner","password":PASSWORD}),
    )
    .await;
    let owner = body(login).await["token"].as_str().unwrap().to_owned();
    let key = issue(
        &admin,
        &owner,
        "worker",
        &["facebook-page", "instagram-media"],
    )
    .await;

    let (state, cookie, _) = begin_consent(&admin, &owner, Provider::Facebook).await;
    let cross_provider = api(
        &admin,
        "POST",
        "/v1/connections/instagram/finish",
        Some(&owner),
        Some(&cookie),
        json!({"state":state,"code":"social-instagram-code"}),
    )
    .await;
    assert_eq!(cross_provider.status(), FORBIDDEN);
    let response = api(
        &admin,
        "POST",
        "/v1/connections/facebook/finish",
        Some(&owner),
        Some(&cookie),
        json!({"state":state,"code":"social-facebook-code"}),
    )
    .await;
    let selection = body(response).await;
    assert_eq!(
        selection["pages"],
        json!([{"id":"122","name":"Other Page"},{"id":"123","name":"Selected Page"}])
    );
    assert!(fixture.grants.lock().unwrap().is_empty());
    let choice = |id| json!({"selection":selection["selection"],"page_id":id});
    let select = |cookie, payload| {
        api(
            &admin,
            "POST",
            "/v1/connections/facebook/select",
            Some(&owner),
            cookie,
            payload,
        )
    };
    assert_eq!(
        select(Some("__Host-gateway-connection=other"), choice("123"))
            .await
            .status(),
        FORBIDDEN
    );
    assert_eq!(
        select(Some(&cookie), choice("124")).await.status(),
        FORBIDDEN
    );
    let fb = body(select(Some(&cookie), choice("123")).await).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        select(Some(&cookie), choice("122")).await.status(),
        FORBIDDEN
    );
    assert_eq!(fixture.grants.lock().unwrap()[&fb]["grant"], "fb-durable");

    let (state, cookie, _) = begin_consent(&admin, &owner, Provider::Instagram).await;
    let response = api(
        &admin,
        "POST",
        "/v1/connections/instagram/finish",
        Some(&owner),
        Some(&cookie),
        json!({"state":state,"code":"social-instagram-code"}),
    )
    .await;
    let ig = body(response).await["id"].as_str().unwrap().to_owned();
    for (connection, operation) in [
        (&fb, "facebook_page_profile"),
        (&ig, "instagram_profile_media"),
    ] {
        let grant = api(
            &admin,
            "POST",
            &format!("/v1/connections/{connection}/grants"),
            Some(&owner),
            None,
            json!({"agent":"worker","operation":operation,"allow":true}),
        )
        .await;
        assert_eq!(grant.status(), StatusCode::NO_CONTENT);
    }
    let read_page = |id| {
        api(
            &agent,
            "POST",
            "/v1/proxy/facebook-page",
            Some(&key),
            None,
            json!({"connection_id":id}),
        )
    };
    let read_media = |id| {
        api(
            &agent,
            "POST",
            "/v1/proxy/instagram-media",
            Some(&key),
            None,
            json!({"connection_id":id,"limit":1}),
        )
    };
    let calls = fixture.social_calls.load(Ordering::Relaxed);
    assert_eq!(read_page(&ig).await.status(), FORBIDDEN);
    assert_eq!(read_media(&fb).await.status(), FORBIDDEN);
    assert_eq!(fixture.social_calls.load(Ordering::Relaxed), calls);
    assert_eq!(
        body(read_page(&fb).await).await,
        json!({"page":{"id":"123","name":"Selected Page"}})
    );
    assert_eq!(
        body(read_media(&ig).await).await,
        json!({"profile":{"user_id":"456","username":"professional_subject"},"media":[{"id":"789","media_type":"IMAGE"}]})
    );
    assert_eq!(fixture.grants.lock().unwrap()[&ig]["grant"], "ig-refreshed");

    fixture.facebook_role_removed.store(true, Ordering::Relaxed);
    assert_eq!(read_page(&fb).await.status(), FORBIDDEN);
    let deletion = api(
        &admin,
        "DELETE",
        &format!("/v1/connections/{fb}"),
        Some(&owner),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(deletion.status(), StatusCode::NO_CONTENT);
    fixture
        .facebook_role_removed
        .store(false, Ordering::Relaxed);
    assert_eq!(read_page(&fb).await.status(), FORBIDDEN);
    assert_eq!(read_media(&ig).await.status(), StatusCode::OK);
    server.abort();
}
