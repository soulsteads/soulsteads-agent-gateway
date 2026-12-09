use super::*;
use axum::{body::Body, http::Request};
use serde_json::{Value, json};
use std::{
    os::unix::fs::DirBuilderExt,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};
use tower::ServiceExt;

const ADMIN: &str = "synthetic-test-only-provider-admin-key";
const BAO_TOKEN: &str = "synthetic-bao-custody-token";
const CLIENT_SECRET: &str = "synthetic-confidential-client-secret";
const WEB_COOKIE: &str = "synthetic-private-web-session";
const TOTP_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const CHALLENGE: &str = "private-fixture-challenge";
const API_INITIAL: &str = "synthetic-managed-api-token-one";
const API_ROTATED: &str = "synthetic-managed-api-token-two";
const ACCESS: &str = "synthetic-oauth-access-token";
const REFRESH: &str = "synthetic-oauth-refresh-token";
const ACCESS_NEXT: &str = "synthetic-rotated-access-token";
const REFRESH_NEXT: &str = "synthetic-rotated-refresh-token";
const OAUTH_CODE: &str = "synthetic-oauth-form-code";
const ISSUER: &str = "https://issuer.example.com/";
const AUD: &str = "https://providers.example.com/";
const REDIRECT: &str = "https://admin.example.com/v1/providers/oauth/callback/fixture";

#[derive(Default)]
struct ProviderFixture {
    accesses: AtomicUsize,
    exchanges: AtomicUsize,
    revocations: AtomicUsize,
    contacts: AtomicUsize,
    challenges: AtomicUsize,
    web_actions: AtomicUsize,
    web_changed: AtomicBool,
    web_leak: AtomicBool,
    api_rotated: AtomicBool,
    api_expired: AtomicBool,
    api_wrong_host: AtomicBool,
    api_wrong_scope: AtomicBool,
    oauth_bad_scope: AtomicBool,
    oauth_bad_audience: AtomicBool,
    oauth_inactive: AtomicBool,
    oauth_fields: Mutex<Option<(String, String)>>,
    last_code: Mutex<String>,
}

fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn read_form(bytes: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(bytes).into_owned().collect()
}

fn custody_record(path: &str, fixture: &ProviderFixture) -> Value {
    match path {
        "oauth/client" => json!({"client_secret": CLIENT_SECRET}),
        "web/account" => json!({"session": {
        "account":"enrolled-fixture", "cookie": WEB_COOKIE, "expires_at": epoch()+600
            }}),
        "totp/account" => json!({"seed": TOTP_SEED}),
        _ => json!({"record":{
        "host": if fixture.api_wrong_host.load(Ordering::Relaxed) { "elsewhere.example.com" } else { "providers.example.com" },
        "routes": [if fixture.api_wrong_scope.load(Ordering::Relaxed) { "unrelated" } else { "managed-api" }],
        "value": if fixture.api_rotated.load(Ordering::Relaxed) { API_ROTATED } else { API_INITIAL },
        "expires_at": if fixture.api_expired.load(Ordering::Relaxed) { epoch() } else { epoch()+600 }
            }}),
    }
}

async fn fixture_response(
    State(fixture): State<Arc<ProviderFixture>>,
    request: Request<Body>,
) -> Response {
    fixture.contacts.fetch_add(1, Ordering::Relaxed);
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 4096).await.unwrap();
    let headers = parts.headers;
    let bearer = || super::bearer(&headers).unwrap();
    let response = match parts.uri.path() {
        path @ ("/v1/secret/data/oauth/client"
        | "/v1/secret/data/web/account"
        | "/v1/secret/data/totp/account"
        | "/v1/secret/data/api/service") => {
            assert_eq!(headers["x-vault-token"], BAO_TOKEN);
            let data = custody_record(path.trim_start_matches("/v1/secret/data/"), &fixture);
            json!({"data": {"data": data}})
        }
        "/authorize" => {
            let fields = read_form(parts.uri.query().unwrap().as_bytes());
            for (key, value) in [
                ("response_type", "code"),
                ("response_mode", "form_post"),
                ("client_id", "gateway-fixture"),
                ("redirect_uri", REDIRECT),
                ("scope", "account:read"),
                ("resource", AUD),
                ("code_challenge_method", "S256"),
            ] {
                assert_eq!(fields[key], value);
            }
            *fixture.oauth_fields.lock().unwrap() =
                Some((fields["state"].clone(), fields["code_challenge"].clone()));
            json!({"code":OAUTH_CODE,"state":fields["state"],"iss":ISSUER})
        }
        "/token" | "/introspect" | "/revoke" => {
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(format!("gateway-fixture:{CLIENT_SECRET}"));
            assert_eq!(headers[header::AUTHORIZATION], format!("Basic {encoded}"));
            let fields = read_form(&body);
            match parts.uri.path() {
                "/token" => {
                    fixture.exchanges.fetch_add(1, Ordering::Relaxed);
                    assert_eq!(fields["resource"], AUD);
                    let (access, refresh, ttl) = match fields["grant_type"].as_str() {
                        "authorization_code" => {
                            let (_, challenge) =
                                fixture.oauth_fields.lock().unwrap().take().unwrap();
                            assert_eq!(
                                URL_SAFE_NO_PAD
                                    .encode(Sha256::digest(fields["code_verifier"].as_bytes())),
                                challenge
                            );
                            assert_eq!(fields["code"], OAUTH_CODE);
                            assert_eq!(fields["redirect_uri"], REDIRECT);
                            (ACCESS, REFRESH, 2)
                        }
                        "refresh_token" => {
                            assert_eq!(fields["refresh_token"], REFRESH);
                            assert_eq!(fields["scope"], "account:read");
                            (ACCESS_NEXT, REFRESH_NEXT, 600)
                        }
                        _ => unreachable!(),
                    };
                    json!({"token_type":"Bearer", "access_token":access,"refresh_token":refresh,
                        "expires_in":ttl,"scope":"account:read"})
                }
                "/introspect" => {
                    assert!(matches!(fields["token"].as_str(), ACCESS | ACCESS_NEXT));
                    assert_eq!(fields["token_type_hint"], "access_token");
                    json!({
                        "active": !fixture.oauth_inactive.load(Ordering::Relaxed),
                        "iss":ISSUER, "client_id":"gateway-fixture", "exp":epoch()+600,
                        "aud": if fixture.oauth_bad_audience.load(Ordering::Relaxed) { "https://wrong.example.com/" } else { AUD },
                        "scope": if fixture.oauth_bad_scope.load(Ordering::Relaxed) { "account:read account:write" } else { "account:read" }
                    })
                }
                _ => {
                    fixture.revocations.fetch_add(1, Ordering::Relaxed);
                    assert!(matches!(
                        (fields["token"].as_str(), fields["token_type_hint"].as_str()),
                        (ACCESS_NEXT, "access_token") | (REFRESH_NEXT, "refresh_token")
                    ));
                    return StatusCode::OK.into_response();
                }
            }
        }
        "/api/managed" => {
            fixture.accesses.fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                bearer(),
                if fixture.api_rotated.load(Ordering::Relaxed) {
                    API_ROTATED
                } else {
                    API_INITIAL
                }
            );
            json!({"ok":true})
        }
        "/api/oauth" => {
            fixture.accesses.fetch_add(1, Ordering::Relaxed);
            assert!(matches!(bearer(), ACCESS | ACCESS_NEXT));
            json!({"ok":true})
        }
        "/broker/challenge" => {
            assert_eq!(
                headers[header::COOKIE],
                format!("fixture_portal_session={WEB_COOKIE}")
            );
            assert!(!headers.contains_key(header::AUTHORIZATION));
            fixture.challenges.fetch_add(1, Ordering::Relaxed);
            json!({"workflow":if fixture.web_changed.load(Ordering::Relaxed) { "unexpected-v2" } else { "fixture-portal-totp-v1" },
                "account":"enrolled-fixture","challenge":CHALLENGE})
        }
        "/broker/account-status" => {
            assert_eq!(parts.method, Method::POST);
            assert_eq!(
                headers[header::COOKIE],
                format!("fixture_portal_session={WEB_COOKIE}")
            );
            assert!(!headers.contains_key(header::AUTHORIZATION));
            let submitted: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(submitted["workflow"], "fixture-portal-totp-v1");
            assert_eq!(submitted["challenge"], CHALLENGE);
            let code = submitted["code"].as_str().unwrap();
            let seed = data_encoding::BASE32_NOPAD
                .decode(TOTP_SEED.as_bytes())
                .unwrap();
            assert!(
                [epoch(), epoch().saturating_sub(1)]
                    .into_iter()
                    .any(|now| crate::web_broker::code(&seed, now).unwrap() == code)
            );
            *fixture.last_code.lock().unwrap() = code.to_owned();
            fixture.web_actions.fetch_add(1, Ordering::Relaxed);
            let data = if fixture.web_leak.load(Ordering::Relaxed) {
                json!({"ok":true,"confidential":WEB_COOKIE})
            } else {
                json!({"ok":true})
            };
            return (
                [(header::SET_COOKIE, format!("private={WEB_COOKIE}"))],
                Json(data),
            )
                .into_response();
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    Json(response).into_response()
}

fn config(bao: &str, ca: &std::path::Path) -> Value {
    json!({
        "openbao":{"address":bao,"mount":"secret","ca_pem_file":ca},
        "credentials":{"managed":{"host":"providers.example.com","auth":{"kind":"managed",
            "secret":{"path":"api/service","field":"record"},"inject":{"kind":"bearer"}}}},
        "oauth_providers":{"fixture":{
            "issuer":ISSUER,"authorization_endpoint":format!("{ISSUER}authorize"),
            "token_endpoint":format!("{ISSUER}token"),"introspection_endpoint":format!("{ISSUER}introspect"),
            "revocation_endpoint":format!("{ISSUER}revoke"),"redirect_uri":REDIRECT,"audience":AUD,
            "scopes":["account:read"],"client_id":"gateway-fixture",
            "client_secret":{"path":"oauth/client","field":"client_secret"}
        }},
        "routes":{
            "managed-api":{"method":"GET","url":format!("{AUD}api/managed"),"credential":"managed",
                "data_policy":{"response":{"ok":[true]}}},
            "oauth-api":{"method":"GET","url":format!("{AUD}api/oauth"),"oauth_provider":"fixture",
                "data_policy":{"response":{"ok":[true]}}},
            "web-status":{"method":"POST","url":format!("{AUD}broker/account-status"),
                "data_policy":{"response":{"ok":[true]}},"web_broker":{
                    "adapter":"fixture_portal","origin":AUD,"account":"enrolled-fixture",
                    "session":{"path":"web/account","field":"session"},"totp":{"path":"totp/account","field":"seed"}
                }}
        },
        "agents":{"fixture-worker":["managed-api","oauth-api","web-status"]}
    })
}

pub(crate) struct TempDir(pub(crate) std::path::PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("gateway-provider-test-{}", random::<16>().unwrap()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct FixtureListener {
    socket: TcpListener,
    acceptor: TlsAcceptor,
}

impl axum::serve::Listener for FixtureListener {
    type Addr = SocketAddr;
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (socket, peer) = self.socket.accept().await.unwrap();
            if let Ok(stream) = self.acceptor.accept(socket).await {
                return (stream, peer);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.socket.local_addr()
    }
}

async fn tls_fixture(
    state: Arc<ProviderFixture>,
) -> (std::net::SocketAddr, String, tokio::task::JoinHandle<()>) {
    serve_tls_fixture(
        Router::new()
            .fallback(any(fixture_response))
            .with_state(state),
    )
    .await
}

#[allow(
    deprecated,
    reason = "the TLS fixture shares the production ring backend"
)]
pub(crate) async fn serve_tls_fixture(
    fixture: Router,
) -> (std::net::SocketAddr, String, tokio::task::JoinHandle<()>) {
    let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(vec![
        "localhost".into(),
        "issuer.example.com".into(),
        "providers.example.com".into(),
    ])
    .unwrap();
    let server_config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(
            FixtureListener {
                socket: listener,
                acceptor,
            },
            fixture,
        )
        .await
        .unwrap();
    });
    (address, cert.pem(), task)
}

pub(crate) async fn api(
    router: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    payload: Option<Value>,
) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    router
        .clone()
        .oneshot(
            request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    payload.map(|value| value.to_string()).unwrap_or_default(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn text(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

pub(crate) async fn body(response: Response) -> Value {
    serde_json::from_str(&text(response).await).unwrap()
}

async fn callback(admin: &Router, fields: &[(&str, &str)], origin: &str) -> Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/providers/oauth/callback/fixture")
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn approval(
    admin: &Router,
    agent: &Router,
    owner: &str,
    key: &str,
    decision: &str,
) -> String {
    let pending = api(agent, "POST", "/v1/proxy/web-status", Some(key), None).await;
    assert_eq!(pending.status(), 428);
    let id = body(pending).await["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let method = if decision == "approve" {
        "POST"
    } else {
        "DELETE"
    };
    let res = api(
        admin,
        method,
        &format!("/v1/approvals/{id}"),
        Some(owner),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    id
}

async fn call_web(agent: &Router, key: &str, id: &str) -> Response {
    agent
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/proxy/web-status")
                .header(header::AUTHORIZATION, format!("Bearer {key}"))
                .header(header::COOKIE, "untrusted=workload-cookie")
                .header("gateway-approval", id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn https_provider_fixture_qualifies_managed_api_oauth_and_enrolled_web_account() {
    const LOG_CHILD: &str = "GATEWAY_PROVIDER_FIXTURE_LOG_CHILD";
    if std::env::var_os(LOG_CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                concat!(
                    module_path!(),
                    "::https_provider_fixture_qualifies_managed_api_oauth_and_enrolled_web_account"
                )
                .trim_start_matches("soulsteads_agent_gateway::"),
            ])
            .env(LOG_CHILD, "1")
            .output()
            .unwrap();
        assert!(
            child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
            "provider fixture process failed: {} {}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    qualify_providers(logs).await;
}

struct CustodyFixture {
    address: String,
    ca_path: std::path::PathBuf,
    reader: String,
    writer: Option<(reqwest::Client, String)>,
}

impl CustodyFixture {
    fn new(fixture_address: SocketAddr, fixture_ca: std::path::PathBuf) -> Self {
        let Ok(address) = env::var("GATEWAY_PROVIDER_FIXTURE_BAO_ADDR") else {
            return Self {
                address: format!("https://localhost:{}", fixture_address.port()),
                ca_path: fixture_ca,
                reader: BAO_TOKEN.to_owned(),
                writer: None,
            };
        };
        let ca_path =
            std::path::PathBuf::from(env::var_os("GATEWAY_PROVIDER_FIXTURE_BAO_CA").unwrap());
        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(
                reqwest::Certificate::from_pem(&std::fs::read(&ca_path).unwrap()).unwrap(),
            )
            .build()
            .unwrap();
        let token = |name| {
            std::fs::read_to_string(env::var_os(name).unwrap())
                .unwrap()
                .trim()
                .to_owned()
        };
        Self {
            address,
            ca_path,
            reader: token("GATEWAY_PROVIDER_FIXTURE_BAO_READER_FILE"),
            writer: Some((client, token("GATEWAY_PROVIDER_FIXTURE_BAO_WRITER_FILE"))),
        }
    }

    async fn set(&self, path: &str, fixture: &ProviderFixture) {
        let Some((client, token)) = &self.writer else {
            return;
        };
        let secret = json!({"data": custody_record(path, fixture)});
        let response = client
            .post(format!("{}/v1/secret/data/{path}", self.address))
            .header(
                "x-vault-token",
                crate::provider_http::sensitive(token).unwrap(),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(secret.to_string())
            .send()
            .await
            .unwrap();
        assert!(
            response.status().is_success(),
            "OpenBao fixture write failed for {path}: {}",
            response.status()
        );
    }
}

async fn qualify_providers(logs: CapturedLogs) {
    let temp = TempDir::new();
    let fixture = Arc::new(ProviderFixture::default());
    let (address, ca, server) = tls_fixture(fixture.clone()).await;
    let ca_file = temp.0.join("ca.pem");
    std::fs::write(&ca_file, &ca).unwrap();
    let custody = CustodyFixture::new(address, ca_file);
    for path in ["api/service", "oauth/client", "web/account", "totp/account"] {
        custody.set(path, &fixture).await;
    }
    let config = config(&custody.address, &custody.ca_path);
    let mut app = App::new(
        serde_json::from_value(config).unwrap(),
        ADMIN.as_bytes(),
        |name| (name == "GATEWAY_OPENBAO_TOKEN").then(|| custody.reader.clone()),
    )
    .unwrap()
    .enable_accounts(&temp.0.join("operators.sqlite"))
    .unwrap();
    // Preserve all compiled HTTPS origins and replace DNS only in the local fixture.
    app.client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap())
        .resolve("issuer.example.com", address)
        .resolve("providers.example.com", address)
        .build()
        .unwrap();
    let provider_client = app.client.clone();
    let (admin, agent) = routers(app);
    let setup = api(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(json!({"username":"owner","password":"synthetic-secure-password-fixture"})),
    )
    .await;
    assert!(setup.status().is_success());
    let owner = body(setup).await["token"].as_str().unwrap().to_owned();
    let issued = api(&admin, "POST", "/v1/keys", Some(&owner), Some(json!({
        "agent":"fixture-worker","routes":["managed-api","oauth-api","web-status"],"ttl_seconds":120
    }))).await;
    assert_eq!(issued.status(), StatusCode::CREATED);
    let key = body(issued).await["key"].as_str().unwrap().to_owned();

    assert_eq!(
        api(&agent, "GET", "/v1/providers", Some(&key), None)
            .await
            .status(),
        404
    );
    assert_eq!(
        api(&admin, "GET", "/v1/providers", Some(&key), None)
            .await
            .status(),
        401
    );
    assert_eq!(
        api(&agent, "GET", "/v1/proxy/oauth-api", Some(&key), None)
            .await
            .status(),
        403
    );
    assert_eq!(fixture.contacts.load(Ordering::Relaxed), 0);
    let generated = text(api(&agent, "GET", "/v1/client.py", Some(&key), None).await).await;

    for rotated in [false, true] {
        fixture.api_rotated.store(rotated, Ordering::Relaxed);
        custody.set("api/service", &fixture).await;
        let status = api(&agent, "GET", "/v1/proxy/managed-api", Some(&key), None).await;
        assert_eq!(status.status(), 200);
        assert_eq!(body(status).await, json!({"ok":true}));
    }
    for reject in [
        &fixture.api_expired,
        &fixture.api_wrong_host,
        &fixture.api_wrong_scope,
    ] {
        reject.store(true, Ordering::Relaxed);
        custody.set("api/service", &fixture).await;
        assert_eq!(
            api(&agent, "GET", "/v1/proxy/managed-api", Some(&key), None)
                .await
                .status(),
            503
        );
        reject.store(false, Ordering::Relaxed);
    }
    assert_eq!(fixture.accesses.load(Ordering::Relaxed), 2);

    let begin = || async {
        let res = api(
            &admin,
            "POST",
            "/v1/providers/oauth/fixture/begin",
            Some(&owner),
            None,
        )
        .await;
        assert_eq!(res.status(), 200);
        let launch = body(res).await;
        let url = launch["authorization_url"].as_str().unwrap();
        let provider = provider_client.get(url).send().await.unwrap();
        assert_eq!(provider.status(), 200);
        serde_json::from_slice::<Value>(&provider.bytes().await.unwrap()).unwrap()
    };
    let fields = begin().await;
    let state = fields["state"].as_str().unwrap();
    let origin = "https://issuer.example.com";
    let wrong = callback(
        &admin,
        &[("code", OAUTH_CODE), ("state", "wrong"), ("iss", ISSUER)],
        origin,
    )
    .await;
    assert_eq!(wrong.status(), 400);
    let wrong = callback(
        &admin,
        &[
            ("code", OAUTH_CODE),
            ("state", state),
            ("iss", "https://wrong.example.com/"),
        ],
        origin,
    )
    .await;
    assert_eq!(wrong.status(), 400);
    let wrong = callback(
        &admin,
        &[("code", OAUTH_CODE), ("state", state), ("iss", ISSUER)],
        "https://wrong.example.com",
    )
    .await;
    assert_eq!(wrong.status(), 400);
    assert_eq!(
        callback(
            &admin,
            &[
                ("error", "access_denied"),
                ("state", state),
                ("iss", ISSUER)
            ],
            origin
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        callback(
            &admin,
            &[("code", OAUTH_CODE), ("state", state), ("iss", ISSUER)],
            origin
        )
        .await
        .status(),
        400
    );
    assert_eq!(fixture.exchanges.load(Ordering::Relaxed), 0);

    let fields = begin().await;
    let state = fields["state"].as_str().unwrap();
    let success = callback(
        &admin,
        &[("code", OAUTH_CODE), ("state", state), ("iss", ISSUER)],
        origin,
    )
    .await;
    assert_eq!(success.status(), 200);
    assert!(!text(success).await.contains(OAUTH_CODE));
    assert_eq!(
        callback(
            &admin,
            &[("code", OAUTH_CODE), ("state", state), ("iss", ISSUER)],
            origin
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        api(&agent, "GET", "/v1/proxy/oauth-api", Some(&key), None)
            .await
            .status(),
        200
    );
    assert_eq!(fixture.exchanges.load(Ordering::Relaxed), 1);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        api(&agent, "GET", "/v1/proxy/oauth-api", Some(&key), None)
            .await
            .status(),
        200
    );
    assert_eq!(fixture.exchanges.load(Ordering::Relaxed), 2);
    for reject in [
        &fixture.oauth_bad_scope,
        &fixture.oauth_bad_audience,
        &fixture.oauth_inactive,
    ] {
        reject.store(true, Ordering::Relaxed);
        assert_eq!(
            api(&agent, "GET", "/v1/proxy/oauth-api", Some(&key), None)
                .await
                .status(),
            403
        );
        reject.store(false, Ordering::Relaxed);
    }
    assert_eq!(fixture.accesses.load(Ordering::Relaxed), 4);
    assert_eq!(
        api(
            &admin,
            "DELETE",
            "/v1/providers/oauth/fixture",
            Some(&owner),
            None
        )
        .await
        .status(),
        204
    );
    assert_eq!(fixture.revocations.load(Ordering::Relaxed), 2);
    assert_eq!(
        api(&agent, "GET", "/v1/proxy/oauth-api", Some(&key), None)
            .await
            .status(),
        403
    );

    assert_eq!(
        api(
            &admin,
            "POST",
            "/v1/providers/web/web-status",
            Some(&owner),
            None
        )
        .await
        .status(),
        204
    );
    let denied = approval(&admin, &agent, &owner, &key, "deny").await;
    assert_eq!(call_web(&agent, &key, &denied).await.status(), 403);
    assert_eq!(fixture.challenges.load(Ordering::Relaxed), 0);
    let approved = approval(&admin, &agent, &owner, &key, "approve").await;
    let approved = call_web(&agent, &key, &approved).await;
    assert_eq!(approved.status(), 200);
    assert!(!approved.headers().contains_key(header::SET_COOKIE));
    assert_eq!(body(approved).await, json!({"ok":true}));
    fixture.web_changed.store(true, Ordering::Relaxed);
    let changed = approval(&admin, &agent, &owner, &key, "approve").await;
    assert_eq!(call_web(&agent, &key, &changed).await.status(), 403);
    assert_eq!(fixture.web_actions.load(Ordering::Relaxed), 1);
    fixture.web_changed.store(false, Ordering::Relaxed);
    fixture.web_leak.store(true, Ordering::Relaxed);
    let leak = approval(&admin, &agent, &owner, &key, "approve").await;
    let leaking = call_web(&agent, &key, &leak).await;
    assert_eq!(leaking.status(), 502);
    assert!(!text(leaking).await.contains(WEB_COOKIE));
    assert_eq!(
        api(
            &admin,
            "DELETE",
            "/v1/providers/web/web-status",
            Some(&owner),
            None
        )
        .await
        .status(),
        204
    );
    let disabled = approval(&admin, &agent, &owner, &key, "approve").await;
    assert_eq!(call_web(&agent, &key, &disabled).await.status(), 403);

    let audit = text(api(&admin, "GET", "/v1/audit?limit=200", Some(&owner), None).await).await;
    assert!(audit.contains("/v1/providers/oauth/callback/{name}"));
    assert!(audit.contains("\"resource\":\"fixture\""));
    let inventory = text(api(&admin, "GET", "/v1/providers", Some(&owner), None).await).await;
    assert_eq!(
        serde_json::from_str::<Value>(&inventory).unwrap(),
        json!({
            "oauth":[{"name":"fixture","enrolled":false}],"web":[{"name":"web-status","enrolled":false}]
        })
    );
    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("proxy request"));
    for secret in [
        &custody.reader,
        CLIENT_SECRET,
        API_INITIAL,
        API_ROTATED,
        ACCESS,
        REFRESH,
        ACCESS_NEXT,
        REFRESH_NEXT,
        OAUTH_CODE,
        state,
        WEB_COOKIE,
        TOTP_SEED,
        CHALLENGE,
        &fixture.last_code.lock().unwrap(),
    ] {
        assert!(!audit.contains(secret));
        assert!(!generated.contains(secret));
        assert!(!inventory.contains(secret));
        assert!(!logs.contains(secret));
    }
    for internal in [
        "providers.example.com",
        "api/service",
        "oauth/client",
        "web/account",
        "totp/account",
    ] {
        assert!(!generated.contains(internal));
    }
    server.abort();
}

/// Use only a dedicated fixture record. Supply its SHA-256 digest, never its value.
#[tokio::test]
#[ignore = "requires bitwarden socket and a dedicated Vaultwarden qualification record"]
async fn bitwarden_vaultwarden_dispatch() {
    let socket = std::env::var("GATEWAY_BITWARDEN_FIXTURE_SOCKET").unwrap();
    let expected = std::env::var("GATEWAY_BITWARDEN_FIXTURE_SHA256").unwrap();
    let mode = std::env::var("GATEWAY_BITWARDEN_FIXTURE_MODE").unwrap_or_else(|_| "bearer".into());
    let hostname = "https://providers.example.com";
    let injection = match mode.as_str() {
        "basic" | "bearer" => json!({"kind":mode}),
        "login_form" => json!({"kind":"login_form","page":format!("{hostname}/login"),
            "submit":format!("{hostname}/session"),"username_field":"user","password_field":"pass",
            "session_cookie":"auth"}),
        _ => panic!("unsupported fixture authentication mode"),
    };
    let cookie = random::<24>().unwrap();
    let issued_cookie = cookie.clone();
    let check_password =
        move |value: &str| format!("{:x}", Sha256::digest(value.as_bytes())) == expected;
    let check_form = check_password.clone();
    let fixture=Router::new()
        .route("/login",axum::routing::get(||async{
            axum::response::Html(r#"<form method="post" action="/session"><input name="user"><input type="password" name="pass"></form>"#)
        }))
        .route("/session",post(move |axum::Form(fields):axum::Form<HashMap<String,String>>|async move{
            if fields.get("user").map(String::as_str)==Some("qualification-user") && fields.get("pass").is_some_and(|v|check_form(v)) {
                (StatusCode::SEE_OTHER,[(header::SET_COOKIE,format!("auth={issued_cookie}; Secure; HttpOnly; Path=/api"))]).into_response()
            }else{StatusCode::UNAUTHORIZED.into_response()}
        }))
        .route("/api/status",axum::routing::get(move |headers:HeaderMap|async move{
            let valid=match mode.as_str() {
                "login_form"=>headers.get(header::COOKIE).is_some_and(|v|v.as_bytes()==format!("auth={cookie}").as_bytes()),
                "basic"=>headers.get(header::AUTHORIZATION).and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Basic "))
                    .and_then(|v|base64::engine::general_purpose::STANDARD.decode(v).ok())
                    .and_then(|v|String::from_utf8(v).ok()).is_some_and(|v|v.strip_prefix("qualification-user:").is_some_and(check_password)),
                _=>bearer(&headers).is_some_and(check_password),
            };
            if valid {Json(json!({"ok":true})).into_response()}else{StatusCode::UNAUTHORIZED.into_response()}
        }));
    let (address, ca, task) = serve_tls_fixture(fixture).await;
    let config = json!({
        "credentials":{"service":{"host":"providers.example.com","auth":{"kind":"bitwarden",
            "socket":socket,"record":"service","inject":injection}}},
        "routes":{"managed-api":{"url":"https://providers.example.com/api/status","method":"GET","credential":"service","data_policy":{"response":{"ok":[true]}}}},
        "agents":{"fixture-worker":["managed-api"]}
    });
    let dir = TempDir::new();
    let mut app = App::new(
        serde_json::from_value(config).unwrap(),
        ADMIN.as_bytes(),
        |_| None,
    )
    .unwrap()
    .enable_accounts(&dir.0.join("managed.sqlite"))
    .unwrap();
    app.client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .resolve("providers.example.com", address)
        .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap())
        .build()
        .unwrap();
    let (admin, workload) = routers(app);
    let setup = api(
        &admin,
        "POST",
        "/v1/auth/setup",
        Some(ADMIN),
        Some(json!({"username":"owner","password":"fixture-test-owner-password"})),
    )
    .await;
    let owner = body(setup).await["token"].as_str().unwrap().to_owned();
    let settings =
        body(api(&admin, "GET", "/v1/providers/autofill", Some(&owner), None).await).await;
    let entry = &settings["routes"][0];
    assert_eq!(
        api(
            &admin,
            "PUT",
            "/v1/providers/autofill/managed-api",
            Some(&owner),
            Some(json!({"enabled":true,"revision":entry["revision"],"binding":entry["binding"]}))
        )
        .await
        .status(),
        204
    );
    let issued = api(
        &admin,
        "POST",
        "/v1/keys",
        Some(&owner),
        Some(json!({"agent":"fixture-worker","routes":["managed-api"],"ttl_seconds":60})),
    )
    .await;
    assert_eq!(issued.status(), StatusCode::CREATED);
    let key = body(issued).await["key"].as_str().unwrap().to_owned();
    let result = api(&workload, "GET", "/v1/proxy/managed-api", Some(&key), None).await;
    if std::env::var_os("GATEWAY_BITWARDEN_FIXTURE_DENIED").is_some() {
        assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
    } else {
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(body(result).await, json!({"ok":true}));
    }
    task.abort();
}
