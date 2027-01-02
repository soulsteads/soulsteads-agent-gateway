//! Native TLS on the workload listener. HTTP headers cannot assert peer identity.
use crate::{
    App, Fingerprint, Issue, error_response, fingerprint, is_json, mint_grant, no_store, read_body,
    workload_fingerprint,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Request, State, connect_info::Connected},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
    serve::{IncomingStream, Listener},
};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    env,
    error::Error,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
        server::{NoServerSessionStorage, WebPkiClientVerifier, danger::ClientCertVerifier},
    },
    server::TlsStream,
};

const FILE_LIMIT: u64 = 128 * 1024;
const MAX_CONNECTIONS: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    chain: PathBuf,
    private_key: PathBuf,
    client_ca: PathBuf,
    #[serde(default)]
    workloads: HashMap<String, String>,
    #[serde(default)]
    enrollment_enabled: bool,
}

pub(crate) struct Tls {
    source: PathBuf,
    snapshot: RwLock<Snapshot>,
}

struct Snapshot {
    acceptor: TlsAcceptor,
    verifier: Arc<dyn ClientCertVerifier>,
    workloads: HashMap<Fingerprint, Arc<str>>,
    enrollment_enabled: bool,
}

#[derive(Clone)]
pub(crate) struct Identity {
    pub(crate) registration: Option<(String, Vec<String>)>,
    pub(crate) agent: Arc<str>,
    tls: Arc<Tls>,
    peer: PeerIdentity,
    pin: Fingerprint,
    enrolled: bool,
    enrollments: Arc<crate::workload_enrollment::Enrollments>,
}

pub(crate) struct IdentityGuard<'a> {
    _snapshot: std::sync::RwLockReadGuard<'a, Snapshot>,
    _active: Option<std::sync::RwLockReadGuard<'a, crate::workload_enrollment::Bindings>>,
}

impl Identity {
    pub(crate) fn hold(&self, agent: &str) -> Result<IdentityGuard<'_>, StatusCode> {
        let snapshot = self
            .tls
            .snapshot
            .read()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if self.agent.as_ref() != agent || snapshot.verify(&self.peer) != Some(self.pin) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let active = if self.enrolled {
            if !snapshot.enrollment_enabled || snapshot.workloads.contains_key(&self.pin) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let active = self.enrollments.read()?;
            if active.get(&self.pin).map(AsRef::as_ref) != Some(agent) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            Some(active)
        } else {
            if snapshot.workloads.get(&self.pin).map(AsRef::as_ref) != Some(agent) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            None
        };
        Ok(IdentityGuard {
            _snapshot: snapshot,
            _active: active,
        })
    }

    pub(crate) fn require(&self, agent: &str) -> Result<(), StatusCode> {
        self.hold(agent).map(drop)
    }

    pub(crate) fn enrolled_leaf(&self) -> Option<Fingerprint> {
        self.enrolled.then_some(self.pin)
    }

    pub(crate) fn fingerprint(&self) -> Fingerprint {
        self.pin
    }
}

#[derive(Clone)]
pub(crate) struct EnrollmentPeer {
    tls: Arc<Tls>,
    peer: PeerIdentity,
    pub(crate) pin: Fingerprint,
}

impl EnrollmentPeer {
    pub(crate) fn hold(&self) -> Result<impl Drop + use<'_>, StatusCode> {
        let snapshot = self.tls.enrollable_snapshot(&self.pin)?;
        if snapshot.verify(&self.peer) != Some(self.pin) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(snapshot)
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err("TLS configuration and PEM files must be regular files".into());
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(FILE_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > FILE_LIMIT {
        return Err("TLS configuration or PEM file exceeds size limit".into());
    }
    Ok(bytes)
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, Box<dyn Error>> {
    let data = read_file(path)?;
    let certs = CertificateDer::pem_slice_iter(&data).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() || certs.len() > 32 {
        return Err("TLS certificate bundles must have 1 to 32 certificates".into());
    }
    Ok(certs)
}

impl Tls {
    pub(crate) fn from_env(app: &App) -> Result<Option<Arc<Self>>, Box<dyn Error>> {
        let Some(path) = env::var_os("GATEWAY_TLS_CONFIG") else {
            return Ok(None);
        };
        Self::from_path(app, PathBuf::from(path)).map(Some)
    }

    pub(crate) fn from_path(app: &App, source: PathBuf) -> Result<Arc<Self>, Box<dyn Error>> {
        let snapshot = Snapshot::load(app, &source)?;
        snapshot.check_enrollments(app)?;
        let tls = Arc::new(Self {
            source,
            snapshot: RwLock::new(snapshot),
        });
        app.workload_tls
            .set(tls.clone())
            .map_err(|_| "workload TLS already configured")?;
        Ok(tls)
    }

    pub(crate) fn reload(&self, app: &App) -> Result<(), Box<dyn Error>> {
        let candidate = Snapshot::load(app, &self.source)?;
        let mut snapshot = self
            .snapshot
            .write()
            .map_err(|_| "workload TLS lock unavailable")?;
        candidate.check_enrollments(app)?;
        *snapshot = candidate;
        Ok(())
    }

    pub(crate) fn enrollment_enabled(&self) -> bool {
        self.snapshot
            .read()
            .is_ok_and(|snapshot| snapshot.enrollment_enabled)
    }

    fn enrollable_snapshot(
        &self,
        pin: &Fingerprint,
    ) -> Result<std::sync::RwLockReadGuard<'_, Snapshot>, StatusCode> {
        let snapshot = self
            .snapshot
            .read()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !snapshot.enrollment_enabled {
            return Err(StatusCode::NOT_FOUND);
        }
        if snapshot.workloads.contains_key(pin) {
            return Err(StatusCode::CONFLICT);
        }
        Ok(snapshot)
    }

    pub(crate) fn hold_enrollable(
        &self,
        pin: &Fingerprint,
    ) -> Result<impl Drop + use<'_>, StatusCode> {
        self.enrollable_snapshot(pin)
    }
}

impl Snapshot {
    fn load(app: &App, path: &Path) -> Result<Self, Box<dyn Error>> {
        let config: Config = serde_json::from_slice(&read_file(path)?)?;
        let mut workloads = HashMap::new();
        for (digest, name) in config.workloads {
            if !app.agents.contains_key(&name) {
                return Err("TLS workload maps to an unknown agent".into());
            }
            let pin = decode_pin(&digest)
                .ok_or("TLS workload fingerprints must contain 64 hexadecimal digits")?;
            if workloads.insert(pin, Arc::<str>::from(name)).is_some() {
                return Err("duplicate TLS workload fingerprint".into());
            }
        }
        if config.enrollment_enabled && app.accounts.is_none() {
            return Err("TLS workload enrollment requires a managed operator database".into());
        }
        if workloads.is_empty() && !config.enrollment_enabled {
            return Err("TLS configuration requires a mapped identity or enrollment".into());
        }
        // Keep the same ring backend as the outbound HTTP clients.
        #[allow(deprecated)]
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let mut client_ca = RootCertStore::empty();
        for cert in certificates(&config.client_ca)? {
            client_ca.add(cert)?;
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_ca), provider.clone())
                .build()?;
        let chain = certificates(&config.chain)?;
        let private_key = PrivateKeyDer::from_pem_slice(&read_file(&config.private_key)?)?;
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(chain, private_key)?;
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server)),
            verifier,
            workloads,
            enrollment_enabled: config.enrollment_enabled,
        })
    }

    fn verify(&self, peer: &PeerIdentity) -> Option<Fingerprint> {
        let (leaf, chain) = peer.chain.as_ref()?.split_first()?;
        // A certificate may expire while the TLS connection stays open.
        self.verifier
            .verify_client_cert(leaf, chain, UnixTime::now())
            .ok()?;
        Some(fingerprint(leaf.as_ref()))
    }

    fn check_enrollments(&self, app: &App) -> Result<(), Box<dyn Error>> {
        if let Some(store) = app.accounts.as_deref()
            && crate::workload_enrollment::overlaps_static(store, &self.workloads)
                .map_err(|_| "cannot check static TLS fingerprints against enrollment records")?
        {
            return Err("a static TLS workload fingerprint overlaps a recorded enrollment".into());
        }
        Ok(())
    }
}

pub(crate) fn decode_pin(value: &str) -> Option<Fingerprint> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut pin = [0u8; 32];
    for (slot, pair) in pin.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(pin)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PeerIdentity {
    chain: Option<Arc<[CertificateDer<'static>]>>,
}

impl Connected<IncomingStream<'_, TlsListener>> for PeerIdentity {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        stream.remote_addr().clone()
    }
}

pub(crate) struct Stream {
    io: TlsStream<TcpStream>,
    _permit: OwnedSemaphorePermit,
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

pub(crate) struct TlsListener {
    socket: TcpListener,
    config: Arc<Tls>,
    permits: Arc<Semaphore>,
    handshakes: JoinSet<Option<(Stream, PeerIdentity)>>,
}
impl TlsListener {
    pub(crate) fn new(socket: TcpListener, config: Arc<Tls>) -> Self {
        Self {
            socket,
            config,
            permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            handshakes: JoinSet::new(),
        }
    }
}
impl Listener for TlsListener {
    type Io = Stream;
    type Addr = PeerIdentity;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                ready = self.handshakes.join_next(), if !self.handshakes.is_empty() => {
                    if let Some(Ok(Some(pair))) = ready { return pair }
                }
                new = self.socket.accept() => {
                    let Ok((socket, _)) = new else {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        continue;
                    };
                    let Ok(permit) = self.permits.clone().try_acquire_owned() else { continue };
                    let Ok(config) = self.config.snapshot.read() else { continue };
                    let acceptor = config.acceptor.clone();
                    self.handshakes.spawn(async move {
                        let io = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket)).await.ok()?.ok()?;
                        let chain = io.get_ref().1.peer_certificates().map(Arc::from);
                        Some((Stream {io, _permit: permit}, PeerIdentity {chain}))
                    });
                }
            }
        }
    }
    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.socket.local_addr().map(|_| PeerIdentity::default())
    }
}

pub(crate) async fn serve(
    listener: TcpListener,
    agent: Router,
    app: App,
    tls: Option<Arc<Tls>>,
    mut browser_config: Option<crate::browser::BrowserConfig>,
) -> io::Result<()> {
    let Some(tls) = tls else {
        return axum::serve(listener, agent).await;
    };
    let listener = TlsListener::new(listener, tls.clone());
    let mut protected = Router::new()
        .route("/v1/workload/keys", post(issue))
        .merge(crate::workload_enrollment::workload_routes())
        .route_layer(middleware::from_fn_with_state(
            app.clone(),
            crate::audit::observe,
        ))
        .with_state(app.clone());
    if let Some(config) = &mut browser_config {
        let policies = config
            .validate(&app)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        config.bind_workers().await?;
        app.browser_policies
            .set(policies)
            .map_err(|_| io::Error::other("browser already configured"))?;
    }
    let browser_config = browser_config.map(Arc::new);
    if let Some(config) = &browser_config {
        use rmcp::transport::streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        };
        let service = crate::browser::BrowserService::new(config.clone(), Some(app.clone()));
        let mcp = StreamableHttpService::new(
            move || Ok(crate::browser::Tools::new(service.clone())),
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig {
                stateful_mode: false,
                ..Default::default()
            },
        );
        protected = protected
            .merge(
                crate::browser_access::workload_routes(config.clone())
                    .route_layer(middleware::from_fn_with_state(
                        app.clone(),
                        crate::audit::observe,
                    ))
                    .with_state(app.clone()),
            )
            .nest_service("/v1/browser/mcp", mcp);
    }
    let agent = agent.merge(protected).layer(middleware::from_fn_with_state(
        (app, tls, browser_config),
        authenticate,
    ));
    axum::serve(
        listener,
        agent.into_make_service_with_connect_info::<PeerIdentity>(),
    )
    .await
}

async fn authenticate(
    State((app, tls, browser_config)): State<(
        App,
        Arc<Tls>,
        Option<Arc<crate::browser::BrowserConfig>>,
    )>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(peer) = req
        .extensions()
        .get::<ConnectInfo<PeerIdentity>>()
        .map(|peer| peer.0.clone())
    else {
        return error_response(StatusCode::UNAUTHORIZED);
    };
    let verified = (|| {
        let snapshot = tls
            .snapshot
            .read()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let pin = snapshot.verify(&peer).ok_or(StatusCode::UNAUTHORIZED)?;
        let mapped = snapshot.workloads.get(&pin).cloned();
        let enrollment_route = req.uri().path() == crate::workload_enrollment::PATH
            && matches!(*req.method(), Method::GET | Method::POST);
        if enrollment_route {
            if req.uri().query().is_some() || req.headers().contains_key(header::AUTHORIZATION) {
                return Err(StatusCode::BAD_REQUEST);
            }
            if !snapshot.enrollment_enabled {
                return Err(StatusCode::NOT_FOUND);
            }
            if mapped.is_some() {
                return Err(StatusCode::CONFLICT);
            }
            return Ok((pin, None, false));
        }
        if let Some(agent) = mapped {
            return Ok((pin, Some(agent), false));
        }
        if snapshot.enrollment_enabled {
            let enrolled = app.enrollments.read()?.get(&pin).cloned();
            if let Some(agent) = enrolled {
                return Ok((pin, Some(agent), true));
            }
        }
        Err(StatusCode::UNAUTHORIZED)
    })();
    let (pin, agent, enrolled) = match verified {
        Ok(verified) => verified,
        Err(status) => return error_response(status),
    };
    let Some(agent) = agent else {
        let _permit = match app.enrollments.admit() {
            Ok(permit) => permit,
            Err(status) => return error_response(status),
        };
        req.extensions_mut().insert(crate::audit::Actor(format!(
            "workload-certificate/{}",
            crate::workload_enrollment::format_pin(&pin)
        )));
        req.extensions_mut()
            .insert(EnrollmentPeer { tls, peer, pin });
        return next.run(req).await;
    };
    if let Err(status) = app.require_workload_active(&agent) {
        return error_response(status);
    }
    let registration = if let Some(client) = &app.managed_workloads {
        // Browser MCP permissions are independent of named proxy routes.
        if req.uri().path().starts_with("/v1/browser/") {
            return error_response(StatusCode::FORBIDDEN);
        }
        match client
            .workload_routes(&agent, &crate::workload_enrollment::format_pin(&pin))
            .await
        {
            Ok(decision) => Some(decision),
            Err(status) => return error_response(status),
        }
    } else {
        None
    };
    if req.headers().contains_key(header::AUTHORIZATION) {
        let allowed = workload_fingerprint(req.headers()).and_then(|digest| {
            let keys = app
                .keys
                .lock()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            keys.get(&digest)
                .filter(|grant| {
                    grant.agent == agent.as_ref()
                        && grant.registration.as_ref() == registration.as_ref().map(|r| &r.0)
                        && registration.as_ref().is_none_or(|(_, routes)| {
                            grant.routes.iter().all(|route| routes.contains(route))
                        })
                        && grant
                            .workload_leaf
                            .is_none_or(|required| enrolled && required == pin)
                })
                .map(|_| ())
                .ok_or(StatusCode::UNAUTHORIZED)
        });
        if let Err(status) = allowed {
            return error_response(status);
        }
    }
    let identity = Identity {
        registration,
        agent,
        tls,
        peer,
        pin,
        enrolled,
        enrollments: app.enrollments.clone(),
    };
    if req.uri().path() == "/v1/browser/mcp" || req.uri().path().starts_with("/v1/browser/mcp/") {
        let allowed = (|| {
            let site = browser_config
                .as_ref()
                .and_then(|config| config.site_for(&identity.agent))
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let store = app.accounts.as_deref().ok_or(StatusCode::UNAUTHORIZED)?;
            let _identity = identity.hold(&identity.agent)?;
            crate::browser_access::require(store, &identity, site)
        })();
        if let Err(status) = allowed {
            return error_response(status);
        }
    }
    if req.uri().path() == "/v1/browser/access" {
        req.extensions_mut().insert(crate::audit::Actor(format!(
            "workload-certificate/{}",
            crate::workload_enrollment::format_pin(&pin)
        )));
    }
    req.extensions_mut().insert(identity);
    next.run(req).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadIssue {
    routes: HashSet<String>,
    ttl_seconds: u32,
}

async fn issue(
    State(app): State<App>,
    Extension(identity): Extension<Identity>,
    req: Request,
) -> Response {
    let result = async {
        if !is_json(req.headers()) {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let body = read_body(req.into_body(), 16 * 1024).await?;
        let request: WorkloadIssue =
            serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        mint_grant(
            &app,
            Issue {
                task: None,
                agent: identity.agent.to_string(),
                routes: request.routes,
                ttl_seconds: request.ttl_seconds,
            },
            None,
            Some(&identity),
        )
    }
    .await;
    match result {
        Ok(grant) => {
            let resource = crate::audit::Resource(grant.id.clone());
            no_store((StatusCode::CREATED, Extension(resource), Json(grant)).into_response())
        }
        Err(status) => error_response(status),
    }
}

#[cfg(test)]
mod tests;
