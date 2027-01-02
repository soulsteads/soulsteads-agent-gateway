use axum::http::{HeaderValue, Method};
use reqwest::{
    Url,
    dns::{Addrs, Name, Resolve, Resolving},
};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::Ipv4Addr,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    pub(crate) openbao: Option<crate::openbao::Config>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    pub(crate) connections: Option<crate::connections::Config>,
    #[serde(default)]
    agent_modes: AgentModes,
    #[serde(default)]
    pub(crate) agent_reviews: crate::decision::AgentReviews,
    #[serde(default)]
    plugins: HashMap<String, crate::plugins::Config>,
    #[serde(default)]
    pub(crate) agent_limits: HashMap<String, crate::limits::Limits>,
    #[serde(default)]
    credentials: HashMap<String, crate::credentials::Spec>,
    #[serde(default)]
    oauth_providers: HashMap<String, crate::oauth::Config>,
    #[serde(default)]
    pub(crate) domains: DomainPolicy,
    decision_model: Option<ModelConfig>,
    routes: HashMap<String, RouteConfig>,
    agents: HashMap<String, HashSet<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteConfig {
    #[serde(default)]
    provider_idempotency_key: bool,
    #[serde(default)]
    plugins: crate::plugins::Bindings,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    adapter: Option<crate::adapters::Adapter>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    posting: Option<crate::posting::Config>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    wallet: Option<crate::wallet::Wallet>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    connection_operation: Option<crate::connections::Operation>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    openbao_credential: Option<crate::openbao::Reference>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    credential: Option<String>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    oauth_provider: Option<String>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    web: Option<crate::web::Spec>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    web_broker: Option<crate::web_broker::Config>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    data_policy: Option<crate::data_policy::DataPolicy>,
    consequential: Option<crate::governance::Consequential>,
    approval: Option<ApprovalMode>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    screening: Option<crate::decision::Screening>,
    review: Option<ReviewPolicy>,
    method: String,
    url: String,
    bearer_env: Option<String>,
}

pub(crate) struct Route {
    pub(crate) provider_idempotency_key: bool,
    pub(crate) plugins: crate::plugins::Hooks,
    pub(crate) adapter: Option<crate::adapters::Adapter>,
    pub(crate) posting: Option<crate::posting::Posting>,
    pub(crate) wallet: Option<crate::wallet::Wallet>,
    pub(crate) connection_operation: Option<crate::connections::Operation>,
    pub(crate) openbao_credential: Option<crate::openbao::Reference>,
    mandatory_approval: bool,
    pub(crate) consequential: Option<crate::governance::Consequential>,
    pub(crate) credential: Option<crate::credentials::Credential>,
    pub(crate) managed_credential: Option<crate::credentials::Managed>,
    pub(crate) oauth_provider: Option<String>,
    pub(crate) web: Option<crate::web::Provider>,
    pub(crate) web_broker: Option<crate::web_broker::Broker>,
    pub(crate) data_policy: crate::data_policy::DataPolicy,
    pub(crate) approval_required: bool,
    pub(crate) domain_allowed: bool,
    pub(crate) screening: Option<crate::decision::Screening>,
    pub(crate) review: Option<ReviewPolicy>,
    pub(crate) method: Method,
    pub(crate) url: Url,
    pub(crate) authorization: Option<HeaderValue>,
}

impl Route {
    pub(crate) fn default_mode(&self) -> Mode {
        if self.approval_required {
            Mode::Approval
        } else {
            Mode::Auto
        }
    }

    pub(crate) fn permits_auto(&self) -> bool {
        !self.mandatory_approval
            && self.method != Method::DELETE
            && (self.web.is_some()
                || self.connection_operation.is_some()
                || self.posting.as_ref().is_some_and(|p| p.permits_auto())
                || (self.data_policy.response.is_some()
                    && (self.method == Method::GET || self.data_policy.request.is_some())))
    }
}

pub(crate) fn validate_agent_reviews(
    reviews: &crate::decision::AgentReviews,
    routes: &Routes,
    agents: &Agents,
    modes: &AgentModes,
    has_model: bool,
) -> Result<(), &'static str> {
    for (agent, reviews) in reviews {
        let allowed = agents
            .get(agent)
            .ok_or("agent_reviews references an unknown agent")?;
        for (name, review) in reviews {
            let route = routes
                .get(name)
                .filter(|_| allowed.contains(name))
                .ok_or("agent_reviews references a route outside the agent grant")?;
            let mode = modes
                .get(agent)
                .and_then(|routes| routes.get(name))
                .copied()
                .unwrap_or_else(|| route.default_mode());
            if !has_model
                || review.deny_on.is_empty()
                || mode != Mode::Auto
                || !route.permits_auto()
            {
                return Err(
                    "agent_reviews requires a classifier, at least one deny_on category, and an automatic route with deterministic contracts",
                );
            }
        }
    }
    Ok(())
}

pub(crate) type Routes = HashMap<String, Route>;
pub(crate) type Agents = HashMap<String, HashSet<String>>;
pub(crate) type AgentModes = HashMap<String, HashMap<String, Mode>>;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    Deny,
    Approval,
    Auto,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ApprovalMode {
    Required,
    Off,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DomainPolicy {
    #[serde(default, deserialize_with = "read_allowlist")]
    allow: Option<Vec<DomainPattern>>,
    #[serde(default)]
    deny: Vec<DomainPattern>,
}

fn read_allowlist<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<Vec<DomainPattern>>, D::Error> {
    // Only an omitted field disables the allowlist. Explicit null is a config error.
    Vec::deserialize(de).map(Some)
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "String")]
struct DomainPattern {
    name: String,
    subdomains_only: bool,
}

impl TryFrom<String> for DomainPattern {
    type Error = &'static str;

    fn try_from(pattern: String) -> Result<Self, Self::Error> {
        let err = "domain rule must be an ASCII DNS name or a *.domain subdomain pattern";
        let subdomains_only = pattern.starts_with("*.");
        let name = pattern.strip_prefix("*.").unwrap_or(&pattern);
        if name.len() > 253
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(err);
        }
        // Use the same hostname parser and validation as configured route URLs.
        let url = validate_target(&format!("https://{name}/")).map_err(|_| err)?;
        let Some(url::Host::Domain(name)) = url.host() else {
            return Err(err);
        };
        Ok(Self {
            name: name.to_owned(),
            subdomains_only,
        })
    }
}

impl DomainPattern {
    fn matches(&self, host: &str) -> bool {
        if self.subdomains_only {
            host.strip_suffix(&self.name)
                .is_some_and(|prefix| prefix.ends_with('.'))
        } else {
            host == self.name
        }
    }
}

impl DomainPolicy {
    pub(crate) fn permits(&self, url: &Url) -> bool {
        let Some(url::Host::Domain(host)) = url.host() else {
            return false;
        };
        !self.deny.iter().any(|rule| rule.matches(host))
            && self
                .allow
                .as_ref()
                .is_none_or(|rules| rules.iter().any(|rule| rule.matches(host)))
    }
}

impl Config {
    pub(crate) fn take_oauth(&mut self) -> Result<crate::oauth::Providers, &'static str> {
        let configs = std::mem::take(&mut self.oauth_providers);
        crate::oauth::compile(configs, |url| self.domains.permits(url))
    }

    pub(crate) fn compile(
        self,
        get_secret: impl Fn(&str) -> Option<String>,
    ) -> Result<(Routes, Agents, AgentModes, Option<ModelConfig>), &'static str> {
        if self.routes.is_empty() || self.agents.is_empty() {
            return Err("configure at least one route and one agent");
        }
        for (name, spec) in &self.credentials {
            if !valid_name(name) {
                return Err("invalid upstream credential alias");
            }
            spec.validate()?;
        }
        let plugins = crate::plugins::registry(self.plugins)?;
        let mut routes = HashMap::new();
        let mut wallet_limits = HashMap::new();
        let mut account_limits = HashMap::new();
        for (name, route) in self.routes {
            if !valid_name(&name) {
                return Err("invalid route name");
            }
            let method = match route.method.as_str() {
                "GET" => Method::GET,
                "POST" => Method::POST,
                "PUT" => Method::PUT,
                "PATCH" => Method::PATCH,
                "DELETE" => Method::DELETE,
                _ => return Err("unsupported route method"),
            };
            let (url, web) = if let Some(spec) = route.web {
                if method != Method::POST
                    || route.posting.is_some()
                    || route.wallet.is_some()
                    || route.connection_operation.is_some()
                    || route.adapter.is_some()
                    || route.bearer_env.is_some()
                    || route.openbao_credential.is_some()
                    || route.oauth_provider.is_some()
                    || route.web_broker.is_some()
                    || route.consequential.is_some()
                    || route.provider_idempotency_key
                    || route.data_policy.is_some()
                {
                    return Err("web routes require POST and their own contracts and credentials");
                }
                let (url, provider) = spec.compile(
                    &route.url,
                    route
                        .credential
                        .as_ref()
                        .and_then(|name| self.credentials.get(name)),
                )?;
                (url, Some(provider))
            } else {
                (validate_target(&route.url)?, None)
            };
            let wallet_required = route.wallet.is_some();
            let typed = route.posting.is_some() || wallet_required;
            if typed {
                let jira = route
                    .posting
                    .as_ref()
                    .is_some_and(|config| config.is_jira());
                let credential = route.bearer_env.is_some()
                    || (route.posting.is_some() && route.oauth_provider.is_some())
                    || route
                        .credential
                        .as_ref()
                        .and_then(|name| self.credentials.get(name))
                        .is_some_and(|spec| spec.permits_action(jira));
                if !credential
                    || method != Method::POST
                    || route.url != url.as_str()
                    || (wallet_required && route.posting.is_some())
                    || route.adapter.is_some()
                    || route.connection_operation.is_some()
                    || route.data_policy.is_some()
                    || route.web_broker.is_some()
                    || route.openbao_credential.is_some()
                    || route.provider_idempotency_key
                {
                    return Err(
                        "posting and wallet routes require an exclusive fixed POST with a supported credential",
                    );
                }
            }
            if let Some(wallet) = &route.wallet {
                wallet.validate(&url)?;
                let account = (wallet.merchant.clone(), wallet.currency.clone());
                if wallet_limits
                    .insert(account, wallet.daily_limit)
                    .is_some_and(|limit| limit != wallet.daily_limit)
                {
                    return Err(
                        "wallet routes for the same merchant and currency must share a daily limit",
                    );
                }
            }
            let posting = route
                .posting
                .map(|config| config.compile(&url))
                .transpose()?;
            if matches!(&route.approval, Some(ApprovalMode::Off))
                && (wallet_required || posting.as_ref().is_some_and(|p| !p.permits_auto()))
            {
                return Err(
                    "wallet and posting routes without preapproved messages require approval",
                );
            }
            let data_policy = match route.data_policy {
                Some(p) => {
                    if (p.request.is_none() && p.response.is_none())
                        || (p.request.is_some() && method == Method::GET)
                    {
                        return Err(
                            "data_policy requires a directional contract; GET supports response contracts only",
                        );
                    }
                    p
                }
                None => Default::default(),
            };
            if let Some(operation) = route.connection_operation
                && (method != Method::POST
                    || url.as_str() != operation.url()
                    || route.adapter.is_some()
                    || route.bearer_env.is_some()
                    || route.credential.is_some()
                    || route.openbao_credential.is_some()
                    || route.oauth_provider.is_some()
                    || route.web_broker.is_some()
                    || route.consequential.is_some())
            {
                return Err(
                    "connection operations require their pinned URL and POST and cannot be combined with other adapters or credentials",
                );
            }
            if let Some(adapter) = route.adapter {
                adapter.validate(&method, &url, &data_policy)?;
            }
            if let Some(review) = &route.review
                && (self.decision_model.is_none() || review.deny_on.is_empty())
            {
                return Err(
                    "reviewed routes require decision_model and at least one deny_on category",
                );
            }
            if let Some(reference) = &route.openbao_credential {
                reference.validate_legacy()?;
                if route.credential.is_some()
                    || route.bearer_env.is_some()
                    || data_policy.response.is_none()
                {
                    return Err(
                        "OpenBao credentials require a response contract and cannot be combined with other credentials",
                    );
                }
            }
            if (route.oauth_provider.is_some() || route.web_broker.is_some())
                && (route.credential.is_some()
                    || route.bearer_env.is_some()
                    || route.openbao_credential.is_some()
                    || (data_policy.response.is_none() && !typed)
                    || (route.oauth_provider.is_some() && route.web_broker.is_some()))
            {
                return Err(
                    "OAuth and web credentials require a response contract and cannot be combined with other credentials",
                );
            }
            let web_broker = route
                .web_broker
                .map(|config| {
                    if data_policy.request.is_some()
                        || matches!(&route.approval, Some(ApprovalMode::Off))
                    {
                        return Err("web broker requires approval and accepts no workload payload");
                    }
                    crate::web_broker::Broker::compile(config, &method, &url)
                })
                .transpose()?;
            let web_approval = web_broker.is_some();
            if let Some(controls) = &route.consequential {
                controls.validate()?;
                if controls.budget().is_some()
                    && (method != Method::POST
                        || data_policy.request.is_none()
                        || data_policy.response.is_none()
                        || route.adapter.is_some()
                        || web_approval)
                {
                    return Err("Spending limits require a contracted direct POST operation.");
                }
                let limit = (controls.account_limit(), controls.budget());
                if account_limits
                    .insert(controls.account.clone(), limit.clone())
                    .is_some_and(|previous| previous != limit)
                {
                    return Err(
                        "consequential routes sharing an account must share account_daily_limit and daily currency budget",
                    );
                }
                if method == Method::GET
                    || route.connection_operation.is_some()
                    || matches!(&route.approval, Some(ApprovalMode::Off))
                {
                    return Err(
                        "consequential controls require a mutating route with approval enabled",
                    );
                }
            }
            let consequential = route.consequential.is_some();
            let (credential, managed_credential) = if let Some(name) = route.credential {
                if route.bearer_env.is_some()
                    || (data_policy.response.is_none() && !typed && web.is_none())
                {
                    return Err(
                        "named credentials require a response contract and cannot be combined with bearer_env",
                    );
                }
                let spec = self
                    .credentials
                    .get(&name)
                    .ok_or("unknown upstream credential alias")?;
                match spec.managed(&url, method.as_str())? {
                    Some(managed) => (None, Some(managed)),
                    None => (Some(spec.resolve(&url, &get_secret)?), None),
                }
            } else {
                (None, None)
            };
            if route.provider_idempotency_key
                && (method == Method::GET || route.connection_operation.is_some())
            {
                return Err("provider idempotency keys require a mutating operation");
            }
            let authorization = if let Some(env) = route.bearer_env {
                if env.starts_with("GATEWAY_ADMIN_")
                    || env.starts_with("GATEWAY_OPERATOR_")
                    || env.starts_with("GATEWAY_TLS_")
                    || env.starts_with("GATEWAY_DECISION_ROUTER_")
                    || env.starts_with("GATEWAY_DECISION_API_")
                    || env.starts_with("GATEWAY_DECISION_LOCAL_")
                    || env.starts_with("GATEWAY_DECISION_SPECIALIST")
                    || env.starts_with("GATEWAY_OPENBAO_")
                    || env.starts_with("GATEWAY_OPERATOR_")
                    || env.starts_with("GATEWAY_OAUTH_")
                    || env.starts_with("GATEWAY_WEB_")
                    || env.starts_with("GATEWAY_TOTP_")
                    || env.is_empty()
                    || !env
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err("invalid upstream credential environment variable name");
                }
                let value = get_secret(&env).ok_or("missing upstream credential")?;
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err("invalid upstream credential");
                }
                let mut header = HeaderValue::from_str(&format!("Bearer {value}"))
                    .map_err(|_| "invalid upstream credential")?;
                header.set_sensitive(true);
                Some(header)
            } else {
                None
            };
            routes.insert(
                name,
                Route {
                    provider_idempotency_key: route.provider_idempotency_key,
                    plugins: route.plugins.bind(
                        &plugins,
                        &data_policy,
                        route.connection_operation.is_some() || typed || web.is_some(),
                    )?,
                    posting,
                    wallet: route.wallet,
                    adapter: route.adapter,
                    connection_operation: route.connection_operation,
                    data_policy,
                    consequential: route.consequential,
                    mandatory_approval: consequential
                        || wallet_required
                        || web_approval
                        || matches!(&route.approval, Some(ApprovalMode::Required)),
                    approval_required: consequential
                        || wallet_required
                        || web_approval
                        || route.approval.map_or(method != Method::GET, |mode| {
                            matches!(mode, ApprovalMode::Required)
                        }),
                    domain_allowed: self.domains.permits(&url)
                        || (web.is_some()
                            && url.host_str() == Some("127.0.0.1")
                            && self.domains.allow.is_none()),
                    web,
                    screening: route.screening,
                    review: route.review,
                    method,
                    url,
                    authorization,
                    credential,
                    managed_credential,
                    oauth_provider: route.oauth_provider,
                    web_broker,
                    openbao_credential: route.openbao_credential,
                },
            );
        }
        for (agent, allowed) in &self.agents {
            if !valid_name(agent)
                || allowed.is_empty()
                || !allowed.iter().all(|r| routes.contains_key(r))
            {
                return Err("invalid agent policy or unknown route in agent policy");
            }
        }
        for (agent, overrides) in &self.agent_modes {
            let granted = self
                .agents
                .get(agent)
                .ok_or("agent_modes references an unknown agent")?;
            for (name, mode) in overrides {
                if !granted.contains(name) {
                    return Err("agent_modes cannot expand the agent's route allowlist");
                }
                let route = &routes[name];
                if *mode == Mode::Auto && !route.permits_auto() {
                    return Err(
                        "auto cannot override required approval or run DELETE; auto requires a response contract and mutations also require a request contract",
                    );
                }
            }
        }
        Ok((routes, self.agents, self.agent_modes, self.decision_model))
    }
}

pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub(crate) fn validate_target(raw: &str) -> Result<Url, &'static str> {
    let invalid = "route URL must be a fixed public HTTPS DNS name on port 443, without credentials, query, or fragment";
    if !raw.starts_with("https://") || raw.contains(['\\', '\r', '\n', '\t']) {
        return Err(invalid);
    }
    let authority = raw[8..].split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(invalid);
    }
    let url = Url::parse(raw).map_err(|_| invalid)?;
    let Some(url::Host::Domain(host)) = url.host() else {
        return Err(invalid);
    };
    let labels = host.split('.');
    if url.scheme() != "https"
        || url.port_or_known_default() != Some(443)
        || url.query().is_some()
        || url.fragment().is_some()
        || !host.contains('.')
        || labels.clone().any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || matches!(
            host.rsplit('.').next(),
            Some(
                "localhost"
                    | "local"
                    | "internal"
                    | "lan"
                    | "home"
                    | "test"
                    | "invalid"
                    | "onion"
                    | "arpa"
                    | "example"
            )
        )
    {
        return Err(invalid);
    }
    Ok(url)
}

pub(crate) fn public_ipv4(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

pub(crate) struct PublicDns;

impl Resolve for PublicDns {
    fn resolve(&self, host: Name) -> Resolving {
        Box::pin(async move {
            // The HTTP client connects to these exact vetted addresses; it does not perform a second lookup.
            let name = format!("{}.", host.as_str());
            let mut addresses = Vec::new();
            for addr in tokio::net::lookup_host((name, 443)).await? {
                if let std::net::IpAddr::V4(ip) = addr.ip() {
                    if !public_ipv4(ip) {
                        return Err(io::Error::other("disallowed upstream address").into());
                    }
                    addresses.push(addr);
                }
            }
            if addresses.is_empty() {
                return Err(io::Error::other("no public IPv4 upstream address").into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}
use crate::decision::{ModelConfig, ReviewPolicy};
