use crate::policy::validate_target;
use crate::provider_http::UNAVAILABLE;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Spec {
    host: String,
    auth: Auth,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Auth {
    Bearer {
        token_env: String,
    },
    ApiKey {
        header: ApiHeader,
        key_env: String,
    },
    Basic {
        username_env: String,
        password_env: String,
    },
    Bitwarden {
        socket: std::path::PathBuf,
        record: String,
        inject: Injection,
    },
    Managed {
        secret: crate::openbao::Reference,
        inject: Injection,
    },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Injection {
    Bearer,
    ApiKey {
        header: ApiHeader,
    },
    Basic,
    SessionCookie {
        name: String,
    },
    LoginForm(crate::form_login::Form),
    ClientCredentials {
        token_endpoint: String,
        scope: String,
    },
}

pub(crate) struct Managed {
    pub(crate) binding: Option<crate::autofill::Binding>,
    target: Url,
    source: Source,
    inject: Injection,
}

enum Source {
    OpenBao(crate::openbao::Reference),
    Bitwarden {
        client: reqwest::Client,
        record: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Secret {
    host: String,
    routes: HashSet<String>,
    expires_at: u64,
    value: String,
    username: Option<String>,
}

impl Managed {
    pub(crate) fn is_vault_form(&self) -> bool {
        self.binding.is_some() && matches!(self.inject, Injection::LoginForm(_))
    }
    pub(crate) fn needs_openbao(&self) -> bool {
        matches!(self.source, Source::OpenBao(_))
    }
    pub(crate) async fn resolve(
        &self,
        bao: Option<&crate::openbao::Client>,
        route_name: &str,
        target: &Url,
        client: &reqwest::Client,
        authorize: impl Fn() -> Result<(), StatusCode>,
    ) -> Result<Credential, StatusCode> {
        let unavailable = crate::provider_http::UNAVAILABLE;
        if self.target.origin() != target.origin() {
            return Err(unavailable);
        }
        let secret: Secret = match &self.source {
            Source::OpenBao(reference) => reference.json(bao.ok_or(unavailable)?).await?,
            Source::Bitwarden { client, record } => {
                let request = serde_json::json!({"version":1,"record":record,"host":target.host_str(),"route":route_name});
                let reply = client
                    .post("http://localhost/v1/credentials/resolve")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(request.to_string())
                    .send()
                    .await
                    .map_err(|_| unavailable)?;
                crate::provider_http::json(reply).await?
            }
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| unavailable)?
            .as_secs();
        if target.origin() != self.target.origin()
            || self.target.host_str() != Some(secret.host.as_str())
            || secret.expires_at <= now
            || !secret.routes.contains(route_name)
        {
            return Err(unavailable);
        }
        let check = || {
            authorize()?;
            if SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| UNAVAILABLE)?
                .as_secs()
                >= secret.expires_at
            {
                return Err(UNAVAILABLE);
            }
            Ok(())
        };
        check()?;
        let resolved = match (&self.inject, secret.username.as_deref()) {
            (Injection::Bearer, None) => Credential::bearer(&secret.value),
            (Injection::ApiKey { header }, None) => api_key(header, &secret.value),
            (Injection::Basic, Some(user)) => basic(user, &secret.value),
            (Injection::LoginForm(form), Some(user)) => {
                return form
                    .login(client, target, user, &secret.value, &check)
                    .await;
            }
            (Injection::SessionCookie { name }, None)
                if crate::form_login::cookie_value(&secret.value) =>
            {
                Credential::new(header::COOKIE, &format!("{name}={}", secret.value))
            }
            (
                Injection::ClientCredentials {
                    token_endpoint,
                    scope,
                },
                Some(user),
            ) => {
                let encode = |s: &str| {
                    url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>()
                };
                let auth = basic(&encode(user), &encode(&secret.value)).map_err(|_| UNAVAILABLE)?;
                let reply = client
                    .post(token_endpoint)
                    .header(auth.header, auth.value)
                    .form(&[
                        ("grant_type", "client_credentials"),
                        ("scope", scope.as_str()),
                    ])
                    .send()
                    .await
                    .map_err(|_| UNAVAILABLE)?;
                #[derive(Deserialize)]
                struct Token {
                    access_token: String,
                    token_type: String,
                    scope: Option<String>,
                    expires_in: u64,
                }
                let token: Token = crate::provider_http::json(reply).await?;
                if !token.token_type.eq_ignore_ascii_case("bearer")
                    || token.expires_in == 0
                    || token.scope.as_ref().is_some_and(|granted| {
                        granted.split_ascii_whitespace().collect::<HashSet<_>>()
                            != scope.split_ascii_whitespace().collect()
                    })
                {
                    return Err(UNAVAILABLE);
                }
                Credential::bearer(&token.access_token)
            }
            _ => return Err(unavailable),
        };
        resolved.map_err(|_| unavailable)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ApiHeader {
    ApiKey,
    XApiKey,
    XAuthToken,
    XSubscriptionToken,
}

pub(crate) struct Credential {
    pub(crate) header: HeaderName,
    pub(crate) value: HeaderValue,
}

impl Credential {
    pub(crate) fn bearer(token: &str) -> Result<Self, &'static str> {
        if !visible(token) {
            return Err("invalid upstream bearer credential");
        }
        Self::new(header::AUTHORIZATION, &format!("Bearer {token}"))
    }

    fn new(header: HeaderName, value: &str) -> Result<Self, &'static str> {
        let mut value =
            HeaderValue::from_str(value).map_err(|_| "invalid upstream credential header")?;
        value.set_sensitive(true);
        Ok(Self { header, value })
    }
}

fn visible(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_reference(name: &str) -> bool {
    name.strip_prefix("GATEWAY_UPSTREAM_")
        .is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix.len() <= 96
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn get(name: &str, get_secret: &impl Fn(&str) -> Option<String>) -> Result<String, &'static str> {
    if !valid_reference(name) {
        return Err("named credentials require GATEWAY_UPSTREAM_* environment references");
    }
    get_secret(name).ok_or("missing named upstream credential")
}

impl Spec {
    pub(crate) fn permits_action(&self, jira: bool) -> bool {
        match &self.auth {
            Auth::Bearer { .. } => true,
            Auth::Basic { .. } => jira,
            Auth::Managed { inject, .. } | Auth::Bitwarden { inject, .. } => {
                matches!(inject, Injection::Bearer) || (jira && matches!(inject, Injection::Basic))
            }
            _ => false,
        }
    }

    /// Only simple, provider-specific key injection is valid for web APIs.
    pub(crate) fn web_header(&self) -> Option<&'static str> {
        match &self.auth {
            Auth::Bearer { .. } => Some("authorization"),
            Auth::ApiKey { header, .. } => Some(header.name()),
            Auth::Bitwarden { inject, .. } | Auth::Managed { inject, .. } => match inject {
                Injection::Bearer => Some("authorization"),
                Injection::ApiKey { header } => Some(header.name()),
                _ => None,
            },
            _ => None,
        }
    }

    fn target(&self) -> Result<Url, &'static str> {
        let err = "credential host must be one exact public HTTPS DNS hostname";
        if self.host.len() > 253
            || !self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(err);
        }
        validate_target(&format!("https://{}/", self.host)).map_err(|_| err)
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        self.target()?;
        let valid = match &self.auth {
            Auth::Bitwarden { socket, record, .. } => {
                socket.is_absolute() && crate::valid_name(record)
            }
            Auth::Managed { secret, .. } => return secret.validate_namespace("api"),
            Auth::Bearer { token_env } => valid_reference(token_env),
            Auth::ApiKey { key_env, .. } => valid_reference(key_env),
            Auth::Basic {
                username_env,
                password_env,
            } => {
                valid_reference(username_env)
                    && valid_reference(password_env)
                    && username_env != password_env
            }
        };
        valid
            .then_some(())
            .ok_or("invalid named upstream credential environment references")
    }

    pub(crate) fn managed(
        &self,
        route: &Url,
        method: &str,
    ) -> Result<Option<Managed>, &'static str> {
        let (source, inject) = match &self.auth {
            Auth::Managed { secret, inject } => (Source::OpenBao(secret.clone()), inject),
            Auth::Bitwarden {
                socket,
                record,
                inject,
            } => {
                let client = reqwest::Client::builder()
                    .unix_socket(socket.clone())
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .timeout(std::time::Duration::from_secs(20))
                    .build()
                    .map_err(|_| "cannot initialize bitwarden credential plugin")?;
                (
                    Source::Bitwarden {
                        client,
                        record: record.clone(),
                    },
                    inject,
                )
            }
            _ => return Ok(None),
        };
        let target = self.target()?;
        if route.origin() != target.origin() {
            return Err("named credential origin does not match route destination");
        }
        let binding = if let Auth::Bitwarden { socket, record, .. } = &self.auth {
            let authentication = match inject {
                Injection::Bearer => "Bearer token",
                Injection::ApiKey { .. } => "API key",
                Injection::Basic => "HTTP Basic",
                Injection::LoginForm(form) => {
                    form.validate(route)?;
                    "Website login form"
                }
                Injection::SessionCookie { name } if crate::form_login::identifier(name) => {
                    "Session cookie"
                }
                Injection::ClientCredentials {
                    token_endpoint,
                    scope,
                } if validate_target(token_endpoint)?.origin() == target.origin()
                    && token_endpoint != route.as_str()
                    && !scope.is_empty()
                    && scope.len() <= 512
                    && scope.split(' ').all(|p| {
                        !p.is_empty() && p.bytes().all(|b| matches!(b,0x21|0x23..=0x5b|0x5d..=0x7e))
                    }) =>
                {
                    "OAuth client credentials"
                }
                _ => return Err("invalid Bitwarden authentication configuration"),
            };
            let bytes = serde_json::to_vec(&(method, route.as_str(), socket, record, inject))
                .map_err(|_| "invalid autofill binding")?;
            Some(crate::autofill::Binding {
                id: format!("{:x}", Sha256::digest(bytes)),
                authentication,
            })
        } else {
            if !matches!(
                inject,
                Injection::Basic | Injection::Bearer | Injection::ApiKey { .. }
            ) {
                return Err("browserless autofill requires bitwarden");
            }
            None
        };
        Ok(Some(Managed {
            binding,
            target,
            source,
            inject: inject.clone(),
        }))
    }

    pub(crate) fn resolve(
        &self,
        route: &Url,
        get_secret: &impl Fn(&str) -> Option<String>,
    ) -> Result<Credential, &'static str> {
        if route.origin() != self.target()?.origin() {
            return Err("named credential origin does not match route destination");
        }
        match &self.auth {
            Auth::Bearer { token_env } => Credential::bearer(&get(token_env, get_secret)?),
            Auth::ApiKey { header, key_env } => api_key(header, &get(key_env, get_secret)?),
            Auth::Basic {
                username_env,
                password_env,
            } => basic(
                &get(username_env, get_secret)?,
                &get(password_env, get_secret)?,
            ),
            Auth::Managed { .. } | Auth::Bitwarden { .. } => {
                Err("managed credentials require a credential provider")
            }
        }
    }
}

impl ApiHeader {
    fn name(&self) -> &'static str {
        match self {
            Self::ApiKey => "api-key",
            Self::XApiKey => "x-api-key",
            Self::XAuthToken => "x-auth-token",
            Self::XSubscriptionToken => "x-subscription-token",
        }
    }
}

fn api_key(header: &ApiHeader, value: &str) -> Result<Credential, &'static str> {
    if !visible(value) {
        return Err("invalid upstream API key");
    }
    let name = HeaderName::from_static(header.name());
    Credential::new(name, value)
}

fn basic(user: &str, password: &str) -> Result<Credential, &'static str> {
    let basic_safe =
        |s: &str| !s.is_empty() && s.len() <= 1024 && s.bytes().all(|b| (32..=126).contains(&b));
    if !basic_safe(user) || user.contains(':') || !basic_safe(password) {
        return Err("invalid upstream Basic credential");
    }
    Credential::new(
        header::AUTHORIZATION,
        &format!("Basic {}", STANDARD.encode(format!("{user}:{password}"))),
    )
}
