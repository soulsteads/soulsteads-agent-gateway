use axum::http::{HeaderValue, StatusCode};
use reqwest::{Certificate, Url};
use serde::Deserialize;
use std::{collections::HashMap, io::Read, time::Duration};

const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const MAX_BODY: usize = 64 * 1024;
const TOKEN_ENV: &str = "GATEWAY_OPENBAO_TOKEN";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    address: String,
    mount: String,
    ca_pem_file: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reference {
    path: String,
    field: String,
}

impl Reference {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if !secret_path(&self.path) || !segment(&self.field) {
            return Err("invalid OpenBao credential path or field");
        }
        Ok(())
    }

    pub(crate) fn validate_legacy(&self) -> Result<(), &'static str> {
        self.validate()?;
        if matches!(
            self.path.split('/').next(),
            Some("api" | "oauth" | "web" | "totp" | "connections" | "connector-clients")
        ) {
            return Err("legacy OpenBao references cannot access managed custody namespaces");
        }
        Ok(())
    }

    pub(crate) fn validate_namespace(&self, namespace: &str) -> Result<(), &'static str> {
        self.validate()?;
        if self
            .path
            .split_once('/')
            .is_none_or(|(prefix, _)| prefix != namespace)
        {
            return Err("OpenBao reference has the wrong custody namespace");
        }
        Ok(())
    }

    pub(crate) async fn value(&self, client: &Client) -> Result<String, StatusCode> {
        let mut fields = client.read(&self.path).await?;
        match fields.remove(&self.field) {
            Some(serde_json::Value::String(secret)) => Ok(secret),
            _ => Err(UNAVAILABLE),
        }
    }

    pub(crate) async fn json<T: serde::de::DeserializeOwned>(
        &self,
        client: &Client,
    ) -> Result<T, StatusCode> {
        let mut fields = client.read(&self.path).await?;
        let value = fields.remove(&self.field).ok_or(UNAVAILABLE)?;
        serde_json::from_value(value).map_err(|_| UNAVAILABLE)
    }

    pub(crate) async fn resolve(
        &self,
        client: &Client,
    ) -> Result<crate::credentials::Credential, StatusCode> {
        crate::credentials::Credential::bearer(&self.value(client).await?).map_err(|_| UNAVAILABLE)
    }
}

pub(crate) struct Client {
    address: Url,
    mount: String,
    client: reqwest::Client,
    token: HeaderValue,
}

#[derive(Deserialize)]
struct Envelope {
    data: Record,
}
#[derive(Deserialize)]
struct Record {
    data: HashMap<String, serde_json::Value>,
}

pub(crate) fn segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn secret_path(path: &str) -> bool {
    path.len() <= 256 && path.split('/').all(segment)
}

impl Client {
    pub(crate) fn new(
        cfg: Config,
        get: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self, &'static str> {
        let err = "OpenBao address must be a fixed HTTPS origin without credentials or path";
        if !cfg.address.starts_with("https://")
            || !cfg.address.is_ascii()
            || cfg
                .address
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            || cfg.address.contains(['@', '\\', '%'])
        {
            return Err(err);
        }
        let address = Url::parse(&cfg.address).map_err(|_| err)?;
        if address.host().is_none()
            || address.port() == Some(0)
            || address.path() != "/"
            || address.query().is_some()
            || address.fragment().is_some()
        {
            return Err(err);
        }
        if !segment(&cfg.mount) {
            return Err("invalid OpenBao KV mount");
        }
        let token = get(TOKEN_ENV).ok_or("missing GATEWAY_OPENBAO_TOKEN")?;
        if token.is_empty() || token.len() > 4096 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid OpenBao token");
        }
        let mut token = HeaderValue::from_str(&token).map_err(|_| "invalid OpenBao token")?;
        token.set_sensitive(true);
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(4));
        if let Some(path) = cfg.ca_pem_file {
            let mut bytes = Vec::new();
            std::fs::File::open(path)
                .and_then(|f| f.take((MAX_BODY + 1) as u64).read_to_end(&mut bytes))
                .map_err(|_| "cannot read OpenBao CA certificate")?;
            if bytes.len() > MAX_BODY {
                return Err("OpenBao CA certificate exceeds size limit");
            }
            let cert =
                Certificate::from_pem(&bytes).map_err(|_| "invalid OpenBao CA certificate")?;
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(cert);
        }
        let client = builder
            .build()
            .map_err(|_| "cannot initialize OpenBao HTTP client")?;
        Ok(Self {
            address,
            mount: cfg.mount,
            client,
            token,
        })
    }

    pub(crate) async fn write_connection(
        &self,
        id: &str,
        grant: &str,
        expires_at: Option<u64>,
    ) -> Result<(), StatusCode> {
        if !segment(id) {
            return Err(UNAVAILABLE);
        }
        let mut target = self.address.clone();
        target.set_path(&format!("/v1/{}/data/connections/{id}", self.mount));
        let request = self
            .client
            .post(target)
            .header("x-vault-token", self.token.clone())
            .header("content-type", "application/json")
            .body(
                serde_json::json!({"data": {"grant": grant, "expires_at": expires_at}}).to_string(),
            );
        let result = request.send().await.map_err(|_| UNAVAILABLE)?;
        if result.status() == StatusCode::OK {
            Ok(())
        } else {
            Err(UNAVAILABLE)
        }
    }

    pub(crate) async fn delete_connection(&self, id: &str) -> Result<(), StatusCode> {
        if !segment(id) {
            return Err(UNAVAILABLE);
        }
        let mut target = self.address.clone();
        // Removing KV v2 metadata destroys prior versions as well as the current grant.
        target.set_path(&format!("/v1/{}/metadata/connections/{id}", self.mount));
        let result = self
            .client
            .delete(target)
            .header("x-vault-token", self.token.clone())
            .send()
            .await
            .map_err(|_| UNAVAILABLE)?;
        if matches!(
            result.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_FOUND
        ) {
            Ok(())
        } else {
            Err(UNAVAILABLE)
        }
    }

    pub(crate) async fn read(
        &self,
        path: &str,
    ) -> Result<HashMap<String, serde_json::Value>, StatusCode> {
        if !secret_path(path) {
            return Err(UNAVAILABLE);
        }
        let mut target = self.address.clone();
        target.set_path(&format!("/v1/{}/data/{}", self.mount, path));
        let mut res = self
            .client
            .get(target)
            .header("x-vault-token", self.token.clone())
            .send()
            .await
            .map_err(|_| UNAVAILABLE)?;
        if res.status() != StatusCode::OK
            || res
                .content_length()
                .is_some_and(|size| size > MAX_BODY as u64)
        {
            return Err(UNAVAILABLE);
        }
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|_| UNAVAILABLE)? {
            if chunk.len() > MAX_BODY - body.len() {
                return Err(UNAVAILABLE);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice::<Envelope>(&body)
            .map(|env| env.data.data)
            .map_err(|_| UNAVAILABLE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_secret_paths_and_fields() {
        for path in [
            "",
            "../other",
            "safe/../other",
            "safe//other",
            "/safe",
            "safe/",
            "safe/%2f",
            "safe?version=1",
        ] {
            assert!(!secret_path(path));
        }
        assert!(secret_path("provider/test-1"));
        let reference: Reference =
            serde_json::from_value(serde_json::json!({"path":"provider/test","field":"token"}))
                .unwrap();
        assert!(reference.validate().is_ok());
    }

    #[test]
    fn requires_configured_bao_and_a_contract_and_blocks_token_as_legacy_credential() {
        let check = |input: serde_json::Value| {
            let config = serde_json::from_value(input).unwrap();
            crate::App::new(config, b"synthetic-admin-key-for-fixtures-only", |env| {
                (env == TOKEN_ENV).then(|| "synthetic-openbao-token".into())
            })
            .err()
        };
        let mut config = serde_json::json!({
            "routes": { "probe": { "method": "GET", "url": "https://example.com/v1/status",
                "openbao_credential": { "path": "provider/probe", "field": "token" },
                "data_policy": { "response": { "ok": [true] } }
            } },
            "agents": { "reader": ["probe"] }
        });
        assert_eq!(
            check(config.clone()),
            Some("OpenBao credential references require a configured OpenBao client")
        );
        config["openbao"] =
            serde_json::json!({"address": "https://localhost:8200", "mount": "secret"});
        assert_eq!(check(config.clone()), None);
        let route = config["routes"]["probe"].as_object_mut().unwrap();
        route.remove("data_policy");
        assert_eq!(
            check(config.clone()),
            Some(
                "OpenBao credentials require a response contract and cannot be combined with other credentials"
            )
        );
        let route = config["routes"]["probe"].as_object_mut().unwrap();
        route.remove("openbao_credential");
        route.insert("bearer_env".into(), TOKEN_ENV.into());
        assert!(check(config).is_some());
    }

    #[test]
    fn refuses_http_origin_path_userinfo_and_missing_service_token() {
        for address in [
            "http://127.0.0.1:8200",
            "https://localhost:8200/v1",
            "https://user@localhost:8200",
            "https://localhost:8200/?foo=bar",
            "https://localhost:0",
        ] {
            let config =
                serde_json::from_value(serde_json::json!({"address":address,"mount":"secret"}))
                    .unwrap();
            assert!(Client::new(config, &|_| Some("synthetic-service-token".into())).is_err());
        }
        let config = serde_json::from_value(
            serde_json::json!({"address":"https://localhost:8200","mount":"secret"}),
        )
        .unwrap();
        assert!(Client::new(config, &|_| None).is_err());
    }
}
