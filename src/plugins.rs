//! Versioned policy plugins run as separate operator-managed processes on Unix sockets.
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

const DEADLINE_MS: u64 = 1000;
fn default_deadline() -> u64 {
    DEADLINE_MS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    socket: PathBuf,
    #[serde(default)]
    release: Option<String>,
    #[serde(default = "default_deadline")]
    timeout_ms: u64,
    #[serde(default)]
    include_data: bool,
}

pub(crate) struct Plugin {
    name: String,
    pub(crate) release: Option<String>,
    include_data: bool,
    client: reqwest::Client,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bindings {
    #[serde(default)]
    request: Vec<String>,
    #[serde(default)]
    response: Vec<String>,
}

#[derive(Default)]
pub(crate) struct Hooks {
    pub(crate) request: Vec<Arc<Plugin>>,
    pub(crate) response: Vec<Arc<Plugin>>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stage {
    Request,
    Response,
}

pub(crate) fn registry(
    config: HashMap<String, Config>,
) -> Result<HashMap<String, Arc<Plugin>>, &'static str> {
    if config.len() > 64 {
        return Err("too many plugins");
    }
    config
        .into_iter()
        .map(|(name, config)| {
            if !crate::valid_name(&name)
                || config.release.as_ref().is_some_and(|v| {
                    v.is_empty()
                        || v.len() > 128
                        || !v.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                        })
                })
                || !config.socket.is_absolute()
                || !(50..=5000).contains(&config.timeout_ms)
            {
                return Err(
                    "plugin requires a name, absolute Unix socket path and a timeout of 50–5000 ms",
                );
            }
            let client = reqwest::Client::builder()
                .unix_socket(config.socket)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .timeout(Duration::from_millis(config.timeout_ms))
                .build()
                .map_err(|_| "cannot initialize plugin")?;
            Ok((
                name.clone(),
                Arc::new(Plugin {
                    name,
                    release: config.release,
                    client,
                    include_data: config.include_data,
                }),
            ))
        })
        .collect()
}

impl Bindings {
    pub(crate) fn bind(
        self,
        registry: &HashMap<String, Arc<Plugin>>,
        policy: &crate::data_policy::DataPolicy,
        typed: bool,
    ) -> Result<Hooks, &'static str> {
        let resolve = |names: Vec<String>,
                       contract: bool|
         -> Result<Vec<Arc<Plugin>>, &'static str> {
            if names.len() > 8 || names.iter().collect::<HashSet<_>>().len() != names.len() {
                return Err("each plugin hook takes up to eight distinct names");
            }
            names
                .into_iter()
                .map(|name| {
                    let plugin = registry.get(&name).ok_or("unknown route plugin")?;
                    if plugin.include_data && !contract {
                        return Err("data-bearing plugins require a contract in their direction");
                    }
                    Ok(plugin.clone())
                })
                .collect()
        };
        Ok(Hooks {
            request: resolve(self.request, typed || policy.request.is_some())?,
            response: resolve(self.response, typed || policy.response.is_some())?,
        })
    }
}

#[derive(Serialize)]
struct Event<'a> {
    version: u8,
    stage: Stage,
    agent: &'a str,
    operation: &'a str,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Allow,
    Deny,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    version: u8,
    decision: Decision,
    release: Option<String>,
}

pub(crate) async fn evaluate(
    plugins: &[Arc<Plugin>],
    stage: Stage,
    agent: &str,
    operation: &str,
    method: &str,
    body: &[u8],
    journal: Option<&crate::audit::Journal>,
) -> Result<(), StatusCode> {
    for plugin in plugins {
        let data = if plugin.include_data {
            Some(serde_json::from_slice(body).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?)
        } else {
            None
        };
        let event = Event {
            version: 1,
            stage,
            agent,
            operation,
            method,
            data,
        };
        let encoded = serde_json::to_vec(&event).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let reply = plugin.review(encoded).await;
        let reply = reply.and_then(|r| {
            if plugin.release.is_some() && plugin.release != r.release {
                Err(())
            } else {
                Ok(r)
            }
        });
        let result = match reply {
            Ok(Reply {
                version: 1,
                decision: Decision::Allow,
                ..
            }) => Ok(()),
            Ok(Reply {
                version: 1,
                decision: Decision::Deny,
                ..
            }) => Err(match stage {
                Stage::Request => StatusCode::FORBIDDEN,
                Stage::Response => StatusCode::BAD_GATEWAY,
            }),
            _ => Err(StatusCode::SERVICE_UNAVAILABLE),
        };
        tracing::info!(
            plugin = plugin.name,
            operation,
            status = result.as_ref().err().map_or(200, StatusCode::as_u16),
            "plugin decision"
        );
        if let Some(journal) = journal {
            let direction = match stage {
                Stage::Request => "request",
                Stage::Response => "response",
            };
            journal
                .review_versioned(
                    format!("plugin.{direction}.{}", plugin.name),
                    result.as_ref().err().copied().unwrap_or(StatusCode::OK),
                    plugin.release.as_deref().unwrap_or("protocol-1/unreported"),
                )
                .await?;
        }
        result?;
    }
    Ok(())
}

impl Plugin {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    async fn review(&self, encoded: Vec<u8>) -> Result<Reply, ()> {
        let mut response = self
            .client
            .post("http://localhost/v1/review")
            .header("Content-Type", "application/json")
            .body(encoded)
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != 200 || !crate::is_json(response.headers()) {
            return Err(());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if chunk.len() > 1024 - bytes.len() {
                return Err(());
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| ())
    }
}
