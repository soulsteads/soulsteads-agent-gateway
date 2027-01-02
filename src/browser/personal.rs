//! Only Gateway makes web requests. Chromium receives a bounded document and
//! can suggest a link, but cannot choose an outbound URL or submit a form.
use super::{Identity, signed_in_route};
use crate::{
    App,
    audit::Journal,
    policy::{valid_name, validate_target},
};
use axum::http::{Method, StatusCode, header};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const MAX_HTML: usize = 256 * 1024;
pub(super) const MAX_RENDER: usize = 6 * MAX_HTML + 4096;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const FAILED: StatusCode = StatusCode::BAD_GATEWAY;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Personal {
    pub pages: BTreeMap<String, String>,
    #[serde(default)]
    pub follow: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "crate::data_policy::present")]
    pub search: Option<Search>,
    #[serde(default)]
    pub publish: Vec<String>,
    #[serde(default)]
    pub autofill: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Search {
    url: String,
    parameter: String,
    query_pattern: String,
}

impl Search {
    fn target(&self, query: &str) -> Result<Url, StatusCode> {
        if query.trim().is_empty()
            || query.len() > 256
            || query.chars().any(char::is_control)
            || !crate::request_rules::full_match(&self.query_pattern)
                .map_err(|_| DENIED)?
                .is_match(query)
        {
            return Err(DENIED);
        }
        let mut url = validate_target(&self.url).map_err(|_| DENIED)?;
        url.query_pairs_mut().append_pair(&self.parameter, query);
        Ok(url)
    }
}

impl Personal {
    pub fn policy(&self, app: &App, agent: &str) -> Result<Value, &'static str> {
        let validate = |raw: &str| {
            let url = validate_target(raw)?;
            if raw.len() > 2048 || !app.domains.permits(&url) {
                return Err("browser destination denied");
            }
            Ok(())
        };
        if self.pages.is_empty()
            || self.pages.len() > 64
            || self.pages.keys().any(|name| !valid_name(name))
        {
            return Err("personal browsers need named pages");
        }
        for url in self.pages.values() {
            validate(url)?;
        }
        for (name, prefix) in &self.follow {
            validate(prefix)?;
            let url = validate_target(prefix)?;
            if !valid_name(name)
                || !prefix.ends_with('/')
                || prefix != url.as_str()
                || !simple_path(&url)
            {
                return Err("browser link scopes require a canonical HTTPS directory URL");
            }
        }
        if let Some(search) = &self.search {
            validate(&search.url)?;
            if !valid_name(&search.parameter) {
                return Err("invalid browser search policy");
            }
            crate::request_rules::full_match(&search.query_pattern)
                .map_err(|_| "invalid browser search pattern")?;
        }
        let operations = |names: &[String], publish: bool| {
            let mut items = BTreeMap::new();
            for name in names {
                let route = app
                    .routes
                    .get(name)
                    .filter(|r| app.agents[agent].contains(name) && r.domain_allowed)
                    .ok_or("browser operation outside workload grant")?;
                if publish {
                    if route.method != Method::POST
                        || route.data_policy.request.is_none()
                        || route.data_policy.response.is_none()
                        || route.connection_operation.is_some()
                        || route.web_broker.is_some()
                        || route.adapter.is_some()
                        || !route.permits_auto()
                    {
                        return Err(
                            "browser publication requires a fixed POST with both contracts",
                        );
                    }
                } else if !signed_in_route(route) {
                    return Err("browser autofill requires a contracted vault form read");
                }
                let binding = route
                    .managed_credential
                    .as_ref()
                    .and_then(|m| m.binding.as_ref());
                // Only vault bindings identify both the credential source and how it is
                // injected. Never derive an approval from a resolved secret.
                if binding.is_none()
                    && (route.authorization.is_some()
                        || route.credential.is_some()
                        || route.managed_credential.is_some()
                        || route.openbao_credential.is_some()
                        || route.oauth_provider.is_some())
                {
                    return Err(
                        "browser publication requires anonymous access or a bound vault credential",
                    );
                }
                let summary = json!({"destination":route.url, "request":route.data_policy.request,
                    "response":route.data_policy.response, "vault_binding":binding.map(|b| &b.id),
                    "authentication":binding.map_or("Anonymous", |b| b.authentication)});
                if items.insert(name.clone(), summary).is_some() {
                    return Err("duplicate browser operation");
                }
            }
            Ok(items)
        };
        Ok(
            json!({"mode":"personal","pages":self.pages,"follow":self.follow,"search":self.search,
            "publish": operations(&self.publish, true)?, "autofill":operations(&self.autofill, false)?}),
        )
    }

    // Only an opaque reference from the current document can reach this path.
    // Never transmit a query supplied by a page, including through a redirect.
    fn link(&self, href: &str) -> Result<(&str, Url), StatusCode> {
        let raw = href.split('#').next().ok_or(DENIED)?;
        if raw.len() > 2048 {
            return Err(DENIED);
        }
        let url = validate_target(raw).map_err(|_| DENIED)?;
        for (name, page) in &self.pages {
            if validate_target(page).as_ref() == Ok(&url) {
                return Ok((name, url));
            }
        }
        if simple_path(&url) {
            for (name, prefix) in &self.follow {
                if url.as_str().starts_with(prefix) {
                    return Ok((name, url));
                }
            }
        }
        Err(DENIED)
    }

    pub async fn fetch(
        &self,
        app: &App,
        identity: &Identity,
        scope: &str,
        revision: i64,
        target: Target<'_>,
        guard: &super::action_review::Guard<'_>,
    ) -> Result<(String, String), StatusCode> {
        let query = match &target {
            Target::Query(value) => Some(*value),
            _ => None,
        };
        let (action, resource, url) = match target {
            Target::Page(name) => (
                "browser.navigate",
                name,
                validate_target(self.pages.get(name).ok_or(DENIED)?).map_err(|_| DENIED)?,
            ),
            Target::Link(href) => {
                let (name, url) = self.link(&href)?;
                ("browser.follow", name, url)
            }
            Target::Query(query) => (
                "browser.search",
                "search",
                self.search.as_ref().ok_or(DENIED)?.target(query)?,
            ),
        };
        let _budget = app.budgets[identity.agent.as_ref()].admit()?;
        let _slot = app
            .slots
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let journal = Journal::begin_browser(action, app, identity, resource, revision).await?;
        let permit = crate::browser_route::Permit::new(scope, revision);
        let result = async {
            let authorize = || {
                permit.require(app, Some(identity))?;
                app.require_workload_active(&identity.agent)?;
                if !app
                    .request_rules
                    .read()
                    .map_err(|_| DENIED)?
                    .permits_target(
                        &identity.agent,
                        &Method::GET,
                        url.host_str().ok_or(DENIED)?,
                        url.path(),
                    )
                {
                    return Err(DENIED);
                }
                Ok(())
            };
            authorize()?;
            if guard.enabled() {
                let mut destination = url.clone();
                destination.set_query(None);
                guard
                    .check(
                        action,
                        json!({"resource":resource,"destination":destination,"query":query}),
                    )
                    .await
                    .map_err(|_| DENIED)?;
                authorize()?;
            }
            let mut response = app
                .client
                .get(url.clone())
                .header(header::ACCEPT, "text/html")
                .send()
                .await
                .map_err(|_| FAILED)?;
            if response.status() != StatusCode::OK
                || response.url() != &url
                || response
                    .content_length()
                    .is_some_and(|n| n > MAX_HTML as u64)
                || !response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.split(';').next())
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/html"))
            {
                return Err(FAILED);
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| FAILED)? {
                if chunk.len() > MAX_HTML - bytes.len() {
                    return Err(FAILED);
                }
                bytes.extend_from_slice(&chunk);
            }
            permit.require(app, Some(identity))?;
            let mut base = url;
            base.set_query(None);
            Ok((base.into(), String::from_utf8(bytes).map_err(|_| FAILED)?))
        }
        .await;
        journal
            .finish_browser(result.as_ref().err().copied().unwrap_or(StatusCode::OK))
            .await?;
        result
    }
}

fn simple_path(url: &Url) -> bool {
    !url.path().contains("//")
        && url
            .path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
}

pub(super) enum Target<'a> {
    Link(String),
    Page(&'a str),
    Query(&'a str),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::BrowserConfig;

    fn app(message: &str) -> App {
        authenticated_app(message, None)
    }

    fn authenticated_app(message: &str, auth: Option<Value>) -> App {
        let mut config = json!({
            "domains":{"deny":["blocked.example.com"]},
            "routes":{
                "announce":{"method":"POST","url":"https://news.example.com/post","approval":"off",
                    "data_policy":{"request":{"message":[message]},"response":{"ok":[true]}}},
                "unchecked":{"method":"POST","url":"https://news.example.com/post"},
                "other":{"method":"GET","url":"https://news.example.com/other"}
            },
            "agents":{"worker":["announce","unchecked"]}
        });
        if let Some(auth) = auth {
            config["credentials"] = json!({"publisher":{"host":"news.example.com","auth":auth}});
            config["routes"]["announce"]["credential"] = json!("publisher");
        }
        App::new(
            serde_json::from_value(config).unwrap(),
            b"synthetic-personal-browser-admin-key",
            |name| (name == "GATEWAY_UPSTREAM_API_TOKEN").then(|| "synthetic-secret".into()),
        )
        .unwrap()
    }

    fn policy() -> Value {
        json!({"pages":{"guide":"https://docs.example.com/guide"},
            "follow":{"news":"https://docs.example.com/news/"},
            "search":{"url":"https://search.example.com/","parameter":"q","query_pattern":"red|blue"},
            "publish":["announce"]})
    }

    #[test]
    fn links_and_queries_are_bounded_by_operator_policy() {
        let browser: Personal = serde_json::from_value(policy()).unwrap();
        browser.policy(&app("hello"), "worker").unwrap();
        assert_eq!(
            browser
                .link("https://docs.example.com/guide#title")
                .unwrap()
                .0,
            "guide"
        );
        assert_eq!(
            browser
                .link("https://docs.example.com/news/latest")
                .unwrap()
                .0,
            "news"
        );
        for href in [
            "https://docs.example.com/newsletter",
            "https://docs.example.com/news/?q=value",
            "https://docs.example.com/news/../outside",
            "https://docs.example.com/news/%2f",
            "https://docs.example.com.evil.org/news/latest",
            "http://docs.example.com/news/latest",
        ] {
            assert!(browser.link(href).is_err());
        }
        let search = browser.search.unwrap();
        assert_eq!(search.target("blue").unwrap().query(), Some("q=blue"));
        for query in ["", "red private", "blue\n", "red&next=blue"] {
            assert!(search.target(query).is_err());
        }
    }

    #[test]
    fn changing_pages_or_contracts_changes_the_grant_scope() {
        let config = json!({"workloads":{"worker":{"worker_socket":"/run/site.sock","site_id":"research","personal":policy()}}});
        let mut config: BrowserConfig = serde_json::from_value(config).unwrap();
        let first = config.validate(&app("hello")).unwrap();
        assert_eq!(first, config.validate(&app("hello")).unwrap());
        let vault = |record: &str, kind: &str| {
            authenticated_app(
                "hello",
                Some(json!({
                    "kind":"bitwarden", "socket":"/run/vault.sock", "record":record, "inject":{"kind":kind}
                })),
            )
        };
        let bound = config.validate(&vault("publisher", "bearer")).unwrap();
        assert_eq!(
            bound,
            config.validate(&vault("publisher", "bearer")).unwrap()
        );
        assert_ne!(first["worker"]["scope"], bound["worker"]["scope"]);
        assert_eq!(
            bound["worker"]["publish"]["announce"]["authentication"],
            "Bearer token"
        );
        assert!(!bound.to_string().contains("publisher"));
        for changed in [vault("other", "bearer"), vault("publisher", "basic")] {
            assert_ne!(
                bound["worker"]["scope"],
                config.validate(&changed).unwrap()["worker"]["scope"]
            );
        }
        let unbound = authenticated_app(
            "hello",
            Some(json!({"kind":"bearer","token_env":"GATEWAY_UPSTREAM_API_TOKEN"})),
        );
        assert!(config.validate(&unbound).is_err());
        let second = config.validate(&app("other")).unwrap();
        assert_ne!(first["worker"]["scope"], second["worker"]["scope"]);
        config
            .workloads
            .get_mut("worker")
            .unwrap()
            .personal
            .as_mut()
            .unwrap()
            .pages
            .insert("new".into(), "https://docs.example.com/new".into());
        assert_ne!(
            first["worker"]["scope"],
            config.validate(&app("hello")).unwrap()["worker"]["scope"]
        );
    }

    #[test]
    fn invalid_personal_grants_fail_at_startup() {
        let app = app("hello");
        for (key, value) in [
            ("pages", json!({})),
            ("pages", json!({"x":"https://blocked.example.com/"})),
            ("follow", json!({"x":"https://docs.example.com/ambiguous"})),
            (
                "search",
                json!({"url":"https://127.0.0.1/","parameter":"q","query_pattern":"one"}),
            ),
            ("publish", json!(["unchecked"])),
            ("publish", json!(["other"])),
            ("autofill", json!(["announce"])),
        ] {
            let mut value_policy = policy();
            value_policy[key] = value;
            let browser: Personal = serde_json::from_value(value_policy).unwrap();
            assert!(browser.policy(&app, "worker").is_err(), "{key}");
        }
    }
}
