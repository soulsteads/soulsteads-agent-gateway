//! Web research routes. Only the operator chooses endpoints and credentials.
use crate::policy::{DomainPolicy, validate_target};
use Kind::*;
use Operation::*;
use axum::http::{StatusCode, header};
use reqwest::{Client, RequestBuilder, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Searxng,
    Brave,
    Tavily,
    Firecrawl,
    FirecrawlSelfHosted,
    Exa,
    Parallel,
    Duckduckgo,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Search,
    Extract,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Spec {
    provider: Kind,
    operation: Operation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_hosts: Vec<String>,
}

pub(crate) struct Provider {
    pub(crate) spec: Spec,
    private_client: Option<Client>,
}

impl Spec {
    pub(crate) fn compile(
        self,
        raw: &str,
        credential: Option<&crate::credentials::Spec>,
    ) -> Result<(Url, Provider), &'static str> {
        if (self.operation == Search) != self.allowed_hosts.is_empty()
            || self.allowed_hosts.iter().any(|host| {
                validate_target(&format!("https://{host}/"))
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .as_ref()
                    != Some(host)
            })
        {
            return Err("only extraction requires allowed_hosts with exact public DNS names");
        }
        let (url, private_client) = match (self.provider, self.operation) {
            (Searxng, Search) | (FirecrawlSelfHosted, _) => {
                let path = match (self.provider, self.operation) {
                    (Searxng, _) => "/search",
                    (_, Search) => "/v2/search",
                    (_, Extract) => "/v2/scrape",
                };
                let invalid =
                    "self-hosted web routes require a fixed HTTPS or loopback HTTP endpoint";
                let u = Url::parse(raw).map_err(|_| invalid)?;
                if !((u.scheme() == "https" && matches!(u.host(), Some(url::Host::Domain(_))))
                    || (u.scheme() == "http" && u.host_str() == Some("127.0.0.1")))
                    || u.host().is_none()
                    || !u.username().is_empty()
                    || u.password().is_some()
                    || u.query().is_some()
                    || u.fragment().is_some()
                    || !u.path().ends_with(path)
                    || u.as_str() != raw
                {
                    return Err(invalid);
                }
                // Private DNS is scoped to the configured self-hosted endpoint.
                let client = Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .connect_timeout(Duration::from_secs(5))
                    .timeout(Duration::from_secs(15))
                    .user_agent(crate::USER_AGENT)
                    .build()
                    .map_err(|_| "web client unavailable")?;
                (u, Some(client))
            }
            pair => {
                let expected = match pair {
                    (Brave, Search) => "https://api.search.brave.com/res/v1/web/search",
                    (Tavily, Search) => "https://api.tavily.com/search",
                    (Tavily, Extract) => "https://api.tavily.com/extract",
                    (Firecrawl, Search) => "https://api.firecrawl.dev/v2/search",
                    (Firecrawl, Extract) => "https://api.firecrawl.dev/v2/scrape",
                    (Exa, Search) => "https://api.exa.ai/search",
                    (Exa, Extract) => "https://api.exa.ai/contents",
                    (Parallel, Search) => "https://api.parallel.ai/v1/search",
                    (Parallel, Extract) => "https://api.parallel.ai/v1/extract",
                    (Duckduckgo, Search) => "https://html.duckduckgo.com/html/",
                    _ => return Err("provider does not support extraction"),
                };
                if raw != expected {
                    return Err("web provider endpoint mismatch");
                }
                (validate_target(raw)?, None)
            }
        };
        match (self.provider, credential) {
            (Searxng | Duckduckgo | FirecrawlSelfHosted, None) => {}
            (Searxng | Duckduckgo, Some(_)) => {
                return Err("keyless provider does not accept credentials");
            }
            (_, None) => return Err("web provider requires a named credential"),
            (kind, Some(spec)) => {
                let expected = match kind {
                    Brave => "x-subscription-token",
                    Exa | Parallel => "x-api-key",
                    _ => "authorization",
                };
                if spec.web_header() != Some(expected) {
                    return Err("web credential does not match provider authentication");
                }
            }
        }
        Ok((
            url,
            Provider {
                spec: self,
                private_client,
            },
        ))
    }
}

pub(crate) enum Input {
    Query { query: String, limit: usize },
    Page(Url),
}

impl Provider {
    pub(crate) fn parse(&self, body: &[u8], domains: &DomainPolicy) -> Result<Input, StatusCode> {
        let invalid = StatusCode::UNPROCESSABLE_ENTITY;
        match self.spec.operation {
            Search => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Args {
                    query: String,
                    #[serde(default, deserialize_with = "crate::data_policy::present")]
                    limit: Option<usize>,
                }
                let Args { query, limit } = serde_json::from_slice(body).map_err(|_| invalid)?;
                let limit = limit.unwrap_or(5);
                if query.trim().is_empty()
                    || query.chars().count() > 256
                    || query.chars().any(char::is_control)
                    || !(1..=10).contains(&limit)
                {
                    return Err(invalid);
                }
                Ok(Input::Query { query, limit })
            }
            Extract => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Args {
                    url: String,
                }
                let Args { url } = serde_json::from_slice(body).map_err(|_| invalid)?;
                let target = validate_target(&url).map_err(|_| invalid)?;
                if target.as_str().len() > 2048
                    || !domains.permits(&target)
                    || !self
                        .spec
                        .allowed_hosts
                        .iter()
                        .any(|h| Some(h.as_str()) == target.host_str())
                {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(Input::Page(target))
            }
        }
    }

    pub(crate) fn request(&self, public: &Client, endpoint: &Url, input: &Input) -> RequestBuilder {
        let client = self.private_client.as_ref().unwrap_or(public);
        let kind = self.spec.provider;
        match input {
            Input::Query { query, .. } if matches!(kind, Searxng | Duckduckgo) => {
                let mut url = endpoint.clone();
                url.query_pairs_mut().append_pair("q", query);
                if kind == Searxng {
                    url.query_pairs_mut().append_pair("format", "json");
                }
                client.get(url)
            }
            Input::Query { query, limit } => client.post(endpoint.clone()).json(&match kind {
                Brave => json!({"q":query,"count":limit,"text_decorations":false}),
                Tavily => json!({"query":query,"max_results":limit}),
                Firecrawl | FirecrawlSelfHosted => {
                    json!({"query":query,"sources":["web"],"limit":limit})
                }
                Exa => json!({"query":query,"numResults":limit,"contents":{"highlights":true}}),
                Parallel => json!({"search_queries":[query],"objective":query}),
                _ => unreachable!(),
            }),
            Input::Page(target) => {
                let url = target.as_str();
                client.post(endpoint.clone()).json(&match kind {
                    Tavily => json!({"urls":[url]}),
                    Firecrawl | FirecrawlSelfHosted => {
                        json!({"url":url,"formats":["markdown"],"onlyMainContent":true})
                    }
                    Exa => json!({"urls":[url],"text":true}),
                    Parallel => json!({"urls":[url],"mode":"fast"}),
                    _ => unreachable!(),
                })
            }
        }
        .header(
            header::ACCEPT,
            if kind == Duckduckgo {
                "text/html"
            } else {
                "application/json"
            },
        )
    }

    pub(crate) fn accepts(&self, response: &reqwest::Response) -> bool {
        if response.status() != StatusCode::OK {
            return false;
        }
        if self.spec.provider != Duckduckgo {
            return crate::is_json(response.headers());
        }
        let mut types = response.headers().get_all(header::CONTENT_TYPE).iter();
        types
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("text/html"))
            && types.next().is_none()
    }

    pub(crate) fn project(&self, body: &[u8], input: &Input) -> Option<Vec<u8>> {
        let kind = self.spec.provider;
        let result = if kind == Duckduckgo {
            let Input::Query { limit, .. } = input else {
                return None;
            };
            duckduckgo(std::str::from_utf8(body).ok()?, *limit)?
        } else {
            let data: Value = serde_json::from_slice(body).ok()?;
            if matches!(kind, Firecrawl | FirecrawlSelfHosted) && data["success"] != true {
                return None;
            }
            match input {
                Input::Query { limit, .. } => {
                    let rows = match kind {
                        Brave => &data["web"]["results"],
                        Firecrawl | FirecrawlSelfHosted => &data["data"]["web"],
                        _ => &data["results"],
                    }
                    .as_array()?;
                    if rows.is_empty()
                        && data["unresponsive_engines"]
                            .as_array()
                            .is_some_and(|a| !a.is_empty())
                    {
                        return None;
                    }
                    let mut hits = Vec::new();
                    for row in rows {
                        let text = match kind {
                            Brave | Firecrawl | FirecrawlSelfHosted => &row["description"],
                            Exa => &row["highlights"],
                            Parallel => &row["excerpts"],
                            _ => &row["content"],
                        };
                        let Some(hit) = hit(
                            row["url"].as_str()?,
                            row["title"].as_str().unwrap_or_default(),
                            &strings(text),
                        ) else {
                            continue;
                        };
                        hits.push(hit);
                        if hits.len() == *limit {
                            break;
                        }
                    }
                    if hits.is_empty() && !rows.is_empty() {
                        return None;
                    }
                    json!({"results":hits})
                }
                Input::Page(target) => extract(kind, target, &data)?,
            }
        };
        serde_json::to_vec(&result)
            .ok()
            .filter(|v| v.len() <= crate::data_policy::MAX_BODY)
    }
}

fn strings(field: &Value) -> String {
    if let Some(list) = field.as_array() {
        return list
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
    }
    field.as_str().unwrap_or_default().to_owned()
}

fn hit(link: &str, title: &str, snippet: &str) -> Option<Value> {
    let url = Url::parse(link).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.as_str().len() > 2048
    {
        return None;
    }
    Some(
        json!({"url":url.as_str(),"title":title.chars().take(200).collect::<String>(),"snippet":snippet.chars().take(500).collect::<String>()}),
    )
}

fn extract(kind: Kind, target: &Url, data: &Value) -> Option<Value> {
    let (title, content) = if matches!(kind, Firecrawl | FirecrawlSelfHosted) {
        let page = &data["data"];
        let meta = &page["metadata"];
        for key in ["url", "sourceURL"] {
            if let Some(value) = meta.get(key)
                && Url::parse(value.as_str()?).ok()?.host_str() != target.host_str()
            {
                return None;
            }
        }
        (&meta["title"], page["markdown"].as_str()?.to_owned())
    } else {
        let [page] = data["results"].as_array()?.as_slice() else {
            return None;
        };
        if Url::parse(page["url"].as_str()?).ok()?.host_str() != target.host_str() {
            return None;
        }
        let text = match kind {
            Tavily => page["raw_content"].as_str()?.to_owned(),
            Exa => page["text"].as_str()?.to_owned(),
            Parallel => page["full_content"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| strings(&page["excerpts"])),
            _ => return None,
        };
        (&page["title"], text)
    };
    if content.trim().is_empty() {
        return None;
    }
    let mut end = content.len().min(10_000);
    while !content.is_char_boundary(end) {
        end -= 1;
    }
    Some(
        json!({"url":target.as_str(),"title":title.as_str().unwrap_or_default().chars().take(200).collect::<String>(),"content":&content[..end],"truncated":end<content.len()}),
    )
}

fn duckduckgo(html: &str, limit: usize) -> Option<Value> {
    use scraper::{Html, Selector};
    let doc = Html::parse_document(html);
    let rows = Selector::parse(".result:not(.result--ad)").ok()?;
    let link = Selector::parse(".result__a").ok()?;
    let description = Selector::parse(".result__snippet").ok()?;
    let mut hits = Vec::new();
    for row in doc.select(&rows) {
        let Some(anchor) = row.select(&link).next() else {
            continue;
        };
        let href = anchor.value().attr("href")?;
        let url = Url::parse("https://html.duckduckgo.com/")
            .ok()?
            .join(href)
            .ok()?;
        let dest = if matches!(
            url.host_str(),
            Some("duckduckgo.com" | "html.duckduckgo.com")
        ) && url.path() == "/l/"
        {
            url.query_pairs()
                .find(|(key, _)| key == "uddg")?
                .1
                .into_owned()
        } else {
            url.to_string()
        };
        let snippet = row
            .select(&description)
            .next()
            .map(|n| n.text().collect::<String>())
            .unwrap_or_default();
        if let Some(item) = hit(&dest, &anchor.text().collect::<String>(), &snippet) {
            hits.push(item);
            if hits.len() == limit {
                break;
            }
        }
    }
    if hits.is_empty()
        && doc
            .select(&Selector::parse(".no-results,.result--no-result").ok()?)
            .next()
            .is_none()
    {
        return None;
    }
    Some(json!({"results":hits}))
}
