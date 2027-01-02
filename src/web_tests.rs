use super::*;

fn config(provider: &str, url: &str, extract: bool) -> Value {
    let web = if extract {
        json!({"provider":provider,"operation":"extract","allowed_hosts":["example.com"]})
    } else {
        json!({"provider":provider,"operation":"search"})
    };
    let mut config = json!({"routes":{"lookup":{"method":"POST","url":url,"approval":"off","screening":{"pii":"block"},"web":web}},"agents":{"reader":["lookup"]}});
    if !matches!(provider, "searxng" | "duckduckgo") && url.starts_with("https://") {
        let key = format!("GATEWAY_UPSTREAM_{}_KEY", provider.to_ascii_uppercase());
        let auth = match provider {
            "brave" => json!({"kind":"api_key","header":"x-subscription-token","key_env":key}),
            "exa" | "parallel" => json!({"kind":"api_key","header":"x-api-key","key_env":key}),
            _ => json!({"kind":"bearer","token_env":key}),
        };
        config["credentials"] = json!({"provider":{"host":reqwest::Url::parse(url).unwrap().host_str().unwrap(),"auth":auth}});
        config["routes"]["lookup"]["credential"] = json!("provider");
    }
    config
}

fn build(config: Value) -> Result<App, &'static str> {
    App::new(
        serde_json::from_value(config).unwrap(),
        ADMIN.as_bytes(),
        |key| {
            key.starts_with("GATEWAY_UPSTREAM_")
                .then(|| format!("fixture-{key}"))
        },
    )
}

async fn call(app: App, body: Value) -> (StatusCode, Value) {
    let (admin, agent) = routers(app);
    let (key, _) = issue(&admin, "reader", &["lookup"], 120).await;
    let resp = request(
        &agent,
        "POST",
        "/v1/proxy/lookup",
        Some(&key),
        Some(&body.to_string()),
    )
    .await;
    let status = resp.status();
    assert!(resp.headers().get(operations::HEADER).is_none());
    let bytes = to_bytes(resp.into_body(), data_policy::MAX_BODY)
        .await
        .unwrap();
    if status == StatusCode::OK {
        (status, serde_json::from_slice(&bytes).unwrap())
    } else {
        assert!(!String::from_utf8_lossy(&bytes).contains("PRIVATE"));
        (status, Value::Null)
    }
}

const LINK: &str = "https://example.com/article";
const SEARCH: &str = "Rust & C++";
const SEARX: &str = "http://127.0.0.1:18888/search";

async fn exchange(provider: &str, url: &str, extract: bool, expected: Value, reply: Value) {
    let mut app = build(config(provider, url, extract)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = Arc::get_mut(&mut app.routes)
        .unwrap()
        .get_mut("lookup")
        .unwrap();
    let path = route.url.path().to_owned();
    route.url = format!("http://{}{path}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let fixture = Router::new().fallback(any(move |req: Request<Body>| {
        let tx = tx.clone();
        let reply = reply.clone();
        async move {
            let (parts, body) = req.into_parts();
            let bytes = to_bytes(body, 4096).await.unwrap();
            tx.send((parts, bytes)).await.unwrap();
            if let Some(html) = reply.as_str() {
                axum::response::Html(html.to_owned()).into_response()
            } else {
                Json(reply).into_response()
            }
        }
    }));
    let task = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let input = if extract {
        json!({"url":LINK})
    } else {
        json!({"query":SEARCH,"limit":1})
    };
    let (code, value) = call(app, input).await;
    task.abort();
    assert_eq!(code, 200, "{provider} {url}");
    let (req, bytes) = rx.try_recv().unwrap();
    assert_eq!(req.uri.path(), path);
    assert!(req.headers.get("cookie").is_none() && req.headers.get("x-untrusted").is_none());
    let (auth, key) = match provider {
        "brave" => ("x-subscription-token", "fixture-GATEWAY_UPSTREAM_BRAVE_KEY"),
        "tavily" => (
            "authorization",
            "Bearer fixture-GATEWAY_UPSTREAM_TAVILY_KEY",
        ),
        "firecrawl" => (
            "authorization",
            "Bearer fixture-GATEWAY_UPSTREAM_FIRECRAWL_KEY",
        ),
        "firecrawl_self_hosted" => (
            "authorization",
            "Bearer fixture-GATEWAY_UPSTREAM_FIRECRAWL_SELF_HOSTED_KEY",
        ),
        "exa" => ("x-api-key", "fixture-GATEWAY_UPSTREAM_EXA_KEY"),
        "parallel" => ("x-api-key", "fixture-GATEWAY_UPSTREAM_PARALLEL_KEY"),
        _ => ("", ""),
    };
    for name in ["x-subscription-token", "x-api-key", "authorization"] {
        assert_eq!(
            req.headers.get(name).map(|v| v.to_str().unwrap()),
            (auth == name).then_some(key)
        );
    }
    if expected.is_null() {
        assert_eq!(req.method, "GET");
        assert!(bytes.is_empty());
        assert_eq!(
            req.uri.query().unwrap(),
            if provider == "searxng" {
                "q=Rust+%26+C%2B%2B&format=json"
            } else {
                "q=Rust+%26+C%2B%2B"
            }
        );
    } else {
        assert_eq!(req.method, "POST");
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
    }
    if extract {
        assert_eq!(value["url"], LINK);
        assert_eq!(value["content"], "text");
        assert_eq!(value["truncated"], false);
    } else {
        assert_eq!(
            value,
            json!({"results":[{"title":"Title","url":LINK,"snippet":"text"}]})
        );
    }
    assert!(!value.to_string().contains("PRIVATE"));
}

#[tokio::test]
async fn search_protocols() {
    let hit = json!({"title":"Title","url":LINK,"content":"text","private":"PRIVATE"});
    let desc = json!({"title":"Title","url":LINK,"description":"text","private":"PRIVATE"});
    exchange(
        "searxng",
        SEARX,
        false,
        Value::Null,
        json!({"results":[hit,hit]}),
    )
    .await;
    exchange(
        "brave",
        "https://api.search.brave.com/res/v1/web/search",
        false,
        json!({"q":SEARCH,"count":1,"text_decorations":false}),
        json!({"web":{"results":[desc]}}),
    )
    .await;
    exchange(
        "tavily",
        "https://api.tavily.com/search",
        false,
        json!({"query":SEARCH,"max_results":1}),
        json!({"results":[hit]}),
    )
    .await;
    for (provider, base) in [
        ("firecrawl", "https://api.firecrawl.dev"),
        ("firecrawl_self_hosted", "https://private.example.com"),
    ] {
        exchange(
            provider,
            &format!("{base}/v2/search"),
            false,
            json!({"query":SEARCH,"sources":["web"],"limit":1}),
            json!({"success":true,"data":{"web":[desc]}}),
        )
        .await;
    }
    exchange(
        "exa",
        "https://api.exa.ai/search",
        false,
        json!({"query":SEARCH,"numResults":1,"contents":{"highlights":true}}),
        json!({"results":[{"url":LINK,"title":"Title","highlights":["text"]}]}),
    )
    .await;
    exchange(
        "parallel",
        "https://api.parallel.ai/v1/search",
        false,
        json!({"objective":SEARCH,"search_queries":[SEARCH]}),
        json!({"results":[{"url":LINK,"title":"Title","excerpts":["text"]}]}),
    )
    .await;
    exchange("duckduckgo","https://html.duckduckgo.com/html/",false,Value::Null,json!(r#"<div class="result"><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Farticle">Title</a><a class="result__snippet"><b>text</b></a>PRIVATE</div>"#)).await;
}

#[tokio::test]
async fn extraction_protocols() {
    exchange(
        "tavily",
        "https://api.tavily.com/extract",
        true,
        json!({"urls":[LINK]}),
        json!({"results":[{"url":LINK,"raw_content":"text","private":"PRIVATE"}]}),
    )
    .await;
    for (provider, base) in [
        ("firecrawl", "https://api.firecrawl.dev"),
        ("firecrawl_self_hosted", "https://private.example.com"),
    ] {
        exchange(provider,&format!("{base}/v2/scrape"),true,json!({"url":LINK,"formats":["markdown"],"onlyMainContent":true}),json!({"success":true,"data":{"markdown":"text","metadata":{"sourceURL":LINK,"private":"PRIVATE"}}})).await;
    }
    exchange(
        "exa",
        "https://api.exa.ai/contents",
        true,
        json!({"urls":[LINK],"text":true}),
        json!({"results":[{"url":LINK,"text":"text"}]}),
    )
    .await;
    exchange(
        "parallel",
        "https://api.parallel.ai/v1/extract",
        true,
        json!({"urls":[LINK],"mode":"fast"}),
        json!({"results":[{"url":LINK,"full_content":"text"}]}),
    )
    .await;
}

#[test]
fn web_routes_cannot_also_post_or_charge() {
    let actions: Value =
        serde_json::from_str(include_str!("../examples/controlled-actions.json")).unwrap();
    for (route, kind) in [("github", "posting"), ("supplies", "wallet")] {
        let mut cfg = config("searxng", SEARX, false);
        let action = actions["routes"][route][kind].clone();
        assert!(action.is_object());
        cfg["routes"]["lookup"][kind] = action;
        assert_eq!(
            build(cfg).err(),
            Some("web routes require POST and their own contracts and credentials")
        );
    }
}

#[tokio::test]
async fn boundaries() {
    assert!(build(config("brave", "https://other.com/search", false)).is_err());
    assert!(build(config("searxng", SEARX, true)).is_err());
    assert!(build(config("searxng", "http://host.example.com/search", false)).is_err());
    let mut cfg = config("searxng", SEARX, false);
    cfg["routes"]["lookup"]["bearer_env"] = json!("SHARED");
    assert!(build(cfg).is_err());
    let cfg = config("searxng", SEARX, false);
    for input in [
        json!({"query":"x","limit":11}),
        json!({"query":"x","url":LINK}),
        json!({"query":""}),
    ] {
        assert_eq!(call(build(cfg.clone()).unwrap(), input).await.0, 422);
    }
    assert_eq!(
        call(
            build(cfg.clone()).unwrap(),
            json!({"query":"person@example.com"})
        )
        .await
        .0,
        403
    );
    let mut guarded = cfg;
    guarded["routes"]["lookup"]["approval"] = json!("required");
    assert_eq!(
        call(build(guarded).unwrap(), json!({"query":"Rust"}))
            .await
            .0,
        428
    );
    let mut cfg = config("tavily", "https://api.tavily.com/extract", true);
    for link in [
        "http://127.0.0.1",
        "https://example.com/?secret=1",
        "https://user@example.com/",
        "https://unlisted.com/",
    ] {
        assert!(matches!(
            call(build(cfg.clone()).unwrap(), json!({"url":link}))
                .await
                .0
                .as_u16(),
            403 | 422
        ));
    }
    cfg["domains"] = json!({"deny":["example.com"]});
    assert_eq!(call(build(cfg).unwrap(), json!({"url":LINK})).await.0, 403);
}

#[tokio::test]
#[ignore = "requires SEARXNG_TEST_URL with JSON enabled and live engines"]
async fn live_searxng() {
    let app = build(config(
        "searxng",
        &std::env::var("SEARXNG_TEST_URL").unwrap(),
        false,
    ))
    .unwrap();
    let (status, reply) = call(app, json!({"query":"Rust programming language","limit":2})).await;
    assert_eq!(status, 200);
    assert!(
        reply["results"][0]["url"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );
    assert!(reply["results"].as_array().unwrap().len() <= 2);
}

#[tokio::test]
async fn challenges_errors_and_unexpected_payloads_fail_closed() {
    for (status, kind, body) in [
        (202, "text/html", "PRIVATE challenge"),
        (200, "text/html", "<form>PRIVATE challenge</form>"),
        (200, "application/json", "{\"results\":[]}"),
        (401, "text/html", "PRIVATE invalid key"),
        (302, "text/html", "PRIVATE redirect"),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = build(config(
            "duckduckgo",
            "https://html.duckduckgo.com/html/",
            false,
        ))
        .unwrap();
        Arc::get_mut(&mut app.routes)
            .unwrap()
            .get_mut("lookup")
            .unwrap()
            .url = format!("http://{}/html/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let upstream = Router::new().fallback(any(move || async move {
            (
                StatusCode::from_u16(status).unwrap(),
                [(header::CONTENT_TYPE, kind)],
                body,
            )
        }));
        let task = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
        assert_eq!(call(app, json!({"query":"Rust"})).await.0, 502);
        task.abort();
    }
}

#[tokio::test]
async fn extraction_limits_and_key_isolation() {
    let cfg = config("tavily", "https://api.tavily.com/extract", true);
    assert!(
        App::new(
            serde_json::from_value(cfg.clone()).unwrap(),
            ADMIN.as_bytes(),
            |_| None
        )
        .is_err()
    );
    let app = build(cfg).unwrap();
    let provider = app.routes["lookup"].web.as_ref().unwrap();
    let input = provider
        .parse(
            &serde_json::to_vec(&json!({"url":LINK})).unwrap(),
            &app.domains,
        )
        .unwrap();
    let project = |v: Value| provider.project(&serde_json::to_vec(&v).unwrap(), &input);
    assert!(
        project(json!({"results":[{"url":"https://other.com","raw_content":"PRIVATE"}]})).is_none()
    );
    assert!(project(json!({"results":[],"failed_results":[{"error":"PRIVATE"}]})).is_none());
    let bytes = project(json!({"results":[{"url":LINK,"raw_content":"界".repeat(5000)}]})).unwrap();
    let result: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result["truncated"], true);
    assert_eq!(result["content"].as_str().unwrap().len(), 9999);
    let cfg = config(
        "firecrawl_self_hosted",
        "http://127.0.0.1:3002/v2/search",
        false,
    );
    let app = App::new(
        serde_json::from_value(cfg).unwrap(),
        ADMIN.as_bytes(),
        |k| (k == "GATEWAY_UPSTREAM_FIRECRAWL_KEY").then(|| "PRIVATE".into()),
    )
    .unwrap();
    assert!(app.routes["lookup"].credential.is_none());
}

#[test]
fn web_credentials_must_match_the_provider_and_destination() {
    let mut cfg = config(
        "brave",
        "https://api.search.brave.com/res/v1/web/search",
        false,
    );
    cfg["credentials"]["provider"]["auth"] = json!({
        "kind":"managed","secret":{"path":"api/search","field":"record"},
        "inject":{"kind":"api_key","header":"x-subscription-token"}
    });
    let compile = |value: &Value| {
        serde_json::from_value::<Config>(value.clone())
            .unwrap()
            .compile(|_| None)
    };
    assert!(
        compile(&cfg).unwrap().0["lookup"]
            .managed_credential
            .is_some()
    );
    cfg["credentials"]["provider"]["host"] = json!("another.example.com");
    assert!(compile(&cfg).is_err());
    cfg["credentials"]["provider"]["host"] = json!("api.search.brave.com");
    cfg["credentials"]["provider"]["auth"]["inject"] = json!({"kind":"bearer"});
    assert!(compile(&cfg).is_err());
    cfg["routes"]["lookup"]["web"]["provider"] = json!("duckduckgo");
    cfg["routes"]["lookup"]["url"] = json!("https://html.duckduckgo.com/html/");
    cfg["credentials"]["provider"]["host"] = json!("html.duckduckgo.com");
    assert!(compile(&cfg).is_err());
}
