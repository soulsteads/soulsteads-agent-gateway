//! Browserless, same-origin sign-in. The cookie jar lives for one operation.
use crate::{
    credentials::Credential,
    policy::validate_target,
    provider_http::{UNAVAILABLE, sensitive},
};
use axum::http::{HeaderMap, StatusCode, header};
use reqwest::{
    Client, Url,
    cookie::{CookieStore, Jar},
};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Form {
    page: String,
    submit: String,
    username_field: String,
    password_field: String,
    csrf_field: Option<String>,
    prelogin_cookie: Option<String>,
    session_cookie: String,
}

pub(crate) fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
pub(crate) fn cookie_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && value
            .bytes()
            .all(|b| matches!(b,0x21|0x23..=0x2b|0x2d..=0x3a|0x3c..=0x5b|0x5d..=0x7e))
}
impl Form {
    pub(crate) fn validate(&self, target: &Url) -> Result<(), &'static str> {
        for endpoint in [&self.page, &self.submit] {
            if validate_target(endpoint)?.origin() != target.origin() {
                return Err("form login endpoints must share the enrolled HTTPS origin");
            }
        }
        if self.submit == target.as_str() || self.page == target.as_str() {
            return Err("protected operation must be distinct from sign-in");
        }
        let names = [
            Some(&self.username_field),
            Some(&self.password_field),
            self.csrf_field.as_ref(),
        ];
        if names.iter().flatten().any(|s| !identifier(s))
            || self.username_field == self.password_field
            || self
                .csrf_field
                .as_ref()
                .is_some_and(|v| v == &self.username_field || v == &self.password_field)
            || !identifier(&self.session_cookie)
            || self
                .prelogin_cookie
                .as_ref()
                .is_some_and(|v| !identifier(v))
        {
            return Err("invalid browserless login field or cookie name");
        }
        Ok(())
    }

    fn inspect(&self, html: &str, page: &Url, submit: &Url) -> Result<Option<String>, StatusCode> {
        let doc = Html::parse_document(html);
        let select = |s| Selector::parse(s).expect("static form selector");
        if doc.select(&select("base[href]")).next().is_some() {
            return Err(UNAVAILABLE);
        }
        let forms = select("form");
        let mut matching = doc.select(&forms).filter(|el| {
            let v = el.value();
            v.attr("method")
                .is_some_and(|m| m.eq_ignore_ascii_case("post"))
                && v.attr("enctype")
                    .is_none_or(|e| e.eq_ignore_ascii_case("application/x-www-form-urlencoded"))
                && page.join(v.attr("action").unwrap_or("")).ok().as_ref() == Some(submit)
        });
        let form = matching.next().ok_or(UNAVAILABLE)?;
        if matching.next().is_some() {
            return Err(UNAVAILABLE);
        }
        let fields = select("input[name]");
        let input = |name: &str, types: &[&str]| -> Result<String, StatusCode> {
            let mut inputs = form
                .select(&fields)
                .filter(|e| e.value().attr("name") == Some(name));
            let e = inputs.next().ok_or(UNAVAILABLE)?.value();
            if inputs.next().is_some()
                || e.attr("disabled").is_some()
                || e.attr("form").is_some()
                || !types
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(e.attr("type").unwrap_or("text")))
            {
                return Err(UNAVAILABLE);
            }
            Ok(e.attr("value").unwrap_or("").to_owned())
        };
        input(&self.username_field, &["text", "email"])?;
        input(&self.password_field, &["password"])?;
        self.csrf_field
            .as_ref()
            .map(|name| {
                let value = input(name, &["hidden"])?;
                if value.is_empty() || value.len() > 4096 {
                    return Err(UNAVAILABLE);
                }
                Ok(value)
            })
            .transpose()
    }

    pub(crate) async fn login(
        &self,
        client: &Client,
        target: &Url,
        user: &str,
        password: &str,
        check: &impl Fn() -> Result<(), StatusCode>,
    ) -> Result<Credential, StatusCode> {
        if user.is_empty() || user.len() > 1024 || password.is_empty() || password.len() > 4096 {
            return Err(UNAVAILABLE);
        }
        let page = validate_target(&self.page).map_err(|_| UNAVAILABLE)?;
        let submit = validate_target(&self.submit).map_err(|_| UNAVAILABLE)?;
        check()?;
        let mut response = client
            .get(page.clone())
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .map_err(|_| UNAVAILABLE)?;
        if response.status() != StatusCode::OK
            || !response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("text/html")
                })
        {
            return Err(UNAVAILABLE);
        }
        let mut post = client
            .post(submit.clone())
            .header(header::ORIGIN, page.origin().ascii_serialization())
            .header(header::REFERER, page.as_str());
        if let Some(name) = &self.prelogin_cookie {
            post = post.header(
                header::COOKIE,
                scoped_cookie(response.headers(), &page, &submit, name)?,
            );
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE)? {
            if chunk.len() > 65536 - body.len() {
                return Err(UNAVAILABLE);
            }
            body.extend(&chunk);
        }
        let csrf = self.inspect(
            std::str::from_utf8(&body).map_err(|_| UNAVAILABLE)?,
            &page,
            &submit,
        )?;
        let mut fields = vec![
            (&self.username_field, user),
            (&self.password_field, password),
        ];
        if let Some((field, value)) = self.csrf_field.as_ref().zip(csrf.as_deref()) {
            fields.push((field, value));
        }
        check()?;
        let reply = post.form(&fields).send().await.map_err(|_| UNAVAILABLE)?;
        if !matches!(reply.status().as_u16(), 200 | 204 | 302 | 303) {
            return Err(UNAVAILABLE);
        }
        // A 302/303 can carry the new cookie. No Location is followed.
        let value = scoped_cookie(reply.headers(), &submit, target, &self.session_cookie)?;
        Ok(Credential {
            header: header::COOKIE,
            value,
        })
    }
}
fn scoped_cookie(
    headers: &HeaderMap,
    source: &Url,
    target: &Url,
    name: &str,
) -> Result<axum::http::HeaderValue, StatusCode> {
    let jar = Jar::default();
    let mut seen = false;
    for raw in headers.get_all(header::SET_COOKIE) {
        let text = raw.to_str().map_err(|_| UNAVAILABLE)?;
        let cookie = cookie::Cookie::parse(text).map_err(|_| UNAVAILABLE)?;
        if cookie.name() != name {
            continue;
        }
        if seen
            || cookie.secure() != Some(true)
            || cookie.domain().is_some()
            || !cookie_value(cookie.value())
        {
            return Err(UNAVAILABLE);
        }
        seen = true;
        jar.add_cookie_str(text, source);
    }
    let header = jar.cookies(target).ok_or(UNAVAILABLE)?;
    sensitive(header.to_str().map_err(|_| UNAVAILABLE)?)
}
