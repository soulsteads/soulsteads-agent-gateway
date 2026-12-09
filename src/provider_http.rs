use axum::http::{HeaderValue, StatusCode};
use serde::de::DeserializeOwned;

pub(crate) const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
pub(crate) const MAX_PROVIDER_BODY: usize = 16 * 1024;

pub(crate) fn sensitive(value: &str) -> Result<HeaderValue, StatusCode> {
    let mut value = HeaderValue::from_str(value).map_err(|_| UNAVAILABLE)?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) async fn json<T: DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, StatusCode> {
    if response.status() != StatusCode::OK
        || !crate::is_json(response.headers())
        || response
            .content_length()
            .is_some_and(|size| size > MAX_PROVIDER_BODY as u64)
    {
        return Err(UNAVAILABLE);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE)? {
        if chunk.len() > MAX_PROVIDER_BODY - body.len() {
            return Err(UNAVAILABLE);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| UNAVAILABLE)
}
