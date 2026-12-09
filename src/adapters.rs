//! Operation-specific validation and output projection over fixed upstream routes.
use axum::http::Method;
use reqwest::Url;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Adapter {
    GithubIssueState,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Open,
    Closed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    state: State,
}

// serde ignores unrelated provider fields but rejects a duplicate selected field.
#[derive(Deserialize, Serialize)]
struct Issue {
    state: State,
    number: u64,
}

impl Adapter {
    pub(crate) fn validate(
        self,
        method: &Method,
        url: &Url,
        policy: &crate::data_policy::DataPolicy,
    ) -> Result<(), &'static str> {
        let parts: Vec<_> = url.path().split('/').collect();
        match self {
            Self::GithubIssueState
                if method == Method::PATCH
                    && url.domain() == Some("api.github.com")
                    && matches!(parts.as_slice(), ["", "repos", owner, repo, "issues", number]
                    if [owner,repo].iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_'|b'.')))
                    && number.parse::<u64>().is_ok_and(|n| n > 0 && n.to_string() == *number))
                    && policy.request.is_some()
                    && policy.response.is_some() =>
            {
                Ok(())
            }
            _ => Err(
                "github_issue_state needs PATCH on a fixed GitHub issue and both data contracts",
            ),
        }
    }

    pub(crate) fn permits_input(self, body: &[u8]) -> bool {
        match self {
            Self::GithubIssueState => serde_json::from_slice::<Update>(body)
                .is_ok_and(|update| matches!(update.state, State::Open | State::Closed)),
        }
    }

    pub(crate) fn project(self, url: &Url, body: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::GithubIssueState => {
                let issue: Issue = serde_json::from_slice(body).ok()?;
                if issue.number.to_string() != url.path_segments()?.next_back()? {
                    return None;
                }
                serde_json::to_vec(&issue).ok()
            }
        }
    }
}
