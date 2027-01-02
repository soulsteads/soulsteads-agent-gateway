//! A bounded window of stage outcomes. Never retain prompts, answers, agent
//! identities, payloads, or matching values. Feedback cannot change enforcement.
use super::*;
use std::{collections::VecDeque, time::Instant};

const WINDOW: usize = 200;

#[derive(Serialize)]
struct Sample {
    request_id: String,
    route: String,
    revision: u64,
    stage: String,
    outcome: &'static str,
    elapsed_ms: u128,
    detected: bool,
    false_positive: bool,
}

#[derive(Default)]
pub(crate) struct Analytics(Mutex<VecDeque<Sample>>);

impl Analytics {
    pub(crate) async fn record(
        &self,
        journal: Option<&crate::audit::Journal>,
        route: &str,
        revision: u64,
        source: (&str, Option<&DecisionModel>),
        verdict: Verdict,
        started: Instant,
    ) -> Result<(), StatusCode> {
        let elapsed_ms = started.elapsed().as_millis();
        let outcome = verdict.label();
        let (stage, model) = source;
        tracing::info!(route, stage, outcome, elapsed_ms, "request review");
        let Some(journal) = journal else {
            return Ok(());
        };
        let status = match verdict {
            Verdict::Flagged | Verdict::Uncertain => StatusCode::FORBIDDEN,
            Verdict::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Verdict::Approval => StatusCode::PRECONDITION_REQUIRED,
            _ => StatusCode::OK,
        };
        let backend = match model {
            Some(model) => model.audit_label(),
            None if stage == "credentials" => "local-credentials".into(),
            None => "local-pii".into(),
        };
        let backend = if stage.starts_with("specialist.") || stage == "intent" {
            format!("{backend} stage={stage}")
        } else {
            backend
        };
        let prefix = if model.is_none() {
            "screening"
        } else {
            "model"
        };
        journal
            .review_versioned(
                format!("{prefix}.{outcome}"),
                status,
                &format!("revision={revision} {backend}"),
            )
            .await?;
        let mut samples = self.0.lock().map_err(|_| INTERNAL)?;
        if samples.len() == WINDOW {
            samples.pop_front();
        }
        samples.push_back(Sample {
            request_id: journal.id().to_owned(),
            route: route.to_owned(),
            revision,
            stage: stage.to_string(),
            outcome,
            elapsed_ms,
            detected: verdict.detected(),
            false_positive: false,
        });
        Ok(())
    }
}

pub(super) async fn read(State(app): State<App>, headers: HeaderMap) -> Response {
    respond((|| {
        owner(&app, &headers)?;
        let samples = app
            .decision_settings
            .analytics
            .0
            .lock()
            .map_err(|_| error(INTERNAL))?;
        Ok(Json(json!({
            "comparisons": app.decision_settings.monitor.summary(),
            "window": WINDOW,
            "count": samples.len(),
            "detections": samples.iter().filter(|s| s.detected).count(),
            "false_positives": samples.iter().filter(|s| s.false_positive).count(),
            "mean_ms": samples.iter().map(|s| s.elapsed_ms).sum::<u128>().checked_div(samples.len() as u128),
            "samples": *samples
        })))
    })())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Feedback {
    request_id: String,
    stage: String,
    false_positive: bool,
}

pub(super) async fn mark(State(app): State<App>, request: Request) -> Response {
    respond(
        async {
            let headers = request.headers().clone();
            owner(&app, &headers)?;
            let input: Feedback = read_json(request).await?;
            owner(&app, &headers)?;
            if input.stage == "shadow" {
                app.decision_settings
                    .monitor
                    .mark(&input.request_id, input.false_positive)
                    .map_err(error)?;
                return Ok(StatusCode::NO_CONTENT);
            }
            let mut samples = app
                .decision_settings
                .analytics
                .0
                .lock()
                .map_err(|_| error(INTERNAL))?;
            let sample = samples
                .iter_mut()
                .find(|s| s.detected && s.request_id == input.request_id && s.stage == input.stage)
                .ok_or_else(|| error(StatusCode::NOT_FOUND))?;
            sample.false_positive = input.false_positive;
            Ok(StatusCode::NO_CONTENT)
        }
        .await,
    )
}
