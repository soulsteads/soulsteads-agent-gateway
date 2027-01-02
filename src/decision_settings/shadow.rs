//! Evaluate candidates only after live admission. Never await shadow work in
//! the dispatch path or put original (pre-redaction) bytes into the queue.
use super::*;
use crate::decision::{self, MAX_REVIEW_BODY, Screening};
use std::{collections::VecDeque, time::Instant};

#[derive(Serialize)]
struct Comparison {
    request_id: String,
    detected: bool,
    false_positive: bool,
    route: String,
    revision: u64,
    policy: String,
    active: &'static str,
    candidate: &'static str,
    elapsed_ms: u128,
}

pub(super) struct Monitor {
    slots: Arc<tokio::sync::Semaphore>,
    samples: Mutex<VecDeque<Comparison>>,
}

impl Default for Monitor {
    fn default() -> Self {
        Self {
            slots: Arc::new(tokio::sync::Semaphore::new(2)),
            samples: Default::default(),
        }
    }
}

impl Monitor {
    fn push(&self, comparison: Comparison) {
        if let Ok(mut samples) = self.samples.lock() {
            if samples.len() >= 200 {
                samples.pop_front();
            }
            samples.push_back(comparison);
        }
    }
    pub(super) fn mark(&self, id: &str, value: bool) -> Result<(), StatusCode> {
        let mut samples = self.samples.lock().map_err(|_| INTERNAL)?;
        let row = samples
            .iter_mut()
            .find(|s| s.detected && s.request_id == id)
            .ok_or(StatusCode::NOT_FOUND)?;
        row.false_positive = value;
        Ok(())
    }

    pub(super) fn summary(&self) -> serde_json::Value {
        let Ok(samples) = self.samples.lock() else {
            return json!([]);
        };
        json!(*samples)
    }
}

impl Settings {
    pub(crate) fn compare(
        self: &Arc<Self>,
        active: &Arc<Active>,
        scope: (&str, &str),
        body: &axum::body::Bytes,
        reviewed: bool,
        approved: bool,
        authorized: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        let (agent, route) = scope;
        let Some(plan) = active.plan(agent, route) else {
            return;
        };
        let Some((id, screen)) = plan.shadow.as_ref() else {
            return;
        };
        if let Some(rate) = plan.sample_percent
            && rate < 100
        {
            let mut draw = [0; 2];
            if getrandom::fill(&mut draw).is_err() || !sampled(rate, u16::from_le_bytes(draw)) {
                return;
            }
        }
        // Independent of the live request ID so feedback cannot affect live activity.
        let Ok(request_id) = crate::random::<16>() else {
            return;
        };
        let mut row = Comparison {
            request_id,
            detected: false,
            false_positive: false,
            route: route.into(),
            revision: active.revision(),
            policy: id.clone(),
            active: if approved { "approved" } else { "admitted" },
            candidate: "skipped",
            elapsed_ms: 0,
        };
        if body.len() > MAX_REVIEW_BODY || (!screen.questions.is_empty() && !reviewed) {
            self.monitor.push(row);
            return;
        }
        let Ok(slot) = self.monitor.slots.clone().try_acquire_owned() else {
            self.monitor.push(row);
            return;
        };
        let settings = self.clone();
        let screen = screen.clone();
        let body = body.clone();
        let started = Instant::now();
        tokio::spawn(async move {
            let _slot = slot;
            let Ok(current) = settings.snapshot() else {
                return;
            };
            if current.revision() != row.revision || !authorized() {
                return;
            }
            let result = tokio::time::timeout(
                std::time::Duration::from_millis(750),
                evaluate(&current, screen, body, || {
                    authorized()
                        && settings
                            .snapshot()
                            .is_ok_and(|now| now.revision() == row.revision)
                }),
            )
            .await;
            row.elapsed_ms = started.elapsed().as_millis();
            let verdict = result.unwrap_or(Verdict::Unavailable);
            row.candidate = verdict.label();
            row.detected = verdict.detected();
            if authorized()
                && settings
                    .snapshot()
                    .is_ok_and(|now| now.revision() == row.revision)
            {
                settings.monitor.push(row);
            }
        });
    }
}

fn sampled(rate: u8, draw: u16) -> bool {
    u32::from(draw) * 100 < u32::from(rate) * 65536
}

#[test]
fn sampling_is_bounded_and_includes_the_full_window_at_100_percent() {
    for rate in [1, 20, 50, 99, 100] {
        let count = (0..=u16::MAX).filter(|draw| sampled(rate, *draw)).count();
        assert_eq!(count, (usize::from(rate) * 65536).div_ceil(100));
    }
}

async fn evaluate(
    active: &Active,
    screen: Screening,
    mut body: axum::body::Bytes,
    permitted: impl FnOnce() -> bool,
) -> Verdict {
    let local = screen.pii.map_or(Ok(Verdict::Clear), |action| {
        decision::scan(action, &mut body)
    });
    let Ok(local) = local else {
        return Verdict::Unavailable;
    };
    if local == Verdict::Flagged || screen.questions.is_empty() {
        return local;
    }
    let Some(model) = &active.shadow_model else {
        return Verdict::Unavailable;
    };
    let Ok(text) = std::str::from_utf8(&body) else {
        return Verdict::Unavailable;
    };
    // The bounded local scan may have outlived the original authority.
    if !permitted() {
        return Verdict::Unavailable;
    }
    let verdict = model.content("outbound", text, &screen.questions).await;
    match verdict {
        Verdict::Clear | Verdict::Audit if local != Verdict::Clear => local,
        _ => verdict,
    }
}
