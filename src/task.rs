//! A trusted task is immutable for the lifetime of its operator-issued grant.
//! One bit of history per task avoids retaining reads, recipients or proposals.
use super::*;

use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) struct Task {
    purpose: String,
    revision: u64,
    busy: Arc<Semaphore>,
    read: AtomicBool,
}

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Event {
    SensitiveRead,
    Export,
    ObserveExport,
}

pub(crate) struct Session {
    task: Arc<Task>,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl Task {
    pub(crate) fn new(purpose: String, revision: u64) -> Result<Arc<Self>, StatusCode> {
        if purpose.trim().is_empty()
            || purpose.len() > 1024
            || purpose.chars().any(char::is_control)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(Arc::new(Self {
            purpose,
            revision,
            busy: Arc::new(Semaphore::new(1)),
            read: AtomicBool::new(false),
        }))
    }
}

impl Session {
    pub(crate) fn begin(
        app: &App,
        fp: Fingerprint,
        revision: u64,
        required: bool,
    ) -> Result<Option<Self>, StatusCode> {
        let keys = app
            .keys
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let grant = keys.get(&fp).ok_or(StatusCode::UNAUTHORIZED)?;
        let Some(task) = grant.task.clone() else {
            return if required {
                Err(StatusCode::FORBIDDEN)
            } else {
                Ok(None)
            };
        };
        if !required || task.revision != revision {
            return Err(StatusCode::CONFLICT);
        }
        let slot = task
            .busy
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::CONFLICT)?;
        Ok(Some(Self { task, _slot: slot }))
    }

    pub(crate) fn delivered(&self, event: Option<Event>) {
        if event == Some(Event::SensitiveRead) {
            self.task.read.store(true, Ordering::Release);
        }
    }

    pub(crate) fn transfer(&self, event: Option<Event>) -> Option<decision::Verdict> {
        if !self.task.read.load(Ordering::Acquire) {
            return None;
        }
        match event? {
            Event::Export => Some(decision::Verdict::Approval),
            Event::ObserveExport => Some(decision::Verdict::Audit),
            Event::SensitiveRead => None,
        }
    }

    pub(crate) async fn check(
        &self,
        active: &decision_settings::Active,
        operation: &str,
        body: &[u8],
        questions: &[decision::Question],
    ) -> Result<decision::Verdict, StatusCode> {
        let text = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let context = serde_json::json!({"operator_task":self.task.purpose,"operation":operation,"untrusted_proposal":text});
        let model = active
            .final_model(true)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(model.content("task", &context.to_string(), questions).await)
    }
}
