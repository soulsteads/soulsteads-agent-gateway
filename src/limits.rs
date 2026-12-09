use axum::http::StatusCode;
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Limits {
    max_concurrent: usize,
    requests_per_minute: u32,
    pub(crate) max_keys: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_concurrent: 8,
            requests_per_minute: 120,
            max_keys: 64,
        }
    }
}

pub(crate) struct Budget {
    config: Limits,
    slots: Arc<Semaphore>,
    window: Mutex<(Instant, u32)>,
}

impl Budget {
    pub(crate) fn new(max_concurrent: usize, requests_per_minute: u32, max_keys: usize) -> Self {
        Self {
            config: Limits {
                max_concurrent,
                requests_per_minute,
                max_keys,
            },
            slots: Arc::new(Semaphore::new(max_concurrent)),
            window: Mutex::new((Instant::now(), 0)),
        }
    }

    pub(crate) fn admit(&self) -> Result<OwnedSemaphorePermit, StatusCode> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let mut window = self
            .window
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if window.0.elapsed() >= Duration::from_secs(60) {
            *window = (Instant::now(), 0);
        }
        if window.1 >= self.config.requests_per_minute {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        window.1 += 1;
        Ok(permit)
    }
    pub(crate) fn max_keys(&self) -> usize {
        self.config.max_keys
    }
}

pub(crate) fn compile(
    agents: &crate::policy::Agents,
    overrides: HashMap<String, Limits>,
) -> Result<HashMap<String, Budget>, &'static str> {
    if overrides.keys().any(|agent| !agents.contains_key(agent)) {
        return Err("agent_limits references an unknown agent");
    }
    agents
        .keys()
        .map(|agent| {
            let config = overrides.get(agent).copied().unwrap_or_default();
            if !(1..=32).contains(&config.max_concurrent)
                || !(1..=60_000).contains(&config.requests_per_minute)
                || !(1..=crate::MAX_KEYS).contains(&config.max_keys)
            {
                return Err("agent_limits values are out of range");
            }
            Ok((
                agent.clone(),
                Budget::new(
                    config.max_concurrent,
                    config.requests_per_minute,
                    config.max_keys,
                ),
            ))
        })
        .collect()
}
