//! Compile owner policies once per revision. Authoritative route settings are
//! the starting point, including when a binding names just one workload.
use super::*;
use crate::decision::PiiAction;

#[derive(Clone, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Library {
    pub(super) profiles: Vec<specialists::Profile>,
    policies: Vec<Policy>,
    bindings: Vec<Binding>,
    destinations: Vec<Destination>,
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Policy {
    id: String,
    direction: Direction,
    specialist: Option<String>,
    sample_percent: Option<u8>,
    #[serde(default)]
    screening: Screening,
    #[serde(default)]
    block_credentials: bool,
    audience: Option<String>,
    event: Option<crate::task::Event>,
}

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Outbound,
    Inbound,
    Shadow,
    Intent,
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Binding {
    policy: String,
    agent: Option<String>,
    route: Option<String>,
    class: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Destination {
    route: String,
    method: String,
    url: String,
    class: String,
}

#[derive(Default, Serialize, Eq, PartialEq)]
pub(crate) struct Plan {
    ids: Vec<String>,
    pub(crate) specialists: Vec<specialists::Stage>,
    pub(crate) outbound: bool,
    class: Option<String>,
    pub(crate) screening: Screening,
    pub(crate) inbound: Screening,
    pub(crate) intent: Screening,
    pub(crate) event: Option<crate::task::Event>,
    pub(crate) sample_percent: Option<u8>,
    pub(crate) shadow: Option<(String, Screening)>,
    pub(crate) block_credentials: bool,
    pub(crate) audience: Option<String>,
}

pub(super) type Plans = HashMap<String, HashMap<String, Plan>>;

impl Plan {
    fn attach(&mut self, rule: &Policy, library: &Library) -> Result<(), &'static str> {
        if self.ids.contains(&rule.id) {
            return Ok(());
        }
        self.ids.push(rule.id.clone());
        if let Some(event) = rule.event {
            if self.event.is_some_and(|current| current != event) {
                return Err("Conflicting task events.");
            }
            self.event = Some(event);
        }
        match rule.direction {
            Direction::Intent => {
                self.intent
                    .questions
                    .extend(rule.screening.questions.iter().cloned());
                return self.intent.validate();
            }
            Direction::Shadow => {
                if self.shadow.is_some() {
                    return Err("Choose a single shadow candidate per operation.");
                }
                self.sample_percent = rule.sample_percent;
                self.shadow = Some((rule.id.clone(), rule.screening.clone()));
                return Ok(());
            }
            Direction::Inbound => {
                self.inbound
                    .questions
                    .extend(rule.screening.questions.iter().cloned());
                return self.inbound.validate();
            }
            Direction::Outbound => self.outbound = true,
        }
        self.block_credentials |= rule.block_credentials;
        if let Some(audience) = &rule.audience {
            if self.audience.as_ref().is_some_and(|a| a != audience) {
                return Err("Conflicting message audiences.");
            }
            self.audience = Some(audience.clone());
        }
        let current = &mut self.screening;
        current.local_only |= rule.screening.local_only;
        use PiiAction::*;
        current.pii = match (current.pii, rule.screening.pii) {
            (None, x) | (x, None) => x,
            (Some(Block), _) | (_, Some(Block)) => Some(Block),
            (Some(Redact), Some(Approval)) | (Some(Approval), Some(Redact)) => {
                return Err("Select block instead of combining PII approval and redaction.");
            }
            (Some(Audit), x) | (x, Some(Audit)) => x,
            (x, _) => x,
        };
        if let Some(id) = &rule.specialist {
            let profile = library
                .profiles
                .iter()
                .find(|p| p.id == *id)
                .ok_or("Unknown specialist.")?;
            if self.specialists.iter().any(|stage| stage.id() == id) {
                return Err("Bind a specialist at most once per operation.");
            }
            self.specialists
                .push(specialists::Stage::new(profile, &rule.screening));
            return Ok(());
        }
        current
            .questions
            .extend(rule.screening.questions.iter().cloned());
        current.validate()
    }

    pub(crate) fn validate_message(&self, payload: &[u8]) -> Result<(), StatusCode> {
        let Some(expected) = &self.audience else {
            return Ok(());
        };
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Message {
            audience: String,
            subject: String,
            body: String,
        }
        let message: Message =
            serde_json::from_slice(payload).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
        if message.audience != *expected
            || message.subject.trim().is_empty()
            || message.subject.len() > 256
            || message.subject.contains(['\r', '\n'])
            || message.body.trim().is_empty()
            || message.body.len() > 8192
        {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        Ok(())
    }
}

impl Active {
    pub(crate) fn plan(&self, agent: &str, route: &str) -> Option<&Plan> {
        self.plans.get(agent)?.get(route)
    }

    pub(crate) fn effective<'a>(
        &'a self,
        agent: &str,
        name: &str,
        route: &'a policy::Route,
    ) -> Option<&'a Screening> {
        self.plan(agent, name)
            .filter(|p| p.outbound)
            .map(|p| &p.screening)
            .or_else(|| self.screening(name, route))
    }

    pub(super) fn compile_library(
        &self,
        routes: &Routes,
        agents: &Agents,
    ) -> Result<Plans, &'static str> {
        let library = &self.source.library;
        let mut definitions = HashMap::new();
        for rule in &library.policies {
            if !policy::valid_name(&rule.id) || definitions.insert(&rule.id, rule).is_some() {
                return Err(
                    "Use unique policy IDs with lowercase letters, numbers, hyphens or underscores.",
                );
            }
            if rule
                .audience
                .as_ref()
                .is_some_and(|a| !policy::valid_name(a) || rule.screening.questions.is_empty())
            {
                return Err("A message policy needs a named audience and at least one question.");
            }
            rule.screening.validate()?;
            if let Some(rate) = rule.sample_percent
                && (rule.direction != Direction::Shadow || !(1..=100).contains(&rate))
            {
                return Err("Only shadow policies accept sample_percent between 1 and 100.");
            }
            if let Some(id) = &rule.specialist
                && (rule.direction != Direction::Outbound
                    || rule.screening.questions.is_empty()
                    || !self.specialists.contains_key(id))
            {
                return Err("Choose a configured specialist for outbound policy questions.");
            }
            if rule.event.is_some() && rule.direction != Direction::Intent {
                return Err("Task events require an intent policy.");
            }
            if rule.direction == Direction::Intent && rule.screening.pii.is_some() {
                return Err("Put PII scanning on the outbound policy.");
            }
            if rule.direction != Direction::Outbound {
                let screen = &rule.screening;
                if rule.block_credentials
                    || rule.audience.is_some()
                    || screen.questions.is_empty() && screen.pii.is_none() && rule.event.is_none()
                {
                    return Err("Use screening questions or a shadow PII scan for this direction.");
                }
                if rule.direction == Direction::Inbound
                    && (screen.pii.is_some() || screen.may_require_approval())
                {
                    return Err("Response screening supports block and audit questions only.");
                }
                if !screen.questions.is_empty()
                    && !self
                        .final_model(true)
                        .is_some_and(DecisionModel::supports_questions)
                {
                    return Err(
                        "Response and shadow questions require a trusted local Decisions reviewer.",
                    );
                }
            }
        }
        let mut classes = HashMap::new();
        for d in &library.destinations {
            let route = routes.get(&d.route).ok_or("Unknown destination route.")?;
            if route.method.as_str() != d.method
                || route.url.as_str() != d.url
                || !policy::valid_name(&d.class)
                || classes.insert(&d.route, &d.class).is_some()
            {
                return Err(
                    "Each destination must match one exact configured route, method and URL.",
                );
            }
        }
        let mut plans = Plans::new();
        let mut count = 0;
        for binding in &library.bindings {
            let rule = definitions
                .get(&binding.policy)
                .ok_or("Unknown or deleted decision policy.")?;
            if binding.route.is_some() == binding.class.is_some() {
                return Err("Bind a policy to exactly one route or destination class.");
            }
            let mut found = false;
            for (agent, grant) in agents {
                if binding.agent.as_ref().is_some_and(|a| a != agent) {
                    continue;
                }
                for name in grant {
                    let class = classes.get(name).copied();
                    if binding.route.as_ref() != Some(name)
                        && (class.is_none() || class != binding.class.as_ref())
                    {
                        continue;
                    }
                    found = true;
                    count += 1;
                    if count > 2048 {
                        return Err("Too many effective decision bindings.");
                    }
                    let route = &routes[name];
                    let plan = plans
                        .entry(agent.clone())
                        .or_default()
                        .entry(name.clone())
                        .or_insert_with(|| Plan {
                            screening: self.screening(name, route).cloned().unwrap_or_default(),
                            class: class.cloned(),
                            ..Default::default()
                        });
                    if rule.direction == Direction::Inbound
                        && route.web.is_none()
                        && route.connection_operation.is_none()
                        && (route.method != axum::http::Method::GET
                            || route.data_policy.response.is_none())
                    {
                        return Err(
                            "Response review requires a contracted GET, a connected read or web research.",
                        );
                    }
                    if let Some(event) = rule.event {
                        let read = route.method == axum::http::Method::GET
                            || route.connection_operation.is_some()
                            || route.web.is_some();
                        if read != (event == crate::task::Event::SensitiveRead) {
                            return Err(
                                "Mark a read as sensitive_read and a mutation as export or observe_export.",
                            );
                        }
                    }
                    plan.attach(rule, library)?;
                    self.validate_screening(
                        &plan.screening,
                        route.review.is_some() || self.review(agent, name).is_some(),
                    )?;
                }
            }
            if !found {
                return Err(
                    "Binding must match a granted agent operation or classified destination.",
                );
            }
        }
        Ok(plans)
    }

    pub(super) fn validate_screening(
        &self,
        screen: &Screening,
        reviewed: bool,
    ) -> Result<(), &'static str> {
        screen.validate()?;
        if reviewed || !screen.questions.is_empty() {
            if self.model.is_none() {
                return Err("Custom questions require a Decisions API endpoint.");
            }
            let target = self
                .final_model(screen.local_only)
                .ok_or("A local-only route requires a trusted local classifier.")?;
            if !screen.questions.is_empty() && !target.supports_questions() {
                return Err("Custom questions require a Decisions API endpoint.");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plain_messages_are_bound_to_the_configured_audience() {
        let plan = Plan {
            audience: Some("support".into()),
            ..Default::default()
        };
        for (input, ok) in [
            (
                r#"{"subject":"hello","body":"ok","audience":"support"}"#,
                true,
            ),
            (
                r#"{"subject":"hello","body":"ok","audience":"public"}"#,
                false,
            ),
            (
                r#"{"subject":"hello","body":"ok","audience":"support","attachments":[]}"#,
                false,
            ),
        ] {
            assert_eq!(plan.validate_message(input.as_bytes()).is_ok(), ok);
        }
    }
}
