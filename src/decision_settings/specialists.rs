//! Ordered, local specialists run before the existing reviewer chain. A
//! profile gets one bounded input and never sees any previous model output.
use super::*;
use crate::decision::Question;

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    pub(super) id: String,
    reviewer: ModelConfig,
    input: Input,
    concurrency: usize,
}

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Input {
    Operation,
    Body,
    Both,
}

#[derive(Serialize, Eq, PartialEq)]
pub(crate) struct Stage {
    profile: Profile,
    questions: Vec<Question>,
}

impl Stage {
    pub(super) fn new(profile: &Profile, screen: &Screening) -> Self {
        Self {
            profile: profile.clone(),
            questions: screen.questions.clone(),
        }
    }
    pub(crate) fn id(&self) -> &str {
        &self.profile.id
    }
    pub(crate) async fn review(
        &self,
        model: &DecisionModel,
        route: &str,
        method: &str,
        body: &[u8],
    ) -> Verdict {
        let mut input = json!({"kind":"specialist"});
        if matches!(self.profile.input, Input::Operation | Input::Both) {
            input["operation"] = json!(route);
            input["method"] = json!(method);
        }
        if matches!(self.profile.input, Input::Body | Input::Both) {
            let Ok(text) = std::str::from_utf8(body) else {
                return Verdict::Unavailable;
            };
            input["body"] = json!(text);
        }
        model.specialist(input, &self.questions).await
    }
    pub(crate) fn approval(&self) -> bool {
        self.questions.iter().any(Question::may_require_approval)
    }
}

pub(super) fn compile(
    profiles: &[Profile],
    bindings: &Bindings,
) -> Result<HashMap<String, DecisionModel>, &'static str> {
    if profiles.len() > 4 {
        return Err("Configure up to four local specialist profiles.");
    }
    let mut models = HashMap::new();
    for profile in profiles {
        if !policy::valid_name(&profile.id)
            || models.contains_key(&profile.id)
            || !(1..=8).contains(&profile.concurrency)
        {
            return Err("Use unique specialist IDs and concurrency between 1 and 8.");
        }
        let reviewer = DecisionModel::new_specialist(
            profile.reviewer.clone(),
            bindings,
            &profile.id,
            profile.concurrency,
        )?;
        if models
            .values()
            .any(|m: &DecisionModel| m.target() == reviewer.target())
        {
            return Err("Duplicate specialist target.");
        }
        models.insert(profile.id.clone(), reviewer);
    }
    Ok(models)
}
