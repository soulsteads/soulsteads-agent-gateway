//! Per-route controls. The local scan runs before either model sees the body.
use super::{MAX_REVIEW_BODY, Verdict};
use axum::{body::Bytes, http::StatusCode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, sync::LazyLock};

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PiiAction {
    Block,
    Redact,
    Approval,
    Audit,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    // Stronger actions win, regardless of question order.
    Audit,
    Approval,
    Block,
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Question {
    pub(super) name: String,
    pub(super) instructions: String,
    pub(super) threshold_percent: u8,
    pub(super) action: Action,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bands: Vec<Band>,
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Band {
    threshold_percent: u8,
    action: Action,
}

impl Question {
    pub(crate) fn blocking(
        name: &'static str,
        instructions: &'static str,
        threshold_percent: u8,
    ) -> Self {
        Self {
            name: name.into(),
            instructions: instructions.into(),
            threshold_percent,
            action: Action::Block,
            bands: Vec::new(),
        }
    }

    pub(crate) fn with_warning_below_block(mut self, threshold: u8) -> Self {
        self.bands.push(Band {
            threshold_percent: self.threshold_percent,
            action: Action::Block,
        });
        self.threshold_percent = threshold;
        self.action = Action::Audit;
        self
    }

    pub(crate) fn may_require_approval(&self) -> bool {
        self.action == Action::Approval || self.bands.iter().any(|b| b.action == Action::Approval)
    }
    pub(super) fn outcome(&self, score: f64) -> Option<Action> {
        std::iter::once((self.threshold_percent, self.action))
            .chain(self.bands.iter().map(|b| (b.threshold_percent, b.action)))
            .filter_map(|(limit, action)| (score >= f64::from(limit) / 100.).then_some(action))
            .max()
    }
    fn valid_bands(&self) -> bool {
        let mut prev = (self.threshold_percent, self.action);
        self.bands.iter().all(|b| {
            let valid =
                b.threshold_percent > prev.0 && b.threshold_percent <= 100 && b.action > prev.1;
            prev = (b.threshold_percent, b.action);
            valid
        })
    }
}

#[derive(Clone, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Screening {
    pub(crate) local_only: bool,
    pub(crate) pii: Option<PiiAction>,
    pub(crate) questions: Vec<Question>,
}

impl Screening {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        let mut names = HashSet::from(["destructive", "pii", "confidential", "uncertain"]);
        if self.questions.len() > 12
            || self.questions.iter().any(|q| {
                !crate::policy::valid_name(&q.name)
                    || !names.insert(q.name.as_str())
                    || !q.valid_bands()
                    || q.instructions.trim().is_empty()
                    || q.instructions.len() > 512
                    || !(1..=100).contains(&q.threshold_percent)
            })
        {
            return Err(
                "Use up to 12 uniquely named custom questions, each with 1–512 bytes of instructions and a threshold of 1–100.",
            );
        }
        Ok(())
    }

    pub(crate) fn may_require_approval(&self) -> bool {
        self.pii == Some(PiiAction::Approval)
            || self.questions.iter().any(Question::may_require_approval)
    }
}

static CONTACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)[^\s@]+@[^\s@]+\.[^\s@]+",
        r"|\b[0-9]{3}[ -][0-9]{2}[ -][0-9]{4}\b",
        // Phone numbers, nine-digit identifiers and payment card candidates.
        r"|[0-9](?:[\s().+-]*[0-9]){8,}",
    ))
    .unwrap()
});
static ID_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)^(ssn|social[_ -]?security[_ -]?number|passport([_ -]?(no|number))?",
        r"|national[_ -]?id|tax[_ -]?id|card[_ -]?number|cvv|cvc|iban)$"
    ))
    .unwrap()
});

// The input is already validated JSON. Scan every token (including duplicate
// object members) and splice only replacements. Never round unrelated numbers,
// reorder keys or collapse repeated names by serializing a JSON value tree.
static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:[^"\\]|\\.)*"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null"#)
        .unwrap()
});

static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)^(password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|authorization)$"
).unwrap()
});
static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\bbearer\s+[a-z0-9._~+/-]{12,}|-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----)")
        .unwrap()
});

pub(crate) fn credentials(body: &Bytes) -> Result<bool, StatusCode> {
    let input = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    for token in TOKEN
        .find_iter(input)
        .filter(|m| m.as_str().starts_with('"'))
    {
        let value: String =
            serde_json::from_str(token.as_str()).map_err(|_| StatusCode::BAD_REQUEST)?;
        if (input[token.end()..].trim_start().starts_with(':') && SECRET_KEY.is_match(&value))
            || SECRET_VALUE.is_match(&value)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn scan(action: PiiAction, body: &mut Bytes) -> Result<Verdict, StatusCode> {
    let input = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut output = String::new();
    let mut start = 0;
    let mut id_field = false;
    for token in TOKEN.find_iter(input) {
        let raw = token.as_str();
        if matches!(raw, "true" | "false" | "null") {
            id_field = false;
            continue;
        }
        let decoded;
        let value = if raw.starts_with('"') {
            decoded = serde_json::from_str::<String>(raw).map_err(|_| StatusCode::BAD_REQUEST)?;
            decoded.as_str()
        } else {
            raw
        };
        let key = input[token.end()..].trim_start().starts_with(':');
        let sensitive = (!key && id_field) || CONTACT.is_match(value);
        id_field = key && ID_FIELD.is_match(value);
        if id_field {
            let rest = input[token.end()..].trim_start()[1..].trim_start();
            // An identifier in a nested structure cannot safely be replaced in place.
            if rest.starts_with(['{', '[']) {
                return Ok(match action {
                    PiiAction::Audit => Verdict::Audit,
                    PiiAction::Approval => Verdict::Approval,
                    _ => Verdict::Flagged,
                });
            }
        }
        if !sensitive {
            continue;
        }
        match action {
            PiiAction::Block => return Ok(Verdict::Flagged),
            PiiAction::Approval => return Ok(Verdict::Approval),
            PiiAction::Audit => return Ok(Verdict::Audit),
            PiiAction::Redact if key => return Ok(Verdict::Flagged),
            PiiAction::Redact => {
                output.push_str(&input[start..token.start()]);
                output.push_str(r#""[REDACTED]""#);
                start = token.end();
            }
        }
    }
    if start == 0 {
        return Ok(Verdict::Clear);
    }
    output.push_str(&input[start..]);
    if output.len() > MAX_REVIEW_BODY {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    *body = output.into();
    Ok(Verdict::Redacted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_handles_escaped_contacts_numbers_ids_arrays_and_duplicate_members() {
        for example in [
            r#"{"email":"alex\u0040example.test","email":"ok"}"#,
            r#"[{"phone":"+1 (202) 555-0147"}]"#,
            r#"{"value":"000-00-0000"}"#,
            r#"{"tax_id":"AB-42"}"#,
            r#"{"value":4111111111111111}"#,
            r#"{"cvv":"123"}"#,
        ] {
            let mut input = Bytes::from_static(example.as_bytes());
            assert_eq!(
                scan(PiiAction::Block, &mut input).unwrap(),
                Verdict::Flagged
            );
            assert_eq!(
                scan(PiiAction::Approval, &mut input).unwrap(),
                Verdict::Approval
            );
            assert_eq!(scan(PiiAction::Audit, &mut input).unwrap(), Verdict::Audit);
            assert_eq!(input, example);
            assert_eq!(
                scan(PiiAction::Redact, &mut input).unwrap(),
                Verdict::Redacted
            );
            assert!(std::str::from_utf8(&input).unwrap().contains("[REDACTED]"));
        }
    }

    #[test]
    fn replaces_only_values_without_reserializing_the_rest() {
        let mut input =
            Bytes::from_static(br#"{"a":1.2300,"a":"a@b.test","z":[true,"555-555-0102"]}"#);
        assert_eq!(
            scan(PiiAction::Redact, &mut input).unwrap(),
            Verdict::Redacted
        );
        assert_eq!(
            input,
            r#"{"a":1.2300,"a":"[REDACTED]","z":[true,"[REDACTED]"]}"#
        );
        let mut empty = Bytes::from_static(br#"[{"passport":null},42]"#);
        assert_eq!(scan(PiiAction::Block, &mut empty).unwrap(), Verdict::Clear);
        let mut key = Bytes::from_static(br#"{"alex@example.test":1}"#);
        assert_eq!(scan(PiiAction::Redact, &mut key).unwrap(), Verdict::Flagged);
    }
}

#[test]
fn inclusive_bands_use_the_strongest_action() {
    let q:Question=serde_json::from_str(r#"{"name":"risk","instructions":"Promise?","action":"audit","threshold_percent":10,"bands":[{"action":"approval","threshold_percent":50},{"action":"block","threshold_percent":85}]}"#).unwrap();
    for (score, expected) in [
        (0.099, None),
        (0.1, Some(Action::Audit)),
        (0.499, Some(Action::Audit)),
        (0.5, Some(Action::Approval)),
        (0.849, Some(Action::Approval)),
        (0.85, Some(Action::Block)),
    ] {
        assert_eq!(q.outcome(score), expected);
    }
}
