use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};
use serde_json::Value;
use std::{collections::BTreeMap, fmt, marker::PhantomData};

pub(crate) const MAX_BODY: usize = 16 * 1024;
const MAX_FIELDS: usize = 64;
const MAX_VALUES: usize = 64;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DataPolicy {
    #[serde(default, deserialize_with = "present")]
    pub(crate) request: Option<Contract>,
    #[serde(default, deserialize_with = "present")]
    pub(crate) response: Option<Contract>,
}

pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(de).map(Some)
}

pub(crate) struct Contract(UniqueMap<Field>);

#[derive(Deserialize)]
#[serde(untagged)]
enum Field {
    Enum(Vec<Value>),
    Object(ObjectField),
    Array(ArrayField),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectField {
    object: UniqueMap<Field>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArrayField {
    array: Items,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Items {
    items: Box<Field>,
    max_items: usize,
}

fn scalar(value: &Value) -> bool {
    match value {
        Value::Bool(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::String(s) => s.len() <= 512,
        _ => false,
    }
}

fn valid_fields(fields: &UniqueMap<Field>, depth: usize) -> bool {
    depth <= 8
        && fields.0.iter().all(|(name, field)| {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && field.valid(depth + 1)
        })
}

impl Field {
    fn valid(&self, depth: usize) -> bool {
        depth <= 8
            && match self {
                Self::Enum(values) => {
                    !values.is_empty() && values.len() <= MAX_VALUES && values.iter().all(scalar)
                }
                Self::Object(rule) => valid_fields(&rule.object, depth),
                Self::Array(rule) => {
                    (1..=64).contains(&rule.array.max_items) && rule.array.items.valid(depth + 1)
                }
            }
    }
    fn accepts(&self, value: &Value) -> bool {
        match self {
            Self::Enum(values) => scalar(value) && values.contains(value),
            Self::Object(rule) => accepts_fields(&rule.object, value),
            Self::Array(rule) => value.as_array().is_some_and(|items| {
                items.len() <= rule.array.max_items
                    && items.iter().all(|item| rule.array.items.accepts(item))
            }),
        }
    }
}

fn accepts_fields(fields: &UniqueMap<Field>, value: &Value) -> bool {
    value.as_object().is_some_and(|obj| {
        obj.len() == fields.0.len()
            && fields
                .0
                .iter()
                .all(|(key, field)| obj.get(key).is_some_and(|v| field.accepts(v)))
    })
}

impl<'de> Deserialize<'de> for Contract {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let fields = UniqueMap::<Field>::deserialize(de)?;
        if !valid_fields(&fields, 0) {
            return Err(de::Error::custom("invalid bounded JSON contract"));
        }
        Ok(Self(fields))
    }
}

// serde_json::Value normally accepts the last of two equal keys. Decode each
// object, including objects within arrays, before constructing its Value.
struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded JSON value with unique object keys")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let fields = UniqueMap::<StrictValue>::deserialize(
                    de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(StrictValue(Value::Object(
                    fields.0.into_iter().map(|(k, v)| (k, v.0)).collect(),
                )))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(item) = seq.next_element::<StrictValue>()? {
                    if values.len() == 64 {
                        return Err(de::Error::custom("array too large"));
                    }
                    values.push(item.0);
                }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
        }
        de.deserialize_any(StrictVisitor)
    }
}

impl Contract {
    pub(crate) fn normalize(&self, body: &[u8]) -> Option<Vec<u8>> {
        if body.len() > MAX_BODY {
            return None;
        }
        let data = serde_json::from_slice::<StrictValue>(body).ok()?.0;
        if !accepts_fields(&self.0, &data) {
            return None;
        }
        let encoded = serde_json::to_vec(&data).ok()?;
        (encoded.len() <= MAX_BODY).then_some(encoded)
    }
}

struct UniqueMap<T>(BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for UniqueMap<T> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct UniqueVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for UniqueVisitor<T> {
            type Value = UniqueMap<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object with unique field names")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if fields.len() >= MAX_FIELDS || fields.contains_key(&key) {
                        return Err(de::Error::custom("duplicate field name or too many fields"));
                    }
                    fields.insert(key, map.next_value()?);
                }
                Ok(UniqueMap(fields))
            }
        }
        de.deserialize_map(UniqueVisitor(PhantomData))
    }
}
