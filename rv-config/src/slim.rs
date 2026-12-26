use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

pub(crate) fn parse(text: &str) -> serde_json::Result<Value> {
    let mut d = serde_json::Deserializer::from_str(text);
    let v = Slim::Profile.deserialize(&mut d)?;
    d.end()?;
    Ok(v)
}

pub(crate) fn pick(text: &str, wanted: impl Fn(&Value) -> bool) -> serde_json::Result<Option<Value>> {
    if text.starts_with('{') {
        return serde_json::from_str(text).map(|v| Some(v).filter(wanted));
    }
    let mut d = serde_json::Deserializer::from_str(text);
    let v = d.deserialize_seq(Pick(wanted))?;
    d.end()?;
    Ok(v)
}

struct Pick<F>(F);

impl<'de, F: Fn(&Value) -> bool> Visitor<'de> for Pick<F> {
    type Value = Option<Value>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a list of profiles")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Option<Value>, A::Error> {
        while let Some(v) = a.next_element::<Value>()? {
            if self.0(&v) {
                while a.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(Some(v));
            }
        }
        Ok(None)
    }
}

#[derive(Clone, Copy)]
enum Slim {
    Profile,
    Routing,
}

impl<'de> DeserializeSeed<'de> for Slim {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Slim {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(self)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            match self {
                Slim::Routing if k.eq_ignore_ascii_case("rules") => {
                    a.next_value::<IgnoredAny>()?;
                }
                Slim::Profile if k.eq_ignore_ascii_case("routing") => {
                    let v = a.next_value_seed(Slim::Routing)?;
                    out.insert(k, v);
                }
                _ => {
                    let v = a.next_value()?;
                    out.insert(k, v);
                }
            }
        }
        Ok(Value::Object(out))
    }
}
