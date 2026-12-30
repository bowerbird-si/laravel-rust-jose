//! Check structure before decoding numbers with serde_json's native precision.
use super::{Error, Result};
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, value::RawValue};
use std::collections::BTreeSet;

struct Budget {
    remaining: usize,
    depth: usize,
}
impl Budget {
    fn check(&mut self, input: &[u8]) -> serde_json::Result<()> {
        if self.remaining == 0 || self.depth > 64 {
            return Err(serde_json::Error::custom("JSON limit"));
        }
        self.remaining -= 1;
        // RawValue retains the distinction between an object and a number, which
        // deserialize_any can otherwise present as a synthetic map.
        let mut parser = serde_json::Deserializer::from_slice(input);
        self.depth += 1;
        match input.iter().find(|c| !c.is_ascii_whitespace()) {
            Some(b'{') => serde::Deserializer::deserialize_map(&mut parser, &mut *self)?,
            Some(b'[') => serde::Deserializer::deserialize_seq(&mut parser, &mut *self)?,
            _ => {
                self.depth -= 1;
                return Ok(());
            }
        }
        self.depth -= 1;
        parser.end()
    }
}
impl<'de> Visitor<'de> for &mut Budget {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bounded JSON with unique names")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<(), A::Error> {
        let mut names = BTreeSet::new();
        while let Some(k) = a.next_key::<String>()? {
            if k.starts_with("$serde_json::private::") || !names.insert(k) {
                return Err(A::Error::custom("invalid JSON name"));
            }
            self.check(a.next_value::<&RawValue>()?.get().as_bytes())
                .map_err(A::Error::custom)?;
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<(), A::Error> {
        while let Some(v) = a.next_element::<&RawValue>()? {
            self.check(v.get().as_bytes()).map_err(A::Error::custom)?
        }
        Ok(())
    }
}
pub(super) fn read(b: &[u8]) -> Result<Value> {
    Budget {
        remaining: 4096,
        depth: 0,
    }
    .check(b)?;
    Ok(serde_json::from_slice(b)?)
}
fn finite(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.as_f64().is_some_and(f64::is_finite),
        Value::Array(a) => a.iter().all(finite),
        Value::Object(o) => o.values().all(finite),
        _ => true,
    }
}
pub(super) fn protected(encoded: &str, jws: bool) -> Result<Value> {
    let h = read(&super::base64url::decode(encoded)?)?;
    let names = h.as_object().ok_or(Error::Token)?;
    if names.len() > 64
        || !finite(&h)
        || ["jku", "jwk", "x5u", "x5c", "zip"]
            .iter()
            .any(|k| names.contains_key(*k))
        || h.get("kid").is_some_and(|id| !id.is_string())
        || (names.contains_key("crit") || jws && names.contains_key("b64"))
            && (!jws || !h["b64"].is_boolean() || h["crit"] != serde_json::json!(["b64"]))
    {
        return Err(Error::Token);
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jose_rs::base64url::encode;
    #[test]
    fn protected_fields() {
        let mut fields = serde_json::Map::new();
        for i in 0..64 {
            fields.insert(i.to_string(), Value::Null);
        }
        let header =
            |m: &serde_json::Map<String, Value>| encode(Value::Object(m.clone()).to_string().as_bytes());
        assert!(protected(&header(&fields), false).is_ok());
        fields.insert("extra".into(), Value::Null);
        assert!(protected(&header(&fields), false).is_err());
        for s in [
            r#"{"a":{"x":1,"x":2}}"#,
            r#"{"kid":null}"#,
            r#"{"crit":null}"#,
            r#"{"zip":"DEF"}"#,
            r#"{"jku":""}"#,
            r#"{"x":1e999}"#,
        ] {
            for jws in [true, false] {
                assert!(protected(&encode(s.as_bytes()), jws).is_err());
            }
        }
        for s in [r#"{"b64":true}"#, r#"{"crit":["b64","b64"],"b64":false}"#] {
            assert!(protected(&encode(s.as_bytes()), true).is_err());
        }
    }
}
