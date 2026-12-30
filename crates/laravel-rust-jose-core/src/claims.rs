use super::*;
/// JWT claim requirements. Supply the reference clock in Unix seconds.
#[derive(Clone, Default)]
pub struct Claims {
    /// Exact issuer.
    pub issuer: Option<String>,
    /// One required audience.
    pub audience: Option<String>,
    /// Exact subject.
    pub subject: Option<String>,
    /// Mandatory non-null fields.
    pub required: Vec<String>,
    /// Clock tolerance in seconds.
    pub leeway: u32,
}
impl Claims {
    /// Check authenticated claims, including exp, nbf and iat when present.
    pub fn validate(&self, data: &[u8], now: i64) -> Result<Value> {
        let v: Value = json::read(data)?;
        if !v.is_object() || self.required.iter().any(|k| v[k].is_null()) {
            return Err(Error::Claims);
        }
        for (name, want) in [("iss", &self.issuer), ("sub", &self.subject)] {
            if v.get(name).is_some_and(|a| !a.is_string()) || want.as_ref().is_some_and(|s| v[name] != *s) {
                return Err(Error::Claims);
            }
        }
        match v.get("aud") {
            Some(Value::String(s)) if self.audience.as_ref().is_none_or(|a| a == s) => {}
            Some(Value::Array(a))
                if a.iter().all(Value::is_string)
                    && self.audience.as_ref().is_none_or(|s| a.iter().any(|v| v == s)) => {}
            None if self.audience.is_none() => {}
            _ => return Err(Error::Claims),
        }
        for name in ["exp", "nbf", "iat"] {
            if let Some(t) = v.get(name) {
                let n = t.as_f64().ok_or(Error::Claims)?;
                let skew = f64::from(self.leeway);
                if n.abs() > 9007199254740991.0
                    || if name == "exp" {
                        now as f64 - skew >= n
                    } else {
                        now as f64 + skew < n
                    }
                {
                    return Err(Error::Claims);
                }
            }
        }
        Ok(v)
    }
}
