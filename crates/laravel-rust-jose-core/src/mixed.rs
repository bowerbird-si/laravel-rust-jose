use super::*;
use josekit::jwe as kit;

impl Key {
    fn multi_key(&self, write: bool) -> Result<josekit::jwk::Jwk> {
        let mut j = self.jwk.clone();
        if let Some(ops) = j.key_ops.take() {
            let allowed = if self.alg.starts_with("ECDH-") {
                &["deriveBits", "deriveKey"][..]
            } else if write {
                &["wrapKey"][..]
            } else {
                &["unwrapKey"][..]
            };
            if !ops.iter().any(|op| allowed.contains(&op.as_str())) {
                return Err(Error::Key);
            }
        }
        if write && j.kty != "oct" {
            j = j.to_public_jwk()
        }
        super::extended::provider(&j)
    }
}
// Keep the allowed wrapping algorithms identical for both operations.
macro_rules! choose {
    ($key:expr, $method:ident, $trait:ident) => {{
        let (alg, jwk) = $key;
        let provider: Box<dyn kit::$trait> = match alg {
            "RSA-OAEP" => Box::new(kit::RSA_OAEP.$method(jwk)?),
            "RSA-OAEP-256" => Box::new(kit::RSA_OAEP_256.$method(jwk)?),
            "RSA-OAEP-384" => Box::new(kit::RSA_OAEP_384.$method(jwk)?),
            "RSA-OAEP-512" => Box::new(kit::RSA_OAEP_512.$method(jwk)?),
            "A128KW" => Box::new(kit::A128KW.$method(jwk)?),
            "A192KW" => Box::new(kit::A192KW.$method(jwk)?),
            "A256KW" => Box::new(kit::A256KW.$method(jwk)?),
            "A128GCMKW" => Box::new(kit::A128GCMKW.$method(jwk)?),
            "A192GCMKW" => Box::new(kit::A192GCMKW.$method(jwk)?),
            "A256GCMKW" => Box::new(kit::A256GCMKW.$method(jwk)?),
            "ECDH-ES+A128KW" => Box::new(kit::ECDH_ES_A128KW.$method(jwk)?),
            "ECDH-ES+A192KW" => Box::new(kit::ECDH_ES_A192KW.$method(jwk)?),
            "ECDH-ES+A256KW" => Box::new(kit::ECDH_ES_A256KW.$method(jwk)?),
            "PBES2-HS256+A128KW" => Box::new(kit::PBES2_HS256_A128KW.$method(jwk)?),
            "PBES2-HS384+A192KW" => Box::new(kit::PBES2_HS384_A192KW.$method(jwk)?),
            "PBES2-HS512+A256KW" => Box::new(kit::PBES2_HS512_A256KW.$method(jwk)?),
            _ => return Err(Error::Key),
        };
        provider
    }};
}
impl Limits {
    pub(super) fn mixed(
        &self,
        data: &[u8],
        keys: &[&Key],
        content: &str,
        aad: Option<&[u8]>,
    ) -> Result<String> {
        let mut h = kit::JweHeaderSet::new();
        h.set_content_encryption(content, true);
        let mut encs = Vec::new();
        for k in keys {
            if k.alg.starts_with("PBES2") && self.iterations < 1000 {
                return Err(Error::Iterations);
            }
            let j = k.multi_key(true)?;
            let e = choose!((k.alg.as_str(), &j), encrypter_from_jwk, JweEncrypter);
            encs.push(e);
        }
        let recipients: Vec<_> = encs.iter().map(|e| (None, e.as_ref())).collect();
        self.output(kit::serialize_general_json(data, Some(&h), &recipients, aad)?)
    }
    pub(super) fn open_mixed(
        &self,
        d: &Value,
        k: &Key,
        content: &str,
        aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let h = json::protected(d["protected"].as_str().ok_or(Error::Token)?, false)?;
        let r = &d["header"];
        if h["enc"] != content
            || r["alg"] != k.alg
            || r.get("kid")
                .or_else(|| h.get("kid"))
                .is_some_and(|id| id.as_str() != k.jwk.kid.as_deref())
        {
            return Err(Error::Token);
        }
        let decode =
            |v: &Value| -> Result<Vec<u8>> { Ok(base64url::decode(v.as_str().ok_or(Error::Token)?)?) };
        match (d.get("aad"), aad) {
            (None, None) => {}
            (Some(value), Some(expected)) => {
                let actual = decode(value)?;
                if actual.len() != expected.len() || !openssl::memcmp::eq(&actual, expected) {
                    return Err(Error::Token);
                }
            }
            _ => return Err(Error::Token),
        }
        let (iv_size, tag_size) = match content {
            "A128GCM" | "A192GCM" | "A256GCM" => (12, 16),
            "A128CBC-HS256" => (16, 16),
            "A192CBC-HS384" => (16, 24),
            "A256CBC-HS512" => (16, 32),
            _ => return Err(Error::Token),
        };
        if decode(&d["tag"])?.len() != tag_size
            || decode(&d["iv"])?.len() != iv_size
            || decode(&d["encrypted_key"])?.is_empty()
        {
            return Err(Error::Token);
        }
        decode(&d["ciphertext"])?;
        if k.alg.ends_with("GCMKW")
            && (decode(r.get("iv").unwrap_or(&h["iv"]))?.len() != 12
                || decode(r.get("tag").unwrap_or(&h["tag"]))?.len() != 16)
        {
            return Err(Error::Token);
        }
        if k.alg.starts_with("PBES2") {
            let count = r
                .get("p2c")
                .unwrap_or(&h["p2c"])
                .as_u64()
                .ok_or(Error::Iterations)?;
            if !(1000..=u64::from(self.iterations)).contains(&count) {
                return Err(Error::Iterations);
            }
            if base64url::decode(r.get("p2s").unwrap_or(&h["p2s"]).as_str().ok_or(Error::Token)?)?.len() < 8 {
                return Err(Error::Token);
            }
        }
        let j = k.multi_key(false)?;
        let dec = choose!((k.alg.as_str(), &j), decrypter_from_jwk, JweDecrypter);
        let (b, _) = kit::deserialize_json(&d.to_string(), dec.as_ref())?;
        if b.len() > self.plaintext {
            return Err(Error::Size);
        }
        Ok(b)
    }
}
