use super::*;
use content::{gcm, random, size};
use kryptering::{
    HashAlgorithm as Hash, KeyTransportAlgorithm, KeyWrapAlgorithm, OaepConfig, kdf, keytransport, keywrap,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
impl From<kryptering::Error> for Error {
    fn from(_: kryptering::Error) -> Self {
        Self::Token
    }
}
fn decode(v: &Value) -> Result<Vec<u8>> {
    Ok(base64url::decode(v.as_str().ok_or(Error::Token)?)?)
}
fn auth_data(doc: &Value) -> Result<Vec<u8>> {
    let mut auth = doc["protected"].as_str().ok_or(Error::Token)?.to_owned();
    if let Some(aad) = doc.get("aad") {
        auth.push('.');
        auth.push_str(aad.as_str().ok_or(Error::Token)?)
    }
    Ok(auth.into_bytes())
}
impl Key {
    fn multi_key(&self, write: bool) -> Result<Jwk> {
        let mut j = self.jwk.clone();
        if let Some(ops) = j.key_ops.take() {
            let allowed = if self.alg.starts_with("ECDH-") {
                &["deriveKey"][..]
            } else if self.alg.starts_with("RSA-") {
                if write {
                    &["wrapKey", "encrypt"][..]
                } else {
                    &["unwrapKey", "decrypt"][..]
                }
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

        Ok(j)
    }
    fn agreement(&self, j: &Jwk, h: &mut Value, n: usize, write: bool) -> Result<Vec<u8>> {
        use jwk::agreement::{agreement_key, peer_key};
        let (private, public) = if write {
            let ephemeral = match j.crv.as_deref() {
                Some("X25519") => jwk::generate_x25519()?,
                Some(curve) => jwk::generate_ec(curve)?,
                None => return Err(Error::Key),
            };
            h["epk"] = serde_json::to_value(ephemeral.to_public_jwk())?;
            (ephemeral, j.clone())
        } else {
            let peer: Jwk = serde_json::from_value(h["epk"].clone())?;
            if peer.d.is_some() {
                return Err(Error::Token);
            }
            (j.clone(), peer)
        };
        for name in ["apu", "apv"] {
            if h.get(name).is_some() {
                decode(&h[name])?;
            }
        }
        Ok(agreement_key(&private)?
            .derive_key(
                &peer_key(&public)?,
                &self.alg,
                h["apu"].as_str(),
                h["apv"].as_str(),
                n,
            )?
            .to_vec())
    }
    fn transport(&self, write: bool, h: &mut Value, data: &[u8], limit: u32) -> Result<Vec<u8>> {
        let j = self.multi_key(write)?;
        let a = self.alg.as_str();
        if a.starts_with("RSA-") {
            let digest = match a {
                "RSA-OAEP" => Hash::Sha1,
                "RSA-OAEP-256" => Hash::Sha256,
                "RSA-OAEP-384" => Hash::Sha384,
                "RSA-OAEP-512" => Hash::Sha512,
                _ => return Err(Error::Key),
            };
            let mode = KeyTransportAlgorithm::RsaOaep(OaepConfig {
                digest,
                mgf_digest: digest,
            });
            let k = jwk::jwk_to_software_key(&j)?;
            return Ok(if write {
                keytransport::kt_encrypt(mode, &k, data, None)?
            } else {
                keytransport::kt_decrypt(mode, &k, data, None)?
            });
        }
        let n = match a.rsplit('+').next() {
            Some("A128KW" | "A128GCMKW") => 16,
            Some("A192KW" | "A192GCMKW") => 24,
            Some("A256KW" | "A256GCMKW") => 32,
            _ => return Err(Error::Key),
        };
        let mut key = Zeroizing::new(if a.starts_with("ECDH-ES+") {
            self.agreement(&j, h, n, write)?
        } else {
            base64url::decode(j.k.as_deref().ok_or(Error::Key)?)?
        });
        if a.starts_with("PBES2-") {
            if write {
                if limit < 1000 {
                    return Err(Error::Iterations);
                }
                h["p2c"] = json!(8192u32.min(limit));
                h["p2s"] = json!(base64url::encode(&random(16)?));
            }
            let count = h["p2c"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| (1000..=limit).contains(v))
                .ok_or(Error::Iterations)?;
            let salt = decode(&h["p2s"])?;
            if salt.len() < 8 {
                return Err(Error::Token);
            }
            let hash = match n {
                16 => Hash::Sha256,
                24 => Hash::Sha384,
                _ => Hash::Sha512,
            };
            key = Zeroizing::new(kdf::pbkdf2_derive(
                &key,
                &kdf::Pbkdf2Params {
                    hash,
                    salt: [a.as_bytes(), &[0], &salt].concat(),
                    iteration_count: count,
                    key_length: n,
                },
            )?);
        }
        if key.len() != n {
            return Err(Error::Key);
        }
        if a.ends_with("GCMKW") {
            if write {
                let iv = random(12)?;
                let (cipher, tag) = gcm(&key, &iv, &[], data, None)?;
                h["iv"] = json!(base64url::encode(&iv));
                h["tag"] = json!(base64url::encode(&tag));
                return Ok(cipher);
            }
            return Ok(gcm(&key, &decode(&h["iv"])?, &[], data, Some(&decode(&h["tag"])?))?.0);
        }
        let mode = KeyWrapAlgorithm::AesKw(size(n)?);
        Ok(if write {
            keywrap::wrap(mode, &key, data)?
        } else {
            keywrap::unwrap(mode, &key, data)?
        })
    }
}
impl Limits {
    pub(super) fn mixed(
        &self,
        data: &[u8],
        keys: &[&Key],
        content: &str,
        aad: Option<&[u8]>,
    ) -> Result<String> {
        let cek = Zeroizing::new(random(content.parse::<JweEncryption>()?.cek_size())?);
        let mut recipients = Vec::new();
        for k in keys {
            let mut h = json!({"alg":k.alg});
            if let Some(id) = &k.jwk.kid {
                h["kid"] = json!(id)
            }
            let wrapped = k.transport(true, &mut h, &cek, self.iterations)?;
            recipients.push(json!({"header":h,"encrypted_key":base64url::encode(&wrapped)}));
        }
        let mut d = json!({"protected":base64url::encode(json!({"enc":content}).to_string().as_bytes()),"recipients":recipients});
        if let Some(a) = aad {
            d["aad"] = json!(base64url::encode(a))
        }
        let (iv, cipher, tag) = content::seal(content, &cek, &auth_data(&d)?, data)?;
        d["iv"] = json!(base64url::encode(&iv));
        d["ciphertext"] = json!(base64url::encode(&cipher));
        d["tag"] = json!(base64url::encode(&tag));
        self.output(d.to_string())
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
        match (d.get("aad"), aad) {
            (None, None) => {}
            (Some(value), Some(expected)) => {
                let actual = decode(value)?;
                if actual.len() != expected.len() || !bool::from(actual.ct_eq(expected)) {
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
        let tag = decode(&d["tag"])?;
        let iv = decode(&d["iv"])?;
        let wrapped = decode(&d["encrypted_key"])?;
        let ciphertext = decode(&d["ciphertext"])?;
        if tag.len() != tag_size || iv.len() != iv_size || wrapped.is_empty() {
            return Err(Error::Token);
        }
        let mut merged = h;
        merged
            .as_object_mut()
            .ok_or(Error::Token)?
            .extend(r.as_object().ok_or(Error::Token)?.clone());
        // RFC 7516 section 11.5. Authenticate with a substitute CEK on unwrap failure.
        let len = content.parse::<JweEncryption>()?.cek_size();
        let fallback = Zeroizing::new(random(len)?);
        let (cek, valid) = match k.transport(false, &mut merged, &wrapped, self.iterations) {
            Ok(key) if key.len() == len => (Zeroizing::new(key), true),
            Err(Error::Iterations) => return Err(Error::Iterations),
            _ => (fallback, false),
        };
        let b = content::open(content, &cek, &auth_data(d)?, &iv, &ciphertext, &tag)?;
        if !valid {
            return Err(Error::Token);
        }
        if b.len() > self.plaintext {
            return Err(Error::Size);
        }
        Ok(b)
    }
}
