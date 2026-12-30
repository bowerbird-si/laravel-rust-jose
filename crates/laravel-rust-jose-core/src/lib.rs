//! JOSE operations with application-pinned JWK algorithms.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use jose_rs::{JoseHeader, JweAlgorithm, JweEncryption, JwsAlgorithm, base64url, jwe, jws};
pub use jose_rs::{Password, jwk};
use jwk::Jwk;
use serde_json::{Value, json};
mod analyze;
mod claims;
mod content;
mod keyfile;
mod pfx;
pub use analyze::analyze_json;
mod json;
pub use claims::Claims;
mod encryption;
mod extended;
mod mixed;

/// Errors are safe to match without inspecting provider messages.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Unrecognized password protection algorithm.
    #[error("unsupported PKCS#12 protection algorithm")]
    Protection,
    /// Failure reported by the injected client.
    #[error("key transport failed")]
    Transport(#[source] std::io::Error),
    /// Missing or unsuitable JWK.
    #[error("provide one key pinned to the requested algorithm and use")]
    Key,
    /// Invalid structure or failed authentication.
    #[error("invalid JOSE token or protected header")]
    Token,
    /// Message exceeds configured size.
    #[error("token or plaintext exceeds byte limit")]
    Size,
    /// Too many signatures or recipients.
    #[error("signature or recipient count outside limits")]
    Count,
    /// Password derivation work limit.
    #[error("PBES2 iterations outside limits")]
    Iterations,
    /// JWT claim policy failure.
    #[error("invalid JWT claims")]
    Claims,
}
impl From<jose_rs::JoseError> for Error {
    fn from(_: jose_rs::JoseError) -> Self {
        Self::Token
    }
}
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::Token
    }
}
/// Result of a JOSE operation.
pub type Result<T> = std::result::Result<T, Error>;

/// An application-approved key. Import with [Key::bind].
#[derive(Clone)]
pub struct Key {
    jwk: Jwk,
    alg: String,
    content: Option<String>,
    usage: &'static str,
}
impl Key {
    /// Pin a JWK to an allowed algorithm, preserving existing key restrictions.
    pub fn bind(mut jwk: Jwk, alg: &str) -> Result<Self> {
        let usage = if alg == "ES256K" || alg != "none" && alg.parse::<JwsAlgorithm>().is_ok() {
            "sig"
        } else if alg.parse::<JweAlgorithm>().is_ok() && alg != "RSA1_5" {
            "enc"
        } else {
            return Err(Error::Key);
        };
        let curve = jwk.crv.as_deref().unwrap_or_default();
        let compatible = match jwk.kty.as_str() {
            "oct" => {
                let len = base64url::decode(jwk.k.as_deref().ok_or(Error::Key)?)?.len();
                match alg {
                    a if a.starts_with("PBES2") => len >= 16,
                    "HS256" => len >= 32,
                    "HS384" => len >= 48,
                    "HS512" => len >= 64,
                    "dir" => matches!(len, 16 | 24 | 32 | 48 | 64),
                    "A128KW" | "A128GCMKW" => len == 16,
                    "A192KW" | "A192GCMKW" => len == 24,
                    "A256KW" | "A256GCMKW" => len == 32,
                    _ => false,
                }
            }
            "RSA" => {
                let n = base64url::decode(jwk.n.as_deref().ok_or(Error::Key)?)?;
                (256..=512).contains(&n.len())
                    && n[0] != 0
                    && (n.len() > 256 || n[0] >= 128)
                    && (alg.starts_with("RS") || alg.starts_with("PS"))
            }
            "EC" => {
                matches!(
                    (alg, curve),
                    ("ES256K", "secp256k1") | ("ES256", "P-256") | ("ES384", "P-384") | ("ES512", "P-521")
                ) || alg.starts_with("ECDH-ES") && matches!(curve, "P-256" | "P-384" | "P-521")
            }
            "OKP" => {
                matches!(
                    (alg, curve),
                    ("EdDSA" | "Ed25519", "Ed25519") | ("Ed448", "Ed448")
                ) || alg.starts_with("ECDH-ES") && curve == "X25519"
            }
            "AKP" => {
                matches!(alg, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87") && jwk.alg.as_deref() == Some(alg)
            }
            _ => false,
        };
        if alg == "Ed448" {
            let x = base64url::decode(jwk.x.as_deref().ok_or(Error::Key)?)?;
            if x.len() != 57 || x[56] & 127 != 0 || analyze::small_ed448(x) {
                return Err(Error::Key);
            }
        }
        if !compatible {
            return Err(Error::Key);
        }
        let content = if alg == "dir"
            && jwk
                .alg
                .as_deref()
                .is_some_and(|v| v.parse::<JweEncryption>().is_ok())
        {
            jwk.alg.take()
        } else {
            None
        };
        if jwk.alg.as_deref().is_some_and(|v| v != alg) || jwk.use_.as_deref().is_some_and(|v| v != usage) {
            return Err(Error::Key);
        }
        if jwk.kty == "RSA" {
            let n = jwk.n.as_ref().ok_or(Error::Key)?;
            if [&jwk.p, &jwk.q, &jwk.d, &jwk.dp, &jwk.dq, &jwk.qi, &jwk.e]
                .into_iter()
                .flatten()
                .any(|v| v.len() > n.len())
            {
                return Err(Error::Key);
            }
            if let Some(ops) = &mut jwk.key_ops {
                for op in ops {
                    match op.as_str() {
                        "decrypt" => *op = "unwrapKey".into(),
                        "encrypt" => *op = "wrapKey".into(),
                        _ => {}
                    }
                }
            }
        }
        if alg == "ES256K" {
            extended::validate(&jwk)?
        } else if matches!(jwk.kty.as_str(), "RSA" | "EC" | "OKP") {
            let mut material = jwk.clone();
            material.alg = None;
            jwk::jwk_to_software_key(&material).map_err(|_| Error::Key)?;
        }
        jwk.alg = Some(alg.into());
        jwk.use_ = Some(usage.into());
        Ok(Self {
            jwk,
            alg: alg.into(),
            usage,
            content,
        })
    }
    /// Import a bounded JSON key, for example an RSA verification key.
    pub fn import(text: &str, alg: &str) -> Result<Self> {
        if text.len() > 1 << 20 {
            return Err(Error::Size);
        }
        let v = json::read(text.as_bytes())?;
        if ["alg", "kid", "use", "d"]
            .iter()
            .any(|name| v.get(*name).is_some_and(|v| !v.is_string()))
            || v.get("key_ops")
                .is_some_and(|ops| ops.as_array().is_none_or(Vec::is_empty))
        {
            return Err(Error::Key);
        }
        Self::bind(serde_json::from_value(v)?, alg)
    }
    /// Build an oct JWK from secret bytes. Use an empty ID to omit kid.
    pub fn secret(bytes: &[u8], kid: &str, alg: &str) -> Result<Self> {
        if bytes.len() < 16 || bytes.len() > 1 << 20 {
            return Err(Error::Key);
        }
        let mut k = Jwk::from_json(&json!({"kty":"oct","k":base64url::encode(bytes)}).to_string())?;
        if !kid.is_empty() {
            k.kid = Some(kid.into())
        }
        Self::bind(k, alg)
    }
    /// Compute the RFC 7638 SHA-256 thumbprint.
    pub fn thumbprint(&self) -> Result<String> {
        Ok(jwk::thumbprint::thumbprint_sha256(&self.jwk)?)
    }
    /// Compute the RFC 9278 thumbprint URI.
    pub fn thumbprint_uri(&self) -> Result<String> {
        Ok(jwk::thumbprint::thumbprint_uri_sha256(&self.jwk)?)
    }
    /// Export only asymmetric public material.
    pub fn public(&self) -> Result<Self> {
        if !matches!(self.jwk.kty.as_str(), "RSA" | "EC" | "OKP" | "AKP") {
            return Err(Error::Key);
        }
        let mut public = self.jwk.to_public_jwk();
        public.key_ops = None;
        Self::bind(public, &self.alg)
    }
}
/// A rotation-ordered JWK set.
#[derive(Clone, Default)]
pub struct Set(pub Vec<Key>);
impl Set {
    /// Find one matching key. Reject duplicate matches.
    pub fn select(&self, kid: Option<&str>, usage: &str, alg: &str) -> Result<&Key> {
        let mut it = self.0.iter().filter(|k| {
            k.alg == alg && k.usage == usage && kid.is_none_or(|id| k.jwk.kid.as_deref() == Some(id))
        });
        let k = it.next().ok_or(Error::Key)?;
        if it.next().is_some() {
            return Err(Error::Key);
        }
        Ok(k)
    }
    /// Insert a fresh ID first and retain up to keep entries.
    pub fn rotate(&mut self, key: Key, keep: usize) -> Result<()> {
        if keep == 0
            || key.jwk.kid.as_deref().is_none_or(str::is_empty)
            || self.0.iter().any(|k| k.jwk.kid == key.jwk.kid)
        {
            return Err(Error::Key);
        }
        self.0.insert(0, key);
        self.0.truncate(keep);
        Ok(())
    }
    /// Return a public JWKS without symmetric keys.
    pub fn public_json(&self) -> Result<String> {
        let keys: Vec<_> = self
            .0
            .iter()
            .filter_map(|k| k.public().ok().map(|p| p.jwk))
            .collect();
        Ok(json!({"keys":keys}).to_string())
    }
}
/// JWS or JWE serialization.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Format {
    /// Dot-separated segments.
    #[default]
    Compact,
    /// JSON with one signature or recipient.
    Flattened,
    /// JSON with a signatures or recipients array.
    General,
}
/// Resource policy for untrusted input.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Maximum serialized bytes.
    pub bytes: usize,
    /// Maximum JWS signatures.
    pub signatures: usize,
    /// Maximum JWE recipients.
    pub recipients: usize,
    /// Maximum PBES2 iteration count.
    pub iterations: u32,
    /// Maximum decoded bytes.
    pub plaintext: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 1 << 20,
            signatures: 8,
            recipients: 8,
            iterations: 100000,
            plaintext: 1 << 20,
        }
    }
}
/// JWSBuilder settings.
#[derive(Default)]
pub struct Signing {
    /// Wire representation.
    pub format: Format,
    /// Omit the payload.
    pub detached: bool,
    /// Use RFC 7797.
    pub unencoded: bool,
    /// Optional protected typ.
    pub typ: Option<String>,
}
impl Limits {
    fn output(&self, s: String) -> Result<String> {
        if s.len() > self.bytes {
            return Err(Error::Size);
        }
        Ok(s)
    }
    /// Sign a payload with one key or several general JSON signatures.
    pub fn sign(&self, data: &[u8], keys: &[&Key], o: &Signing) -> Result<String> {
        if data.len() > self.plaintext {
            return Err(Error::Size);
        }
        if keys.is_empty() || keys.len() > self.signatures || o.format != Format::General && keys.len() != 1 {
            return Err(Error::Count);
        }
        let mut doc = json!({});
        let mut sigs = Vec::new();
        for k in keys {
            if k.usage != "sig"
                || k.alg == "EdDSA"
                || k.jwk
                    .key_ops
                    .as_ref()
                    .is_some_and(|ops| !ops.iter().any(|op| op == "sign"))
            {
                return Err(Error::Key);
            }
            let mut h = JoseHeader::new(&k.alg);
            h.kid = k.jwk.kid.clone();
            h.typ = o.typ.clone();
            let opts = if o.unencoded {
                h.crit = Some(vec!["b64".into()]);
                h.extra.insert("b64".into(), Value::Bool(false));
                jws::SignOptions::new().with_b64(false)
            } else {
                jws::SignOptions::new()
            };
            let f = if o.detached {
                jws::json::sign_flattened_detached_with_jwk_opts
            } else {
                jws::json::sign_flattened_with_jwk_opts
            };
            let mut s = if k.alg == "ES256K" {
                extended::sign(k, &h, data, o)?
            } else {
                f(&k.jwk, data, &h, None, &opts)?
            };
            match o.format {
                Format::Compact => {
                    let p = s.payload.unwrap_or_default();
                    if !compact_payload(&p) {
                        return Err(Error::Token);
                    }
                    return self.output(format!("{}.{p}.{}", s.protected, s.signature));
                }
                Format::Flattened => return self.output(serde_json::to_string(&s)?),
                Format::General => {
                    if let Some(p) = s.payload.take() {
                        doc["payload"] = Value::String(p)
                    }
                    sigs.push(s)
                }
            }
        }
        doc["signatures"] = serde_json::to_value(sigs)?;
        self.output(doc.to_string())
    }
    /// Authenticate the selected signature and optional detached payload.
    pub fn verify(
        &self,
        token: &str,
        key: &Key,
        index: usize,
        detached: Option<&[u8]>,
        typ: Option<&str>,
    ) -> Result<Vec<u8>> {
        if key.usage != "sig"
            || key
                .jwk
                .key_ops
                .as_ref()
                .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
        {
            return Err(Error::Key);
        }
        if token.len() > self.bytes || detached.is_some_and(|p| p.len() > self.plaintext) {
            return Err(Error::Size);
        }
        if index >= self.signatures {
            return Err(Error::Count);
        }
        let msg: jws::json::FlattenedJws = if token.trim_start().starts_with('{') {
            let mut d: Value = json::read(token.as_bytes())?;
            if d.get("header").is_some() || d.get("payload").is_some_and(|v| !v.is_string()) {
                return Err(Error::Token);
            }
            if d.get("signatures").is_some() {
                if d.get("signature").is_some() || d.get("protected").is_some() {
                    return Err(Error::Token);
                }
                let a = d["signatures"].as_array().ok_or(Error::Token)?;
                if a.len() > self.signatures {
                    return Err(Error::Count);
                }
                let mut s = a.get(index).ok_or(Error::Count)?.clone();
                if !s.is_object() || s.get("header").is_some() || s.get("payload").is_some() {
                    return Err(Error::Token);
                }
                if let Some(p) = d.get("payload") {
                    s["payload"] = p.clone()
                }
                d = s;
            } else if index != 0 {
                return Err(Error::Count);
            }
            serde_json::from_value(d)?
        } else {
            let mut parts = token.split('.');
            let h = parts.next().ok_or(Error::Token)?;
            let p = parts.next().ok_or(Error::Token)?;
            let s = parts.next().ok_or(Error::Token)?;
            if parts.next().is_some() || index != 0 || detached.is_some() && !p.is_empty() {
                return Err(Error::Token);
            }
            jws::json::FlattenedJws {
                protected: h.into(),
                payload: detached.is_none().then(|| p.to_owned()),
                header: None,
                signature: s.into(),
            }
        };
        let h = json::protected(&msg.protected, true)?;
        let width = match key.alg.as_str() {
            "ES256" | "ES256K" => 64,
            "ES384" => 96,
            "ES512" => 132,
            _ => 0,
        };
        if width != 0 && base64url::decode(&msg.signature)?.len() != width {
            return Err(Error::Token);
        }
        if msg.header.is_some()
            || h["alg"] != key.alg
            || typ.is_some_and(|t| h["typ"] != t)
            || h.get("kid")
                .is_some_and(|id| id.as_str() != key.jwk.kid.as_deref())
        {
            return Err(Error::Token);
        }
        if !token.trim_start().starts_with('{')
            && h["b64"] == false
            && msg.payload.as_deref().is_some_and(|p| !compact_payload(p))
        {
            return Err(Error::Token);
        }
        let p = if key.alg == "ES256K" {
            extended::verify(key, &msg, detached, h["b64"] == false)?
        } else {
            jws::json::verify_flattened_with_jwk_opts(&key.jwk, &msg, detached, &jws::VerifyOptions::new())?
        };
        if p.len() > self.plaintext {
            return Err(Error::Size);
        }
        Ok(p)
    }
}

/// Remote key source chosen by application configuration.
pub enum Remote {
    /// RFC 7517 JSON Web Key Set.
    Jku,
    /// DER or PEM X.509 certificate.
    X5u,
}
impl Set {
    /// Fetch trusted configuration with an injected HTTPS client. Disable redirects
    /// and verify endpoint identity in the client. Never use a token-supplied URL.
    pub fn fetch(
        endpoint: &str,
        source: Remote,
        alg: &str,
        client: impl FnOnce(&str) -> std::io::Result<Box<dyn std::io::Read>>,
    ) -> Result<Self> {
        use std::io::Read;
        let host = endpoint
            .strip_prefix("https://")
            .and_then(|url| url.split('/').next())
            .ok_or(Error::Key)?;
        if host.is_empty() || host.contains('@') {
            return Err(Error::Key);
        }
        let mut bytes = Vec::new();
        client(endpoint)
            .map_err(Error::Transport)?
            .take((1 << 20) + 1)
            .read_to_end(&mut bytes)
            .map_err(Error::Transport)?;
        if bytes.len() > 1 << 20 {
            return Err(Error::Size);
        }
        match source {
            Remote::Jku => Self::from_public_json(std::str::from_utf8(&bytes).map_err(|_| Error::Key)?, alg),
            Remote::X5u => {
                let k = if bytes.starts_with(b"-----BEGIN") {
                    jwk::public_jwk_from_certificate_pem(
                        std::str::from_utf8(&bytes).map_err(|_| Error::Key)?,
                    )?
                } else {
                    jwk::public_jwk_from_certificate_der(&bytes)?
                };
                Ok(Self(vec![Key::bind(k, alg)?]))
            }
        }
    }
    /// Import a bounded remote set. Private or symmetric material is refused.
    pub fn from_public_json(text: &str, alg: &str) -> Result<Self> {
        if text.len() > 1 << 20 {
            return Err(Error::Size);
        }
        let doc: Value = json::read(text.as_bytes())?;
        let keys = doc["keys"].as_array().ok_or(Error::Key)?;
        if keys.is_empty() || keys.len() > 128 {
            return Err(Error::Count);
        }
        let mut result = Vec::new();
        for value in keys {
            if ["k", "d", "p", "q", "dp", "dq", "qi", "oth", "priv"]
                .iter()
                .any(|name| value.get(*name).is_some())
            {
                return Err(Error::Key);
            }
            if let Ok(k) = Key::import(&value.to_string(), alg) {
                result.push(k)
            }
        }
        if result.is_empty() {
            return Err(Error::Key);
        }
        Ok(Self(result))
    }
    /// Report IDs that are absent or repeated in a rotating key set.
    pub fn analyze(&self) -> Vec<usize> {
        let mut seen = std::collections::BTreeSet::new();
        self.0
            .iter()
            .enumerate()
            .filter_map(|(i, k)| {
                k.jwk
                    .kid
                    .as_deref()
                    .is_none_or(|id| id.is_empty() || !seen.insert(id))
                    .then_some(i)
            })
            .collect()
    }
}

fn compact_payload(p: &str) -> bool {
    p.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b'.')
}
