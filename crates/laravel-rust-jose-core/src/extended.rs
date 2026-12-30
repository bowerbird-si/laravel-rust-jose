use super::*;
use josekit::{
    jwk::KeyPair,
    jws::{ES256K, JwsSigner, JwsVerifier},
};
use openssl::{bn::BigNumContext, ec::EcKeyRef, ec::PointConversionForm, nid::Nid, pkey::HasPublic};

impl From<josekit::JoseError> for Error {
    fn from(_: josekit::JoseError) -> Self {
        Error::Token
    }
}
impl From<openssl::error::ErrorStack> for Error {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Error::Key
    }
}
fn public<T: HasPublic>(ec: &EcKeyRef<T>) -> Result<Jwk> {
    if ec.group().curve_name() != Some(Nid::SECP256K1) {
        return Err(Error::Key);
    }
    ec.check_key()?;
    let mut ctx = BigNumContext::new()?;
    let b = ec
        .public_key()
        .to_bytes(ec.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)?;
    if b.len() != 65 {
        return Err(Error::Key);
    }
    Ok(serde_json::from_value(
        json!({"kty":"EC","crv":"secp256k1","x":base64url::encode(&b[1..33]),"y":base64url::encode(&b[33..])}),
    )?)
}
pub(super) fn provider(j: &Jwk) -> Result<josekit::jwk::Jwk> {
    Ok(josekit::jwk::Jwk::from_bytes(serde_json::to_vec(j)?)?)
}
pub(super) fn validate(j: &Jwk) -> Result<()> {
    let mut copy = j.clone();
    copy.key_ops = None;
    let key = provider(&copy)?;
    ES256K.verifier_from_jwk(&key)?;
    if j.d.is_some() {
        let pair = josekit::jwk::alg::ec::EcKeyPair::from_jwk(&key)?;
        let parsed = openssl::pkey::PKey::private_key_from_pem(&pair.to_pem_private_key())?;
        let ec = parsed.ec_key()?;
        let actual = public(&ec)?;
        if actual.x != j.x || actual.y != j.y {
            return Err(Error::Key);
        }
    }
    Ok(())
}
impl Key {
    /// Generate a secp256k1 signing key, like JWKFactory::ec.
    pub fn secp256k1(kid: &str) -> Result<Self> {
        let pair = ES256K.generate_key_pair()?;
        let mut j: Jwk = serde_json::from_value(serde_json::to_value(pair.to_jwk_key_pair())?)?;
        j.kid = Some(kid.into());
        Self::bind(j, "ES256K")
    }
    /// Read a PEM or DER key under a chosen algorithm, like JWKFactory::createFromKeyFile.
    pub fn parse_key(b: &[u8], kid: &str, alg: &str) -> Result<Self> {
        if b.len() > 65536 {
            return Err(Error::Size);
        }
        use openssl::pkey::{Id, PKey};
        let raw = if alg == "Ed448" || alg.starts_with("ECDH-ES") {
            let (id, public, secret) = if let Ok(p) =
                PKey::private_key_from_pem_passphrase(b, b"").or_else(|_| PKey::private_key_from_der(b))
            {
                if matches!(p.id(), Id::ED448 | Id::X25519) {
                    (p.id(), p.raw_public_key()?, Some(p.raw_private_key()?))
                } else {
                    (p.id(), vec![], None)
                }
            } else {
                let p = PKey::public_key_from_pem(b).or_else(|_| PKey::public_key_from_der(b))?;
                (p.id(), p.raw_public_key().unwrap_or_default(), None)
            };
            if matches!(id, Id::ED448 | Id::X25519) {
                let curve = if id == Id::ED448 { "Ed448" } else { "X25519" };
                let mut j: Jwk =
                    serde_json::from_value(json!({"kty":"OKP","crv":curve,"x":base64url::encode(&public)}))?;
                j.d = secret.map(|b| base64url::encode(&b));
                Some(j)
            } else {
                None
            }
        } else {
            None
        };
        let mut key = if let Some(j) = raw {
            j
        } else if alg == "ES256K" {
            if let Ok(p) =
                PKey::private_key_from_pem_passphrase(b, b"").or_else(|_| PKey::private_key_from_der(b))
            {
                let ec = p.ec_key()?;
                let mut j = public(&ec)?;
                j.d = Some(base64url::encode(&ec.private_key().to_vec_padded(32)?));
                j
            } else {
                let p = PKey::public_key_from_pem(b).or_else(|_| PKey::public_key_from_der(b))?;
                let ec = p.ec_key()?;
                public(&ec)?
            }
        } else if b.starts_with(b"-----") {
            jwk::jwk_from_pem(std::str::from_utf8(b).map_err(|_| Error::Key)?)?
        } else {
            jwk::jwk_from_pkcs8_der(b)
                .or_else(|_| jwk::jwk_from_spki_der(b))
                .or_else(|_| jwk::jwk_from_sec1_der(b))
                .or_else(|_| jwk::jwk_from_pkcs1_der(b))?
        };
        key.kid = Some(kid.into());
        Self::bind(key, alg)
    }
}
fn input(h: &str, data: &[u8], raw: bool) -> Vec<u8> {
    let mut bytes = format!("{h}.").into_bytes();
    if raw {
        bytes.extend_from_slice(data)
    } else {
        bytes.extend_from_slice(base64url::encode(data).as_bytes())
    }
    bytes
}
pub(super) fn sign(k: &Key, h: &JoseHeader, data: &[u8], o: &Signing) -> Result<jws::json::FlattenedJws> {
    let protected = base64url::encode(&serde_json::to_vec(h)?);
    let signer = ES256K.signer_from_jwk(&provider(&k.jwk)?)?;
    let signature = base64url::encode(&signer.sign(&input(&protected, data, o.unencoded))?);
    let payload = if o.detached {
        None
    } else if o.unencoded {
        Some(std::str::from_utf8(data).map_err(|_| Error::Token)?.to_owned())
    } else {
        Some(base64url::encode(data))
    };
    Ok(jws::json::FlattenedJws {
        protected,
        payload,
        signature,
        header: None,
    })
}
pub(super) fn verify(
    k: &Key,
    msg: &jws::json::FlattenedJws,
    detached: Option<&[u8]>,
    raw: bool,
) -> Result<Vec<u8>> {
    let data = match (msg.payload.as_ref(), detached) {
        (None, Some(b)) => b.to_vec(),
        (Some(s), None) if raw => s.as_bytes().to_vec(),
        (Some(s), None) => base64url::decode(s)?,
        _ => return Err(Error::Token),
    };
    ES256K.verifier_from_jwk(&provider(&k.jwk)?)?.verify(
        &input(&msg.protected, &data, raw),
        &base64url::decode(&msg.signature)?,
    )?;
    Ok(data)
}
