use super::*;
use k256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use pkcs8::{
    DecodePrivateKey, DecodePublicKey,
    der::{Decode, asn1::OctetStringRef},
};
fn secret(j: &Jwk) -> Result<SigningKey> {
    SigningKey::from_slice(&base64url::decode(j.d.as_deref().ok_or(Error::Key)?)?).map_err(|_| Error::Key)
}
fn verifier(j: &Jwk) -> Result<VerifyingKey> {
    let mut bytes = vec![4];
    for field in [&j.x, &j.y] {
        let coordinate = base64url::decode(field.as_deref().ok_or(Error::Key)?)?;
        if coordinate.len() != 32 {
            return Err(Error::Key);
        }
        bytes.extend(coordinate)
    }
    VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| Error::Key)
}
fn public(key: &VerifyingKey) -> Result<Jwk> {
    let point = key.to_sec1_point(false);
    let b = point.as_bytes();
    Ok(serde_json::from_value(
        json!({"kty":"EC","crv":"secp256k1","x":base64url::encode(&b[1..33]),"y":base64url::encode(&b[33..])}),
    )?)
}
fn pair(key: &SigningKey) -> Result<Jwk> {
    let mut j = public(key.verifying_key())?;
    j.d = Some(base64url::encode(&key.to_bytes()));
    Ok(j)
}
pub(super) fn validate(j: &Jwk) -> Result<()> {
    let p = verifier(j)?;
    if j.d.is_some() && secret(j)?.verifying_key() != &p {
        return Err(Error::Key);
    }
    Ok(())
}
fn x25519(b: &[u8]) -> Result<Option<Jwk>> {
    let oid = pkcs8::ObjectIdentifier::new_unwrap("1.3.101.110");
    let (x, d) = if let Ok(info) = pkcs8::PrivateKeyInfoRef::from_der(b) {
        if info.algorithm.oid != oid {
            return Ok(None);
        }
        if info.algorithm.parameters.is_some() {
            return Err(Error::Key);
        }
        let seed = <&OctetStringRef>::from_der(info.private_key.as_bytes()).map_err(|_| Error::Key)?;
        let bytes: [u8; 32] = seed.as_bytes().try_into().map_err(|_| Error::Key)?;
        let secret = x25519_dalek::StaticSecret::from(bytes);
        (
            x25519_dalek::PublicKey::from(&secret).to_bytes().to_vec(),
            Some(base64url::encode(&bytes)),
        )
    } else if let Ok(info) = pkcs8::spki::SubjectPublicKeyInfoRef::from_der(b) {
        if info.algorithm.oid != oid {
            return Ok(None);
        }
        if info.algorithm.parameters.is_some() {
            return Err(Error::Key);
        }
        (
            info.subject_public_key.as_bytes().ok_or(Error::Key)?.to_vec(),
            None,
        )
    } else {
        return Ok(None);
    };
    let mut j: Jwk = serde_json::from_value(json!({"kty":"OKP","crv":"X25519","x":base64url::encode(&x)}))?;
    j.d = d;
    Ok(Some(j))
}
impl Key {
    /// Generate a secp256k1 signing key.
    pub fn secp256k1(kid: &str) -> Result<Self> {
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| Error::Key)?;
        let mut j = pair(&SigningKey::from_slice(bytes.as_ref()).map_err(|_| Error::Key)?)?;
        j.kid = Some(kid.into());
        Self::bind(j, "ES256K")
    }
    /// Import a PEM or DER key under a chosen algorithm.
    pub fn parse_key(b: &[u8], kid: &str, alg: &str) -> Result<Self> {
        if b.len() > 65536 {
            return Err(Error::Size);
        }
        let der;
        let b = if b.starts_with(b"-----") {
            der = zeroize::Zeroizing::new(pem_rfc7468::decode_vec(b).map_err(|_| Error::Key)?.1);
            der.as_slice()
        } else {
            b
        };
        let mut key = if alg == "ES256K" {
            if let Ok(k) = k256::SecretKey::from_pkcs8_der(b).or_else(|_| k256::SecretKey::from_sec1_der(b)) {
                pair(&SigningKey::from(k))?
            } else {
                public(&VerifyingKey::from_public_key_der(b).map_err(|_| Error::Key)?)?
            }
        } else if let Some(j) = x25519(b)? {
            j
        } else if alg == "Ed448" {
            let id = kryptering::KeyAlgorithm::Ed448;
            let k = kryptering::SoftwareKey::from_pkcs8_der(id, b)
                .or_else(|_| kryptering::SoftwareKey::from_spki_der(id, b))
                .map_err(|_| Error::Key)?;
            jwk::software_key_to_jwk(&k)?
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
    let sig: Signature = secret(&k.jwk)?
        .try_sign(&input(&protected, data, o.unencoded))
        .map_err(|_| Error::Token)?;
    let signature = base64url::encode(&sig.to_bytes());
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
    let sig = Signature::from_slice(&base64url::decode(&msg.signature)?).map_err(|_| Error::Token)?;
    verifier(&k.jwk)?
        .verify(&input(&msg.protected, &data, raw), &sig.normalize_s())
        .map_err(|_| Error::Token)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verification_only() -> Result<()> {
        let mut j = Key::secp256k1("a")?.jwk;
        j.key_ops = Some(vec!["verify".into()]);
        let k = Key::bind(j, "ES256K")?;
        assert!(
            Limits::default()
                .sign(b"abc", &[&k], &Signing::default())
                .is_err()
        );
        Ok(())
    }
}
