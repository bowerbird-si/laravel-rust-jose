//! RFC 7518 section 5 content protection for recipient-specific algorithms.
use super::*;
use aes_gcm::{
    KeyInit,
    aead::{AeadInOut, consts::U12},
};
use hmac::Mac;
use kryptering::{AesKeySize, hazmat::aes_cbc};
use subtle::ConstantTimeEq;

pub(super) fn random(len: usize) -> Result<Vec<u8>> {
    let mut b = vec![0; len];
    getrandom::fill(&mut b).map_err(|_| Error::Key)?;
    Ok(b)
}
pub(super) fn size(len: usize) -> Result<AesKeySize> {
    match len {
        16 => Ok(AesKeySize::Aes128),
        24 => Ok(AesKeySize::Aes192),
        32 => Ok(AesKeySize::Aes256),
        _ => Err(Error::Key),
    }
}
pub(super) fn gcm(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &[u8],
    tag: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let nonce = <&aes_gcm::Nonce<U12>>::try_from(iv).map_err(|_| Error::Token)?;
    let mut out = data.to_vec();
    macro_rules! apply {
        ($cipher:ty) => {{
            let cipher = <$cipher>::new_from_slice(key).map_err(|_| Error::Key)?;
            if let Some(t) = tag {
                let t = <&aes_gcm::Tag>::try_from(t).map_err(|_| Error::Token)?;
                cipher
                    .decrypt_inout_detached(nonce, aad, out.as_mut_slice().into(), t)
                    .map_err(|_| Error::Token)?;
                Ok((out, vec![]))
            } else {
                let t = cipher
                    .encrypt_inout_detached(nonce, aad, out.as_mut_slice().into())
                    .map_err(|_| Error::Token)?;
                Ok((out, t.to_vec()))
            }
        }};
    }
    match key.len() {
        16 => apply!(aes_gcm::Aes128Gcm),
        24 => apply!(aes_gcm::AesGcm<aes::Aes192,U12>),
        32 => apply!(aes_gcm::Aes256Gcm),
        _ => Err(Error::Key),
    }
}
fn mac(key: &[u8], aad: &[u8], framed: &[u8]) -> Result<Vec<u8>> {
    macro_rules! tag {
        ($digest:ty) => {{
            let mut m = hmac::Hmac::<$digest>::new_from_slice(key).map_err(|_| Error::Key)?;
            m.update(aad);
            m.update(framed);
            m.update(&((aad.len() as u64) * 8).to_be_bytes());
            Ok(m.finalize().into_bytes()[..key.len()].to_vec())
        }};
    }
    match key.len() {
        16 => tag!(sha2::Sha256),
        24 => tag!(sha2::Sha384),
        32 => tag!(sha2::Sha512),
        _ => Err(Error::Key),
    }
}
type Sealed = (Vec<u8>, Vec<u8>, Vec<u8>);
pub(super) fn seal(name: &str, key: &[u8], aad: &[u8], data: &[u8]) -> Result<Sealed> {
    if name.ends_with("GCM") {
        let iv = random(12)?;
        let (body, tag) = gcm(key, &iv, aad, data, None)?;
        return Ok((iv, body, tag));
    }
    let (auth, enc) = key.split_at(key.len() / 2);
    let framed = aes_cbc::encrypt(size(enc.len())?, enc, data)?;
    let tag = mac(auth, aad, &framed)?;
    Ok((framed[..16].to_vec(), framed[16..].to_vec(), tag))
}
pub(super) fn open(
    name: &str,
    key: &[u8],
    aad: &[u8],
    iv: &[u8],
    body: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != name.parse::<JweEncryption>()?.cek_size() {
        return Err(Error::Token);
    }
    if name.ends_with("GCM") {
        return Ok(gcm(key, iv, aad, body, Some(tag))?.0);
    }
    let (auth, enc) = key.split_at(key.len() / 2);
    let framed = [iv, body].concat();
    if !bool::from(mac(auth, aad, &framed)?.ct_eq(tag)) {
        return Err(Error::Token);
    }
    decrypt_cbc(enc, iv, body)
}
pub(super) fn decrypt_cbc(key: &[u8], iv: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
    macro_rules! decrypt {
        ($aes:ty) => {
            cbc::Decryptor::<$aes>::new_from_slices(key, iv)
                .map_err(|_| Error::Key)?
                .decrypt_padded_vec::<Pkcs7>(body)
                .map_err(|_| Error::Token)
        };
    }
    match key.len() {
        16 => decrypt!(aes::Aes128),
        24 => decrypt!(aes::Aes192),
        32 => decrypt!(aes::Aes256),
        _ => Err(Error::Key),
    }
}
