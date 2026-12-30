use super::*;

fn next<'a>(input: &mut &'a [u8]) -> Result<(u8, &'a [u8])> {
    let (&tag, rest) = input.split_first().ok_or(Error::Key)?;
    let (&size, mut rest) = rest.split_first().ok_or(Error::Key)?;
    let len = match size {
        0..=127 => usize::from(size),
        129 | 130 => {
            let (bytes, tail) = rest.split_at_checked(usize::from(size - 128)).ok_or(Error::Key)?;
            if bytes[0] == 0 || size == 129 && bytes[0] < 128 {
                return Err(Error::Key);
            }
            rest = tail;
            bytes.iter().fold(0usize, |a, b| 256 * a + usize::from(*b))
        }
        _ => return Err(Error::Key),
    };
    let (data, tail) = rest.split_at_checked(len).ok_or(Error::Key)?;
    *input = tail;
    Ok((tag, data))
}
fn take<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8]> {
    let (t, v) = next(input)?;
    if t != tag {
        return Err(Error::Key);
    }
    Ok(v)
}
fn data<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let mut info = take(input, 48)?;
    if take(&mut info, 6)? != [42, 134, 72, 134, 247, 13, 1, 7, 1] {
        return Err(Error::Key);
    }
    let mut wrapper = take(&mut info, 160)?;
    let value = take(&mut wrapper, 4)?;
    if !wrapper.is_empty() || !info.is_empty() {
        return Err(Error::Key);
    }
    Ok(value)
}
use hmac::{KeyInit, Mac};
use kryptering::{HashAlgorithm as Hash, kdf, pkcs12};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn single(mut data: &[u8], tag: u8) -> Result<&[u8]> {
    let value = take(&mut data, tag)?;
    if !data.is_empty() {
        return Err(Error::Key);
    }
    Ok(value)
}
fn oid(input: &mut &[u8]) -> Result<String> {
    Ok(pkcs8::ObjectIdentifier::from_bytes(take(input, 6)?)
        .map_err(|_| Error::Key)?
        .to_string())
}
fn integer(input: &mut &[u8]) -> Result<u32> {
    let bytes = take(input, 2)?;
    if bytes.len() > 1 && bytes[0] == 0 && bytes[1] < 128 {
        return Err(Error::Key);
    }
    if bytes.is_empty() || bytes.len() > 4 || bytes[0] >= 128 {
        return Err(Error::Iterations);
    }
    Ok(bytes.iter().fold(0, |n, b| n * 256 + u32::from(*b)))
}
struct Reader<'a> {
    password: &'a str,
    budget: u32,
}
impl Reader<'_> {
    fn count(&mut self, params: &mut &[u8]) -> Result<u32> {
        let count = integer(params)?;
        if !(1..=100000).contains(&count) || count > self.budget {
            return Err(Error::Iterations);
        }
        self.budget -= count;
        Ok(count)
    }
    fn authenticate(&mut self, safe: &[u8], mut mac: &[u8]) -> Result<()> {
        let mut digest = take(&mut mac, 48)?;
        let alg = oid(&mut take(&mut digest, 48)?)?;
        let expected = take(&mut digest, 4)?;
        let salt = take(&mut mac, 4)?;
        let count = if mac.is_empty() {
            self.budget -= 1;
            1
        } else {
            self.count(&mut mac)?
        };
        if !mac.is_empty() || !digest.is_empty() {
            return Err(Error::Key);
        }
        macro_rules! verify {
            ($hash:expr,$len:expr,$digest:ty) => {{
                let key = Zeroizing::new(pkcs12::derive(
                    $hash,
                    pkcs12::ID_MAC,
                    self.password,
                    salt,
                    count,
                    $len,
                )?);
                let mut h = hmac::Hmac::<$digest>::new_from_slice(&key).map_err(|_| Error::Key)?;
                h.update(safe);
                h.verify_slice(expected).map_err(|_| Error::Key)
            }};
        }
        match alg.as_str() {
            "1.3.14.3.2.26" => verify!(Hash::Sha1, 20, sha1::Sha1),
            "2.16.840.1.101.3.4.2.1" => verify!(Hash::Sha256, 32, sha2::Sha256),
            _ => Err(Error::Protection),
        }
    }
    fn aes(&mut self, mut params: &[u8], cipher: &[u8]) -> Result<Vec<u8>> {
        let mut kdf = take(&mut params, 48)?;
        if oid(&mut kdf)? != "1.2.840.113549.1.5.12" {
            return Err(Error::Protection);
        }
        let mut k = single(kdf, 48)?;
        let salt = take(&mut k, 4)?;
        let count = self.count(&mut k)?;
        let mut enc = single(params, 48)?;
        let n = match oid(&mut enc)?.as_str() {
            "2.16.840.1.101.3.4.1.2" => 16,
            "2.16.840.1.101.3.4.1.22" => 24,
            "2.16.840.1.101.3.4.1.42" => 32,
            _ => return Err(Error::Protection),
        };
        let iv = single(enc, 4)?;
        if iv.len() != 16 {
            return Err(Error::Key);
        }
        if k.first() == Some(&2) && integer(&mut k)? as usize != n {
            return Err(Error::Key);
        }
        let hash = if k.is_empty() {
            Hash::Sha1
        } else {
            match oid(&mut single(k, 48)?)?.as_str() {
                "1.2.840.113549.2.7" => Hash::Sha1,
                "1.2.840.113549.2.9" => Hash::Sha256,
                _ => return Err(Error::Protection),
            }
        };
        let key = Zeroizing::new(kdf::pbkdf2_derive(
            self.password.as_bytes(),
            &kdf::Pbkdf2Params {
                hash,
                salt: salt.to_vec(),
                iteration_count: count,
                key_length: n,
            },
        )?);
        content::decrypt_cbc(&key, iv, cipher)
    }
    fn decrypt(&mut self, mut spec: &[u8], cipher: &[u8]) -> Result<Vec<u8>> {
        use cbc::cipher::{BlockModeDecrypt, InnerIvInit, block_padding::Pkcs7};
        let alg = oid(&mut spec)?;
        let mut params = single(spec, 48)?;
        if alg == "1.2.840.113549.1.5.13" {
            return self.aes(params, cipher);
        }
        let salt = take(&mut params, 4)?;
        let count = self.count(&mut params)?;
        if !params.is_empty() {
            return Err(Error::Key);
        }
        let len = match alg.as_str() {
            "1.2.840.113549.1.12.1.3" => {
                use cbc::cipher::KeyIvInit;
                let key = Zeroizing::new(pkcs12::derive(
                    Hash::Sha1,
                    pkcs12::ID_KEY,
                    self.password,
                    salt,
                    count,
                    24,
                )?);
                let iv = pkcs12::derive(Hash::Sha1, pkcs12::ID_IV, self.password, salt, count, 8)?;
                return cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, &iv)
                    .map_err(|_| Error::Key)?
                    .decrypt_padded_vec::<Pkcs7>(cipher)
                    .map_err(|_| Error::Key);
            }
            "1.2.840.113549.1.12.1.6" => 5,
            "1.2.840.113549.1.12.1.5" => 16,
            _ => return Err(Error::Protection),
        };
        let key = Zeroizing::new(pkcs12::derive(
            Hash::Sha1,
            pkcs12::ID_KEY,
            self.password,
            salt,
            count,
            len,
        )?);
        let iv = pkcs12::derive(Hash::Sha1, pkcs12::ID_IV, self.password, salt, count, 8)?;
        let block = rc2::Rc2::new_with_eff_key_len(&key, len * 8);
        let dec = cbc::Decryptor::inner_iv_slice_init(block, &iv).map_err(|_| Error::Key)?;
        dec.decrypt_padded_vec::<Pkcs7>(cipher).map_err(|_| Error::Key)
    }
    fn contents(&mut self, mut info: &[u8]) -> Result<Vec<u8>> {
        let kind = oid(&mut info)?;
        let wrapped = single(info, 160)?;
        match kind.as_str() {
            "1.2.840.113549.1.7.1" => Ok(single(wrapped, 4)?.to_vec()),
            "1.2.840.113549.1.7.6" => {
                let mut body = single(wrapped, 48)?;
                if integer(&mut body)? != 0 {
                    return Err(Error::Key);
                }
                let mut enc = single(body, 48)?;
                if oid(&mut enc)? != "1.2.840.113549.1.7.1" {
                    return Err(Error::Key);
                }
                self.decrypt(take(&mut enc, 48)?, single(enc, 128)?)
            }
            _ => Err(Error::Protection),
        }
    }
}
// Locate SubjectPublicKeyInfo in the signed TBSCertificate. Trust checks stay with the caller.
fn certificate_spki(cert: &[u8]) -> Result<&[u8]> {
    let mut certificate = single(cert, 48)?;
    let mut tbs = take(&mut certificate, 48)?;
    take(&mut certificate, 48)?;
    single(certificate, 3)?;
    if tbs.first() == Some(&160) {
        take(&mut tbs, 160)?;
    }
    take(&mut tbs, 2)?;
    for _ in 0..4 {
        take(&mut tbs, 48)?;
    }
    let start = tbs;
    take(&mut tbs, 48)?;
    Ok(&start[..start.len() - tbs.len()])
}
impl Key {
    fn store_key(der: &[u8], kid: &str, alg: &str) -> Result<Self> {
        use pkcs8::der::Decode;
        pkcs8::PrivateKeyInfoRef::from_der(der).map_err(|_| Error::Key)?;
        Self::parse_key(der, kid, alg)
    }
    /// Authenticate a PKCS#12 store and import its key and optional matching leaf certificate DER.
    pub fn pkcs12(input: &[u8], password: &str, kid: &str, alg: &str) -> Result<(Self, Option<Vec<u8>>)> {
        if input.len() > 65536 || password.len() > 1024 || password.contains('\0') {
            return Err(Error::Key);
        }
        let mut reader = Reader {
            password,
            budget: 300000,
        };
        let mut doc = single(input, 48)?;
        if integer(&mut doc)? != 3 {
            return Err(Error::Key);
        }
        let safe = data(&mut doc)?;
        reader.authenticate(safe, single(doc, 48)?)?;
        let mut contents = single(safe, 48)?;
        let mut key = None;
        let mut certs = vec![];
        while !contents.is_empty() {
            let plain = Zeroizing::new(reader.contents(take(&mut contents, 48)?)?);
            let mut bags = single(&plain, 48)?;
            while !bags.is_empty() {
                let mut bag = take(&mut bags, 48)?;
                let kind = oid(&mut bag)?;
                let value = take(&mut bag, 160)?;
                match kind.as_str() {
                    "1.2.840.113549.1.12.10.1.3" => {
                        let mut cert = single(value, 48)?;
                        if oid(&mut cert)? != "1.2.840.113549.1.9.22.1" {
                            return Err(Error::Key);
                        }
                        certs.push(single(single(cert, 160)?, 4)?.to_vec());
                    }
                    "1.2.840.113549.1.12.10.1.1" if key.is_none() => {
                        key = Some(Self::store_key(value, kid, alg)?)
                    }
                    "1.2.840.113549.1.12.10.1.2" if key.is_none() => {
                        let mut enc = single(value, 48)?;
                        let der = Zeroizing::new(reader.decrypt(take(&mut enc, 48)?, single(enc, 4)?)?);
                        key = Some(Self::store_key(&der, kid, alg)?);
                    }
                    _ => return Err(Error::Key),
                }
            }
        }
        let key = key.ok_or(Error::Key)?;
        if key.jwk.d.is_none() {
            return Err(Error::Key);
        }
        if certs.is_empty() {
            return Ok((key, None));
        }
        let expected = key.thumbprint()?;
        for cert in certs {
            let spki = certificate_spki(&cert)?;
            let Ok(public) = Self::parse_key(spki, kid, alg) else {
                continue;
            };
            let id = public.thumbprint()?;
            if bool::from(expected.as_bytes().ct_eq(id.as_bytes())) {
                return Ok((key, Some(cert)));
            }
        }
        Err(Error::Key)
    }
}
