use super::*;
use openssl::pkcs12::Pkcs12;

// Only definite DER lengths are accepted. Inspect every integer in the MAC
// and visible safe bags before starting any password derivation.
fn next<'a>(input: &mut &'a [u8]) -> Result<(u8, &'a [u8])> {
    let (&tag, rest) = input.split_first().ok_or(Error::Key)?;
    let (&size, mut rest) = rest.split_first().ok_or(Error::Key)?;
    let len = match size {
        0..=127 => usize::from(size),
        129 | 130 => {
            let (bytes, tail) = rest.split_at_checked(usize::from(size - 128)).ok_or(Error::Key)?;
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
fn bounded(mut input: &[u8], depth: u8, budget: &mut usize) -> Result<()> {
    if depth > 20 {
        return Err(Error::Key);
    }
    while !input.is_empty() {
        let (tag, b) = next(&mut input)?;
        if tag & 32 != 0 {
            bounded(b, depth + 1, budget)?
        } else if tag == 2 {
            if b.is_empty() || b.len() > 3 || b[0] >= 128 {
                return Err(Error::Iterations);
            }
            let n = b.iter().fold(0usize, |a, v| 256 * a + usize::from(*v));
            if n > 100000 || n > *budget {
                return Err(Error::Iterations);
            }
            *budget -= n;
        }
    }
    Ok(())
}
impl Key {
    /// JWKFactory PKCS#12 import. Return the key and leaf certificate DER without validating trust.
    pub fn pkcs12(mut input: &[u8], password: &str, kid: &str, alg: &str) -> Result<(Self, Vec<u8>)> {
        if input.len() > 65536 || password.is_empty() || password.len() > 1024 || password.contains('\0') {
            return Err(Error::Key);
        }
        let original = input;
        let mut doc = take(&mut input, 48)?;
        if !input.is_empty() || take(&mut doc, 2)? != [3] {
            return Err(Error::Key);
        }
        let mut safe = data(&mut doc)?;
        let mut contents = take(&mut safe, 48)?;
        if !safe.is_empty() || doc.is_empty() {
            return Err(Error::Key);
        }
        let mut budget = 300000;
        bounded(doc, 0, &mut budget)?;
        for _ in 0..2 {
            if contents.is_empty() {
                break;
            }
            bounded(data(&mut contents)?, 0, &mut budget)?
        }
        if !contents.is_empty() {
            return Err(Error::Key);
        }
        let parsed = Pkcs12::from_der(original)?.parse2(password)?;
        let key = parsed.pkey.ok_or(Error::Key)?;
        let cert = parsed.cert.ok_or(Error::Key)?;
        let public = cert.public_key()?;
        if !key.public_eq(&public) {
            return Err(Error::Key);
        }
        Ok((
            Self::parse_key(&key.private_key_to_pkcs8()?, kid, alg)?,
            cert.to_der()?,
        ))
    }
}
