use super::*;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;
impl Key {
    /// Generate a key for a pinned algorithm. Use 255 bits to request X25519.
    pub fn generate(id: &str, alg: &str, bits: usize) -> Result<Key> {
        let mut j = match alg {
            "ES256K" => return Key::secp256k1(id),
            "Ed448" => jwk::generate_ed448()?,
            "Ed25519" => jwk::generate_ed25519()?,
            "ES256" => jwk::generate_ec("P-256")?,
            "ES384" => jwk::generate_ec("P-384")?,
            "ES512" => jwk::generate_ec("P-521")?,
            a if a.starts_with("ECDH-ES") && bits == 255 => jwk::generate_x25519()?,
            a if a.starts_with("ECDH-ES") => jwk::generate_ec(match bits {
                256 => "P-256",
                384 => "P-384",
                521 => "P-521",
                _ => return Err(Error::Key),
            })?,
            a if (a.starts_with("RS") || a.starts_with("PS")) && matches!(bits, 2048 | 3072 | 4096) => {
                jwk::generate_rsa(bits)?
            }
            _ if (128..=4096).contains(&bits) && bits.is_multiple_of(8) => jwk::generate_symmetric(bits / 8)?,
            _ => return Err(Error::Key),
        };
        j.kid = Some(id.into());
        Key::bind(j, alg)
    }

    /// Write the full JWK to a private file.
    pub fn save(&self, path: &Path, force: bool) -> Result<()> {
        save(path, force, self.jwk.to_json()?)
    }
    /// Encode the public part of an asymmetric key.
    pub fn public_json(&self) -> Result<String> {
        Ok(self.public()?.jwk.to_json()?)
    }
}
impl Set {
    /// Import a bounded set under a single algorithm policy.
    pub fn import(input: &[u8], alg: &str) -> Result<Self> {
        if input.len() > 1 << 20 {
            return Err(Error::Size);
        }
        let v = json::read(input)?;
        let items = v["keys"].as_array().ok_or(Error::Key)?;
        if items.len() > 128 {
            return Err(Error::Count);
        }
        Ok(Self(
            items
                .iter()
                .map(|item| Key::import(&item.to_string(), alg))
                .collect::<Result<_>>()?,
        ))
    }
    /// Write all keys, including private material, to a private file.
    pub fn save(&self, path: &Path, force: bool) -> Result<()> {
        let list: Vec<_> = self.0.iter().map(|k| &k.jwk).collect();
        save(path, force, json!({"keys":list}).to_string())
    }
}
#[cfg(unix)]
fn save(path: &Path, force: bool, s: String) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut rnd = [0; 16];
    getrandom::fill(&mut rnd).map_err(|_| Error::Key)?;
    let tmp = path.with_file_name(format!(".jose-{}", base64url::encode(&rnd)));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| Error::Key)?;
    let result = writeln!(f, "{s}").and_then(|_| {
        if force {
            std::fs::rename(&tmp, path)
        } else {
            std::fs::hard_link(&tmp, path)
        }
    });
    let _ = std::fs::remove_file(tmp);
    result.map_err(|_| Error::Key)?;
    Ok(())
}

#[cfg(not(unix))]
fn save(_: &Path, _: bool, _: String) -> Result<()> {
    Err(Error::Key)
}
