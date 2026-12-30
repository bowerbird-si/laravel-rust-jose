use super::*;
use std::io::Write;
use std::path::Path;

/// Options for PHP's key commands. Use execute("public", input) to extract public JSON.
pub struct KeyCommand<'a> {
    /// Key identifier for generation or loading.
    pub kid: &'a str,
    /// Permitted algorithm.
    pub alg: &'a str,
    /// Key size in bits. Use 255 for X25519.
    pub bits: usize,
    /// Number to generate or retain.
    pub count: usize,
    /// File for generated private material.
    pub output: Option<&'a Path>,
    /// Replace an existing file.
    pub force: bool,
}
impl KeyCommand<'_> {
    fn generate(&self, id: &str) -> Result<Key> {
        let mut j = match self.alg {
            "ES256K" => return Key::secp256k1(id),
            "Ed448" => jwk::generate_ed448()?,
            "Ed25519" => jwk::generate_ed25519()?,
            "ES256" => jwk::generate_ec("P-256")?,
            "ES384" => jwk::generate_ec("P-384")?,
            "ES512" => jwk::generate_ec("P-521")?,
            a if a.starts_with("ECDH-ES") && self.bits == 255 => jwk::generate_x25519()?,
            a if a.starts_with("ECDH-ES") => jwk::generate_ec(match self.bits {
                256 => "P-256",
                384 => "P-384",
                521 => "P-521",
                _ => return Err(Error::Key),
            })?,
            a if (a.starts_with("RS") || a.starts_with("PS")) && matches!(self.bits, 2048 | 3072 | 4096) => {
                jwk::generate_rsa(self.bits)?
            }
            _ if (128..=4096).contains(&self.bits) && self.bits.is_multiple_of(8) => {
                jwk::generate_symmetric(self.bits / 8)?
            }
            _ => return Err(Error::Key),
        };
        j.kid = Some(id.into());
        Key::bind(j, self.alg)
    }
    /// Run a key or set operation. Return only public output to the console.
    pub fn execute(&self, action: &str, input: &[u8]) -> Result<Option<String>> {
        if input.len() > 1 << 20 || !(1..=128).contains(&self.count) {
            return Err(Error::Size);
        }
        let private = matches!(action, "generate" | "generate-set" | "rotate" | "load");
        if private && self.output.is_none() {
            return Err(Error::Key);
        }
        let mut keys = Set::default();
        let mut set = action == "generate-set";
        if action == "analyze" {
            return self
                .write(analyze_json(std::str::from_utf8(input).map_err(|_| Error::Key)?)?.to_string());
        }
        if !matches!(action, "load" | "generate" | "generate-set") {
            let v = json::read(input)?;
            let items = if let Some(items) = v.get("keys") {
                set = true;
                items.as_array().ok_or(Error::Key)?.as_slice()
            } else {
                std::slice::from_ref(&v)
            };
            if items.len() > 128 {
                return Err(Error::Count);
            }
            for item in items {
                keys.0.push(Key::import(&item.to_string(), self.alg)?)
            }
        }
        match action {
            "generate" | "generate-set" | "rotate" => {
                if self.kid.is_empty() || action == "rotate" && !set {
                    return Err(Error::Key);
                }
                let n = if action == "generate-set" { self.count } else { 1 };
                for i in 1..=n {
                    let id = if n > 1 {
                        format!("{}-{i}", self.kid)
                    } else {
                        self.kid.to_owned()
                    };
                    let k = self.generate(&id)?;
                    if action == "rotate" {
                        keys.rotate(k, self.count)?
                    } else {
                        keys.0.push(k)
                    }
                }
            }
            "load" => keys.0.push(Key::parse_key(input, self.kid, self.alg)?),
            "thumbprint" if !set => return self.write(json!(keys.0[0].thumbprint()?).to_string()),
            "public" if set => return self.write(keys.public_json()?),
            "public" => return self.write(keys.0[0].public()?.jwk.to_json()?),
            _ => return Err(Error::Key),
        }
        if set {
            let list: Vec<_> = keys.0.iter().map(|k| &k.jwk).collect();
            self.write(json!({"keys":list}).to_string())
        } else {
            self.write(keys.0[0].jwk.to_json()?)
        }
    }
    #[cfg(unix)]
    fn write(&self, s: String) -> Result<Option<String>> {
        use std::os::unix::fs::OpenOptionsExt;
        let Some(path) = self.output else {
            return Ok(Some(s));
        };
        let mut rnd = [0; 16];
        openssl::rand::rand_bytes(&mut rnd)?;
        let tmp = path.with_file_name(format!(".jose-{}", base64url::encode(&rnd)));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| Error::Key)?;
        let result = writeln!(f, "{s}").and_then(|_| {
            if self.force {
                std::fs::rename(&tmp, path)
            } else {
                std::fs::hard_link(&tmp, path)
            }
        });
        let _ = std::fs::remove_file(tmp);
        result.map_err(|_| Error::Key)?;
        Ok(None)
    }
    #[cfg(not(unix))]
    fn write(&self, s: String) -> Result<Option<String>> {
        if self.output.is_some() {
            Err(Error::Key)
        } else {
            Ok(Some(s))
        }
    }
}
