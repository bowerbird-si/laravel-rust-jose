use super::*;
use jwe::{JweDecryptOptions, JweEncryptOptions, general, json as flat};
impl Key {
    fn password(&self, write: bool) -> Result<Password> {
        let op = if write { "wrapKey" } else { "unwrapKey" };
        if self
            .jwk
            .key_ops
            .as_ref()
            .is_some_and(|ops| !ops.iter().any(|item| item == op))
        {
            return Err(Error::Key);
        }
        let bytes = zeroize::Zeroizing::new(base64url::decode(self.jwk.k.as_deref().ok_or(Error::Key)?)?);
        Ok(Password::from_bytes(&bytes))
    }
}
impl Limits {
    /// Encrypt using the algorithm pinned to each JWK.
    pub fn encrypt(
        &self,
        data: &[u8],
        keys: &[&Key],
        content: &str,
        format: Format,
        aad: Option<&[u8]>,
    ) -> Result<String> {
        if data.len() > self.plaintext || aad.is_some_and(|a| a.len() > self.bytes) {
            return Err(Error::Size);
        }
        if keys.is_empty() || keys.len() > self.recipients || format != Format::General && keys.len() != 1 {
            return Err(Error::Count);
        }
        let first = keys[0];
        if keys
            .iter()
            .any(|k| k.usage != "enc" || k.content.as_deref().is_some_and(|v| v != content))
        {
            return Err(Error::Key);
        }
        let enc = content.parse::<JweEncryption>()?;
        if aad.is_some_and(<[u8]>::is_empty) {
            return Err(Error::Token);
        }
        if format == Format::General
            && keys.len() > 1
            && (keys
                .iter()
                .any(|k| k.alg.starts_with("PBES2") || k.alg != first.alg)
                || first.alg.starts_with("ECDH-")
                || first.alg.ends_with("GCMKW"))
        {
            return self.mixed(data, keys, content, aad);
        }
        let mut h = JoseHeader::for_jwe(first.alg.parse()?, enc);
        let mut opts = JweEncryptOptions::new();
        if let Some(a) = aad {
            if format == Format::Compact {
                return Err(Error::Token);
            }
            opts = opts.with_external_aad(a)
        }
        if format == Format::General && keys.len() > 1 {
            let refs: Vec<_> = keys.iter().map(|k| &k.jwk).collect();
            return self
                .output(general::encrypt_general_with_jwks_options(&h, &refs, data, enc, &opts)?.to_json()?);
        }
        h.kid = first.jwk.kid.clone();
        if first.alg.starts_with("PBES2-") {
            if self.iterations < 1000 {
                return Err(Error::Iterations);
            }
            opts = opts.with_pbes2_iterations(self.iterations.min(8192));
            let msg = flat::encrypt_flattened_with_password_header_options(
                &first.password(true)?,
                h,
                data,
                first.alg.parse()?,
                enc,
                &opts,
            )?;
            return self.serialize(&msg, format);
        }
        let msg = flat::encrypt_flattened_with_jwk_header_options(&first.jwk, h, data, enc, &opts)?;
        self.serialize(&msg, format)
    }
    fn serialize(&self, msg: &flat::FlattenedJwe, format: Format) -> Result<String> {
        self.output(match format {
            Format::Compact => msg.to_compact()?,
            Format::Flattened => msg.to_json()?,
            Format::General => {
                let mut value: Value = serde_json::from_str(&msg.to_json()?)?;
                let obj = value.as_object_mut().ok_or(Error::Token)?;
                let mut recipient = json!({});
                for name in ["encrypted_key", "header"] {
                    if let Some(v) = obj.remove(name) {
                        recipient[name] = v
                    }
                }
                obj.insert("recipients".into(), json!([recipient]));
                value.to_string()
            }
        })
    }
    fn message(&self, text: &str, index: usize) -> Result<Value> {
        if text.len() > self.bytes {
            return Err(Error::Size);
        }
        if index >= self.recipients {
            return Err(Error::Count);
        }
        let mut d: Value = if text.trim_start().starts_with('{') {
            json::read(text.as_bytes())?
        } else {
            if index != 0 {
                return Err(Error::Count);
            }
            let parts: Vec<_> = text.splitn(6, '.').collect();
            if parts.len() != 5 {
                return Err(Error::Token);
            }

            let mut v = json!({"protected":parts[0],"iv":parts[2],"ciphertext":parts[3],"tag":parts[4]});
            if !parts[1].is_empty() {
                v["encrypted_key"] = json!(parts[1])
            }
            v
        };
        let obj = d.as_object_mut().ok_or(Error::Token)?;
        if let Some(recipients) = obj.remove("recipients") {
            let a = recipients.as_array().ok_or(Error::Token)?;
            if a.len() > self.recipients {
                return Err(Error::Count);
            }
            if obj.contains_key("header") || obj.contains_key("encrypted_key") {
                return Err(Error::Token);
            }
            let r = a.get(index).ok_or(Error::Count)?;
            // PHP renders its empty recipient map as [] for direct encryption.
            if let Some(r) = r.as_object() {
                for name in ["header", "encrypted_key"] {
                    if let Some(v) = r.get(name) {
                        obj.insert(name.into(), v.clone());
                    }
                }
            } else if !r.as_array().is_some_and(Vec::is_empty) {
                return Err(Error::Token);
            }
        } else if index != 0 {
            return Err(Error::Count);
        }
        if ["unprotected", "signature", "signatures", "payload"]
            .iter()
            .any(|k| obj.contains_key(*k))
        {
            return Err(Error::Token);
        }
        let h = json::protected(d["protected"].as_str().ok_or(Error::Token)?, false)?;
        if h["epk"].get("d").is_some() || d["header"]["epk"].get("d").is_some() {
            return Err(Error::Token);
        }
        if let Some(extra) = d.get("header") {
            let names = extra.as_object().ok_or(Error::Token)?;
            if names.is_empty()
                || names.len() + h.as_object().ok_or(Error::Token)?.len() > 64
                || names.keys().any(|k| {
                    h.get(k).is_some()
                        || !matches!(
                            k.as_str(),
                            "alg" | "kid" | "iv" | "tag" | "epk" | "apu" | "apv" | "p2c" | "p2s"
                        )
                })
                || extra.get("kid").is_some_and(|v| !v.is_string())
            {
                return Err(Error::Token);
            }
        }
        Ok(d)
    }
    fn flattened(d: Value) -> Result<flat::FlattenedJwe> {
        if d["ciphertext"] == "" {
            // Empty GCM plaintext has a tag but no ciphertext. Preserve all
            // authenticated segments verbatim for the provider's AEAD check.
            if d.get("header").is_some() || d.get("unprotected").is_some() {
                return Err(Error::Token);
            }
            let string = |name: &str| {
                d.get(name)
                    .map(|v| v.as_str().map(str::to_owned).ok_or(Error::Token))
                    .transpose()
            };
            return Ok(flat::FlattenedJwe {
                protected: string("protected")?,
                encrypted_key: string("encrypted_key")?,
                iv: string("iv")?,
                ciphertext: String::new(),
                tag: string("tag")?,
                aad: string("aad")?,
                unprotected: None,
                header: None,
                other: vec![],
            });
        }
        Ok(flat::FlattenedJwe::from_json(&d.to_string())?)
    }
    /// Decrypt one selected recipient, with an explicit content encryption algorithm.
    pub fn decrypt(
        &self,
        text: &str,
        key: &Key,
        index: usize,
        content: &str,
        aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        if key.usage != "enc" || key.content.as_deref().is_some_and(|v| v != content) {
            return Err(Error::Key);
        }
        let d = self.message(text, index)?;
        if d["header"].get("alg").is_some() {
            return self.open_mixed(&d, key, content, aad);
        }
        let msg = Self::flattened(d)?;
        let h = msg.peek_jose_header()?;
        if h.contains_key("zip")
            || h.get("kid")
                .is_some_and(|id| id.as_str() != key.jwk.kid.as_deref())
        {
            return Err(Error::Token);
        }
        let mut opts = JweDecryptOptions::new(vec![key.alg.parse()?], vec![content.parse()?])
            .with_max_plaintext(self.plaintext);
        if let Some(a) = aad {
            opts = opts.with_external_aad(a)
        }
        if key.alg.starts_with("PBES2-") {
            if h.get("p2c")
                .and_then(Value::as_u64)
                .is_none_or(|n| n < 1000 || n > u64::from(self.iterations))
            {
                return Err(Error::Iterations);
            }
            opts = opts.with_pbes2_max_iterations(self.iterations);
            return Ok(flat::decrypt_flattened_with_password_options(
                &key.password(false)?,
                &msg,
                &opts,
            )?);
        }
        Ok(flat::decrypt_flattened_with_jwk_options(&key.jwk, &msg, &opts)?)
    }
    /// Encrypt with PBES2. Passwords are separate from oct keys.
    pub fn protect(
        &self,
        data: &[u8],
        password: &Password,
        alg: &str,
        content: &str,
        count: u32,
        format: Format,
    ) -> Result<String> {
        if data.len() > self.plaintext {
            return Err(Error::Size);
        }
        if count < 1000 || count > self.iterations {
            return Err(Error::Iterations);
        }
        let opts = JweEncryptOptions::new().with_pbes2_iterations(count);
        let msg = flat::encrypt_flattened_with_password_options(
            password,
            data,
            alg.parse()?,
            content.parse()?,
            &opts,
        )?;
        self.serialize(&msg, format)
    }
    /// Open a PBES2 envelope under a bounded iteration policy.
    pub fn unprotect(&self, text: &str, password: &Password, alg: &str, content: &str) -> Result<Vec<u8>> {
        let msg = Self::flattened(self.message(text, 0)?)?;
        let h = msg.peek_jose_header()?;
        if h.contains_key("zip") {
            return Err(Error::Token);
        }
        if h.get("p2c")
            .and_then(Value::as_u64)
            .is_none_or(|n| n < 1000 || n > u64::from(self.iterations))
        {
            return Err(Error::Iterations);
        }
        let opts = JweDecryptOptions::new(vec![alg.parse::<JweAlgorithm>()?], vec![content.parse()?])
            .with_max_plaintext(self.plaintext)
            .with_pbes2_max_iterations(self.iterations);
        Ok(flat::decrypt_flattened_with_password_options(
            password, &msg, &opts,
        )?)
    }
}
