//! Rust port of web-token/jwt-library: sign and encrypt messages, manage JSON Web Keys and check JWT claims.
//!
//! Upstream: <https://github.com/web-token/jwt-library>
//!
//! ```
//! assert_eq!(laravel_rust_jose::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_jose::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}

pub use laravel_rust_jose_core::*;
mod command;
pub mod config;
use laravel::{
    container::{Container, Registrar},
    foundation::ServiceProvider,
};
use serde_json::Value;

/// Registers a JOSE service from typed application configuration.
#[derive(Clone, Default)]
pub struct Service(pub config::Config);
impl ServiceProvider for Service {
    fn register(&self, app: &mut Registrar) {
        app.commands().add::<command::Generate>();
        app.commands().add::<command::GenerateSet>();
        app.commands().add::<command::Load>();
        app.commands().add::<command::Public>();
        app.commands().add::<command::Rotate>();
        app.commands().add::<command::Analyze>();
        app.commands().add::<command::Thumbprint>();
        let profiles = self.clone();
        app.singleton(move |_: Container| {
            let service = profiles.clone();
            async move { Ok(service) }
        });
    }
}
impl Service {
    fn profile(&self, name: &str) -> Result<&config::Profile> {
        self.0.get(name).ok_or(Error::Key)
    }
    /// Sign a compact JWT with a protected type.
    pub fn sign(&self, name: &str, kid: &str, data: &[u8]) -> Result<String> {
        let p = self.profile(name)?;
        let key = p.keys.select(Some(kid), "sig", &p.signature)?;
        p.limits.sign(
            data,
            &[key],
            &Signing {
                typ: Some("JWT".into()),
                ..Default::default()
            },
        )
    }
    /// Verify a signature before checking the JWT claim policy.
    pub fn verify(&self, name: &str, kid: &str, token: &str, now: i64) -> Result<Value> {
        let p = self.profile(name)?;
        let key = p.keys.select(Some(kid), "sig", &p.signature)?;
        if token.trim_start().starts_with('{') {
            return Err(Error::Token);
        }
        let data = p.limits.verify(token, key, 0, None, Some("JWT"))?;
        let claims = p.claims.validate(&data, now)?;
        if !p.allow_missing_expiration && claims.get("exp").is_none() {
            return Err(Error::Claims);
        }
        Ok(claims)
    }
    /// Encrypt application bytes as compact JWE.
    pub fn encrypt(&self, name: &str, kid: &str, data: &[u8]) -> Result<String> {
        let p = self.profile(name)?;
        let k = p.keys.select(Some(kid), "enc", &p.management)?;
        p.limits.encrypt(data, &[k], &p.content, Format::Compact, None)
    }
    /// Open an authenticated JWE.
    pub fn decrypt(&self, name: &str, kid: &str, token: &str) -> Result<Vec<u8>> {
        let p = self.profile(name)?;
        let k = p.keys.select(Some(kid), "enc", &p.management)?;
        if token.trim_start().starts_with('{') {
            return Err(Error::Token);
        }
        p.limits.decrypt(token, k, 0, &p.content, None)
    }
    /// Decrypt a nested token and verify the inner signature and claims.
    pub fn open_nested(
        &self,
        name: &str,
        recipient: &str,
        signer: &str,
        token: &str,
        now: i64,
    ) -> Result<Value> {
        let inner = self.decrypt(name, recipient, token)?;
        self.verify(
            name,
            signer,
            std::str::from_utf8(&inner).map_err(|_| Error::Token)?,
            now,
        )
    }
    /// Build a public JWKS response body for an application route.
    pub fn jwks(&self, name: &str) -> Result<Value> {
        Ok(serde_json::from_str(&self.profile(name)?.keys.public_json()?)?)
    }
}
