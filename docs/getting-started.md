# Getting started

Build a `config::Config` from named `config::Profile` entries. Register `Service` as a service provider and resolve the singleton for requests.

Load keys from your application key store during startup. Set the signature, management and content algorithms independently. Set the claims policy for each profile. The profile name comes from your application. Only expose the public JWKS for profiles intended for publication.

The following framework-free example generates a temporary key, signs a message and verifies it in the same process.

```rust
//! Sign and verify a message with an ephemeral key.
use laravel_rust_jose::{Key, Limits, Result, Signing, jwk};

fn main() -> Result<()> {
    let key = Key::bind(jwk::generate_symmetric(32)?, "HS256")?;
    let limits = Limits::default();
    let token = limits.sign(b"paid", &[&key], &Signing::default())?;
    let payload = limits.verify(&token, &key, 0, None, None)?;
    assert_eq!(payload, b"paid");
    Ok(())
}
```

Read [Security](security.md) before accepting tokens from another service.
