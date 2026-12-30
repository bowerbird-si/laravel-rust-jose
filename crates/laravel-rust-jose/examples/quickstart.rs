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
