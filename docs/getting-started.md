# Getting started

Install the package for Laravel for Rust 0.7.

```sh
cargo add laravel-rust-jose@0.2.0
```

This example generates a temporary key, signs a message and verifies it in the same process. It needs no
Laravel application.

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

## Verify tokens in an application

Each entry of `config::Config` is a named profile with its own keys, algorithm and claim policy. Add the
`Service` as a provider, then inject it in a handler.

```rust
use laravel::{
    container::Inject,
    http::{HeaderMap, StatusCode},
};
use laravel_rust_jose::{Claims, Key, Service, Set, config::Profile};

/// The provider to add with `with_providers`.
pub fn profiles(jwk: &str) -> laravel_rust_jose::Result<Service> {
    let orders = Profile {
        keys: Set(vec![Key::import(jwk, "ES256")?]),
        signature: "ES256".into(),
        claims: Claims {
            issuer: Some("https://orders.example".into()),
            audience: Some("billing".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    Ok(Service([("orders".into(), orders)].into()))
}

/// Handles a request with a bearer token from the orders service.
pub async fn order(jose: Inject<Service>, headers: HeaderMap) -> Result<String, StatusCode> {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let now = laravel::now().timestamp().as_second();
    let claims = jose
        .verify("orders", "2026-12", token, now)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(claims["order"].to_string())
}
```

`2026-12` is the ID of the key that signed the token. A token with a bad signature, another issuer or audience,
or a missing or past expiration is refused. The handler answers all of them with status 401.

Load keys from your application's key store during startup. Set `management` and `content` as well when a profile encrypts.
`Service::jwks` returns the public keys of a profile for other services. Publish it only for profiles that others need
to verify.

Read [Security](security.md) before accepting tokens from another service.


## Manage keys with Artisan

Register the service provider, then run these commands in the application directory. Keep private files outside the web root and source control.

```sh
artisan jose:generate --alg ES256K --kid orders --output orders.json
artisan jose:public --alg ES256K --input orders.json
artisan jose:thumbprint --alg ES256K --input orders.json
artisan jose:generate-set --alg ES256K --kid orders --count 2 --output set.json
artisan jose:rotate --alg ES256K --kid next --count 2 --input set.json --output next.json
artisan jose:analyze --input next.json
artisan jose:load --alg ES256K --kid imported --input key.pem --output imported.json
```

Rotation keeps all old keys by default and puts the new key first. Pass `--count` to limit the total, including the new key. At 128 keys, supply a count before rotating again. Without `--force`, the destination file system must support hard links.

File output uses mode 0600 on Unix. Supply `--force` to replace an existing file. The same algorithm applies to all entries during rotation.

With ECDH-ES, `--bits 255` selects X25519. The default `--bits 256` selects P-256. Analyze the set for mixed material and individual keys for parameter diagnostics.
