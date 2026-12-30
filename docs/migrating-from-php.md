# Migrating from PHP

| PHP | Rust |
| --- | --- |
| JWKFactory | `jwk::generate_rsa`, `Key::secret`, `Key::import`, `jwk::jwk_from_pem` |
| JWKSet | `Set::select`, `Set::rotate`, `Set::public_json` |
| JWSBuilder and JWSVerifier | `Limits::sign`, `Limits::verify` |
| JWEBuilder and JWEDecrypter | `Limits::encrypt`, `Limits::decrypt` |
| ClaimCheckerManager | `Claims::validate` |
| NestedTokenLoader | `Service::open_nested` |
| JKUFactory and X5UFactory | `Set::fetch` |

## Algorithms and wire formats

Use HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, ES256K, Ed25519, Ed448 or ML-DSA-44/65/87. Legacy EdDSA is for verification only. Use compact for one signer or recipient. Flattened JSON also carries one. General JSON supports arrays. For detached signatures pass the original bytes to verification. An unencoded compact payload containing a period must be detached.

For encryption select dir, RSA-OAEP or RSA-OAEP-256, AES key wrap, AES-GCM key wrap, ECDH-ES with or without key wrap, or PBES2. Content encryption supports A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384 and A256CBC-HS512.

## Differences from PHP

- Laravel profiles require exp by default and accept compact tokens only. The core leaves exp optional. Expiration starts at the stated instant.
- Key analysis omits zxcvbn password scoring. Ed25519 diagnostics check encoding and small order without requiring the optional sodium subgroup test.
- PKCS#12 import requires an authenticated store with one key and bounded derivation counts.
- The provider implements ephemeral ECDH-ES. Static ECDH-SS is unavailable.
- Seven Artisan operations use JSON and require an output path for private keys.
- Symfony services do not apply to Laravel.
- The optional unsecured extension is excluded. Require authenticated signatures.
- Version 5 has no compression provider. Reject zip headers.
- Only protected signing headers are accepted. Key references in tokens cannot initiate network requests.
- Bind an allowed algorithm to each key instead of dynamically registering algorithms.
- PHP reads external AAD from the JWE. The caller must also supply the expected bytes here.

## Related packages

- [jwt-auth](https://github.com/bowerbird-si/laravel-rust-jwt-auth) provides a login guard, refresh and revocation.
- [pki](https://github.com/bowerbird-si/laravel-rust-pki) handles certificate chains and certification path validation.
- [oauth2-server](https://github.com/bowerbird-si/laravel-rust-oauth2-server) issues access tokens and implements OAuth grants.

Use JOSE directly when the application owns the message format and needs to exchange signed or encrypted data with another service. The provider handles PEM and DER import without a second certificate stack.

## Profile policy

Use `allow_missing_expiration` only when your application allows a missing expiration. An explicit requirement for `exp` still applies. Present `exp`, `nbf` and `iat` values are always checked, including fractional seconds. At zero leeway a token expires exactly at `exp`. PHP checks for a later clock reading. Set issuer and audience separately for each application.

A direct key may identify its content algorithm in `alg`. Import it under `dir` and select that same content algorithm for both operations. RSA key management accepts `wrapKey` or `encrypt` for sending and `unwrapKey` or `decrypt` for receiving.

Claim numbers use serde_json arbitrary precision. Read numeric identifiers as decimal strings if they exceed your integer type.


## Keys and recipients

Use `ES256K` for secp256k1. Signatures have two 32-byte components as specified in [RFC 8812](https://www.rfc-editor.org/rfc/rfc8812#section-3.2). Verification accepts either S value as PHP does. Use `Ed448` for Ed448 signing. For X25519 choose `ECDH-ES` or a wrapped variant. Direct agreement and direct encryption require a single recipient. For several recipients select general JSON, choose a wrapping algorithm for each key and pass the recipient index to decryption.

Use `Key::parse_key` for PEM, `Key::pkcs12` for password-protected DER, and `analyze_json` for a JWK or JWKS. For a password recipient in any serialization, use `Key::secret` with the PBES2 algorithm. The PKCS#12 reader accepts up to 64 KiB, a password of up to 1,024 bytes (including an empty password), 100,000 iterations per derivation and 300,000 across the store. It reads PBES2 with AES-CBC and legacy 3DES or RC2 protection. The result includes a matching leaf certificate when present. Verify certificate identity, dates and trust separately.
