# Security

Choose the key set and algorithm from trusted application configuration. Never use a token header as a URL, a filename or an algorithm allowlist. Use separate keys for signing and encryption. Use a fresh key ID during rotation. Keep the previous verification key until every token it signed has expired.

The default limits are 1 MiB each for serialized and decoded data, eight signatures, eight recipients and 100,000 PBES2 iterations. Set smaller application bounds through `Limits`. Provider limits still apply. Compression is refused before decryption. There is no decompression step.

Verification authenticates the selected signature only. Check every required signature separately. Require `exp` explicitly and supply expected issuer and audience. Reject replay in application storage. Anyone with a public encryption key can produce a JWE. For sender authentication require a signed inner token.

Use a dedicated HTTPS client for configured JKU or X5U endpoints. Restrict its network access, disable redirects, set timeouts and verify certificate trust. A certificate import extracts its public key. It does not validate the chain. The JWKS helper removes private material and omits shared secrets.

Never log input tokens, decrypted data or private keys. Report concerns through the [security policy](../SECURITY.md).
