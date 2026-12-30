# Additional key formats

Keep jose-rs as the only JOSE library and use its RustCrypto provider, kryptering, for agreement, transport, key wrap, CBC and password derivation. Its general serializer requires one protected algorithm. For mixed recipients, put each algorithm in its recipient header and authenticate the shared protected header and external AAD with RustCrypto AES-GCM or CBC-HMAC. Verify the MAC before opening CBC data. Use k256 for ES256K, x25519-dalek for X25519 key import and RustCrypto RC2 for legacy certificate bags. No system OpenSSL installation is required.

Use curve25519-dalek for Ed25519 point diagnostics. The Ed448 diagnostic uses the upstream OKPKey list.

Authenticate the store before opening any safe. Charge each iteration count before the corresponding operation, including shrouded keys discovered inside encrypted safes. A certificate is optional. When certificates are present, return the one that matches the key. Trust validation belongs to the caller.
