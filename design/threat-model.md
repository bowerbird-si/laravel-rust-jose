# Trust boundaries

Only application configuration chooses the key, algorithm and expected issuer. Treat every header as untrusted until authentication succeeds. Never resolve a URL from a token. The application supplies a trusted endpoint and enforces TLS, redirect, timeout and network policy. Publish only public asymmetric material. Keep key files, plaintext and tokens out of logs.

Bound input bytes and signer and recipient counts before cryptographic work. Check password iteration counts before derivation. Reject compressed input. Authenticate before parsing claims. Applications remain responsible for expiry requirements, replay prevention, revocation and key custody.
