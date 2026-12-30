# Trust boundaries

Only application configuration chooses the key, algorithm and expected issuer. Treat every header as untrusted until authentication succeeds. Never resolve a URL from a token. The application supplies a trusted endpoint and enforces TLS, redirect, timeout and network policy. Publish only public asymmetric material. Keep key files, plaintext and tokens out of logs.

Bound input bytes and signer and recipient counts before cryptographic work. Check password iteration counts before derivation. Reject compressed input. Authenticate before parsing claims. Applications remain responsible for expiry requirements, replay prevention, revocation and key custody.

## Before authentication

Bound each serialized message before parsing. Check duplicate names at every depth and reserve serde_json internal names so validation and provider decoding agree. Limit each JSON document to 4,096 values and each selected header to 64 names. Reject overlapping protected and recipient parameters before passing the message to the provider. Enforce the configured signer, recipient and password work limits even when the caller expects just one result.

## After authentication

A valid signature identifies a key. The application must also check audience, issuer, expiration and any required subject. Laravel requires expiration unless the profile explicitly permits its absence. Use a trusted clock and narrow tolerance. A JWE alone does not establish sender identity. Require a signed inner JWT when the sender matters. Store a verified token identifier for replay checks.

## Provisioning

Limit remote responses to 1 MiB and 128 keys. A mixed set can include unsupported public algorithms. Reject sets containing private material. Certificate conversion only extracts a key. The caller verifies the chain, dates and host. Keep private key import separate from remote public set refresh.
