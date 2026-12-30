# JOSE core and Laravel profiles

## Keys

An application binds each key to one permitted algorithm. Import checks type, curve, size and usage. RSA moduli must be 2,048 to 4,096 bits. Private RSA components cannot exceed the encoded modulus length. Direct keys can also pin the content algorithm. RSA encryption and decryption operations map to key wrapping and unwrapping respectively.

Rotation inserts a distinct ID first and retains a caller-selected count. Selection must give exactly one match. A remote public set has at most 128 entries. Ignore incompatible entries, refuse private material and require a usable result. Publish only public asymmetric keys and omit private operation metadata.

## Messages

The core accepts compact, flattened and general serializations. Index zero selects a compact or flattened message. General messages authenticate a caller-selected entry. A detached payload comes from the caller. An explicit b64 flag must be protected and marked critical. ECDSA signatures contain two fixed-width integers. A JWE recipient may supply key management parameters without repeating any protected name.

Default limits are 1 MiB of serialized data, 1 MiB of plaintext, eight signatures, eight recipients and 100,000 PBES2 iterations. The minimum PBES2 count is 1,000. Each JSON document has at most 4,096 values counting the root and containers, with at most 64 levels below the root. Each selected header has at most 64 names including recipient parameters.

## Claims

Laravel profiles select a named key set, compact serialization and a protected JWT type for signed tokens. Verify before reading claims. For nested messages, decrypt first and then verify the inner signature. Require expiration by default. The core checks supplied dates and configured mandatory fields. A date must be numeric and its magnitude cannot exceed 9,007,199,254,740,991 seconds. Apply clock tolerance before comparing expiration, issuance and validity. An empty configured identity still requires an exact match.
