# Additional key formats

Use josekit for ES256K and mixed recipient key wrapping. These operations need the OpenSSL backend. Use openssl directly for PKCS#12, EC point conversion and key checks. This supersedes the earlier decision to avoid a system OpenSSL runtime. Keep jose-rs for the existing algorithms.

Use curve25519-dalek for Ed25519 point diagnostics. The Ed448 diagnostic uses the upstream OKPKey list.

Check visible DER iteration counts before password processing. Refuse encrypted certificate safes because nested work parameters are hidden until after decryption.
