# Cryptographic provider

Use jose-rs with the RustCrypto backend of kryptering and disable PKCS#11. The same provider handles JWK, authenticated encryption and signatures without a system OpenSSL runtime. Keep key selection and claims policy separate from the provider.
