use super::*;
/// Run PHP's KeyAnalyzer or KeysetAnalyzer catalogue on a JWK or JWKS before import.
/// Returns a JSON array of message and severity pairs.
pub fn analyze_json(text: &str) -> Result<Value> {
    if text.len() > 1 << 20 {
        return Err(Error::Size);
    }
    let m = json::read(text.as_bytes())?;
    let mut out = Vec::new();
    macro_rules! finding {($level:expr,$($args:tt)*)=>{out.push(json!({"message":format!($($args)*),"severity":$level}))}}
    macro_rules! high {($($args:tt)*)=>{finding!("high",$($args)*)}}
    if let Some(keys) = m.get("keys") {
        let keys = keys.as_array().ok_or(Error::Key)?;
        if keys.len() > 128 {
            return Err(Error::Count);
        }
        let (mut sym, mut public, mut private) = (false, false, false);
        for k in keys {
            match k["kty"].as_str().ok_or(Error::Key)? {
                "oct" => sym = true,
                "EC" | "OKP" | "RSA" => {
                    if k.get("d").is_some() {
                        private = true
                    } else {
                        public = true
                    }
                }
                _ => {}
            }
        }
        if sym && (private || public) {
            finding!("medium", "This key set mixes symmetric and asymmetric keys.")
        }
        if private && public {
            high!("This key set mixes public and private keys.")
        }
        return Ok(Value::Array(out));
    }
    let a = m["alg"].as_str().unwrap_or_default();
    let c = m["crv"].as_str().unwrap_or_default();
    for name in ["alg", "kid", "use"] {
        if m.get(name).is_none() {
            finding!("medium", r#"The parameter "{name}" should be added."#)
        }
    }
    if a == "EdDSA" {
        let r = if c == "Ed448" { c } else { "Ed25519" };
        finding!(
            "medium",
            r#"The algorithm "EdDSA" is deprecated. Use the fully-specified "{r}" algorithm instead."#
        )
    }
    if let Some(u) = m.get("use").filter(|v| *v != "enc" && *v != "sig") {
        high!(
            r#"The parameter "use" has an unsupported value "{}". Please use "sig" (signature) or "enc" (encryption)."#,
            u.as_str().unwrap_or_default()
        )
    }
    if let Some(ops) = m.get("key_ops") {
        if let Some(ops) = ops.as_array().filter(|v| v.iter().all(Value::is_string)) {
            let allowed = [
                "sign",
                "verify",
                "encrypt",
                "decrypt",
                "wrapKey",
                "unwrapKey",
                "deriveKey",
                "deriveBits",
            ];
            let bad: Vec<_> = ops
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !allowed.contains(s))
                .collect();
            if !bad.is_empty() {
                high!(
                    r#"The parameter "key_ops" contains unsupported values: "{}". Please use only the following values: {}."#,
                    bad.join("\", \""),
                    allowed.join(", ")
                )
            }
        } else {
            high!(r#"The parameter "key_ops" must be an array of key operation values."#)
        }
    }
    let bytes = |n: &str| m[n].as_str().and_then(|s| base64url::decode(s).ok());
    let size = |n: &str| bytes(n).map_or(0, |v| v.len());
    match m["kty"].as_str().ok_or(Error::Key)? {
        "none" => high!(
            r#"This key is a meant to be used with the algorithm "none". This algorithm is not secured and should be used with care."#
        ),
        "oct" => {
            if let Some(b) = bytes("k") {
                let n = b.len() * 8;
                let min = match a {
                    "HS256" => 256,
                    "HS384" => 384,
                    "HS512" => 512,
                    _ => 0,
                };
                if n < 128 {
                    high!("The key length is less than 128 bits.")
                }
                if n < min {
                    high!("HS512 algorithm requires at least {min} bits key length.")
                }
            } else {
                high!("The key is not valid")
            }
        }
        "RSA" => {
            let small = |name: &str, min: &[u8]| {
                let b = bytes(name).unwrap_or_default();
                let b = &b[b.iter().take_while(|&&n| n == 0).count()..];
                (b.len(), b) < (min.len(), min)
            };
            if size("e") == 0 {
                high!("The exponent is not valid.")
            } else if small("e", &[1, 0, 1]) {
                high!("The exponent is too low. It should be at least 65537.")
            }
            if size("n") == 0 {
                high!("The modulus is not valid.")
            } else {
                let mut min = [0; 256];
                min[0] = 128;
                if small("n", &min) {
                    high!("The key length is less than 2048 bits.")
                }
                if m.get("d").is_some() && ["p", "q", "dp", "dq", "qi"].iter().any(|k| m.get(*k).is_none()) {
                    finding!(
                        "medium",
                        "The key is a private RSA key, but Chinese Remainder Theorem primes are missing. These primes are not mandatory, but signatures and decryption processes are faster when available."
                    )
                }
            }
        }
        "AKP" => {
            let n = match a {
                "ML-DSA-44" => 1312,
                "ML-DSA-65" => 1952,
                "ML-DSA-87" => 2592,
                _ => 0,
            };
            if !m["alg"].is_string() {
                high!(r#"Invalid key. The parameter "alg" is required on an AKP key."#)
            } else if n == 0 {
                high!(r#"Invalid key. The algorithm "{a}" is not an ML-DSA algorithm."#)
            } else {
                if !m["pub"].is_string() {
                    high!(r#"Invalid key. The parameter "pub" is missing or not a string."#)
                } else if size("pub") != n {
                    high!(r#"Invalid key. The parameter "pub" of an {a} key shall be {n} bytes."#)
                }
                if m.get("priv").is_some() {
                    if !m["priv"].is_string() {
                        high!(r#"Invalid key. The parameter "priv" shall be a string."#)
                    } else if size("priv") != 32 {
                        high!(
                            r#"Invalid key. The parameter "priv" of an ML-DSA key shall be the 32-byte seed."#
                        )
                    }
                }
            }
        }
        "EC" => {
            let (n, alg) = match c {
                "P-256" => (32, "ES256"),
                "secp256k1" => (32, "ES256K"),
                "P-384" => (48, "ES384"),
                "P-521" => (66, "ES512"),
                _ => (0, ""),
            };
            if m.get("crv").is_none() {
                high!(r#"Invalid key. The components "crv" is missing."#)
            } else if n > 0 {
                if let Some(k) = ["x", "y"].iter().find(|k| !m[**k].is_string()) {
                    high!(r#"Invalid key. The components "{k}" shall be a string."#)
                } else if size("x") == 0 || size("y") == 0 {
                    high!(r#"Invalid key. The components "x" and "y" shall not be empty."#)
                } else if size("x") != n || size("y") != n {
                    high!(
                        r#"Invalid key. The components "x" and "y" size shall be {} bits."#,
                        n * 8
                    )
                } else if outside_field(c, &bytes("x").ok_or(Error::Key)?, &bytes("y").ok_or(Error::Key)?)? {
                    high!(r#"Invalid key. The components "x" and "y" shall be lower than the field prime."#)
                } else if Key::import(
                    &json!({"kty":"EC","crv":c,"x":m["x"],"y":m["y"]}).to_string(),
                    alg,
                )
                .is_err()
                {
                    high!("Invalid key. The point is not on the curve.")
                }
            }
        }
        "OKP" => {
            let n = match c {
                "Ed25519" | "X25519" => 32,
                "Ed448" => 57,
                "X448" => 56,
                _ => 0,
            };
            if !m["crv"].is_string() {
                high!(r#"Invalid key. The component "crv" is missing."#)
            } else if n == 0 {
                high!(r#"Invalid key. The curve "{c}" is not supported."#)
            } else {
                for name in ["x", "d"] {
                    if name == "d" && m.get(name).is_none() {
                        continue;
                    }
                    if !m[name].is_string() {
                        high!(r#"Invalid key. The component "{name}" shall be a string."#)
                    } else if size(name) != n {
                        high!(r#"Invalid key. The component "{name}" size shall be {n} bytes."#)
                    } else if name == "x" && c == "Ed25519" {
                        let b = bytes(name).ok_or(Error::Key)?;
                        let pt = curve25519_dalek::edwards::CompressedEdwardsY::from_slice(&b)
                            .map_err(|_| Error::Key)?
                            .decompress();
                        match pt {
                            Some(p) if p.is_small_order() => {
                                high!("Invalid key. The point of the Ed25519 public key is of small order.")
                            }
                            None => high!("Invalid key. The point is not a valid Ed25519 public key."),
                            _ => {}
                        }
                    } else if name == "x" && c == "Ed448" && small_ed448(bytes(name).ok_or(Error::Key)?) {
                        high!("Invalid key. The point of the Ed448 public key is of small order.")
                    }
                }
                let sig = matches!(a, "EdDSA" | "Ed25519" | "Ed448");
                let ed = c.starts_with("Ed");
                if sig && ed && a != c && !(a == "EdDSA" && c == "Ed25519") {
                    high!(
                        r#"Invalid key. The algorithm "{a}" cannot be used with the curve "{c}"; use "{c}"."#
                    )
                } else if sig && !ed || ed && a.starts_with("ECDH-") {
                    high!(r#"Invalid key. The algorithm "{a}" cannot be used with the curve "{c}"."#)
                }
            }
        }
        _ => return Err(Error::Key),
    }
    Ok(Value::Array(out))
}

fn outside_field(curve: &str, x: &[u8], y: &[u8]) -> Result<bool> {
    let hex = match curve {
        "secp256k1" => "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
        "P-256" => "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        "P-384" => {
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"
        }
        "P-521" => {
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        }
        _ => return Err(Error::Key),
    };
    let p: Vec<u8> = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| Error::Key)?, 16).map_err(|_| Error::Key)
        })
        .collect::<Result<_>>()?;
    Ok(x >= p.as_slice() || y >= p.as_slice())
}
// Encodings listed by OKPKey in web-token/jwt-library, ignoring the sign bit.
pub(super) fn small_ed448(mut b: Vec<u8>) -> bool {
    if b.len() != 57 {
        return false;
    }
    b[56] &= 127;
    matches!(
        base64url::encode(&b).as_str(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            | "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            | "_v____________________________________7___________________________________8A"
            | "______________________________________7___________________________________8A"
            | "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP____________________________________8A"
    )
}
