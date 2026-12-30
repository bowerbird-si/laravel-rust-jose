//! PHP interoperability and policy tests.
use laravel_rust_jose_core::*;
use serde_json::Value;
#[test]
fn oracle() -> Result<()> {
    let doc: Value = serde_json::from_str(include_str!("../../../conformance/fixtures/jose.json"))?;
    let cases = doc["cases"].as_array().ok_or(Error::Token)?;
    assert_eq!(cases.len(), 9);
    let l = Limits::default();
    for c in cases {
        let o = &c["out"];
        let k = Key::secret(&[b'x'; 64], "", o["alg"].as_str().ok_or(Error::Key)?)?;
        assert_eq!(k.thumbprint()?, o["thumbprint"]);
        let p = l.verify(o["token"].as_str().ok_or(Error::Token)?, &k, 0, None, None)?;
        assert_eq!(p, o["payload"].as_str().ok_or(Error::Token)?.as_bytes());
        assert_eq!(l.sign(&p, &[&k], &Signing::default())?, o["token"]);
    }
    Ok(())
}
#[test]
fn signatures() -> Result<()> {
    let l = Limits::default();
    let k = Key::secret(&[1; 32], "one", "HS256")?;
    for format in [Format::Compact, Format::Flattened, Format::General] {
        for detached in [false, true] {
            for unencoded in [false, true] {
                let p = if format == Format::Compact && unencoded && !detached {
                    "paid"
                } else {
                    "é"
                }
                .as_bytes();
                let keys = if format == Format::General {
                    vec![&k, &k]
                } else {
                    vec![&k]
                };
                let s = l.sign(
                    p,
                    &keys,
                    &Signing {
                        format,
                        detached,
                        unencoded,
                        typ: None,
                    },
                )?;
                assert_eq!(l.verify(&s, &k, keys.len() - 1, detached.then_some(p), None)?, p);
                assert!(l.verify(&s, &k, 0, None, Some("JWT")).is_err());
            }
        }
    }
    Ok(())
}
#[test]
fn encryption() -> Result<()> {
    let l = Limits::default();
    for alg in ["dir", "A256KW", "A256GCMKW"] {
        let k = Key::secret(&[1; 32], "one", alg)?;
        for format in [Format::Compact, Format::Flattened, Format::General] {
            for enc in ["A256GCM", "A128CBC-HS256"] {
                let s = l.encrypt(b"test", &[&k], enc, format, None)?;
                assert_eq!(l.decrypt(&s, &k, 0, enc, None)?, b"test");
            }
        }
    }
    Ok(())
}
#[test]
fn policy() -> Result<()> {
    let mut set = Set::default();
    set.rotate(Key::secret(&[1; 32], "one", "HS256")?, 1)?;
    set.select(Some("one"), "sig", "HS256")?;
    assert_eq!(set.public_json()?, r#"{"keys":[]}"#);
    let c = Claims {
        issuer: Some("i".into()),
        audience: Some("a".into()),
        required: vec!["exp".into()],
        ..Default::default()
    };
    c.validate(br#"{"iss":"i","aud":["a"],"exp":2}"#, 1)?;
    assert!(c.validate(br#"{"iss":"i","aud":"a","exp":1}"#, 1).is_err());
    Ok(())
}

#[test]
fn rfc() -> Result<()> {
    let doc: Value = serde_json::from_str(include_str!("../../../conformance/rfc.json"))?;
    let l = Limits::default();
    let rows = doc.as_array().ok_or(Error::Token)?;
    assert_eq!(rows.len(), 6);
    for row in rows {
        let k = Key::import(&row["key"].to_string(), row["alg"].as_str().ok_or(Error::Key)?)?;
        let expected = row["payload"].as_str().ok_or(Error::Token)?.as_bytes();
        let token = row["token"].as_str().unwrap_or_default();
        let result = match row["rfc"].as_u64() {
            Some(7638) => k.thumbprint().map(String::into_bytes),
            Some(7516) => l.decrypt(token, &k, 0, "A128CBC-HS256", None),
            Some(7797) => l.verify(token, &k, 0, Some(expected), None),
            _ => l.verify(token, &k, 0, None, None),
        };
        assert!(result.is_ok_and(|p| p == expected), "RFC {}", row["rfc"]);
    }
    Ok(())
}

/// RFC 7518 Appendix C, using the provider behind ECDH-ES.
#[test]
fn agreement() -> Result<()> {
    use jwk::agreement::{agreement_key, peer_key};
    let doc: Value = serde_json::from_str(include_str!("../../../conformance/agreement.json"))?;
    let local = agreement_key(&jwk::Jwk::from_json(&doc["local"].to_string())?)?;
    let peer = peer_key(&jwk::Jwk::from_json(&doc["peer"].to_string())?)?;
    let key = local.derive_key(&peer, "A128GCM", Some("QWxpY2U"), Some("Qm9i"), 16)?;
    assert_eq!(jose_rs::base64url::encode(&key), doc["expected"]);
    Ok(())
}

#[test]
fn limits() -> Result<()> {
    let k = Key::secret(&[1; 32], "one", "HS256")?;
    for policy in [
        Limits {
            bytes: 1,
            ..Default::default()
        },
        Limits {
            plaintext: 1,
            ..Default::default()
        },
        Limits {
            signatures: 1,
            ..Default::default()
        },
    ] {
        assert!(
            policy
                .sign(
                    b"token",
                    &[&k, &k],
                    &Signing {
                        format: Format::General,
                        ..Default::default()
                    }
                )
                .is_err()
        );
    }
    assert!(Claims::default().validate(br#"{"exp":0,"exp":100}"#, 1).is_err());
    let p = Password::from_utf8("generated test password");
    assert!(matches!(
        Limits {
            iterations: 100,
            ..Default::default()
        }
        .protect(
            b"test",
            &p,
            "PBES2-HS256+A128KW",
            "A256GCM",
            8192,
            Format::Compact
        ),
        Err(Error::Iterations)
    ));
    Ok(())
}

#[test]
fn remote() -> Result<()> {
    let mut jwk = jwk::generate_ec("P-256")?;
    jwk.kid = Some("one".into());
    jwk.key_ops = Some(vec!["sign".into()]);
    let k = Key::bind(jwk, "ES256")?;
    let data = Set(vec![k.clone()]).public_json()?;
    assert!(!data.contains("key_ops"));
    let data = data.replace("[{", r#"[{"kty":"other"},{"#);
    assert!(Set::from_public_json(&data.replace("other", r#"other","d":"AA"#), "ES256").is_err());
    let set = Set::fetch("https://keys.example/jwks", Remote::Jku, "ES256", |_| {
        Ok(Box::new(std::io::Cursor::new(data)))
    })?;
    let public = set.select(Some("one"), "sig", "ES256")?;
    assert_eq!(public.thumbprint_uri()?, k.thumbprint_uri()?);
    assert_eq!(Set(vec![k.clone(), k]).analyze(), vec![1]);
    assert!(
        Set::fetch("http://keys.example", Remote::X5u, "ES256", |_| Ok(Box::new(
            std::io::empty()
        )))
        .is_err()
    );
    assert!(
        Set::fetch("https://keys.example", Remote::X5u, "ES256", |_| Ok(Box::new(
            std::io::empty()
        )))
        .is_err()
    );
    Ok(())
}

#[test]
fn recipients() -> Result<()> {
    let l = Limits::default();
    let first = Key::secret(&[1; 32], "one", "A256KW")?;
    let second = Key::secret(&[2; 32], "two", "A256KW")?;
    let token = l.encrypt(
        b"paid",
        &[&first, &second],
        "A256GCM",
        Format::General,
        Some(b"orders"),
    )?;
    assert_eq!(
        l.decrypt(&token, &second, 1, "A256GCM", Some(b"orders"))?,
        b"paid"
    );
    assert!(l.decrypt(&token, &second, 0, "A256GCM", Some(b"orders")).is_err());
    assert!(l.decrypt(&token, &second, 1, "A256GCM", Some(b"other")).is_err());
    assert!(matches!(
        Limits { recipients: 1, ..l }.decrypt(&token, &first, 0, "A256GCM", Some(b"orders")),
        Err(Error::Count)
    ));
    Ok(())
}

#[test]
fn numbers_and_names() -> Result<()> {
    let c = Claims::default();
    let m = c.validate(
        br#"{"exp":1000.5,"nbf":1e3,"iat":-0,"amount":12.5,"id":18446744073709551617}"#,
        1000,
    )?;
    assert_eq!(m["amount"], 12.5);
    assert_eq!(m["id"].to_string(), "18446744073709551617");
    for input in [
        r#"{"a":{"x":1,"x":2}}"#,
        r#"{"$serde_json::private::Number":"1"}"#,
        r#"{"\u0024serde_json::private::RawValue":"1"}"#,
    ] {
        assert!(c.validate(input.as_bytes(), 0).is_err());
    }
    let max = format!("{{\"a\":[{}0]}}", "0,".repeat(4093));
    c.validate(max.as_bytes(), 0)?;
    assert!(c.validate(max.replace("[0", "[0,0").as_bytes(), 0).is_err());
    Ok(())
}

#[test]
fn direct_content() -> Result<()> {
    let v = serde_json::json!({"kty":"oct","alg":"A256GCM","k":jose_rs::base64url::encode(&[7;32])});
    let k = Key::import(&v.to_string(), "dir")?;
    let l = Limits::default();
    assert!(
        l.encrypt(b"ok", &[&k], "A128CBC-HS256", Format::Compact, None)
            .is_err()
    );
    let token = l.encrypt(b"ok", &[&k], "A256GCM", Format::Compact, None)?;
    assert_eq!(l.decrypt(&token, &k, 0, "A256GCM", None)?, b"ok");
    Ok(())
}

#[test]
fn json_budget() -> Result<()> {
    use std::time::{Duration, Instant};
    let k = Key::secret(&[1; 32], "a", "dir")?;
    let mut token = format!(
        "{{\"protected\":\"e30\",\"header\":{{\"names\":[{}0]}}}}",
        "0,".repeat(520000)
    );
    token.push_str(&" ".repeat((1 << 20) - token.len()));
    let start = Instant::now();
    assert!(Limits::default().decrypt(&token, &k, 0, "A256GCM", None).is_err());
    assert!(start.elapsed() < Duration::from_secs(10));
    Ok(())
}
