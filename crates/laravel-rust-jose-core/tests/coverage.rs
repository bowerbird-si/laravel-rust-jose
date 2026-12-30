//! Additional curve and key management cases.
use laravel_rust_jose_core::*;
#[test]
fn curves() -> Result<()> {
    let l = Limits::default();
    for k in [Key::secp256k1("k")?, Key::bind(jwk::generate_ed448()?, "Ed448")?] {
        let p = k.public()?;
        assert_eq!(k.thumbprint_uri()?, p.thumbprint_uri()?);
        for format in [Format::Compact, Format::Flattened, Format::General] {
            let s = l.sign(
                b"test",
                &[&k],
                &Signing {
                    format,
                    ..Default::default()
                },
            )?;
            assert_eq!(l.verify(&s, &p, 0, None, None)?, b"test");
        }
    }
    for alg in ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"] {
        let k = Key::bind(jwk::generate_x25519()?, alg)?;
        for f in [Format::Compact, Format::Flattened, Format::General] {
            let s = l.encrypt(b"test", &[&k.public()?], "A256GCM", f, None)?;
            assert_eq!(l.decrypt(&s, &k, 0, "A256GCM", None)?, b"test");
        }
    }
    Ok(())
}
#[test]
fn recipients() -> Result<()> {
    let a = Key::secret(&[1; 32], "a", "A256KW")?;
    let b = Key::secret(&[2; 32], "b", "A256GCMKW")?;
    let c = Key::bind(jwk::generate_ec("P-256")?, "ECDH-ES+A256KW")?;
    let d = Key::secret(&[3; 32], "d", "PBES2-HS512+A256KW")?;
    let l = Limits::default();
    let keys = [&a, &b, &c, &d];
    let s = l.encrypt(b"test", &keys, "A256GCM", Format::General, None)?;
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(l.decrypt(&s, k, i, "A256GCM", None)?, b"test");
    }
    Ok(())
}
#[test]
fn analysis() -> Result<()> {
    let findings = analyze_json(r#"{"kty":"oct","k":"AQ","alg":"HS256","use":"sig","kid":"k"}"#)?;
    assert_eq!(findings.as_array().ok_or(Error::Key)?.len(), 2);
    assert_eq!(findings[0]["severity"], "high");
    Ok(())
}
#[test]
fn files() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let Ok(dir) = std::env::var("JOSE_FILES") else {
        return Ok(());
    };
    let read = |name: &str| std::fs::read(std::path::Path::new(&dir).join(name));
    for (curve, alg) in [("secp256k1", "ES256K"), ("Ed448", "Ed448"), ("X25519", "ECDH-ES")] {
        let a = Key::parse_key(&read(&format!("{curve}.pem"))?, "k", alg)?;
        if curve != "X25519" {
            for mode in ["default", "legacy"] {
                let (loaded, cert) =
                    Key::pkcs12(&read(&format!("{curve}-{mode}.p12"))?, "example", "k", alg)?;
                assert!(cert.is_some());
                assert_eq!(loaded.thumbprint()?, a.thumbprint()?);
            }
        }
        let p = Key::parse_key(&read(&format!("{curve}.pub"))?, "k", alg)?;
        assert_eq!(a.thumbprint()?, p.thumbprint()?);
    }
    for (file, password) in [
        ("legacy.p12", "example"),
        ("nocerts.p12", "example"),
        ("empty.p12", ""),
    ] {
        let (_, cert) = Key::pkcs12(&read(file)?, password, "k", "RS256")?;
        assert_eq!(cert.is_none(), file == "nocerts.p12");
    }
    Key::pkcs12(&read("test.p12")?, "example", "k", "RS256")?;
    assert!(Key::pkcs12(&read("test.p12")?, "wrong", "k", "RS256").is_err());
    assert!(Key::pkcs12(&read("limit.p12")?, "example", "k", "RS256").is_err());
    Ok(())
}
#[test]
fn rfc8037_recipient() -> Result<()> {
    let k = Key::import(
        r#"{"kty":"OKP","crv":"X25519","kid":"Bob","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}"#,
        "ECDH-ES+A128KW",
    )?;
    Limits::default().encrypt(b"test", &[&k], "A128GCM", Format::Compact, None)?;
    Ok(())
}
#[test]
fn curve_operations() -> Result<()> {
    for (alg, k) in [
        ("ES256K", Key::secp256k1("a")?),
        ("Ed448", Key::bind(jwk::generate_ed448()?, "Ed448")?),
    ] {
        let mut v: serde_json::Value = serde_json::from_str(&Set(vec![k.clone()]).public_json()?)?;
        v["keys"][0]["key_ops"] = serde_json::json!(["sign"]);
        let p = Key::import(&v["keys"][0].to_string(), alg)?;
        let l = Limits::default();
        let s = l.sign(
            b"abc",
            &[&k],
            &Signing {
                detached: true,
                unencoded: true,
                ..Default::default()
            },
        )?;
        assert!(l.verify(&s, &p, 0, Some(b"abc"), None).is_err());
        l.verify(&s, &k, 0, Some(b"abc"), None)?;
    }
    Ok(())
}

#[test]
fn mixed_content() -> Result<()> {
    let a = Key::generate("a", "A192GCMKW", 192)?;
    let b = Key::generate("b", "ECDH-ES+A128KW", 255)?;
    let c = Key::generate("c", "RSA-OAEP-256", 2048)?;
    let keys = [&a, &b, &c];
    let l = Limits::default();
    for enc in [
        "A128GCM",
        "A192GCM",
        "A256GCM",
        "A128CBC-HS256",
        "A192CBC-HS384",
        "A256CBC-HS512",
    ] {
        let s = l.encrypt(b"test", &keys, enc, Format::General, Some(b"orders"))?;
        for (i, key) in keys.iter().enumerate() {
            assert_eq!(l.decrypt(&s, key, i, enc, Some(b"orders"))?, b"test");
            assert!(l.decrypt(&s, key, i, enc, Some(b"other")).is_err());
        }
    }
    Ok(())
}

#[test]
fn password_exchange() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let l = Limits::default();
    for alg in ["PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW"] {
        let key = Key::secret(b"test password for twins", "pair", alg)?;
        for (i, format) in [Format::Compact, Format::Flattened, Format::General]
            .into_iter()
            .enumerate()
        {
            let mut token = l.encrypt(b"pair", &[&key], "A256GCM", format, None)?;
            if let Some(dir) = std::env::var_os("JOSE_TWIN") {
                let prefix = std::path::Path::new(&dir).join(format!("{alg}-{i}"));
                std::fs::write(prefix.with_extension("rust"), token)?;
                token = std::fs::read_to_string(prefix.with_extension("go"))?;
            }
            assert_eq!(l.decrypt(&token, &key, 0, "A256GCM", None)?, b"pair");
        }
    }
    Ok(())
}

#[test]
fn recipient_selection() -> Result<()> {
    let a = Key::generate("one", "RSA-OAEP-256", 2048)?;
    let b = Key::generate("one", "RSA-OAEP-256", 2048)?;
    let other = Key::generate("two", "A256KW", 256)?;
    let l = Limits::default();
    let token = l.encrypt(b"pair", &[&a, &other], "A128GCM", Format::General, None)?;
    assert!(matches!(
        l.decrypt(&token, &b, 0, "A128GCM", None),
        Err(Error::Token)
    ));
    assert_eq!(l.decrypt(&token, &a, 0, "A128GCM", None)?, b"pair");
    Ok(())
}
