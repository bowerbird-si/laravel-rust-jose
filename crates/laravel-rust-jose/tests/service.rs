//! End-to-end adapter test.
use laravel_rust_jose::{config::Profile, *};
#[test]
fn nested() -> Result<()> {
    let keys = Set(vec![
        Key::secret(&[1; 32], "issuer", "HS256")?,
        Key::secret(&[2; 32], "recipient", "dir")?,
    ]);
    let profile = Profile {
        keys,
        signature: "HS256".into(),
        management: "dir".into(),
        content: "A256GCM".into(),
        claims: Claims {
            required: vec!["exp".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let s = Service([("orders".into(), profile)].into());
    let signed = s.sign("orders", "issuer", br#"{"exp":2}"#)?;
    let token = s.encrypt("orders", "recipient", signed.as_bytes())?;
    s.open_nested("orders", "recipient", "issuer", &token, 1)?;
    assert!(s.open_nested("orders", "recipient", "issuer", &token, 2).is_err());
    assert_eq!(s.jwks("orders")?, serde_json::json!({"keys":[]}));
    Ok(())
}

#[test]
fn expiration_policy() -> Result<()> {
    let k = Key::secret(&[7; 32], "a", "HS256")?;
    let p = Profile {
        keys: Set(vec![k.clone()]),
        signature: "HS256".into(),
        ..Default::default()
    };
    let mut s = Service([("orders".into(), p)].into());
    let token = s.sign("orders", "a", b"{}")?;
    assert!(s.verify("orders", "a", &token, 1).is_err());
    s.0.get_mut("orders").ok_or(Error::Key)?.allow_missing_expiration = true;
    s.verify("orders", "a", &token, 1)?;
    let flat = Limits::default().sign(
        b"{}",
        &[&k],
        &Signing {
            typ: Some("JWT".into()),
            format: Format::Flattened,
            ..Default::default()
        },
    )?;
    assert!(s.verify("orders", "a", &flat, 1).is_err());
    Ok(())
}
