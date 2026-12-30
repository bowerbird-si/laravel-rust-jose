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
