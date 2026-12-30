//! Optional live exchange with PHP, using only generated test keys.
#![cfg(unix)]
use laravel_rust_jose_core::*;
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
fn process(row: &Value) -> Result<Option<String>> {
    let get = |name: &str| row[name].as_str().ok_or(Error::Token);
    let alg = get("alg")?;
    let enc = get("enc")?;
    let token = get("token")?;
    let format = match row["format"].as_u64() {
        Some(0) => Format::Compact,
        Some(1) => Format::Flattened,
        _ => Format::General,
    };
    let l = Limits::default();
    let password = alg.starts_with("PBES2");
    let k = if password {
        None
    } else {
        Some(Key::import(&row["key"].to_string(), alg)?)
    };
    let secret = if password {
        Password::from_bytes(&jose_rs::base64url::decode(
            row["key"]["k"].as_str().ok_or(Error::Key)?,
        )?)
    } else {
        Password::from_bytes(&[])
    };
    let detached = row["detached"] == true;
    let unencoded = row["unencoded"] == true;
    let result = match &k {
        None => l.unprotect(token, &secret, alg, enc),
        Some(key) if enc.is_empty() => l.verify(
            token,
            key,
            0,
            detached.then_some(get("payload")?.as_bytes()),
            None,
        ),
        Some(key) => l.decrypt(token, key, 0, enc, None),
    };
    if !row["accept"].as_bool().ok_or(Error::Token)? {
        if result.is_ok() {
            return Err(Error::Token);
        }
        return Ok(None);
    }
    let data = result?;
    if data != get("payload")?.as_bytes() {
        return Err(Error::Token);
    }
    Ok(Some(match &k {
        None => l.protect(&data, &secret, alg, enc, 8192, format)?,
        Some(key) if enc.is_empty() => l.sign(
            &data,
            &[key],
            &Signing {
                format,
                detached,
                unencoded,
                ..Default::default()
            },
        )?,
        Some(key) => l.encrypt(&data, &[key], enc, format, None)?,
    }))
}
#[test]
fn exchange() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(path) = std::env::var("JOSE_EXCHANGE") else {
        return Ok(());
    };
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(format!("{path}.rust"))?;
    let mut total = 0;
    let mut failed = 0;
    for line in BufReader::new(std::fs::File::open(path)?).lines() {
        let mut row: Value = serde_json::from_str(&line?)?;
        total += 1;
        match process(&row) {
            Ok(Some(reply)) => {
                row["reply"] = Value::String(reply);
                writeln!(out, "{row}")?
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("{}: {e}", row["id"]);
                failed += 1
            }
        }
    }
    eprintln!("{total} compared, {failed} failed");
    assert!(total >= 2000 && failed == 0);
    Ok(())
}
