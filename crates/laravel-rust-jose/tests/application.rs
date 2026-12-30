//! The service inside a Laravel application.
use laravel::{
    Application,
    container::Inject,
    http::{HeaderMap, StatusCode},
    testing::MakesHttpRequests,
};
use laravel_rust_jose::{Claims, Key, Limits, Service, Set, Signing, config::Profile, jwk};

async fn order(jose: Inject<Service>, headers: HeaderMap) -> (StatusCode, String) {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    match jose.verify("orders", "2026-12", token, 100) {
        Ok(claims) => (
            StatusCode::OK,
            claims["order"].as_str().unwrap_or_default().to_owned(),
        ),
        Err(_) => (StatusCode::UNAUTHORIZED, "refused".to_owned()),
    }
}

#[tokio::test]
async fn verifies_tokens_from_another_service() {
    let mut jwk = jwk::generate_ec("P-256").unwrap();
    jwk.kid = Some("2026-12".into());
    let key = Key::bind(jwk, "ES256").unwrap();
    let profile = Profile {
        keys: Set(vec![key.clone()]),
        signature: "ES256".into(),
        claims: Claims {
            issuer: Some("https://orders.example".into()),
            audience: Some("billing".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(Service([("orders".into(), profile)].into()));
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/orders", order);
            });
        })
        .create();
    let sign = |claims: &str| {
        let options = Signing {
            typ: Some("JWT".into()),
            ..Default::default()
        };
        Limits::default()
            .sign(claims.as_bytes(), &[&key], &options)
            .unwrap()
    };
    let base = r#""iss":"https://orders.example","order":"A-1""#;
    for (claims, status, body) in [
        (
            format!(r#"{{{base},"aud":"billing","exp":200}}"#),
            StatusCode::OK,
            "A-1",
        ),
        (
            format!(r#"{{{base},"aud":"billing","exp":100}}"#),
            StatusCode::UNAUTHORIZED,
            "refused",
        ),
        (
            format!(r#"{{{base},"aud":"shop","exp":200}}"#),
            StatusCode::UNAUTHORIZED,
            "refused",
        ),
        (
            format!(r#"{{{base},"aud":"billing"}}"#),
            StatusCode::UNAUTHORIZED,
            "refused",
        ),
    ] {
        let response = app.get("/api/orders").token(sign(&claims)).await;
        response.assert_status(status);
        assert_eq!(response.text(), body);
    }
    app.get("/api/orders").await.assert_unauthorized();
}

#[cfg(unix)]
#[tokio::test]
async fn artisan_key_files() {
    use laravel::testing::MakesConsoleRequests;
    use std::os::unix::fs::PermissionsExt;
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(Service::default());
        })
        .create();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().display();
    let run = |cmd: &str| app.command(&format!("jose:{cmd} --alg Ed25519"));
    let generate = format!("generate --kid a --output {path}/one");
    run(&generate).await.assert_successful();
    run(&generate).await.assert_failed();
    run(&format!("{generate} --force")).await.assert_successful();
    run(&format!("generate-set --kid a --count 2 --output {path}/set"))
        .await
        .assert_successful();
    let read = || {
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(dir.path().join("set")).unwrap()).unwrap()
    };
    let old = read();
    run(&format!(
        "rotate --kid next --input {path}/set --output {path}/set --force"
    ))
    .await
    .assert_successful();
    let next = read();
    assert_eq!(next["keys"][0]["kid"], "next");
    assert_eq!(
        &next["keys"].as_array().unwrap()[1..],
        old["keys"].as_array().unwrap()
    );
    run(&format!(
        "rotate --kid b --count 2 --input {path}/set --output {path}/set --force"
    ))
    .await
    .assert_successful();
    assert_eq!(read()["keys"].as_array().unwrap().len(), 2);
    for op in ["public", "thumbprint", "analyze"] {
        run(&format!("{op} --input {path}/one"))
            .await
            .assert_successful()
            .assert_output_missing("\"d\":");
    }
    let pem = jwk::public_pem_from_jwk(&jwk::generate_ed25519().unwrap().to_public_jwk()).unwrap();
    std::fs::write(dir.path().join("key.pem"), pem).unwrap();
    run(&format!(
        "load --kid c --input {path}/key.pem --output {path}/loaded"
    ))
    .await
    .assert_successful();
    for name in ["one", "set", "loaded"] {
        assert_eq!(
            std::fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
