#!/bin/sh
# Exercise the file loaders with ephemeral OpenSSL 3 keys.
set -eu
umask 077
JOSE_FILES=$(mktemp -d)
export JOSE_FILES
trap 'rm -rf "$JOSE_FILES"' EXIT
(
    cd "$JOSE_FILES"
    openssl req -new -x509 -newkey rsa:2048 -nodes -subj /CN=test -keyout key.pem -out cert.pem 2>/dev/null
    export_store() {
        name=$1
        password=$2
        shift 2
        openssl pkcs12 -export -in cert.pem -inkey key.pem -out "$name.p12" -passout "pass:$password" "$@"
    }
    export_store test example
    export_store legacy example -legacy
    export_store empty ""
    export_store nocerts example -nocerts
    export_store limit example -iter 100001
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out secp256k1.pem
    for curve in Ed448 X25519; do
        openssl genpkey -algorithm "$curve" -out "$curve.pem"
    done
    for curve in secp256k1 Ed448; do
        openssl req -new -x509 -key "$curve.pem" -subj /CN=test -out "$curve.crt"
        for mode in default legacy; do
            set --
            if [ "$mode" = legacy ]; then set -- -legacy; fi
            openssl pkcs12 -export "$@" -inkey "$curve.pem" -in "$curve.crt" -out "$curve-$mode.p12" -passout pass:example
        done
    done
    for curve in secp256k1 Ed448 X25519; do
        openssl pkey -in "$curve.pem" -pubout -out "$curve.pub"
    done
)
cargo test --locked -p laravel-rust-jose-core --test coverage files
