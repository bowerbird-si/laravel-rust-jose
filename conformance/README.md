# Conformance

PHP is the oracle. The pinned PHP project in `php/` runs every case in `cases/` through
web-token/jwt-library and writes the results to `fixtures/`. The Rust tests compare the package's
output with those fixtures.

```text
conformance/
├── cases/       inputs, one case per call or scenario, each with a stable id
├── php/         the Composer project that pins web-token/jwt-library 5.0.0
├── fixtures/    PHP's output, generated and committed, with provenance
└── generate.sh  the regeneration command named in parity.toml
```

Regenerate in the pinned image (`[environment] image` in `parity.toml`), then compare:

```sh
scripts/kit parity regenerate
scripts/kit parity check     # fails if the committed fixtures differ from what PHP generates
```

Never edit a fixture by hand. The php-parity skill describes cases, diffs and differences from PHP.

## Live exchange

Use a private working directory and restrict output to its owner. The exchange program generates temporary test keys. Its JSON lines contain those keys. Keep them out of source control and logs.

1. Install the locked PHP dependencies in `conformance/php`. Use PHP 8.5 with OpenSSL 3.5, GMP and sodium for the widest algorithm coverage.
2. Redirect `php conformance/php/exchange.php` to a private file. Review any unavailable algorithms on standard error.
3. Set `JOSE_EXCHANGE` to that file path for `cargo test --test exchange` or the Go twin's `go test -count=1 -run TestExchange .`.
4. Redirect the resulting file with suffix `.rust` or `.go` into `php conformance/php/exchange.php verify`. Remove the files after the run.

The deterministic vectors use the RFC 7517 symmetric keys with RFC 7515 Appendix A.1, RFC 7516 Appendix A.3 and RFC 7797 section 4.2. Other cases cover RFC 7518 Appendix C, RFC 7520 section 4.4, RFC 7638 section 3.1 and RFC 8037 Appendix A.

## Key files

Run `sh conformance/key-files.sh` from the repository root with OpenSSL 3 and its legacy provider. It creates temporary keys, exercises the default and legacy PKCS#12 exports, and removes the files on exit.

## PBES2 exchange

Set `JOSE_TWIN` to an empty private temporary directory shared by both checkouts. Run the following in order, from each package root.

1. Go writes nine messages with `go test -count=1 -run TestPasswordExchange .`.
2. Rust reads the Go messages and writes its replies with `cargo test -p laravel-rust-jose-core --test coverage password_exchange`.
3. Go reads those replies with `JOSE_TWIN_READ=yes go test -count=1 -run TestPasswordExchange .`.

Remove the temporary directory after the run. The tests cover all three PBES2 algorithms in compact, flattened and general forms.
