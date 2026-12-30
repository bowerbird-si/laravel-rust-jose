# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-30

### Added

- Sign, verify, encrypt and decrypt compact and JSON messages.
- Import, generate, rotate and publish JSON Web Keys.
- Check issuer, audience, subject, dates and required claims of a JWT.
- Named Laravel profiles with their own keys, algorithms and claim policy. Tokens need an
  expiration unless a profile allows a missing one.
