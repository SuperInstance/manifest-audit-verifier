# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added

- The `MAV1` line-based manifest format: `manifest`, `schema`,
  `generated_ms`, `provides`, `requires` and `declares` directives, parsed
  into typed structures with a typed error per rejection and a line number
  on every error.
- `provides` pins a local artifact: the file must exist and its SHA-256 must
  equal the declared digest.
- `requires` and `declares` consumption edges, with a Cargo-style version
  range algebra (`^`, `=`, `>=`, `>`, `<=`, `<`, `*`, comma-separated).
- A registry snapshot reader: versions are checked against a pre-fetched
  crates.io snapshot file. The crate performs no network access.
- Cross-crate consistency checking: every `requires` edge must be matched by
  a `provides` record for the same crate and artifact at a version inside the
  declared range.
- A deterministic report: findings in canonical order, with a SHA-256
  digest over the report text.
- The `mav-verify` binary: verifies a set of manifests, exits `0` on success,
  `1` on verification errors and `2` on usage or I/O errors.
- SHA-256 implemented from FIPS 180-4 (a public standard).
- A `no_std` core (`--no-default-features`); the default `std` feature adds
  the filesystem artifact source.
- `#![forbid(unsafe_code)]`, edition 2021, MSRV 1.70.
