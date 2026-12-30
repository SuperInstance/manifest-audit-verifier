# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-30

### Added

- The `MAV2` format revision, which keeps every `MAV1` manifest valid and
  byte-for-byte unchanged while adding three things the 0.1.0 dogfood
  against the real fleet asked for.
- **Tree digests** (dogfood finding G1). The new `tree <name> root=<relpath>
  files=<N> sha256=<64 hex>` directive pins a *directory* with one number,
  so a corpus of hundreds of files can be certified without pinning each
  file. The fold is exactly defined in
  [`docs/manifest-format.md`](docs/manifest-format.md): sort the files by
  their path relative to the tree root, concatenate
  `<relpath>\n<sha256hex>\n` for each, and take the SHA-256 of that. The
  crate exposes `manifest_audit_verifier::tree_digest`, which takes the
  `(path, digest)` pairs and is computable without a filesystem, and the
  `mav-verify` binary walks the tree when it has filesystem access.
- **The consumer field** (dogfood finding G2). A `requires` edge may now
  carry `by <consumer-id>`, naming the crate that consumes the artifact.
  The field is documentation: it changes nothing about what the edge means
  or how it is checked, and it round-trips through the parser unchanged.
- **The `conforms-to` and `mirrors` relation edges** (dogfood finding G3).
  Two new edge kinds record a coupling by *shape* rather than by bytes:
  the consumer implements the same record layout as the named artifact
  without reading that artifact's bytes. A relation edge needs no local
  pin, but the crate on the other side must be in the registry snapshot,
  and when the manifest names a schema the pinned artifact must carry it.
- `mav-verify` now walks a pinned tree and reports a tampered file in the
  tree as a `TREE-DIGEST-MISMATCH` naming the tree, the expected digest
  and the digest the bytes actually have.

The finding ids in this section follow the 0.1.1 brief (G1 tree digest,
G2 consumer field, G3 relation edges); the dogfood report that produced
the list numbers the same three findings G1, G3 and G4, and the deferred
set below is its G2 and G5-G10.

### Changed

- A report over a set that contains a `MAV2` manifest is rendered as
  `MAV-REPORT-2` and lists every edge, the consumer fields, the relation
  edges and the pinned trees. A set of only `MAV1` manifests still renders
  as `MAV-REPORT-1`, byte for byte what 0.1.0 produced.

### Known limits

The following dogfood findings are **not** addressed by 0.1.1 and are
recorded here so that a reader of the format knows what it still cannot
say:

- **G2 - a stack has no subject.** `manifest <crate>@<version>` still names
  exactly one crate, so a manifest about a set of crates has to name a
  pseudo-crate. A group subject is not implemented.
- **G5 - artifacts are attributed to a published crate version.** A
  `provides` line still attributes an artifact to a published
  `crate@version`, which is only a proxy for the repository commit that
  produced it. No `commit`/`source` qualifier exists.
- **G6 - root resolution is undefined in the spec.** Artifact paths are
  resolved against the manifest's own directory, or against `--root` when
  one is given, but there is still no `root` directive that makes a
  manifest self-describing.
- **G7 - every pin must be bound to an edge.** There is still no
  "inspection only" pin; an unbound pin is reported as `UNCONSUMED-PIN`.
- **G8 - the registry snapshot has no machine-readable provenance.** The
  fetch date, source URL and user-agent still live in `#` comments that
  the parser discards.
- **G9 - `provides` and `declares` still require a published crate.**
  There is still no local/workspace scope in the snapshot, so a stack of
  unpublished crates cannot be audited at all.
- **G10 - one `provides` per path per manifest.** A path still cannot be
  pinned by several versions of the same crate, so "this path changed
  between version X and version Y" still cannot be recorded in one
  manifest.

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
