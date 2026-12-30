# manifest-audit-verifier

**Prove your audit pipeline consumed exactly the crate outputs it claims.**

An audit that reads artifacts from other crates and then publishes a verdict
is only as trustworthy as the chain behind it. Did it really consume
`claim-surface` 0.1.4, or 0.2.1? Are the bytes on disk the ones the verdict
was computed over, or has something been edited since? Did the crate it names
even exist?

`manifest-audit-verifier` answers those questions about a **reproducibility
manifest**: a small, line-oriented document that records which crate at which
version produced which artifact, what that artifact's SHA-256 digest is, and
which edges the audit claims to have consumed. The verifier re-reads the
artifacts, re-hashes them, and checks the claims against each other and
against a registry snapshot.

- Zero external dependencies.
- `#![forbid(unsafe_code)]`, edition 2021, MSRV 1.70 (verified).
- The core is `no_std` (`--no-default-features`); the default `std` feature
  adds the filesystem reader used by the host binary.
- SHA-256 implemented from FIPS 180-4 (a public standard).

## What it checks

| Check | Question it answers |
|---|---|
| Schema and rule validity | Is the manifest itself well formed? Every rejection names the line. |
| Local evidence | Does each pinned artifact exist, and does it hash to the declared digest? |
| Tree evidence | Does each pinned directory hold the files it claims, and do they fold to the declared tree digest? |
| Registry agreement | Does each pinned version exist, and does each declared range admit a published version? |
| Cross-crate consistency | Is every `requires` edge matched by a `provides` record at a version inside its range? |

A manifest that passes all five proves a specific thing: *the bytes this
audit named are the bytes on disk, they came from the crates and versions the
manifest says, and the edges between them are consistent.* It does not say
the artifacts are correct, only that they are what the manifest claims.

## Quick start

Verify a set of manifests, with a pre-fetched registry snapshot:

```sh
mav-verify manifests/*.mav --registry registry-snapshot.txt
```

The exit code is the answer: `0` when every manifest verified with no
errors, `1` when the verification found errors, `2` on a usage or I/O
problem. Every failure is printed with the manifest, the line, the crate, the
artifact and what was expected:

```text
error DIGEST-MISMATCH claim-surface.mav:8 claim-surface artifact=evidence/decls.jsonl \
  expected sha256 8acd163d… but evidence/decls.jsonl hashes to 41c9f0b2… (619 bytes)
```

The report ends with a digest of its own contents, so two runs of the same
verification can be compared byte for byte:

```text
report-digest: cce7a2625d719404c4d1bea5e08aa850156e9e1b987d86dc766e2bfd764ceca9
```

## The manifest format

A manifest is a text file of directives, one per line. The first non-blank,
non-comment line is the magic `MAV1`. Blank lines and `#` comments are
ignored.

```text
MAV1
manifest claim-surface@0.1.4
schema claim-surface/manifest/v1
generated_ms 1767225600000
provides claim-surface@0.1.4 artifact evidence/decls.jsonl sha256 8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302 schema claim-surface/declarations/v1
requires claim-surface@^0.1.4 artifact evidence/decls.jsonl
declares tensor-region-merge@^0.1.0 artifact artifacts/merge.jsonl
```

| Directive | Meaning |
|---|---|
| `manifest <crate>@<version>` | The crate this manifest describes. Required, once. |
| `schema <namespace>/<kind>/v<n>` | The schema id of this manifest document. Required, once. |
| `generated_ms <milliseconds>` | When the manifest was generated. Required, once. |
| `provides <crate>@<version> artifact <path> sha256 <64 hex> schema <id>` | A pinned local artifact: the file at `<path>` must exist and hash to the digest. |
| `requires <crate>@<range> artifact <path>` | A consumption edge that a `provides` record must satisfy. |
| `declares <crate>@<range> artifact <path>` | An edge that is declared but not pinned locally; checked against the registry snapshot only. |

Artifact paths are relative to the manifest's directory (or to `--root`).
Version ranges read the way Cargo reads them: `^`, `=`, `>=`, `>`, `<=`, `<`,
`*`, and comma-separated conjunctions. A bare version is a caret requirement.

### MAV2

The magic line `MAV1` selects the frozen grammar. The magic line `MAV2`
selects the revision that adds three things — a `MAV1` manifest stays valid,
byte for byte, and the new directives are rejected in one:

```text
MAV2
manifest camel@0.1.3
schema camel/conformance/v1
generated_ms 1798644226214
# One number certifies a whole corpus.
tree camel-p2-corpus root=conformance/fixtures/p2 files=481 sha256=cb37dd5270cdad02ec2105c3fdb5f1d450b7ffc75967a97107dee7000f968eb4
# The consumer of an edge can now be named.
requires verdict-log@^0.1.4 artifact verdict-log/schema/verdict-log.run.v1.schema.json by weight-journal@0.1.1
# A coupling by shape, not by bytes.
conforms-to weight-journal@^0.1.1 artifact weight-journal/src/adapter.rs schema verdict-log/run/v1
mirrors weight-journal@^0.1.1 artifact weight-journal/src/adapter.rs
```

| Directive | Meaning |
|---|---|
| `tree <name> root=<relpath> files=<N> sha256=<64 hex>` | A pinned directory: the files under `root` must fold to the declared tree digest. |
| `requires ... by <consumer-id>` | The optional consumer of a `requires` edge. Documentation only. |
| `conforms-to <crate>@<range> artifact <path> [schema <id>]` | A coupling by shape: the consumer implements the named schema. |
| `mirrors <crate>@<range> artifact <path> [schema <id>]` | A coupling by shape: the consumer mirrors the named layout. |

The tree digest is exactly defined in
[`docs/manifest-format.md`](docs/manifest-format.md): sort the files by
their path relative to the tree root, concatenate
`<relpath>\n<sha256hex>\n` for each, and take the SHA-256 of that. The fold
is available as `manifest_audit_verifier::tree_digest`, which needs no
filesystem, and `mav-verify` walks the tree when it has filesystem access.

## The registry snapshot

The verifier performs no network access, in the library or in the binary.
There is deliberately **no `--online` mode**: a TLS client is a large
dependency, and the point of this crate is to check a claim against evidence
you already hold. To check versions against crates.io, fetch the registry
yourself and save the result as a snapshot file — one `<crate> <version>`
pair per line, with `#` comments for the date and the source URL:

```text
# crates.io snapshot, fetched 2026-12-30
# source: https://crates.io/api/v1/crates/weight-journal
weight-journal 0.1.0
```

```sh
mav-verify manifests/*.mav --registry cratesio-snapshot.txt
```

Without `--registry`, the registry checks are skipped and everything else
still runs.

## Library API

```rust
use manifest_audit_verifier::manifest::parse_manifest;
use manifest_audit_verifier::registry::Registry;
use manifest_audit_verifier::verify::{verify, ManifestEntry, VerifyInput};

let manifest = parse_manifest(&std::fs::read_to_string("claim-surface.mav")?)?;
let entries = vec![ManifestEntry {
    label: "claim-surface.mav".to_string(),
    root: "manifests".to_string(),
    manifest,
}];
let registry = Registry::parse(&std::fs::read_to_string("snapshot.txt")?)?;
let report = verify(&VerifyInput {
    entries: &entries,
    registry: Some(&registry),
    source: &manifest_audit_verifier::fs::FsSource::new(),
});
assert!(report.is_ok(), "{}", report.text());
println!("report-digest: {}", report.digest());
```

The checks take their bytes through the `ArtifactSource` trait, so the core
works over a directory, an in-memory map, or anything else.

## What it is not

- It does not fetch anything from the network.
- It does not parse JSON; the manifest and snapshot formats are line-based
  on purpose, so a reader can check a claim without a general-purpose
  parser.
- It does not judge whether an artifact is *correct*, only whether the
  evidence chain is internally consistent and matches the bytes on disk.
- It does not verify a signature. A manifest proves what was consumed, not
  who wrote it; sign the manifest externally if that matters.

## Limitations

- The digest is a SHA-256 of the artifact bytes. An artifact that was
  produced incorrectly still verifies.
- Version ranges cover the Cargo-style operators above; pre-release and
  build metadata are rejected rather than half-supported.
- A `requires` edge is satisfied by any `provides` record for the same crate
  and artifact at a version inside the range. The manifest does not record
  *which* provider was used beyond that.
- Registry agreement is only as fresh as the snapshot you supply.

## Evidence labels

| Label | Meaning |
|---|---|
| [measured] | Numbers produced by this crate's own test suite in this workspace; see `RESULTS.md` |
| [proved: path] | Read directly in a cited file of this workspace |
| [unverified] | Not checkable here |

## Layout

- `RESULTS.md` — measured counts, evidence, honest limits
- `docs/manifest-format.md` — the full `MAV1` grammar
- `LICENSE-MIT`, `LICENSE-APACHE`
