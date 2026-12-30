# RESULTS — manifest-audit-verifier 0.1.0

**Date:** 2026-12-30 AKST. **Lane:** rnd, builder subagent.
**Spec:** task `rnd-manifest-audit-verifier-build`.

## Evidence labels

| Label | Meaning |
|---|---|
| [measured] | Produced by this crate's own test suite in this workspace, on the toolchains named below |
| [proved: path] | Read directly in a cited workspace file |
| [unverified] | Not checkable here |

## Format decision

The manifest format is **line-based (`MAV1`), not JSON** [design]. The brief
allowed either a hand-rolled JSON subset parser or a line-based DSL. The DSL
was chosen because the crate's job is to let a reader *check a claim without
trusting a general-purpose parser*: a line-oriented grammar gives a typed
error with a line number for every rejection, with no escaping rules to get
wrong. The house JSON escaping rules (learned from `verdict-weight`'s
`src/json.rs`) were therefore not needed; the SHA-256 implementation was
reused from this workspace's `weight-journal` family
(`weightloom/crates/weight-journal/src/sha256.rs`).

## Measured counts

All numbers below are [measured] from `cargo test` runs in this workspace
unless noted.

### Test suite

| Suite | Tests | Result |
|---|---:|---|
| `src/lib.rs` unit tests (SHA-256 FIPS vectors) | 5 | pass |
| `tests/manifest_parse.rs` | 22 | pass |
| `tests/tamper_detection.rs` | 5 | pass |
| `tests/verify_fixtures.rs` | 10 | pass |
| `tests/determinism.rs` | 6 | pass |
| `tests/version_ranges.rs` | 9 | pass |
| `tests/cli.rs` | 9 | pass |
| `tests/snapshot_provenance.rs` | 3 | pass |
| **Total** | **69** | **69 pass, 0 fail** |

Debug and release runs both pass all 69 tests. The 1.70.0 run also passes
all 69.

### Malformed-manifest rejection suite

`tests/manifest_parse.rs` carries **17 named malformed vectors**, each
asserting the exact error variant and the line number it points at [measured]:
empty manifest, bad magic, unknown directive, unknown field, missing field,
bad hex, uppercase hex, duplicate artifact id, bad version range, bad
version, missing trailing newline, bad schema id, escaping artifact path,
bad crate name, duplicate directive, bad timestamp, missing `manifest`
directive. A parser that accepted any of them would fail the suite.

### Tamper detection

| Case | Detected | Localised to |
|---|---|---|
| One byte flipped in `evidence/decls.jsonl` (619 bytes) | yes | `claim-surface.mav:8`, artifact `evidence/decls.jsonl`, crate `claim-surface` |
| One byte flipped in `artifacts/run.jsonl` | yes | the exact pin record |
| 10 bytes truncated from `evidence/scan.json` | yes | the exact pin record |
| `evidence/theorems.jsonl` deleted | yes | reported as `MISSING-FILE` |

The failure report names the manifest, the line, the crate, the artifact, the
declared digest, the actual digest and the byte length [measured]. The
tamper cases run against a scratch copy of the fixture tree, so the
checked-in fixtures stay pristine.

### Determinism

The report digest is pinned in `tests/determinism.rs` [measured]:

| Fixture set | Report digest |
|---|---|
| `trust-frontier` | `cce7a2625d719404c4d1bea5e08aa850156e9e1b987d86dc766e2bfd764ceca9` |
| `weightloom` | `053b5a6cb971988a858295d4e98a7e67d7d99417e2334f1d927b24038f0b1015` |

The digest covers the manifest summaries *and* every pin's declared digest,
so a manifest whose claims changed produces a different digest even when
nothing failed. Findings are sorted by manifest, then line, then code.

### Registry snapshot

The snapshot fixture `tests/fixtures/registry/cratesio-snapshot.txt` is
derived from the recorded crates.io API responses in
`tests/fixtures/registry/api/` (one JSON file per crate, fetched
2026-12-30) [measured]. The recorded responses were taken from
`https://crates.io/api/v1/crates/<name>`; the versions they report are:

| crate | versions |
|---|---|
| `claim-surface` | 0.1.0, 0.1.1, 0.1.2, 0.1.3, 0.1.4 |
| `lean-trust-scan` | 0.1.0, 0.1.1, 0.1.2, 0.1.3, 0.1.4 |
| `verdict-log` | 0.1.0, 0.1.1, 0.1.2, 0.1.3 |
| `weight-journal` | 0.1.0 |
| `verdict-weight` | 0.1.0 |
| `tensor-region-merge` | 0.1.0 |

The brief's examples named `claim-surface` 1.0.0 and `lean-trust-scan`
1.0.0; the real published versions are the 0.1.x series above [proved:
`docs/PUBLICATIONS.md`], and the fixtures use those.

The crate itself does no network I/O: the snapshot is an input file. The
crates.io name check for `manifest-audit-verifier` returned HTTP 404 on
2026-12-30, i.e. the name is unclaimed [measured].

`tests/snapshot_provenance.rs` checks that the snapshot is *derivable* from
the recorded responses: every `<crate> <version>` pair in the snapshot is a
version the recorded API response actually reported, every recorded response
names a crate the snapshot knows, and the recorded maxima match what the
house publishes (17 snapshot entries, 6 recorded responses) [measured].

## Gates

| Gate | Command | Result |
|---|---|---|
| Tests, debug | `cargo test` | 69 pass, 0 fail |
| Tests, release | `cargo test --release` | 69 pass, 0 fail |
| Clippy | `cargo clippy --all-targets -- -D warnings` | clean |
| Format | `cargo fmt --check` | clean |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` | clean |
| Package | `cargo package --allow-dirty` | 45 files, 202.7 KiB (47.0 KiB compressed); verified |
| `no_std` core | `cargo build --no-default-features` | clean |
| `no_std` cross-compile | `cargo build --no-default-features --target thumbv7em-none-eabihf` | clean |

MSRV **1.70.0** was verified with `cargo +1.70.0 build` and
`cargo +1.70.0 test`, with `Cargo.lock` moved aside for that run (1.70
cannot read a lock file written by a newer Cargo): 69 tests pass on 1.70.0
[measured]. The default toolchain is 1.99.1.

## What was built

| Path | What it is |
|---|---|
| `src/manifest.rs` | The `MAV1` grammar and the typed parse errors |
| `src/version.rs` | `major.minor.patch` versions and the range algebra |
| `src/registry.rs` | The pre-fetched registry snapshot reader |
| `src/verify.rs` | The four checks and the `ArtifactSource` trait |
| `src/report.rs` | The canonical report and its digest |
| `src/sha256.rs` | SHA-256 (FIPS 180-4) |
| `src/fs.rs` | The filesystem artifact source (`std` feature) |
| `src/main.rs` | The `mav-verify` binary |
| `tests/fixtures/trust-frontier/` | Slice 1: an audit consuming `claim-surface` + `lean-trust-scan` artifacts |
| `tests/fixtures/weightloom/` | Slice 2: `weight-journal` -> `verdict-weight` -> (`declared`) `tensor-region-merge` |
| `tests/fixtures/registry/` | The snapshot and the recorded crates.io API responses |
| `tests/snapshot_provenance.rs` | Checks the snapshot against the recorded responses |

## Honest limits

- **The checks are about consistency, not correctness.** A manifest can pin a
  perfectly-hashed artifact that is wrong. The crate proves the chain is
  intact, not that the verdict is right.
- **No signature.** The manifest says what was consumed, not who wrote it.
- **No network.** Registry agreement is only as fresh as the snapshot you
  supply; the crate cannot tell you a version was published *after* the
  snapshot was taken.
- **Edge matching is by crate and artifact.** A `requires` edge does not
  record which of several matching `provides` records was used.
- **Versions are `major.minor.patch`.** Pre-release and build metadata are
  rejected, not half-supported.
- **`no_std` is library-only.** The core builds with
  `--no-default-features`; the `mav-verify` binary requires `std`, because
  it reads files.
- **[unverified]** The crate was not exercised against a manifest written by
  somebody else, nor against a real published crate's artifacts.
