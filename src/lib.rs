//! `manifest-audit-verifier`: prove that an audit pipeline consumed
//! exactly the crate outputs it claims.
//!
//! A reproducibility manifest says "this run consumed artifact *A* from crate
//! *C* at version *V*, and the bytes of *A* hashed to *H*". That claim is
//! checkable: the bytes can be re-hashed, the version can be looked up in a
//! registry snapshot, and the edges between crates can be read for
//! contradictions. This crate does those checks.
//!
//! # What the crate does
//!
//! - [`manifest`]: the `MAV1` line-based manifest DSL — a consumption-edge
//!   document with `provides`, `requires` and `generated_ms` directives.
//!   Every parse failure is a typed error carrying a line number.
//! - [`version`]: `major.minor.patch` versions and the version-range
//!   algebra (`*`, `=`, `^`, `>=`, `>`, `<=`, `<`, comma-joined).
//! - [`registry`]: a pre-fetched crates.io snapshot (text) — the registry
//!   view the verifier checks versions against. No network code lives in this
//!   crate.
//! - [`mod@verify`]: the checks — artifact presence and digest match,
//!   registry version agreement, and cross-crate edge consistency.
//! - [`report`]: a deterministic finding list with a stable digest.
//! - [`sha256`]: SHA-256 (FIPS 180-4), the same in-crate implementation
//!   family used by `weight-journal` and `verdict-weight` in this
//!   workspace.
//!
//! # Feature layout
//!
//! The core is `no_std` (with `alloc`); the default feature `std` adds
//! [`fs`], the filesystem artifact source used by the host binary. Build
//! with `--no-default-features` for the `no_std` core.
//!
//! # What the crate does not do
//!
//! It does not fetch anything from the network, does not parse JSON, does not
//! build or run Lean, and does not judge whether an audit finding is
//! *correct* — only whether the evidence chain is internally consistent and
//! matches the bytes on disk.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod error;
pub mod manifest;
pub mod registry;
pub mod report;
pub mod sha256;
pub mod tree;
pub mod verify;
pub mod version;

#[cfg(feature = "std")]
pub mod fs;

pub use error::{ManifestError, RegistryError, VersionError};
pub use manifest::{
    parse_manifest, Declaration, Manifest, ManifestFormat, Provides, Relation, RelationKind,
    Requirement, Tree, MAGIC, MAGIC_V2, MANIFEST_SCHEMA,
};
pub use registry::Registry;
pub use report::{Finding, FindingCode, ManifestSummary, Report, Severity};
pub use tree::{tree_digest, tree_digest_hex, TreeFile};
pub use verify::{verify, ArtifactSource, ManifestEntry, VerifyInput};
pub use version::{Version, VersionReq};
