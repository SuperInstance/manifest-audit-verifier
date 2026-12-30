//! Typed errors.
//!
//! Every rejection in this crate names *what* was wrong and *where*: parse
//! failures carry the 1-based line number of the offending directive, and
//! registry-snapshot failures carry the line number of the offending snapshot
//! line. There is no "bad input" catch-all: a caller can match on the
//! variant and act on it.

use alloc::string::String;
use core::fmt;

/// A manifest that cannot be parsed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ManifestError {
    /// The manifest has no content.
    Empty,
    /// The first non-blank line is not the `MAV1` magic.
    BadMagic {
        /// Line number of the offending line.
        line: u32,
        /// What was found instead.
        found: String,
    },
    /// A directive that the `MAV1` grammar does not define.
    UnknownDirective {
        /// Line number of the offending line.
        line: u32,
        /// The unknown keyword.
        token: String,
    },
    /// A required field is absent from a directive.
    MissingField {
        /// Line number of the offending line.
        line: u32,
        /// Description of what was expected.
        field: String,
    },
    /// An unexpected field appears in a directive.
    UnknownField {
        /// Line number of the offending line.
        line: u32,
        /// The unexpected token.
        field: String,
    },
    /// A single-occurrence directive appears more than once.
    DuplicateField {
        /// Line number of the second occurrence.
        line: u32,
        /// Name of the repeated directive.
        field: String,
    },
    /// A digest is not 64 lowercase hexadecimal characters.
    BadDigest {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// A version is not `major.minor.patch`.
    BadVersion {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// A version range cannot be parsed.
    BadVersionRange {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// A schema id is not `<namespace>/<kind>/v<n>`.
    BadSchemaId {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// An artifact path is not a safe relative path.
    BadArtifactPath {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// A crate name is not one crates.io would accept.
    BadCrateName {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// Two `provides` directives claim the same artifact.
    DuplicateArtifact {
        /// Line number of the second occurrence.
        line: u32,
        /// The repeated artifact path.
        artifact: String,
    },
    /// A timestamp is not a non-negative integer.
    BadTimestamp {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// The final line is not newline-terminated.
    MissingTrailingNewline {
        /// Line number of the unterminated line.
        line: u32,
    },
    /// A MAV2-only directive or field appeared in a `MAV1` manifest.
    ///
    /// The MAV1 grammar is frozen: a manifest that uses the new syntax
    /// must declare the `MAV2` magic.
    RequiresMav2 {
        /// Line number of the offending line.
        line: u32,
        /// The feature that needs MAV2.
        feature: String,
    },
    /// A consumer id is not a usable free-form token.
    BadConsumer {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// A tree name is not a valid identifier.
    BadTreeName {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// A tree file count is not a non-negative integer.
    BadTreeFileCount {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
    /// A tree root is not a safe relative path.
    BadTreeRoot {
        /// Line number of the offending line.
        line: u32,
        /// The offending value.
        value: String,
    },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Empty => write!(f, "manifest is empty"),
            ManifestError::BadMagic { line, found } => {
                write!(f, "line {line}: expected magic MAV1, found {found:?}")
            }
            ManifestError::UnknownDirective { line, token } => {
                write!(f, "line {line}: unknown directive {token:?}")
            }
            ManifestError::MissingField { line, field } => {
                write!(f, "line {line}: missing field, expected {field}")
            }
            ManifestError::UnknownField { line, field } => {
                write!(f, "line {line}: unexpected field {field:?}")
            }
            ManifestError::DuplicateField { line, field } => {
                write!(f, "line {line}: duplicate directive {field:?}")
            }
            ManifestError::BadDigest { line, value } => {
                write!(
                    f,
                    "line {line}: digest {value:?} is not 64 lowercase hex characters"
                )
            }
            ManifestError::BadVersion { line, value } => {
                write!(f, "line {line}: version {value:?} is not major.minor.patch")
            }
            ManifestError::BadVersionRange { line, value } => {
                write!(f, "line {line}: version range {value:?} cannot be parsed")
            }
            ManifestError::BadSchemaId { line, value } => {
                write!(
                    f,
                    "line {line}: schema id {value:?} is not <namespace>/<kind>/v<n>"
                )
            }
            ManifestError::BadArtifactPath { line, value } => {
                write!(
                    f,
                    "line {line}: artifact path {value:?} is not a safe relative path"
                )
            }
            ManifestError::BadCrateName { line, value } => {
                write!(
                    f,
                    "line {line}: crate name {value:?} is not a valid crate name"
                )
            }
            ManifestError::DuplicateArtifact { line, artifact } => {
                write!(
                    f,
                    "line {line}: artifact {artifact:?} is provided more than once"
                )
            }
            ManifestError::BadTimestamp { line, value } => {
                write!(
                    f,
                    "line {line}: timestamp {value:?} is not a non-negative integer"
                )
            }
            ManifestError::MissingTrailingNewline { line } => {
                write!(f, "line {line}: final line is not newline-terminated")
            }
            ManifestError::RequiresMav2 { line, feature } => {
                write!(
                    f,
                    "line {line}: {feature:?} requires the MAV2 format (magic MAV2)"
                )
            }
            ManifestError::BadConsumer { line, value } => {
                write!(
                    f,
                    "line {line}: consumer id {value:?} is not a usable free-form id"
                )
            }
            ManifestError::BadTreeName { line, value } => {
                write!(f, "line {line}: tree name {value:?} is not an identifier")
            }
            ManifestError::BadTreeFileCount { line, value } => {
                write!(
                    f,
                    "line {line}: tree file count {value:?} is not a non-negative integer"
                )
            }
            ManifestError::BadTreeRoot { line, value } => {
                write!(
                    f,
                    "line {line}: tree root {value:?} is not a safe relative path"
                )
            }
        }
    }
}

/// A registry snapshot that cannot be parsed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RegistryError {
    /// A snapshot line does not have the `<crate> <version>` shape.
    MalformedLine {
        /// Line number of the offending line.
        line: u32,
        /// What was found instead.
        detail: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::MalformedLine { line, detail } => {
                write!(f, "line {line}: {detail}")
            }
        }
    }
}

/// A version or version range that cannot be parsed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VersionError {
    /// A version component is empty.
    EmptyPart,
    /// A version has fewer than three components.
    TooFewParts,
    /// A version has more than three components.
    TooManyParts,
    /// A version component is not a number.
    NonNumeric,
    /// A version component does not fit in `u64`.
    Overflow,
    /// A version range uses an operator this crate does not know.
    UnknownOperator,
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VersionError::EmptyPart => write!(f, "version component is empty"),
            VersionError::TooFewParts => write!(f, "version needs major.minor.patch"),
            VersionError::TooManyParts => write!(f, "version has too many components"),
            VersionError::NonNumeric => write!(f, "version component is not a number"),
            VersionError::Overflow => write!(f, "version component does not fit in u64"),
            VersionError::UnknownOperator => write!(f, "unknown version range operator"),
        }
    }
}
