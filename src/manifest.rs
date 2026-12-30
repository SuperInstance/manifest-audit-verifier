//! The `MAV1`/`MAV2` manifest format.
//!
//! A manifest is a line-oriented document. Every line is a directive; the
//! grammar is small on purpose, because the whole point of the format is
//! that a reader can check a claim without trusting a general-purpose
//! parser.
//!
//! ```text
//! MAV1
//! manifest <crate>@<version>
//! generated_ms <milliseconds>
//! provides <crate>@<version> artifact <path> sha256 <64 hex> schema <schema-id>
//! requires <crate>@<range> artifact <path>
//! declares <crate>@<range> artifact <path>
//! ```
//!
//! - The first non-blank, non-comment line must be exactly `MAV1` or
//!   `MAV2`. `MAV1` is the frozen grammar; `MAV2` adds the tree
//!   digest, the consumer field and the shape-level relation edges.
//! - `manifest` and `generated_ms` are required, each exactly once.
//! - `provides` pins a local artifact: the file at `<path>` (relative to
//!   the manifest root directory) must exist and hash to the declared
//!   digest.
//! - `requires` is a consumption edge: some `provides` in the verified
//!   manifest set must pin the same artifact from the same crate at a
//!   version inside the range.
//! - `declares` is an edge that is *not* pinned locally: it is checked
//!   against the registry snapshot only.
//! - Blank lines and `#` comments are ignored.
//!
//! The `MAV2` additions:
//!
//! ```text
//! requires <crate>@<range> artifact <path> by <consumer-id>
//! conforms-to <crate>@<range> artifact <path> [schema <schema-id>]
//! mirrors <crate>@<range> artifact <path> [schema <schema-id>]
//! tree <name> root=<relpath> files=<N> sha256=<64 hex>
//! ```
//!
//! Every parse failure is a typed [`ManifestError`] carrying the line number
//! of the offending directive.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::ManifestError;
use crate::version::{Version, VersionReq};

/// The magic line that opens every `MAV1` manifest.
pub const MAGIC: &str = "MAV1";

/// The magic line that opens every `MAV2` manifest.
pub const MAGIC_V2: &str = "MAV2";

/// The schema id of this manifest format.
pub const MANIFEST_SCHEMA: &str = "manifest-audit-verifier/manifest/v1";

/// Which grammar a manifest was written in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ManifestFormat {
    /// The frozen `MAV1` grammar.
    V1,
    /// The `MAV2` grammar: `MAV1` plus trees, consumers and relations.
    V2,
}

impl ManifestFormat {
    /// The magic line of this format.
    pub fn magic(self) -> &'static str {
        match self {
            ManifestFormat::V1 => MAGIC,
            ManifestFormat::V2 => MAGIC_V2,
        }
    }

    /// The stable name of this format.
    pub fn as_str(self) -> &'static str {
        match self {
            ManifestFormat::V1 => "MAV1",
            ManifestFormat::V2 => "MAV2",
        }
    }
}

/// The crate a manifest is about.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Subject {
    /// Crate name.
    pub crate_name: String,
    /// Crate version.
    pub version: Version,
}

/// A pinned local artifact.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Provides {
    /// The crate that produced the artifact.
    pub crate_name: String,
    /// The exact version that produced it.
    pub version: Version,
    /// Path of the artifact, relative to the manifest root.
    pub artifact: String,
    /// The declared SHA-256 digest of the artifact bytes.
    pub digest: [u8; 32],
    /// The schema id of the artifact.
    pub schema: String,
    /// Line number of the directive.
    pub line: u32,
}

/// A consumption edge that must be satisfied by a local pin.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Requirement {
    /// The crate the artifact is required from.
    pub crate_name: String,
    /// The accepted version range.
    pub range: VersionReq,
    /// Path of the artifact, relative to the manifest root.
    pub artifact: String,
    /// The consuming crate, when the manifest names one (`MAV2` only).
    ///
    /// This field is documentation: it changes nothing about what the
    /// edge means or how it is checked.
    pub consumer: Option<String>,
    /// Line number of the directive.
    pub line: u32,
}

/// A declared edge that is not pinned locally.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Declaration {
    /// The crate the artifact is declared from.
    pub crate_name: String,
    /// The accepted version range.
    pub range: VersionReq,
    /// Path of the artifact, relative to the manifest root.
    pub artifact: String,
    /// Line number of the directive.
    pub line: u32,
}

/// The kind of a shape-level relation edge (`MAV2` only).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RelationKind {
    /// The consumer conforms to the shape of the named artifact.
    ConformsTo,
    /// The consumer mirrors the layout of the named artifact.
    Mirrors,
}

impl RelationKind {
    /// The stable keyword of this relation kind.
    pub fn as_str(self) -> &'static str {
        match self {
            RelationKind::ConformsTo => "conforms-to",
            RelationKind::Mirrors => "mirrors",
        }
    }
}

/// A shape-level relation edge (`MAV2` only).
///
/// A relation edge records a coupling by *shape*, not by bytes: the
/// consumer implements the same record layout as the named artifact
/// without reading that artifact's bytes. No local pin is required.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Relation {
    /// Which relation this is.
    pub kind: RelationKind,
    /// The crate the named artifact comes from.
    pub crate_name: String,
    /// The accepted version range.
    pub range: VersionReq,
    /// Path of the artifact, relative to the manifest root.
    pub artifact: String,
    /// The schema the relation is stated against, when the manifest
    /// names one.
    pub schema: Option<String>,
    /// Line number of the directive.
    pub line: u32,
}

/// A pinned directory tree (`MAV2` only).
///
/// A tree digest covers every file under a directory with one number, so
/// a corpus of hundreds of files can be pinned with one line.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tree {
    /// The name of the tree, unique within the manifest.
    pub name: String,
    /// The directory the tree is rooted at, relative to the manifest
    /// root.
    pub root: String,
    /// How many files the tree is declared to hold.
    pub files: u64,
    /// The declared tree digest.
    pub digest: [u8; 32],
    /// Line number of the directive.
    pub line: u32,
}

/// A parsed manifest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Manifest {
    /// Which grammar the manifest was written in.
    pub format: ManifestFormat,
    /// The crate this manifest describes.
    pub subject: Subject,
    /// The schema id of this manifest document.
    pub schema: String,
    /// When the manifest was generated, in milliseconds since the Unix
    /// epoch.
    pub generated_ms: u64,
    /// Pinned local artifacts.
    pub provides: Vec<Provides>,
    /// Consumption edges satisfied by local pins.
    pub requires: Vec<Requirement>,
    /// Declared edges that are not pinned locally.
    pub declares: Vec<Declaration>,
    /// Shape-level relation edges.
    pub relations: Vec<Relation>,
    /// Pinned directory trees.
    pub trees: Vec<Tree>,
}

/// Parse a `MAV1` or `MAV2` manifest.
///
/// # Errors
///
/// Returns [`ManifestError`] with the line number of the offending
/// directive for any malformed input.
pub fn parse_manifest(text: &str) -> Result<Manifest, ManifestError> {
    if text.is_empty() {
        return Err(ManifestError::Empty);
    }
    let segments: Vec<&str> = text.split('\n').collect();
    if !text.ends_with('\n') {
        // The last segment is an unterminated line.
        return Err(ManifestError::MissingTrailingNewline {
            line: segments.len() as u32,
        });
    }

    let mut subject: Option<Subject> = None;
    let mut schema: Option<String> = None;
    let mut generated_ms: Option<u64> = None;
    let mut provides: Vec<Provides> = Vec::new();
    let mut requires: Vec<Requirement> = Vec::new();
    let mut declares: Vec<Declaration> = Vec::new();
    let mut relations: Vec<Relation> = Vec::new();
    let mut trees: Vec<Tree> = Vec::new();
    let mut pinned: Vec<String> = Vec::new();
    let mut magic_seen = false;
    let mut format = ManifestFormat::V1;

    for (index, raw) in segments.iter().enumerate() {
        let line = (index + 1) as u32;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !magic_seen {
            if trimmed == MAGIC {
                format = ManifestFormat::V1;
            } else if trimmed == MAGIC_V2 {
                format = ManifestFormat::V2;
            } else {
                return Err(ManifestError::BadMagic {
                    line,
                    found: trimmed.to_string(),
                });
            }
            magic_seen = true;
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        match tokens[0] {
            "manifest" => {
                expect_len(&tokens, 2, line, "manifest <crate>@<version>")?;
                if subject.is_some() {
                    return Err(ManifestError::DuplicateField {
                        line,
                        field: "manifest".to_string(),
                    });
                }
                subject = Some(Subject {
                    crate_name: parse_crate_name(tokens[1], line)?,
                    version: parse_version(tokens[1], line)?,
                });
            }
            "schema" => {
                expect_len(&tokens, 2, line, "schema <schema-id>")?;
                if schema.is_some() {
                    return Err(ManifestError::DuplicateField {
                        line,
                        field: "schema".to_string(),
                    });
                }
                schema = Some(parse_schema_id(tokens[1], line)?);
            }
            "generated_ms" => {
                expect_len(&tokens, 2, line, "generated_ms <milliseconds>")?;
                if generated_ms.is_some() {
                    return Err(ManifestError::DuplicateField {
                        line,
                        field: "generated_ms".to_string(),
                    });
                }
                generated_ms =
                    Some(
                        tokens[1]
                            .parse::<u64>()
                            .map_err(|_| ManifestError::BadTimestamp {
                                line,
                                value: tokens[1].to_string(),
                            })?,
                    );
            }
            "provides" => {
                expect_len(&tokens, 8, line, PROVIDES_SHAPE)?;
                expect_word(&tokens, 2, "artifact", line)?;
                expect_word(&tokens, 4, "sha256", line)?;
                expect_word(&tokens, 6, "schema", line)?;
                let artifact = parse_artifact_path(tokens[3], line)?;
                if pinned.iter().any(|p| p == &artifact) {
                    return Err(ManifestError::DuplicateArtifact { line, artifact });
                }
                pinned.push(artifact.clone());
                provides.push(Provides {
                    crate_name: parse_crate_name(tokens[1], line)?,
                    version: parse_version(tokens[1], line)?,
                    artifact,
                    digest: parse_digest(tokens[5], line)?,
                    schema: parse_schema_id(tokens[7], line)?,
                    line,
                });
            }
            "requires" | "declares" => {
                let mut consumer: Option<String> = None;
                if tokens.len() < 4 {
                    return Err(ManifestError::MissingField {
                        line,
                        field: REQUIRES_SHAPE.to_string(),
                    });
                }
                if tokens.len() > 4 {
                    // The only field MAV2 adds to an edge is the optional
                    // consumer on a requires edge.
                    if tokens[0] == "requires" && tokens[4] == "by" {
                        if format == ManifestFormat::V1 {
                            return Err(ManifestError::RequiresMav2 {
                                line,
                                feature: "the consumer field".to_string(),
                            });
                        }
                        if tokens.len() < 6 {
                            return Err(ManifestError::MissingField {
                                line,
                                field: "by <consumer-id>".to_string(),
                            });
                        }
                        if tokens.len() > 6 {
                            return Err(ManifestError::UnknownField {
                                line,
                                field: tokens[6].to_string(),
                            });
                        }
                        consumer = Some(parse_consumer(tokens[5], line)?);
                    } else {
                        return Err(ManifestError::UnknownField {
                            line,
                            field: tokens[4].to_string(),
                        });
                    }
                }
                expect_word(&tokens, 2, "artifact", line)?;
                let edge = Edge {
                    crate_name: parse_crate_name(tokens[1], line)?,
                    range: parse_range(tokens[1], line)?,
                    artifact: parse_artifact_path(tokens[3], line)?,
                    line,
                };
                if tokens[0] == "requires" {
                    requires.push(Requirement {
                        crate_name: edge.crate_name,
                        range: edge.range,
                        artifact: edge.artifact,
                        consumer,
                        line: edge.line,
                    });
                } else {
                    declares.push(Declaration {
                        crate_name: edge.crate_name,
                        range: edge.range,
                        artifact: edge.artifact,
                        line: edge.line,
                    });
                }
            }
            "conforms-to" | "mirrors" => {
                if format == ManifestFormat::V1 {
                    return Err(ManifestError::RequiresMav2 {
                        line,
                        feature: tokens[0].to_string(),
                    });
                }
                if tokens.len() < 4 {
                    return Err(ManifestError::MissingField {
                        line,
                        field: RELATION_SHAPE.to_string(),
                    });
                }
                expect_word(&tokens, 2, "artifact", line)?;
                let mut relation_schema: Option<String> = None;
                if tokens.len() == 6 {
                    expect_word(&tokens, 4, "schema", line)?;
                    relation_schema = Some(parse_schema_id(tokens[5], line)?);
                } else if tokens.len() != 4 {
                    return Err(ManifestError::UnknownField {
                        line,
                        field: tokens[4].to_string(),
                    });
                }
                relations.push(Relation {
                    kind: if tokens[0] == "conforms-to" {
                        RelationKind::ConformsTo
                    } else {
                        RelationKind::Mirrors
                    },
                    crate_name: parse_crate_name(tokens[1], line)?,
                    range: parse_range(tokens[1], line)?,
                    artifact: parse_artifact_path(tokens[3], line)?,
                    schema: relation_schema,
                    line,
                });
            }
            "tree" => {
                if format == ManifestFormat::V1 {
                    return Err(ManifestError::RequiresMav2 {
                        line,
                        feature: "tree".to_string(),
                    });
                }
                expect_len(&tokens, 5, line, TREE_SHAPE)?;
                let name = parse_tree_name(tokens[1], line)?;
                if trees.iter().any(|t| t.name == name) {
                    return Err(ManifestError::DuplicateField {
                        line,
                        field: "tree".to_string(),
                    });
                }
                let root = parse_tree_root(field_value(tokens[2], "root", line)?, line)?;
                let files_text = field_value(tokens[3], "files", line)?;
                let files =
                    files_text
                        .parse::<u64>()
                        .map_err(|_| ManifestError::BadTreeFileCount {
                            line,
                            value: files_text.to_string(),
                        })?;
                let digest = parse_digest(field_value(tokens[4], "sha256", line)?, line)?;
                trees.push(Tree {
                    name,
                    root,
                    files,
                    digest,
                    line,
                });
            }
            other => {
                return Err(ManifestError::UnknownDirective {
                    line,
                    token: other.to_string(),
                })
            }
        }
    }

    let subject = subject.ok_or(ManifestError::MissingField {
        line: 1,
        field: "manifest".to_string(),
    })?;
    let generated_ms = generated_ms.ok_or(ManifestError::MissingField {
        line: 1,
        field: "generated_ms".to_string(),
    })?;
    let schema = schema.ok_or(ManifestError::MissingField {
        line: 1,
        field: "schema".to_string(),
    })?;

    Ok(Manifest {
        format,
        subject,
        schema,
        generated_ms,
        provides,
        requires,
        declares,
        relations,
        trees,
    })
}

/// The canonical directive text of a `requires` edge.
///
/// The consumer field is part of the text when the edge carries one, so
/// an edge round-trips through the parser unchanged.
pub fn render_requirement(requirement: &Requirement) -> String {
    let mut out = alloc::format!(
        "requires {}@{} artifact {}",
        requirement.crate_name,
        requirement.range.to_compact_text(),
        requirement.artifact
    );
    if let Some(consumer) = &requirement.consumer {
        out.push_str(" by ");
        out.push_str(consumer);
    }
    out
}

/// The canonical directive text of a `declares` edge.
pub fn render_declaration(declaration: &Declaration) -> String {
    alloc::format!(
        "declares {}@{} artifact {}",
        declaration.crate_name,
        declaration.range.to_compact_text(),
        declaration.artifact
    )
}

/// The canonical directive text of a relation edge.
pub fn render_relation(relation: &Relation) -> String {
    let mut out = alloc::format!(
        "{} {}@{} artifact {}",
        relation.kind.as_str(),
        relation.crate_name,
        relation.range.to_compact_text(),
        relation.artifact
    );
    if let Some(schema) = &relation.schema {
        out.push_str(" schema ");
        out.push_str(schema);
    }
    out
}

/// The canonical directive text of a `tree` directive.
pub fn render_tree(tree: &Tree) -> String {
    alloc::format!(
        "tree {} root={} files={} sha256={}",
        tree.name,
        tree.root,
        tree.files,
        crate::tree::hex(&tree.digest)
    )
}

const PROVIDES_SHAPE: &str =
    "provides <crate>@<version> artifact <path> sha256 <64 hex> schema <schema-id>";
const REQUIRES_SHAPE: &str = "requires <crate>@<range> artifact <path>";
const RELATION_SHAPE: &str = "<crate>@<range> artifact <path> [schema <schema-id>]";
const TREE_SHAPE: &str = "tree <name> root=<relpath> files=<N> sha256=<64 hex>";

struct Edge {
    crate_name: String,
    range: VersionReq,
    artifact: String,
    line: u32,
}

fn expect_len(tokens: &[&str], want: usize, line: u32, shape: &str) -> Result<(), ManifestError> {
    if tokens.len() < want {
        return Err(ManifestError::MissingField {
            line,
            field: shape.to_string(),
        });
    }
    if tokens.len() > want {
        return Err(ManifestError::UnknownField {
            line,
            field: tokens[want].to_string(),
        });
    }
    Ok(())
}

fn expect_word(tokens: &[&str], at: usize, word: &str, line: u32) -> Result<(), ManifestError> {
    if tokens[at] != word {
        return Err(ManifestError::UnknownField {
            line,
            field: tokens[at].to_string(),
        });
    }
    Ok(())
}

/// The value of a `key=value` field.
fn field_value<'a>(token: &'a str, key: &str, line: u32) -> Result<&'a str, ManifestError> {
    let prefix = alloc::format!("{key}=");
    match token.strip_prefix(&prefix) {
        Some(value) => Ok(value),
        None => Err(ManifestError::UnknownField {
            line,
            field: token.to_string(),
        }),
    }
}

/// Split a `<crate>@<version>` token and validate the crate name.
fn parse_crate_name(token: &str, line: u32) -> Result<String, ManifestError> {
    let (name, _) = token
        .split_once('@')
        .ok_or_else(|| ManifestError::MissingField {
            line,
            field: "<crate>@<version>".to_string(),
        })?;
    if name.is_empty() || name.len() > 64 {
        return Err(ManifestError::BadCrateName {
            line,
            value: name.to_string(),
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ManifestError::BadCrateName {
            line,
            value: name.to_string(),
        });
    }
    Ok(name.to_string())
}

/// Parse the version part of a `<crate>@<version>` token.
fn parse_version(token: &str, line: u32) -> Result<Version, ManifestError> {
    let (_, rest) = token
        .split_once('@')
        .ok_or_else(|| ManifestError::MissingField {
            line,
            field: "<crate>@<version>".to_string(),
        })?;
    Version::parse(rest).map_err(|_| ManifestError::BadVersion {
        line,
        value: rest.to_string(),
    })
}

/// Parse the version-range part of a `<crate>@<range>` token.
fn parse_range(token: &str, line: u32) -> Result<VersionReq, ManifestError> {
    let (_, rest) = token
        .split_once('@')
        .ok_or_else(|| ManifestError::MissingField {
            line,
            field: "<crate>@<range>".to_string(),
        })?;
    VersionReq::parse(rest).map_err(|_| ManifestError::BadVersionRange {
        line,
        value: rest.to_string(),
    })
}

fn parse_digest(token: &str, line: u32) -> Result<[u8; 32], ManifestError> {
    if token.len() != 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(ManifestError::BadDigest {
            line,
            value: token.to_string(),
        });
    }
    let mut out = [0u8; 32];
    for (i, chunk) in token.as_bytes().chunks(2).enumerate() {
        out[i] = hex_val(chunk[0]) * 16 + hex_val(chunk[1]);
    }
    Ok(out)
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0,
    }
}

/// A schema id is `<namespace>/<kind>/v<n>`.
fn parse_schema_id(token: &str, line: u32) -> Result<String, ManifestError> {
    let parts: Vec<&str> = token.split('/').collect();
    let ok = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    let version_part = parts.get(2).map(|p| p.starts_with('v')).unwrap_or(false);
    if !ok || !version_part {
        return Err(ManifestError::BadSchemaId {
            line,
            value: token.to_string(),
        });
    }
    Ok(token.to_string())
}

/// An artifact path is a relative path with no `..` segment.
fn parse_artifact_path(token: &str, line: u32) -> Result<String, ManifestError> {
    let ok = !token.is_empty()
        && !token.starts_with('/')
        && !token.contains("..")
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'/');
    if !ok {
        return Err(ManifestError::BadArtifactPath {
            line,
            value: token.to_string(),
        });
    }
    Ok(token.to_string())
}

/// A consumer id is a free-form token: no whitespace, no control
/// characters.
fn parse_consumer(token: &str, line: u32) -> Result<String, ManifestError> {
    let ok = !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| !b.is_ascii_whitespace() && !b.is_ascii_control());
    if !ok {
        return Err(ManifestError::BadConsumer {
            line,
            value: token.to_string(),
        });
    }
    Ok(token.to_string())
}

/// A tree name is an identifier.
fn parse_tree_name(token: &str, line: u32) -> Result<String, ManifestError> {
    let ok = !token.is_empty()
        && token.len() <= 64
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        return Err(ManifestError::BadTreeName {
            line,
            value: token.to_string(),
        });
    }
    Ok(token.to_string())
}

/// A tree root is a safe relative directory path.
fn parse_tree_root(token: &str, line: u32) -> Result<String, ManifestError> {
    let ok = !token.is_empty()
        && !token.starts_with('/')
        && !token.contains("..")
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'/');
    if !ok {
        return Err(ManifestError::BadTreeRoot {
            line,
            value: token.to_string(),
        });
    }
    Ok(token.to_string())
}
