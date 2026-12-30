//! The checks.
//!
//! Five things get checked, and each one answers a different question a
//! reader of a reproducibility manifest would ask:
//!
//! 1. **Schema and rule validity** — done by the parser
//!    ([`crate::manifest::parse_manifest`]): a malformed manifest never
//!    reaches the checks, and the parser says which line was wrong.
//! 2. **Local evidence** — for every pinned artifact, the file must exist
//!    under the manifest root and its SHA-256 must equal the declared
//!    digest. A mismatch names the exact record: the manifest, the line,
//!    the crate, the artifact, the expected digest, the actual digest and
//!    the actual byte length.
//! 3. **Tree evidence** (MAV2) — for every pinned tree, the directory must
//!    exist, every file under it must be readable, and the fold over the
//!    files must equal the declared tree digest.
//! 4. **Registry agreement** — every pinned version must exist in the
//!    registry snapshot, and every declared range must be satisfiable by
//!    some published version. The snapshot is a file the caller supplies;
//!    this crate performs no network access.
//! 5. **Cross-crate consistency** — every `requires` edge must be matched
//!    by a `provides` record for the same crate and artifact, at a version
//!    inside the declared range. An edge with no matching record, or one
//!    whose only records fall outside the range, is an error.
//!
//! A [`Report`] collects the findings; [`Report::text`] renders them in a
//! stable order and [`Report::digest`] fingerprints that rendering.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::manifest::Manifest;
use crate::registry::Registry;
use crate::report::{Finding, FindingCode, Report, Severity};
use crate::sha256::sha256;
use crate::tree::tree_digest;
use crate::version::VersionReq;

/// A failure to read an artifact file.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ArtifactError {
    /// The file does not exist.
    NotFound,
    /// The file exists but could not be read.
    Io(String),
    /// The source cannot list directories at all.
    ///
    /// Sources that cannot enumerate a tree cannot verify a `MAV2`
    /// `tree` record; the verifier says so rather than passing the
    /// record unchecked.
    Unsupported,
}

/// A source of artifact bytes.
///
/// The core never touches a filesystem directly: the host program supplies
/// the bytes. That keeps the checks usable over a real directory, over an
/// in-memory map in a test, or over anything else.
pub trait ArtifactSource {
    /// Read the bytes of `path`, resolved against `root`.
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::NotFound`] when the artifact is absent and
    /// [`ArtifactError::Io`] when it could not be read.
    fn read(&self, root: &str, path: &str) -> Result<Vec<u8>, ArtifactError>;

    /// List the files under the directory `path`, resolved against
    /// `root`.
    ///
    /// The returned paths are relative to `path` and use `/` as the
    /// separator. The order does not matter: the tree digest sorts before
    /// it folds.
    ///
    /// The default implementation reports [`ArtifactError::Unsupported`],
    /// so a source that only serves single files still compiles.
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::NotFound`] when the directory is absent,
    /// [`ArtifactError::Io`] when it could not be listed and
    /// [`ArtifactError::Unsupported`] when the source cannot list
    /// directories at all.
    fn list_dir(&self, _root: &str, _path: &str) -> Result<Vec<String>, ArtifactError> {
        Err(ArtifactError::Unsupported)
    }
}

/// One manifest in the set under verification.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ManifestEntry {
    /// A label for this manifest in reports (usually its path).
    pub label: String,
    /// The directory that artifact paths are resolved against.
    pub root: String,
    /// The parsed manifest.
    pub manifest: Manifest,
}

/// Everything the checks need.
pub struct VerifyInput<'a> {
    /// The manifests to verify, as one set.
    pub entries: &'a [ManifestEntry],
    /// The registry snapshot, when one is available.
    pub registry: Option<&'a Registry>,
    /// Where artifact bytes come from.
    pub source: &'a dyn ArtifactSource,
}

/// Run every check and collect the findings.
///
/// # Errors
///
/// This function does not fail: every problem is a finding in the returned
/// [`Report`]. Malformed manifests are rejected earlier, by the parser.
pub fn verify(input: &VerifyInput<'_>) -> Report {
    let mut findings: Vec<Finding> = Vec::new();

    for entry in input.entries {
        for pin in &entry.manifest.provides {
            check_pin(entry, pin, input, &mut findings);
        }
    }

    for entry in input.entries {
        for tree in &entry.manifest.trees {
            check_tree(entry, tree, input, &mut findings);
        }
    }

    for entry in input.entries {
        for requirement in &entry.manifest.requires {
            check_requirement(entry, requirement, input, &mut findings);
        }
        for declaration in &entry.manifest.declares {
            check_declaration(entry, declaration, input, &mut findings);
        }
        for relation in &entry.manifest.relations {
            check_relation(entry, relation, input, &mut findings);
        }
    }

    check_orphan_pins(input, &mut findings);

    Report::new(input.entries, findings)
}

fn check_pin(
    entry: &ManifestEntry,
    pin: &crate::manifest::Provides,
    input: &VerifyInput<'_>,
    findings: &mut Vec<Finding>,
) {
    let bytes = match input.source.read(&entry.root, &pin.artifact) {
        Ok(bytes) => bytes,
        Err(ArtifactError::NotFound) => {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::MissingFile,
                entry,
                pin.line,
                pin,
                alloc::format!("file not found: {}", pin.artifact),
            ));
            return;
        }
        Err(ArtifactError::Io(detail)) => {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::UnreadableFile,
                entry,
                pin.line,
                pin,
                alloc::format!("cannot read {}: {}", pin.artifact, detail),
            ));
            return;
        }
        Err(ArtifactError::Unsupported) => {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::UnreadableFile,
                entry,
                pin.line,
                pin,
                alloc::format!("cannot read {}: source is unsupported", pin.artifact),
            ));
            return;
        }
    };

    let actual = sha256(&bytes);
    if actual != pin.digest {
        findings.push(Finding::new(
            Severity::Error,
            FindingCode::DigestMismatch,
            entry,
            pin.line,
            pin,
            alloc::format!(
                "expected sha256 {} but {} hashes to {} ({} bytes)",
                hex(&pin.digest),
                pin.artifact,
                hex(&actual),
                bytes.len()
            ),
        ));
    }

    if let Some(registry) = input.registry {
        if !registry.has_version(&pin.crate_name, &pin.version) {
            let published = registry.versions_of(&pin.crate_name);
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::VersionNotPublished,
                entry,
                pin.line,
                pin,
                alloc::format!(
                    "{} {} is not in the registry snapshot (published: {})",
                    pin.crate_name,
                    pin.version,
                    format_versions(&published)
                ),
            ));
        }
    }
}

/// Check a pinned directory tree (MAV2).
fn check_tree(
    entry: &ManifestEntry,
    tree: &crate::manifest::Tree,
    input: &VerifyInput<'_>,
    findings: &mut Vec<Finding>,
) {
    let listing = match input.source.list_dir(&entry.root, &tree.root) {
        Ok(listing) => listing,
        Err(ArtifactError::NotFound) => {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::MissingTree,
                entry,
                tree.line,
                tree,
                alloc::format!("tree {}: directory not found: {}", tree.name, tree.root),
            ));
            return;
        }
        Err(ArtifactError::Io(detail)) => {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::UnreadableTree,
                entry,
                tree.line,
                tree,
                alloc::format!("tree {}: cannot list {}: {}", tree.name, tree.root, detail),
            ));
            return;
        }
        Err(ArtifactError::Unsupported) => {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::UnverifiableTree,
                entry,
                tree.line,
                tree,
                alloc::format!(
                    "tree {}: cannot verify {}: the artifact source cannot list directories",
                    tree.name,
                    tree.root
                ),
            ));
            return;
        }
    };

    let mut pairs: Vec<(String, [u8; 32])> = Vec::new();
    for relative in &listing {
        let full = if tree.root.is_empty() {
            relative.clone()
        } else {
            alloc::format!("{}/{}", tree.root, relative)
        };
        match input.source.read(&entry.root, &full) {
            Ok(bytes) => pairs.push((relative.clone(), sha256(&bytes))),
            Err(_) => {
                findings.push(Finding::new(
                    Severity::Error,
                    FindingCode::UnreadableTree,
                    entry,
                    tree.line,
                    tree,
                    alloc::format!("tree {}: cannot read tree file: {}", tree.name, full),
                ));
                return;
            }
        }
    }

    let actual = tree_digest(&pairs);
    if actual != tree.digest {
        findings.push(Finding::new(
            Severity::Error,
            FindingCode::TreeDigestMismatch,
            entry,
            tree.line,
            tree,
            alloc::format!(
                "expected sha256 {} but tree {} under {} hashes to {} ({} files)",
                hex(&tree.digest),
                tree.name,
                tree.root,
                hex(&actual),
                pairs.len()
            ),
        ));
    }
    if pairs.len() as u64 != tree.files {
        findings.push(Finding::new(
            Severity::Error,
            FindingCode::TreeFileCountMismatch,
            entry,
            tree.line,
            tree,
            alloc::format!(
                "expected {} files but tree {} under {} holds {} files",
                tree.files,
                tree.name,
                tree.root,
                pairs.len()
            ),
        ));
    }
}

fn check_requirement(
    entry: &ManifestEntry,
    requirement: &crate::manifest::Requirement,
    input: &VerifyInput<'_>,
    findings: &mut Vec<Finding>,
) {
    // Every `provides` record in the set that pins the same crate and
    // artifact is a candidate for satisfying this edge.
    let mut candidates: Vec<&crate::manifest::Provides> = Vec::new();
    for other in input.entries {
        for pin in &other.manifest.provides {
            if pin.crate_name == requirement.crate_name && pin.artifact == requirement.artifact {
                candidates.push(pin);
            }
        }
    }

    if candidates.is_empty() {
        findings.push(Finding::new(
            Severity::Error,
            FindingCode::RequirementUnsatisfied,
            entry,
            requirement.line,
            requirement,
            alloc::format!(
                "no provides record for {} artifact {}",
                requirement.crate_name,
                requirement.artifact
            ),
        ));
    } else if !candidates
        .iter()
        .any(|pin| requirement.range.matches(&pin.version))
    {
        let mut seen: Vec<String> = Vec::new();
        for pin in &candidates {
            let text = pin.version.to_text();
            if !seen.contains(&text) {
                seen.push(text);
            }
        }
        findings.push(Finding::new(
            Severity::Error,
            FindingCode::RequirementOutOfRange,
            entry,
            requirement.line,
            requirement,
            alloc::format!(
                "requires {} {} but the only pinned version(s) are {}",
                requirement.crate_name,
                requirement.range.to_text(),
                seen.join(", ")
            ),
        ));
    } else if let Some(registry) = input.registry {
        if registry.knows_crate(&requirement.crate_name)
            && !registry.satisfies(&requirement.crate_name, &requirement.range)
        {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::RequirementVersionUnpublished,
                entry,
                requirement.line,
                requirement,
                alloc::format!(
                    "no published version of {} satisfies {}",
                    requirement.crate_name,
                    requirement.range.to_text()
                ),
            ));
        }
    }
}

fn check_declaration(
    entry: &ManifestEntry,
    declaration: &crate::manifest::Declaration,
    input: &VerifyInput<'_>,
    findings: &mut Vec<Finding>,
) {
    let Some(registry) = input.registry else {
        return;
    };
    if !registry.knows_crate(&declaration.crate_name) {
        findings.push(Finding::new(
            Severity::Error,
            FindingCode::DeclaredCrateUnknown,
            entry,
            declaration.line,
            declaration,
            alloc::format!("{} is not in the registry snapshot", declaration.crate_name),
        ));
        return;
    }
    if !registry.satisfies(&declaration.crate_name, &declaration.range) {
        findings.push(Finding::new(
            Severity::Error,
            FindingCode::DeclaredVersionUnpublished,
            entry,
            declaration.line,
            declaration,
            alloc::format!(
                "no published version of {} satisfies {}",
                declaration.crate_name,
                declaration.range.to_text()
            ),
        ));
    }
}

/// Check a shape-level relation edge (MAV2).
///
/// A relation edge needs no local bytes: it states a coupling by shape.
/// What it does need is a published crate on the other side, and — when
/// the manifest names a schema and the artifact is also pinned locally —
/// that the pinned artifact carries that schema.
fn check_relation(
    entry: &ManifestEntry,
    relation: &crate::manifest::Relation,
    input: &VerifyInput<'_>,
    findings: &mut Vec<Finding>,
) {
    if let Some(registry) = input.registry {
        if !registry.knows_crate(&relation.crate_name) {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::RelationCrateUnknown,
                entry,
                relation.line,
                relation,
                alloc::format!("{} is not in the registry snapshot", relation.crate_name),
            ));
        } else if !registry.satisfies(&relation.crate_name, &relation.range) {
            findings.push(Finding::new(
                Severity::Error,
                FindingCode::RelationVersionUnpublished,
                entry,
                relation.line,
                relation,
                alloc::format!(
                    "no published version of {} satisfies {}",
                    relation.crate_name,
                    relation.range.to_text()
                ),
            ));
        }
    }

    let Some(expected) = &relation.schema else {
        return;
    };
    for other in input.entries {
        for pin in &other.manifest.provides {
            if pin.crate_name == relation.crate_name
                && pin.artifact == relation.artifact
                && &pin.schema != expected
            {
                findings.push(Finding::new(
                    Severity::Error,
                    FindingCode::RelationSchemaMismatch,
                    entry,
                    relation.line,
                    relation,
                    alloc::format!(
                        "{} claims schema {} but the pinned artifact carries {}",
                        relation.artifact,
                        expected,
                        pin.schema
                    ),
                ));
            }
        }
    }
}

/// A pinned artifact that no edge consumes is worth reporting, but it is
/// not a failure: it may be the artifact a reader is meant to inspect.
fn check_orphan_pins(input: &VerifyInput<'_>, findings: &mut Vec<Finding>) {
    for entry in input.entries {
        for pin in &entry.manifest.provides {
            let mut used = false;
            for other in input.entries {
                for requirement in &other.manifest.requires {
                    if requirement.crate_name == pin.crate_name
                        && requirement.artifact == pin.artifact
                    {
                        used = true;
                    }
                }
                for declaration in &other.manifest.declares {
                    if declaration.crate_name == pin.crate_name
                        && declaration.artifact == pin.artifact
                    {
                        used = true;
                    }
                }
                for relation in &other.manifest.relations {
                    if relation.crate_name == pin.crate_name && relation.artifact == pin.artifact {
                        used = true;
                    }
                }
            }
            if !used {
                findings.push(Finding::new(
                    Severity::Warning,
                    FindingCode::UnconsumedPin,
                    entry,
                    pin.line,
                    pin,
                    alloc::format!(
                        "{} artifact {} is pinned but not consumed by any edge",
                        pin.crate_name,
                        pin.artifact
                    ),
                ));
            }
        }
    }
}

fn format_versions(versions: &[crate::version::Version]) -> String {
    if versions.is_empty() {
        return "none".to_string();
    }
    let mut out = String::new();
    for (i, v) in versions.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&v.to_text());
    }
    out
}

fn hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// A convenience for callers that only want "does this satisfy the range".
pub fn range_matches(range: &VersionReq, version: &crate::version::Version) -> bool {
    range.matches(version)
}
