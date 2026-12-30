//! The report.
//!
//! A report is a list of findings plus a fingerprint of the list. The
//! rendering is canonical: findings are sorted by manifest, then line, then
//! code, so the same inputs always produce the same bytes and the same
//! digest — in debug and in release builds alike.
//!
//! Two report renderings exist:
//!
//! - `MAV-REPORT-1` — the rendering of a set that contains only `MAV1`
//!   manifests. It is byte-for-byte what 0.1.0 produced.
//! - `MAV-REPORT-2` — the rendering of a set that contains at least one
//!   `MAV2` manifest. It adds the edge records (with their consumer
//!   fields), the relation edges and the pinned trees to every manifest.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::manifest::ManifestFormat;
use crate::sha256::sha256;
use crate::verify::ManifestEntry;

/// How serious a finding is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    /// The manifest set does not prove what it claims.
    Error,
    /// Something worth reading, but not a failure.
    Warning,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

/// What kind of problem a finding describes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FindingCode {
    /// A pinned artifact file does not exist.
    MissingFile,
    /// A pinned artifact file could not be read.
    UnreadableFile,
    /// A pinned artifact file does not hash to the declared digest.
    DigestMismatch,
    /// A pinned version is not in the registry snapshot.
    VersionNotPublished,
    /// A `requires` edge has no matching `provides` record.
    RequirementUnsatisfied,
    /// A `requires` edge is matched only by versions outside its range.
    RequirementOutOfRange,
    /// No published version satisfies a `requires` range.
    RequirementVersionUnpublished,
    /// A `declares` edge names a crate the snapshot does not know.
    DeclaredCrateUnknown,
    /// No published version satisfies a `declares` range.
    DeclaredVersionUnpublished,
    /// A pinned artifact is not consumed by any edge.
    UnconsumedPin,
    /// A pinned tree directory does not exist.
    MissingTree,
    /// A pinned tree directory could not be listed or read.
    UnreadableTree,
    /// A pinned tree cannot be verified by the artifact source.
    UnverifiableTree,
    /// A pinned tree does not hash to the declared tree digest.
    TreeDigestMismatch,
    /// A pinned tree holds a different number of files than declared.
    TreeFileCountMismatch,
    /// A relation edge names a crate the snapshot does not know.
    RelationCrateUnknown,
    /// No published version satisfies a relation edge's range.
    RelationVersionUnpublished,
    /// A relation edge's schema disagrees with the pinned artifact.
    RelationSchemaMismatch,
}

impl FindingCode {
    /// The stable machine-readable name of this code.
    pub fn as_str(self) -> &'static str {
        match self {
            FindingCode::MissingFile => "MISSING-FILE",
            FindingCode::UnreadableFile => "UNREADABLE-FILE",
            FindingCode::DigestMismatch => "DIGEST-MISMATCH",
            FindingCode::VersionNotPublished => "VERSION-NOT-PUBLISHED",
            FindingCode::RequirementUnsatisfied => "REQUIREMENT-UNSATISFIED",
            FindingCode::RequirementOutOfRange => "REQUIREMENT-OUT-OF-RANGE",
            FindingCode::RequirementVersionUnpublished => "REQUIREMENT-VERSION-UNPUBLISHED",
            FindingCode::DeclaredCrateUnknown => "DECLARED-CRATE-UNKNOWN",
            FindingCode::DeclaredVersionUnpublished => "DECLARED-VERSION-UNPUBLISHED",
            FindingCode::UnconsumedPin => "UNCONSUMED-PIN",
            FindingCode::MissingTree => "MISSING-TREE",
            FindingCode::UnreadableTree => "UNREADABLE-TREE",
            FindingCode::UnverifiableTree => "UNVERIFIABLE-TREE",
            FindingCode::TreeDigestMismatch => "TREE-DIGEST-MISMATCH",
            FindingCode::TreeFileCountMismatch => "TREE-FILE-COUNT-MISMATCH",
            FindingCode::RelationCrateUnknown => "RELATION-CRATE-UNKNOWN",
            FindingCode::RelationVersionUnpublished => "RELATION-VERSION-UNPUBLISHED",
            FindingCode::RelationSchemaMismatch => "RELATION-SCHEMA-MISMATCH",
        }
    }
}

/// One problem, tied to the record that caused it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Finding {
    /// How serious the finding is.
    pub severity: Severity,
    /// What kind of problem it is.
    pub code: FindingCode,
    /// The manifest the problem was found in.
    pub manifest: String,
    /// The line in that manifest.
    pub line: u32,
    /// The crate the record names.
    pub crate_name: String,
    /// The artifact the record names.
    pub artifact: String,
    /// A human-readable explanation.
    pub detail: String,
}

impl Finding {
    pub(crate) fn new<S>(
        severity: Severity,
        code: FindingCode,
        entry: &ManifestEntry,
        line: u32,
        record: &S,
        detail: String,
    ) -> Self
    where
        S: RecordFields,
    {
        Self {
            severity,
            code,
            manifest: entry.label.clone(),
            line,
            crate_name: record.crate_name().to_string(),
            artifact: record.artifact().to_string(),
            detail,
        }
    }
}

/// The two fields every record type carries.
pub trait RecordFields {
    /// The crate the record names.
    fn crate_name(&self) -> &str;
    /// The artifact the record names.
    fn artifact(&self) -> &str;
}

impl RecordFields for crate::manifest::Provides {
    fn crate_name(&self) -> &str {
        &self.crate_name
    }
    fn artifact(&self) -> &str {
        &self.artifact
    }
}

impl RecordFields for crate::manifest::Requirement {
    fn crate_name(&self) -> &str {
        &self.crate_name
    }
    fn artifact(&self) -> &str {
        &self.artifact
    }
}

impl RecordFields for crate::manifest::Declaration {
    fn crate_name(&self) -> &str {
        &self.crate_name
    }
    fn artifact(&self) -> &str {
        &self.artifact
    }
}

impl RecordFields for crate::manifest::Relation {
    fn crate_name(&self) -> &str {
        &self.crate_name
    }
    fn artifact(&self) -> &str {
        &self.artifact
    }
}

impl RecordFields for crate::manifest::Tree {
    /// A tree names no crate; its name stands in for one.
    fn crate_name(&self) -> &str {
        &self.name
    }
    fn artifact(&self) -> &str {
        &self.root
    }
}

/// A one-line summary of one verified manifest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ManifestSummary {
    /// The manifest's label (usually its file name).
    pub label: String,
    /// The crate the manifest describes.
    pub subject: String,
    /// The manifest's schema id.
    pub schema: String,
    /// When the manifest says it was generated, in milliseconds since the
    /// Unix epoch.
    pub generated_ms: u64,
    /// How many artifacts the manifest pins.
    pub provides: usize,
    /// How many consumption edges the manifest declares.
    pub requires: usize,
    /// How many declared (unpinned) edges the manifest carries.
    pub declares: usize,
    /// How many shape-level relation edges the manifest carries.
    pub relations: usize,
    /// How many directory trees the manifest pins.
    pub trees: usize,
    /// One line per pinned artifact: the crate, the artifact path and the
    /// declared digest. The report digest covers these, so a manifest whose
    /// claims changed produces a different digest even when nothing failed.
    pub pins: Vec<String>,
    /// One line per edge: the canonical directive text of the edge.
    pub edges: Vec<String>,
    /// One line per pinned tree: the canonical directive text of the tree.
    pub tree_lines: Vec<String>,
}

/// The result of verifying a manifest set.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Report {
    /// One summary per verified manifest, in the order given.
    pub manifests: Vec<ManifestSummary>,
    /// The findings, in canonical order.
    pub findings: Vec<Finding>,
    /// Which rendering this report uses: 1 for a MAV1-only set, 2 when a
    /// MAV2 manifest is present.
    pub version: u8,
}

impl Report {
    /// Build a report, sorting the findings into canonical order.
    pub fn new(entries: &[ManifestEntry], mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| {
            a.manifest
                .cmp(&b.manifest)
                .then(a.line.cmp(&b.line))
                .then(a.code.as_str().cmp(b.code.as_str()))
                .then(a.detail.cmp(&b.detail))
        });
        let version = if entries
            .iter()
            .any(|e| e.manifest.format == ManifestFormat::V2)
        {
            2
        } else {
            1
        };
        Self {
            manifests: entries
                .iter()
                .map(|e| ManifestSummary {
                    label: e.label.clone(),
                    subject: alloc::format!(
                        "{}@{}",
                        e.manifest.subject.crate_name,
                        e.manifest.subject.version
                    ),
                    schema: e.manifest.schema.clone(),
                    generated_ms: e.manifest.generated_ms,
                    provides: e.manifest.provides.len(),
                    requires: e.manifest.requires.len(),
                    declares: e.manifest.declares.len(),
                    relations: e.manifest.relations.len(),
                    trees: e.manifest.trees.len(),
                    pins: e
                        .manifest
                        .provides
                        .iter()
                        .map(|p| {
                            alloc::format!(
                                "{}@{} {} sha256={}",
                                p.crate_name,
                                p.version,
                                p.artifact,
                                hex_digest(&p.digest)
                            )
                        })
                        .collect(),
                    edges: edge_lines(&e.manifest),
                    tree_lines: e
                        .manifest
                        .trees
                        .iter()
                        .map(crate::manifest::render_tree)
                        .collect(),
                })
                .collect(),
            findings,
            version,
        }
    }

    /// The number of error findings.
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }

    /// The number of warning findings.
    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count()
    }

    /// Whether the manifest set verifies with no errors.
    pub fn is_ok(&self) -> bool {
        self.error_count() == 0
    }

    /// The canonical rendering of this report.
    ///
    /// The text is a pure function of the report: same findings, same bytes.
    pub fn text(&self) -> String {
        let mut out = String::new();
        if self.version == 1 {
            out.push_str("MAV-REPORT-1\n");
        } else {
            out.push_str("MAV-REPORT-2\n");
        }
        out.push_str(&alloc::format!("manifests: {}\n", self.manifests.len()));
        for manifest in &self.manifests {
            if self.version == 1 {
                out.push_str(&alloc::format!(
                    "manifest {} subject={} schema={} generated_ms={} provides={} requires={} declares={}\n",
                    manifest.label,
                    manifest.subject,
                    manifest.schema,
                    manifest.generated_ms,
                    manifest.provides,
                    manifest.requires,
                    manifest.declares
                ));
            } else {
                out.push_str(&alloc::format!(
                    "manifest {} subject={} schema={} generated_ms={} provides={} requires={} declares={} relations={} trees={}\n",
                    manifest.label,
                    manifest.subject,
                    manifest.schema,
                    manifest.generated_ms,
                    manifest.provides,
                    manifest.requires,
                    manifest.declares,
                    manifest.relations,
                    manifest.trees
                ));
            }
        }
        for manifest in &self.manifests {
            for pin in &manifest.pins {
                out.push_str(&alloc::format!("pin {} {}\n", manifest.label, pin));
            }
        }
        if self.version == 2 {
            for manifest in &self.manifests {
                for edge in &manifest.edges {
                    out.push_str(&alloc::format!("edge {} {}\n", manifest.label, edge));
                }
                for tree in &manifest.tree_lines {
                    out.push_str(&alloc::format!("tree {} {}\n", manifest.label, tree));
                }
            }
        }
        out.push_str(&alloc::format!("errors: {}\n", self.error_count()));
        out.push_str(&alloc::format!("warnings: {}\n", self.warning_count()));
        for finding in &self.findings {
            out.push_str(&alloc::format!(
                "{} {} {}:{} {} artifact={} {}\n",
                finding.severity.as_str(),
                finding.code.as_str(),
                finding.manifest,
                finding.line,
                finding.crate_name,
                finding.artifact,
                finding.detail
            ));
        }
        out
    }

    /// The SHA-256 fingerprint of the canonical rendering, as lowercase hex.
    pub fn digest(&self) -> String {
        let digest = sha256(self.text().as_bytes());
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::new();
        for byte in digest {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }
}

/// The canonical directive text of every edge in a manifest.
fn edge_lines(manifest: &crate::manifest::Manifest) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for requirement in &manifest.requires {
        out.push(crate::manifest::render_requirement(requirement));
    }
    for declaration in &manifest.declares {
        out.push(crate::manifest::render_declaration(declaration));
    }
    for relation in &manifest.relations {
        out.push(crate::manifest::render_relation(relation));
    }
    out
}

/// Lowercase hex of a 32-byte digest.
fn hex_digest(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
