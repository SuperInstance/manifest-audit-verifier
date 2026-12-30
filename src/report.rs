//! The report.
//!
//! A report is a list of findings plus a fingerprint of the list. The
//! rendering is canonical: findings are sorted by manifest, then line, then
//! code, so the same inputs always produce the same bytes and the same
//! digest — in debug and in release builds alike.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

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
    /// One line per pinned artifact: the crate, the artifact path and the
    /// declared digest. The report digest covers these, so a manifest whose
    /// claims changed produces a different digest even when nothing failed.
    pub pins: Vec<String>,
}

/// The result of verifying a manifest set.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Report {
    /// One summary per verified manifest, in the order given.
    pub manifests: Vec<ManifestSummary>,
    /// The findings, in canonical order.
    pub findings: Vec<Finding>,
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
                })
                .collect(),
            findings,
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
        out.push_str("MAV-REPORT-1\n");
        out.push_str(&alloc::format!("manifests: {}\n", self.manifests.len()));
        for manifest in &self.manifests {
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
        }
        for manifest in &self.manifests {
            for pin in &manifest.pins {
                out.push_str(&alloc::format!("pin {} {}\n", manifest.label, pin));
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
