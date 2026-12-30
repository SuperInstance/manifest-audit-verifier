//! Verifying the two fixture manifest sets.
//!
//! The trust-frontier slice is the "consuming" shape: an audit pipeline
//! that requires artifacts from two other crates. The weightloom slice is
//! the "publishing" shape: a chain of crates, each publishing an artifact
//! the next one consumes, with one edge only declared.

mod common;

use common::{registry, verify_fixture, verify_fixture_offline};

#[test]
fn trust_frontier_slice_verifies_clean() {
    let report = verify_fixture("trust-frontier");
    assert!(
        report.is_ok(),
        "trust-frontier slice did not verify: {:?}",
        report.findings
    );
    assert_eq!(report.error_count(), 0);
}

#[test]
fn trust_frontier_slice_verifies_clean_without_a_registry() {
    let report = verify_fixture_offline("trust-frontier");
    assert!(
        report.is_ok(),
        "trust-frontier slice did not verify offline: {:?}",
        report.findings
    );
}

#[test]
fn weightloom_slice_verifies_clean() {
    let report = verify_fixture("weightloom");
    assert!(
        report.is_ok(),
        "weightloom slice did not verify: {:?}",
        report.findings
    );
    assert_eq!(report.error_count(), 0);
}

#[test]
fn weightloom_slice_verifies_clean_without_a_registry() {
    let report = verify_fixture_offline("weightloom");
    assert!(
        report.is_ok(),
        "weightloom slice did not verify offline: {:?}",
        report.findings
    );
}

#[test]
fn registry_snapshot_knows_the_published_versions() {
    let registry = registry();
    // Real crates.io versions, measured on 2026-12-30.
    assert!(registry.has_version("claim-surface", &"0.1.4".parse().unwrap()));
    assert!(registry.has_version("lean-trust-scan", &"0.1.4".parse().unwrap()));
    assert!(registry.has_version("weight-journal", &"0.1.0".parse().unwrap()));
    assert!(registry.has_version("verdict-weight", &"0.1.0".parse().unwrap()));
    assert!(registry.has_version("tensor-region-merge", &"0.1.0".parse().unwrap()));
    assert!(registry.has_version("verdict-log", &"0.1.3".parse().unwrap()));
    // A version that was never published.
    assert!(!registry.has_version("claim-surface", &"9.9.9".parse().unwrap()));
    assert!(!registry.knows_crate("not-a-real-crate"));
}

#[test]
fn a_requires_edge_outside_its_range_is_an_error() {
    use manifest_audit_verifier::report::FindingCode;
    use manifest_audit_verifier::verify::{verify, VerifyInput};

    // claim-surface 0.1.4 is pinned, but the edge asks for a range that the
    // pinned version cannot satisfy.
    let mut entries = common::load_manifests("trust-frontier");
    for entry in entries.iter_mut() {
        for requirement in entry.manifest.requires.iter_mut() {
            if requirement.crate_name == "claim-surface" {
                requirement.range = "^9.0.0".parse().unwrap();
            }
        }
    }
    let source = common::DirSource;
    let registry = registry();
    let input = VerifyInput {
        entries: &entries,
        registry: Some(&registry),
        source: &source,
    };
    let report = verify(&input);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::RequirementOutOfRange));
}

#[test]
fn missing_artifacts_are_reported_as_missing_files() {
    use manifest_audit_verifier::report::FindingCode;
    use manifest_audit_verifier::verify::{verify, VerifyInput};

    let entries = common::load_manifests("trust-frontier");
    let source = common::DirSource;
    let registry = registry();
    // Point at an empty root so no artifact can be found.
    let entries: Vec<manifest_audit_verifier::verify::ManifestEntry> = entries
        .into_iter()
        .map(|mut e| {
            e.root = "/nonexistent-mav-root".to_string();
            e
        })
        .collect();
    let input = VerifyInput {
        entries: &entries,
        registry: Some(&registry),
        source: &source,
    };
    let report = verify(&input);
    assert!(!report.is_ok());
    let missing = report
        .findings
        .iter()
        .filter(|f| f.code == FindingCode::MissingFile)
        .count();
    assert_eq!(
        missing, 3,
        "every pinned artifact should be reported missing"
    );
}

#[test]
fn a_pinned_version_absent_from_the_snapshot_is_reported() {
    use manifest_audit_verifier::report::FindingCode;
    use manifest_audit_verifier::verify::{verify, VerifyInput};

    let mut entries = common::load_manifests("trust-frontier");
    // Claim a version that was never published.
    entries[0].manifest.provides[0].version = "9.9.9".parse().unwrap();
    let source = common::DirSource;
    let registry = registry();
    let input = VerifyInput {
        entries: &entries,
        registry: Some(&registry),
        source: &source,
    };
    let report = verify(&input);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::VersionNotPublished));
}

#[test]
fn a_declared_crate_missing_from_the_snapshot_is_reported() {
    use manifest_audit_verifier::report::FindingCode;
    use manifest_audit_verifier::verify::{verify, VerifyInput};

    let mut entries = common::load_manifests("weightloom");
    entries[1].manifest.declares[0].crate_name = "not-a-real-crate".to_string();
    let source = common::DirSource;
    let registry = registry();
    let input = VerifyInput {
        entries: &entries,
        registry: Some(&registry),
        source: &source,
    };
    let report = verify(&input);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::DeclaredCrateUnknown));
}

#[test]
fn a_requires_edge_with_no_matching_provides_is_an_error() {
    use manifest_audit_verifier::report::FindingCode;
    use manifest_audit_verifier::verify::{verify, VerifyInput};

    let mut entries = common::load_manifests("trust-frontier");
    // Drop the manifest that provides claim-surface's artifacts.
    entries.retain(|e| !e.label.starts_with("claim-surface"));
    let source = common::DirSource;
    let registry = registry();
    let input = VerifyInput {
        entries: &entries,
        registry: Some(&registry),
        source: &source,
    };
    let report = verify(&input);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::RequirementUnsatisfied));
}
