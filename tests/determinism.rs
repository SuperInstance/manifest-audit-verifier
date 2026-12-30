//! Determinism: the same inputs must always produce the same report.
//!
//! The report digest is the fingerprint of a verification run. It has to be
//! stable across runs and across build modes, otherwise it cannot be used
//! as the thing you compare between two audits.

mod common;

use manifest_audit_verifier::verify::{verify, VerifyInput};

#[test]
fn the_same_manifest_set_gives_the_same_report_digest() {
    let first = common::verify_fixture("trust-frontier");
    let second = common::verify_fixture("trust-frontier");
    assert_eq!(first.digest(), second.digest());
    assert_eq!(first.text(), second.text());
}

#[test]
fn the_report_digest_is_a_fixed_value_for_the_fixtures() {
    // Pinned so a change in report rendering or finding order fails loudly.
    let report = common::verify_fixture("weightloom");
    assert_eq!(
        report.digest(),
        "053b5a6cb971988a858295d4e98a7e67d7d99417e2334f1d927b24038f0b1015",
        "update the pin after reviewing a deliberate report change"
    );
}

#[test]
fn findings_are_ordered_canonically() {
    let report = common::verify_fixture("trust-frontier");
    let mut previous: Option<(&str, u32, &str)> = None;
    for finding in &report.findings {
        let key = (
            finding.manifest.as_str(),
            finding.line,
            finding.code.as_str(),
        );
        if let Some(prev) = previous {
            assert!(prev <= key, "findings are not in canonical order");
        }
        previous = Some(key);
    }
}

#[test]
fn the_trust_frontier_report_digest_is_a_fixed_value() {
    // Pinned so a change in report rendering or finding order fails loudly.
    let report = common::verify_fixture("trust-frontier");
    assert_eq!(
        report.digest(),
        "cce7a2625d719404c4d1bea5e08aa850156e9e1b987d86dc766e2bfd764ceca9",
        "update the pin after reviewing a deliberate report change"
    );
}

#[test]
fn the_report_text_is_stable_across_runs() {
    let a = common::verify_fixture("weightloom");
    let b = common::verify_fixture("weightloom");
    assert_eq!(a.text(), b.text());
    assert_eq!(a.digest(), b.digest());
    assert_eq!(a.error_count(), b.error_count());
    assert_eq!(a.warning_count(), b.warning_count());
}

#[test]
fn an_empty_report_set_has_a_stable_digest() {
    let source = common::DirSource;
    let entries: Vec<manifest_audit_verifier::verify::ManifestEntry> = Vec::new();
    let input = VerifyInput {
        entries: &entries,
        registry: None,
        source: &source,
    };
    let report = verify(&input);
    assert!(report.is_ok());
    assert_eq!(report.findings.len(), 0);
    assert_eq!(report.digest(), report.digest());
}
