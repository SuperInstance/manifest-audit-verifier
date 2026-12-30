//! Tamper detection: the point of the crate.
//!
//! A manifest claims "this artifact hashes to H". If the bytes change, the
//! claim is false and the verifier must say so — naming the exact record:
//! which manifest, which line, which crate, which artifact, what digest was
//! declared and what the bytes actually hash to.
//!
//! The test mutates a fixture artifact in a temporary copy of the fixture
//! tree, so the checked-in fixtures stay pristine.

mod common;

use std::path::{Path, PathBuf};

use manifest_audit_verifier::report::FindingCode;
use manifest_audit_verifier::verify::{verify, ManifestEntry, VerifyInput};

/// Copy a fixture directory into a scratch directory.
///
/// The scratch path carries the case name: the cases run in parallel and
/// would otherwise delete each other's copies.
fn copy_fixture(dir: &str, case: &str) -> PathBuf {
    let src = common::fixtures_dir().join(dir);
    let scratch = std::env::temp_dir().join(format!(
        "mav-tamper-{}-{}-{}",
        dir,
        case,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    copy_tree(&src, &scratch);
    scratch
}

fn copy_tree(src: &Path, dst: &Path) {
    for entry in std::fs::read_dir(src).expect("read dir") {
        let entry = entry.expect("dir entry");
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            std::fs::create_dir_all(&to).expect("mkdir");
            copy_tree(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copy file");
        }
    }
}

fn entries_for(root: &Path) -> Vec<ManifestEntry> {
    let mut names: Vec<PathBuf> = std::fs::read_dir(root)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "mav").unwrap_or(false))
        .collect();
    names.sort();
    names
        .iter()
        .map(|path| {
            let text = std::fs::read_to_string(path).expect("read manifest");
            ManifestEntry {
                label: path.file_name().unwrap().to_string_lossy().to_string(),
                root: root.to_string_lossy().to_string(),
                manifest: manifest_audit_verifier::manifest::parse_manifest(&text)
                    .expect("parse manifest"),
            }
        })
        .collect()
}

fn run(root: &Path) -> manifest_audit_verifier::report::Report {
    let entries = entries_for(root);
    let source = common::DirSource;
    let input = VerifyInput {
        entries: &entries,
        registry: None,
        source: &source,
    };
    verify(&input)
}

#[test]
fn an_untouched_fixture_verifies_clean() {
    let scratch = copy_fixture("trust-frontier", "clean");
    let report = run(&scratch);
    assert!(
        report.is_ok(),
        "clean fixture failed: {:?}",
        report.findings
    );
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn a_single_flipped_byte_is_caught_and_localised() {
    let scratch = copy_fixture("trust-frontier", "flip");
    let target = scratch.join("evidence/decls.jsonl");

    // Flip one byte in the middle of the file.
    let mut bytes = std::fs::read(&target).expect("read artifact");
    let offset = bytes.len() / 2;
    bytes[offset] ^= 0x01;
    std::fs::write(&target, &bytes).expect("write artifact");

    let report = run(&scratch);
    assert!(!report.is_ok(), "a flipped byte must fail verification");

    let mismatches: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == FindingCode::DigestMismatch)
        .collect();
    assert_eq!(mismatches.len(), 1, "exactly one artifact should mismatch");
    let finding = mismatches[0];
    assert_eq!(finding.artifact, "evidence/decls.jsonl");
    assert_eq!(finding.crate_name, "claim-surface");
    assert_eq!(finding.manifest, "claim-surface.mav");
    assert_eq!(finding.line, 8, "the pin of decls.jsonl is on line 8");
    // The report names the declared digest and the actual one.
    assert!(
        finding
            .detail
            .contains("8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302"),
        "detail should name the declared digest: {}",
        finding.detail
    );
    assert!(
        finding.detail.contains("619 bytes"),
        "detail should name the byte length: {}",
        finding.detail
    );

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn a_truncated_artifact_is_caught() {
    let scratch = copy_fixture("trust-frontier", "truncate");
    let target = scratch.join("evidence/scan.json");
    let mut bytes = std::fs::read(&target).expect("read artifact");
    bytes.truncate(bytes.len() - 10);
    std::fs::write(&target, &bytes).expect("write artifact");

    let report = run(&scratch);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::DigestMismatch));

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn a_deleted_artifact_is_caught() {
    let scratch = copy_fixture("trust-frontier", "delete");
    std::fs::remove_file(scratch.join("evidence/theorems.jsonl")).expect("remove artifact");

    let report = run(&scratch);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::MissingFile));

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn a_weightloom_artifact_flip_is_caught() {
    let scratch = copy_fixture("weightloom", "flip");
    let target = scratch.join("artifacts/run.jsonl");
    let mut bytes = std::fs::read(&target).expect("read artifact");
    bytes[0] ^= 0x20;
    std::fs::write(&target, &bytes).expect("write artifact");

    let report = run(&scratch);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::DigestMismatch));

    let _ = std::fs::remove_dir_all(&scratch);
}
