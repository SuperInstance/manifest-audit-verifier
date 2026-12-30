//! The MAV2 additions: tree digests, the consumer field and the
//! shape-level relation edges.
//!
//! Every MAV2 record is checked against the same rules as its MAV1
//! counterpart, and the MAV1 fixtures keep verifying exactly as before.

mod common;

use std::path::{Path, PathBuf};

use manifest_audit_verifier::error::ManifestError;
use manifest_audit_verifier::manifest::{
    parse_manifest, render_relation, render_requirement, render_tree, ManifestFormat, RelationKind,
};
use manifest_audit_verifier::report::FindingCode;
use manifest_audit_verifier::tree::tree_digest;
use manifest_audit_verifier::verify::{verify, ManifestEntry, VerifyInput};

/// The golden tree digest of the three-file fixture tree.
///
/// It was computed with `sha256sum` and `sort`, outside this crate, so
/// the test pins the algorithm and not just this crate's opinion of it.
const TINY_TREE_DIGEST: &str = "d73f789ebddaa96436237df93f2cc9edad781f33a1cac0c87bd6e0c57c41d93f";

const HEAD: &str = "MAV2\nmanifest demo-crate@0.1.0\nschema demo/manifest/v2\ngenerated_ms 0\n";

fn mav2_dir() -> PathBuf {
    common::fixtures_dir().join("mav2")
}

fn demo_manifest() -> manifest_audit_verifier::manifest::Manifest {
    let path = mav2_dir().join("demo.mav");
    let text = std::fs::read_to_string(&path).expect("read demo manifest");
    parse_manifest(&text).expect("parse demo manifest")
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
                manifest: parse_manifest(&text).expect("parse manifest"),
            }
        })
        .collect()
}

fn verify_demo(root: &Path) -> manifest_audit_verifier::report::Report {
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
fn a_mav2_manifest_parses_with_its_format_marked() {
    let m = demo_manifest();
    assert_eq!(m.format, ManifestFormat::V2);
    assert_eq!(m.trees.len(), 1);
    assert_eq!(m.relations.len(), 2);
    assert_eq!(m.requires.len(), 1);
}

#[test]
fn the_tree_directive_carries_its_root_files_and_digest() {
    let m = demo_manifest();
    let tree = &m.trees[0];
    assert_eq!(tree.name, "tiny-tree");
    assert_eq!(tree.root, "tree");
    assert_eq!(tree.files, 3);
    assert_eq!(
        manifest_audit_verifier::tree::hex(&tree.digest),
        TINY_TREE_DIGEST
    );
    assert_eq!(tree.line, 16, "the tree directive is on line 16");
}

#[test]
fn the_tree_digest_matches_an_independently_computed_golden() {
    // The same three files, folded the way the format documents.
    let files = vec![
        (
            "a.txt".to_string(),
            manifest_audit_verifier::sha256::sha256(b"alpha\n"),
        ),
        (
            "b.txt".to_string(),
            manifest_audit_verifier::sha256::sha256(b"bravo\n"),
        ),
        (
            "nested/c.txt".to_string(),
            manifest_audit_verifier::sha256::sha256(b"charlie\n"),
        ),
    ];
    assert_eq!(
        manifest_audit_verifier::tree::tree_digest_hex(&files),
        TINY_TREE_DIGEST
    );
}

#[test]
fn the_tree_digest_does_not_depend_on_the_order_of_the_file_list() {
    let mut files = vec![
        (
            "nested/c.txt".to_string(),
            manifest_audit_verifier::sha256::sha256(b"charlie\n"),
        ),
        (
            "a.txt".to_string(),
            manifest_audit_verifier::sha256::sha256(b"alpha\n"),
        ),
        (
            "b.txt".to_string(),
            manifest_audit_verifier::sha256::sha256(b"bravo\n"),
        ),
    ];
    let ordered = tree_digest(&files);
    files.reverse();
    assert_eq!(tree_digest(&files), ordered);
    assert_eq!(
        manifest_audit_verifier::tree::tree_digest_hex(&files),
        TINY_TREE_DIGEST
    );
}

#[test]
fn a_mav2_manifest_verifies_clean() {
    let report = verify_demo(&mav2_dir());
    assert!(
        report.is_ok(),
        "MAV2 fixture did not verify: {:?}",
        report.findings
    );
    assert_eq!(report.error_count(), 0);
    assert_eq!(report.warning_count(), 0);
    assert_eq!(report.version, 2, "a MAV2 set reports with version 2");
}

#[test]
fn the_report_lists_the_tree_the_consumer_and_the_relation_edges() {
    let report = verify_demo(&mav2_dir());
    let text = report.text();
    assert!(text.starts_with("MAV-REPORT-2\n"));
    assert!(
        text.contains("tree demo.mav tree tiny-tree root=tree files=3 sha256="),
        "the report should list the tree: {text}"
    );
    assert!(
        text.contains("by lean-trust-scan@0.1.4"),
        "the report should list the consumer: {text}"
    );
    assert!(
        text.contains("conforms-to claim-surface@>=0.1.4,<0.2.0 artifact evidence/scan.json"),
        "the report should list the relation edge: {text}"
    );
    assert!(
        text.contains("mirrors claim-surface@>=0.1.4,<0.2.0 artifact evidence/scan.json"),
        "the report should list the mirror edge: {text}"
    );
}

#[test]
fn a_tampered_tree_file_is_caught_and_localised() {
    let scratch = std::env::temp_dir().join(format!("mav-tree-tamper-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    copy_tree(&mav2_dir(), &scratch);

    // Flip one byte of one file in the tree.
    let target = scratch.join("tree/nested/c.txt");
    let mut bytes = std::fs::read(&target).expect("read tree file");
    bytes[0] ^= 0x01;
    std::fs::write(&target, &bytes).expect("write tree file");

    let report = verify_demo(&scratch);
    assert!(!report.is_ok(), "a tampered tree must fail verification");

    let mismatches: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == FindingCode::TreeDigestMismatch)
        .collect();
    assert_eq!(mismatches.len(), 1, "exactly one tree should mismatch");
    let finding = mismatches[0];
    assert_eq!(finding.manifest, "demo.mav");
    assert_eq!(finding.line, 16, "the tree directive is on line 16");
    assert_eq!(finding.crate_name, "tiny-tree");
    assert_eq!(finding.artifact, "tree");
    assert!(
        finding.detail.contains(TINY_TREE_DIGEST),
        "the detail should name the declared digest: {}",
        finding.detail
    );
    assert!(
        finding.detail.contains("3 files"),
        "the detail should name the file count: {}",
        finding.detail
    );

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn a_deleted_tree_file_is_caught_as_a_count_mismatch() {
    let scratch = std::env::temp_dir().join(format!("mav-tree-delete-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    copy_tree(&mav2_dir(), &scratch);
    std::fs::remove_file(scratch.join("tree/b.txt")).expect("remove tree file");

    let report = verify_demo(&scratch);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::TreeFileCountMismatch));
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::TreeDigestMismatch));

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn a_missing_tree_directory_is_caught() {
    let scratch = std::env::temp_dir().join(format!("mav-tree-missing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    copy_tree(&mav2_dir(), &scratch);
    std::fs::remove_dir_all(scratch.join("tree")).expect("remove tree dir");

    let report = verify_demo(&scratch);
    assert!(!report.is_ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == FindingCode::MissingTree));

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn the_consumer_field_round_trips_canonically() {
    let m = demo_manifest();
    let requirement = &m.requires[0];
    assert_eq!(
        requirement.consumer.as_deref(),
        Some("lean-trust-scan@0.1.4")
    );
    let rendered = render_requirement(requirement);
    // The canonical text of a range is its comparator form, which is what
    // the parser expands a caret into.
    assert_eq!(
        rendered,
        "requires claim-surface@>=0.1.4,<0.2.0 artifact evidence/scan.json by lean-trust-scan@0.1.4"
    );

    // Rendering and re-parsing gives the same record back.
    let text = format!("{HEAD}{rendered}\n");
    let reparsed = parse_manifest(&text).expect("reparse");
    assert_eq!(reparsed.requires[0].crate_name, requirement.crate_name);
    assert_eq!(reparsed.requires[0].range, requirement.range);
    assert_eq!(reparsed.requires[0].artifact, requirement.artifact);
    assert_eq!(reparsed.requires[0].consumer, requirement.consumer);
    assert_eq!(render_requirement(&reparsed.requires[0]), rendered);
}

#[test]
fn the_relation_edges_round_trip_canonically() {
    let m = demo_manifest();
    assert_eq!(m.relations[0].kind, RelationKind::ConformsTo);
    assert_eq!(m.relations[1].kind, RelationKind::Mirrors);
    assert_eq!(
        m.relations[0].schema.as_deref(),
        Some("lean-trust-scan/scan/v1")
    );

    for relation in &m.relations {
        let rendered = render_relation(relation);
        let text = format!("{HEAD}{rendered}\n");
        let reparsed = parse_manifest(&text).expect("reparse");
        assert_eq!(reparsed.relations[0].kind, relation.kind);
        assert_eq!(reparsed.relations[0].crate_name, relation.crate_name);
        assert_eq!(reparsed.relations[0].range, relation.range);
        assert_eq!(reparsed.relations[0].artifact, relation.artifact);
        assert_eq!(reparsed.relations[0].schema, relation.schema);
        assert_eq!(render_relation(&reparsed.relations[0]), rendered);
    }
}

#[test]
fn the_tree_directive_round_trips_canonically() {
    let m = demo_manifest();
    let rendered = render_tree(&m.trees[0]);
    assert_eq!(
        rendered,
        "tree tiny-tree root=tree files=3 sha256=d73f789ebddaa96436237df93f2cc9edad781f33a1cac0c87bd6e0c57c41d93f"
    );
    let text = format!("{HEAD}{rendered}\n");
    let reparsed = parse_manifest(&text).expect("reparse");
    assert_eq!(reparsed.trees[0].name, m.trees[0].name);
    assert_eq!(reparsed.trees[0].root, m.trees[0].root);
    assert_eq!(reparsed.trees[0].files, m.trees[0].files);
    assert_eq!(reparsed.trees[0].digest, m.trees[0].digest);
    assert_eq!(render_tree(&reparsed.trees[0]), rendered);
}

#[test]
fn a_mav1_manifest_rejects_the_new_syntax() {
    let text = "MAV1\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\ngenerated_ms 0\nrequires other-crate@^0.2.0 artifact out/x.bin by consumer-crate\n";
    assert!(matches!(
        parse_manifest(text),
        Err(ManifestError::RequiresMav2 { line: 5, .. })
    ));

    let text = "MAV1\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\ngenerated_ms 0\nconforms-to other-crate@^0.2.0 artifact out/x.bin\n";
    assert!(matches!(
        parse_manifest(text),
        Err(ManifestError::RequiresMav2 { line: 5, .. })
    ));

    let text = "MAV1\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\ngenerated_ms 0\ntree t root=dir files=1 sha256=8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302\n";
    assert!(matches!(
        parse_manifest(text),
        Err(ManifestError::RequiresMav2 { line: 5, .. })
    ));
}

#[test]
fn a_malformed_tree_directive_is_rejected() {
    // Missing the digest field.
    let text = format!("{HEAD}tree t root=dir files=1\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::MissingField { line: 5, .. })
    ));

    // A file count that is not a number.
    let text = format!("{HEAD}tree t root=dir files=many sha256=8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadTreeFileCount { line: 5, .. })
    ));

    // A digest that is not a digest.
    let text = format!("{HEAD}tree t root=dir files=1 sha256=nothex\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadDigest { line: 5, .. })
    ));

    // A root that escapes the manifest root.
    let text = format!("{HEAD}tree t root=../outside files=1 sha256=8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadTreeRoot { line: 5, .. })
    ));

    // An unknown field.
    let text = format!("{HEAD}tree t root=dir files=1 sha256=8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302 extra\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::UnknownField { line: 5, .. })
    ));

    // A tree name that is not an identifier.
    let text = format!("{HEAD}tree my tree root=dir files=1 sha256=8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::UnknownField { line: 5, .. })
    ));
}

#[test]
fn a_duplicate_tree_name_is_rejected() {
    let digest = "8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302";
    let text = format!(
        "{HEAD}tree t root=dir files=1 sha256={digest}\ntree t root=other files=1 sha256={digest}\n"
    );
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::DuplicateField { line: 6, .. })
    ));
}

#[test]
fn a_malformed_relation_edge_is_rejected() {
    let text = format!("{HEAD}conforms-to other-crate@^0.2.0 artifact out/x.bin schema nope\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadSchemaId { line: 5, .. })
    ));

    let text = format!("{HEAD}mirrors other-crate@^0.2.0 artifact out/x.bin extra\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::UnknownField { line: 5, .. })
    ));
}

#[test]
fn a_malformed_consumer_id_is_rejected() {
    let text = format!("{HEAD}requires other-crate@^0.2.0 artifact out/x.bin by\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::MissingField { line: 5, .. })
    ));
}

/// Copy a fixture directory into a scratch directory.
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
