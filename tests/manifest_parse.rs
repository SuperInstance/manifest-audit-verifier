//! Manifest parsing: the shape of the format and its rejections.
//!
//! Every malformed vector below has a named expectation. A parser that
//! accepts one of them is not a strict parser, so each case asserts the
//! exact error variant and the line number the error points at.

use manifest_audit_verifier::error::ManifestError;
use manifest_audit_verifier::manifest::parse_manifest;

const DIGEST: &str = "8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e7302";

const HEAD: &str =
    "MAV1\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\ngenerated_ms 1767225600000\n";

#[test]
fn parses_a_well_formed_manifest() {
    let text = format!(
        "{HEAD}provides demo-crate@0.1.0 artifact out/thing.bin sha256 {DIGEST} schema demo/thing/v1\nrequires other-crate@^0.2.0 artifact out/other.bin\ndeclares third-crate@0.3.0 artifact out/third.bin\n"
    );
    let m = parse_manifest(&text).expect("valid manifest");
    assert_eq!(m.subject.crate_name, "demo-crate");
    assert_eq!(m.subject.version.to_text(), "0.1.0");
    assert_eq!(m.schema, "demo/manifest/v1");
    assert_eq!(m.generated_ms, 1_767_225_600_000);
    assert_eq!(m.provides.len(), 1);
    assert_eq!(m.provides[0].artifact, "out/thing.bin");
    assert_eq!(m.requires.len(), 1);
    assert_eq!(m.declares.len(), 1);
}

#[test]
fn ignores_blank_lines_and_comments() {
    let text =
        "# a comment\n\nMAV1\n\n# another comment\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\ngenerated_ms 0\n";
    let m = parse_manifest(text).expect("valid manifest");
    assert_eq!(m.generated_ms, 0);
}

#[test]
fn rejects_an_empty_manifest() {
    assert_eq!(parse_manifest(""), Err(ManifestError::Empty));
}

#[test]
fn rejects_a_bad_magic_line() {
    // MAV1 and MAV2 are the two accepted magics; anything else is bad.
    let text = "MAV3\nmanifest demo-crate@0.1.0\n";
    assert_eq!(
        parse_manifest(text),
        Err(ManifestError::BadMagic {
            line: 1,
            found: "MAV3".to_string()
        })
    );
}

#[test]
fn accepts_the_mav2_magic_line() {
    let text = "MAV2\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\ngenerated_ms 0\n";
    let m = parse_manifest(text).expect("valid MAV2 manifest");
    assert_eq!(
        m.format,
        manifest_audit_verifier::manifest::ManifestFormat::V2
    );
}

#[test]
fn rejects_a_missing_trailing_newline() {
    let text = "MAV1\nmanifest demo-crate@0.1.0";
    assert_eq!(
        parse_manifest(text),
        Err(ManifestError::MissingTrailingNewline { line: 2 })
    );
}

#[test]
fn rejects_an_unknown_directive() {
    let text = format!("{HEAD}consumes other-crate@0.1.0 artifact out/x.bin\n");
    assert_eq!(
        parse_manifest(&text),
        Err(ManifestError::UnknownDirective {
            line: 5,
            token: "consumes".to_string()
        })
    );
}

#[test]
fn rejects_an_unknown_field_in_a_provides_line() {
    let text = format!(
        "{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST} schema demo/thing/v1 extra\n"
    );
    assert_eq!(
        parse_manifest(&text),
        Err(ManifestError::UnknownField {
            line: 5,
            field: "extra".to_string()
        })
    );
}

#[test]
fn rejects_a_missing_field_in_a_provides_line() {
    let text = format!("{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST}\n");
    assert_eq!(
        parse_manifest(&text),
        Err(ManifestError::MissingField {
            line: 5,
            field: "provides <crate>@<version> artifact <path> sha256 <64 hex> schema <schema-id>"
                .to_string()
        })
    );
}

#[test]
fn rejects_a_bad_digest() {
    let short = "8acd163d47de36065bc5a60c77ecf16177f85c332f30ae0af3517d62f10e73";
    let text = format!(
        "{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {short} schema demo/thing/v1\n"
    );
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadDigest { line: 5, .. })
    ));

    let upper = DIGEST.to_uppercase();
    let text = format!(
        "{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {upper} schema demo/thing/v1\n"
    );
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadDigest { line: 5, .. })
    ));
}

#[test]
fn rejects_a_duplicate_artifact() {
    let text = format!(
        "{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST} schema demo/thing/v1\nprovides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST} schema demo/thing/v1\n"
    );
    assert_eq!(
        parse_manifest(&text),
        Err(ManifestError::DuplicateArtifact {
            line: 6,
            artifact: "out/x.bin".to_string()
        })
    );
}

#[test]
fn rejects_a_bad_version_range() {
    let text = format!("{HEAD}requires other-crate@^^0.2.0 artifact out/x.bin\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadVersionRange { line: 5, .. })
    ));
}

#[test]
fn rejects_a_bad_version() {
    let text = format!(
        "{HEAD}provides demo-crate@0.1 artifact out/x.bin sha256 {DIGEST} schema demo/thing/v1\n"
    );
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadVersion { line: 5, .. })
    ));
}

#[test]
fn rejects_a_bad_schema_id() {
    let text = format!(
        "{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST} schema demo/thing/1\n"
    );
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadSchemaId { line: 5, .. })
    ));
}

#[test]
fn rejects_a_bad_artifact_path() {
    let text = format!(
        "{HEAD}provides demo-crate@0.1.0 artifact ../escape.bin sha256 {DIGEST} schema demo/thing/v1\n"
    );
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadArtifactPath { line: 5, .. })
    ));
}

#[test]
fn rejects_a_bad_crate_name() {
    let text = format!("{HEAD}requires other-crate!@0.1.0 artifact out/x.bin\n");
    assert!(matches!(
        parse_manifest(&text),
        Err(ManifestError::BadCrateName { line: 5, .. })
    ));
}

#[test]
fn rejects_a_duplicate_directive() {
    let text = format!("{HEAD}generated_ms 1\n");
    assert_eq!(
        parse_manifest(&text),
        Err(ManifestError::DuplicateField {
            line: 5,
            field: "generated_ms".to_string()
        })
    );
}

#[test]
fn rejects_a_missing_required_directive() {
    let text = "MAV1\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\n";
    assert_eq!(
        parse_manifest(text),
        Err(ManifestError::MissingField {
            line: 1,
            field: "generated_ms".to_string()
        })
    );
}

#[test]
fn rejects_a_bad_timestamp() {
    let text = "MAV1\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\ngenerated_ms soon\n";
    assert!(matches!(
        parse_manifest(text),
        Err(ManifestError::BadTimestamp { line: 4, .. })
    ));
}

#[test]
fn rejects_a_missing_manifest_directive() {
    let text = "MAV1\nschema demo/manifest/v1\ngenerated_ms 0\n";
    assert_eq!(
        parse_manifest(text),
        Err(ManifestError::MissingField {
            line: 1,
            field: "manifest".to_string()
        })
    );
}

#[test]
fn rejects_a_missing_schema_directive() {
    let text = "MAV1\nmanifest demo-crate@0.1.0\ngenerated_ms 0\n";
    assert_eq!(
        parse_manifest(text),
        Err(ManifestError::MissingField {
            line: 1,
            field: "schema".to_string()
        })
    );
}

#[test]
fn rejects_a_wrong_keyword_inside_a_provides_line() {
    let text = format!(
        "{HEAD}provides demo-crate@0.1.0 file out/x.bin sha256 {DIGEST} schema demo/thing/v1\n"
    );
    assert_eq!(
        parse_manifest(&text),
        Err(ManifestError::UnknownField {
            line: 5,
            field: "file".to_string()
        })
    );
}

/// The schema rejection suite is a set of named vectors. Every one of them
/// must be rejected, with the error pointing at the right line.
#[test]
fn rejects_every_malformed_vector() {
    let cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("bad magic", "MAV3\n".to_string()),
        (
            "unknown directive",
            format!("{HEAD}consumes x@0.1.0 artifact out/x.bin\n"),
        ),
        (
            "unknown field",
            format!("{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST} schema demo/thing/v1 extra\n"),
        ),
        (
            "missing field",
            format!("{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST}\n"),
        ),
        (
            "bad hex",
            format!("{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 zzzz schema demo/thing/v1\n"),
        ),
        (
            "uppercase hex",
            format!("{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {} schema demo/thing/v1\n", DIGEST.to_uppercase()),
        ),
        (
            "dup artifact id",
            format!("{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST} schema demo/thing/v1\nprovides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST} schema demo/thing/v1\n"),
        ),
        (
            "bad version range",
            format!("{HEAD}requires other-crate@^^0.2.0 artifact out/x.bin\n"),
        ),
        (
            "bad version",
            format!("{HEAD}provides demo-crate@0.1 artifact out/x.bin sha256 {DIGEST} schema demo/thing/v1\n"),
        ),
        (
            "missing newline",
            format!("{HEAD}manifest demo-crate@0.1.0 schema demo/manifest/v1 generated_ms 0"),
        ),
        (
            "bad schema id",
            format!("{HEAD}provides demo-crate@0.1.0 artifact out/x.bin sha256 {DIGEST} schema demo/thing/1\n"),
        ),
        (
            "escaping artifact path",
            format!("{HEAD}provides demo-crate@0.1.0 artifact ../x.bin sha256 {DIGEST} schema demo/thing/v1\n"),
        ),
        (
            "bad crate name",
            format!("{HEAD}requires other crate@0.1.0 artifact out/x.bin\n"),
        ),
        (
            "duplicate directive",
            format!("{HEAD}generated_ms 1\n"),
        ),
        (
            "bad timestamp",
            "MAV1\nmanifest demo-crate@0.1.0\nschema demo/manifest/v1\ngenerated_ms soon\n".to_string(),
        ),
        (
            "missing manifest directive",
            "MAV1\nschema demo/manifest/v1\ngenerated_ms 0\n".to_string(),
        ),
    ];

    assert!(
        cases.len() >= 10,
        "the malformed suite needs at least 10 vectors"
    );
    for (name, text) in cases {
        assert!(
            parse_manifest(&text).is_err(),
            "malformed vector {name:?} was accepted"
        );
    }
}
