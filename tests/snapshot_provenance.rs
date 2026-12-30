//! The registry snapshot must be derivable from the recorded API responses.
//!
//! The snapshot file is the only place a registry fact enters the crate, so
//! it has to be trustworthy. This test checks the weaker but checkable
//! property: every `<crate> <version>` pair in the snapshot is a version the
//! recorded crates.io API response actually reported, and the recorded
//! responses cover every crate the snapshot names.
//!
//! The check is textual rather than a JSON parse on purpose: the crate has
//! no JSON parser, and the recorded response is the evidence being audited.

mod common;

use std::path::{Path, PathBuf};

fn api_dir() -> PathBuf {
    common::fixtures_dir().join("registry/api")
}

/// The crate name a recorded API file belongs to.
fn crate_of(path: &Path) -> String {
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    name.trim_start_matches("cratesio-")
        .trim_end_matches(".json")
        .trim_end_matches("-2026-12-30")
        .to_string()
}

#[test]
fn every_snapshot_entry_appears_in_a_recorded_api_response() {
    let snapshot_path = common::fixtures_dir().join("registry/cratesio-snapshot.txt");
    let snapshot = std::fs::read_to_string(&snapshot_path).expect("read snapshot");

    let mut checked = 0usize;
    for line in snapshot.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (crate_name, version) = line.split_once(' ').expect("snapshot line shape");
        let recorded = api_dir().join(format!("cratesio-{crate_name}-2026-12-30.json"));
        assert!(
            recorded.exists(),
            "no recorded API response for {crate_name} (snapshot names it)"
        );
        let json = std::fs::read_to_string(&recorded).expect("read recorded response");
        assert!(
            json.contains(&format!("\"num\":\"{version}\"")),
            "recorded response for {crate_name} does not report version {version}"
        );
        checked += 1;
    }
    // 17 entries: 5 + 5 + 4 + 1 + 1 + 1 across the six recorded crates.
    assert!(
        checked >= 17,
        "expected a populated snapshot, saw {checked}"
    );
}

#[test]
fn every_recorded_api_response_crates_a_crate_the_snapshot_knows() {
    let snapshot_path = common::fixtures_dir().join("registry/cratesio-snapshot.txt");
    let snapshot = std::fs::read_to_string(&snapshot_path).expect("read snapshot");
    let registry = common::registry();

    let mut files: Vec<PathBuf> = std::fs::read_dir(api_dir())
        .expect("read api dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no recorded API responses");

    for path in files {
        let crate_name = crate_of(&path);
        assert!(
            snapshot.contains(&format!("\n{crate_name} ")),
            "the snapshot does not mention {crate_name}"
        );
        assert!(
            registry.knows_crate(&crate_name),
            "the parsed snapshot does not know {crate_name}"
        );
    }
}

#[test]
fn the_recorded_responses_report_the_versions_the_house_publishes() {
    // Spot-check the published maxima against the recorded API responses.
    for (crate_name, max_version) in [
        ("claim-surface", "0.1.4"),
        ("lean-trust-scan", "0.1.4"),
        ("verdict-log", "0.1.3"),
        ("weight-journal", "0.1.0"),
        ("verdict-weight", "0.1.0"),
        ("tensor-region-merge", "0.1.0"),
    ] {
        let path = api_dir().join(format!("cratesio-{crate_name}-2026-12-30.json"));
        let json = std::fs::read_to_string(&path).expect("read recorded response");
        assert!(
            json.contains(&format!("\"max_version\":\"{max_version}\"")),
            "{crate_name} should report max_version {max_version}"
        );
    }
}
