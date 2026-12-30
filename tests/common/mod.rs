//! Shared test helpers.
//!
//! The tests read the fixture tree in `tests/fixtures/` and verify it
//! through the library API. The fixture files are small real files whose
//! digests were computed with `sha256sum`; the manifest digests in the
//! fixtures are those real values, so a fixture that drifts fails the
//! suite rather than passing silently.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use manifest_audit_verifier::manifest::{parse_manifest, Manifest};
use manifest_audit_verifier::registry::Registry;
use manifest_audit_verifier::verify::{verify, ArtifactSource, ManifestEntry, VerifyInput};

/// The fixtures directory.
pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// A snapshot source that reads from disk under a root.
#[derive(Clone, Debug, Default)]
pub struct DirSource;

impl ArtifactSource for DirSource {
    fn read(
        &self,
        root: &str,
        path: &str,
    ) -> Result<Vec<u8>, manifest_audit_verifier::verify::ArtifactError> {
        let full = Path::new(root).join(path);
        match std::fs::read(&full) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(manifest_audit_verifier::verify::ArtifactError::NotFound)
            }
            Err(err) => Err(manifest_audit_verifier::verify::ArtifactError::Io(
                err.to_string(),
            )),
        }
    }
}

/// Load one manifest file from a fixture directory.
pub fn load_manifest(dir: &str, name: &str) -> Manifest {
    let path = fixtures_dir().join(dir).join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    parse_manifest(&text).unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()))
}

/// Load every manifest file in a fixture directory, in name order.
pub fn load_manifests(dir: &str) -> Vec<ManifestEntry> {
    let root = fixtures_dir().join(dir);
    let mut entries = Vec::new();
    let mut names: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", root.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "mav").unwrap_or(false))
        .collect();
    names.sort();
    for path in names {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let manifest = parse_manifest(&text)
            .unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()));
        entries.push(ManifestEntry {
            label: path.file_name().unwrap().to_string_lossy().to_string(),
            root: root.to_string_lossy().to_string(),
            manifest,
        });
    }
    assert!(
        !entries.is_empty(),
        "no manifests found in {}",
        root.display()
    );
    entries
}

/// The recorded crates.io snapshot.
pub fn registry() -> Registry {
    let path = fixtures_dir().join("registry/cratesio-snapshot.txt");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    Registry::parse(&text).unwrap_or_else(|e| panic!("cannot parse snapshot: {e}"))
}

/// Verify a fixture directory, with and without the registry snapshot.
pub fn verify_fixture(dir: &str) -> manifest_audit_verifier::report::Report {
    let entries = load_manifests(dir);
    let source = DirSource;
    let registry = registry();
    let input = VerifyInput {
        entries: &entries,
        registry: Some(&registry),
        source: &source,
    };
    verify(&input)
}

/// Verify a fixture directory without a registry snapshot.
pub fn verify_fixture_offline(dir: &str) -> manifest_audit_verifier::report::Report {
    let entries = load_manifests(dir);
    let source = DirSource;
    let input = VerifyInput {
        entries: &entries,
        registry: None,
        source: &source,
    };
    verify(&input)
}
