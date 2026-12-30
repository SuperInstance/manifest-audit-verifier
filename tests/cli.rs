//! The `mav-verify` binary.
//!
//! The binary is the thing a person or a CI job actually runs, so its exit
//! codes and its `--version` output are part of the contract.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mav-verify")
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn manifests(dir: &str) -> Vec<String> {
    let root = fixtures_dir().join(dir);
    let mut names: Vec<PathBuf> = std::fs::read_dir(&root)
        .expect("read fixture dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "mav").unwrap_or(false))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect()
}

fn snapshot() -> String {
    fixtures_dir()
        .join("registry/cratesio-snapshot.txt")
        .to_string_lossy()
        .to_string()
}

#[test]
fn version_flag_prints_the_version() {
    let out = Command::new(bin())
        .arg("--version")
        .output()
        .expect("run mav-verify");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.trim(), "mav-verify 0.1.1");
}

#[test]
fn help_flag_prints_usage() {
    let out = Command::new(bin())
        .arg("--help")
        .output()
        .expect("run mav-verify");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("mav-verify"));
    assert!(text.contains("--registry"));
}

#[test]
fn a_clean_manifest_set_exits_zero() {
    let mut command = Command::new(bin());
    for path in manifests("trust-frontier") {
        command.arg(path);
    }
    command.arg("--registry").arg(snapshot());
    let out = command.output().expect("run mav-verify");
    assert!(
        out.status.success(),
        "clean set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("report-digest:"));
    assert!(text.contains("errors: 0"));
}

#[test]
fn a_weightloom_manifest_set_exits_zero() {
    let mut command = Command::new(bin());
    for path in manifests("weightloom") {
        command.arg(path);
    }
    command.arg("--registry").arg(snapshot());
    let out = command.output().expect("run mav-verify");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("errors: 0"));
}

#[test]
fn a_tampered_artifact_exits_one_and_names_the_record() {
    // Copy the fixture tree, flip a byte, and verify the copy.
    let scratch = std::env::temp_dir().join(format!("mav-cli-tamper-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    let src = fixtures_dir().join("trust-frontier");
    for entry in std::fs::read_dir(&src).expect("read fixture dir") {
        let entry = entry.expect("dir entry");
        let from = entry.path();
        let to = scratch.join(entry.file_name());
        if from.is_dir() {
            std::fs::create_dir_all(&to).expect("mkdir");
            for sub in std::fs::read_dir(&from).expect("read dir") {
                let sub = sub.expect("sub entry");
                std::fs::copy(sub.path(), to.join(sub.file_name())).expect("copy");
            }
        } else {
            std::fs::copy(&from, &to).expect("copy");
        }
    }

    let mut bytes = std::fs::read(scratch.join("evidence/decls.jsonl")).expect("read artifact");
    let n = bytes.len();
    bytes[n / 2] ^= 0x01;
    std::fs::write(scratch.join("evidence/decls.jsonl"), bytes).expect("write artifact");

    let mut command = Command::new(bin());
    for path in manifests("trust-frontier") {
        let name = Path::new(&path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        command.arg(scratch.join(name));
    }
    command.arg("--registry").arg(snapshot());
    let out = command.output().expect("run mav-verify");
    assert_eq!(out.status.code(), Some(1), "tampered set must exit 1");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("DIGEST-MISMATCH"),
        "stderr should name the failure: {stderr}"
    );
    assert!(
        stderr.contains("evidence/decls.jsonl"),
        "stderr should name the artifact: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn a_mav2_manifest_set_exits_zero() {
    let root = fixtures_dir().join("mav2");
    let out = Command::new(bin())
        .arg(root.join("demo.mav"))
        .arg("--root")
        .arg(&root)
        .output()
        .expect("run mav-verify");
    assert!(
        out.status.success(),
        "clean MAV2 set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("MAV-REPORT-2"));
    assert!(text.contains("errors: 0"));
}

#[test]
fn a_tampered_tree_file_exits_one_and_names_the_record() {
    // Copy the MAV2 fixture tree, flip a byte in one tree file, and
    // verify the copy.
    let scratch = std::env::temp_dir().join(format!("mav-cli-tree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    copy_tree(&fixtures_dir().join("mav2"), &scratch);

    // Flip one byte of one file inside the pinned tree.
    let target = scratch.join("tree/nested/c.txt");
    let mut bytes = std::fs::read(&target).expect("read tree file");
    bytes[0] ^= 0x01;
    std::fs::write(&target, &bytes).expect("write tree file");

    let out = Command::new(bin())
        .arg(scratch.join("demo.mav"))
        .arg("--root")
        .arg(&scratch)
        .output()
        .expect("run mav-verify");
    assert_eq!(out.status.code(), Some(1), "tampered tree must exit 1");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("TREE-DIGEST-MISMATCH"),
        "stderr should name the failure: {stderr}"
    );
    assert!(
        stderr.contains("tiny-tree"),
        "stderr should name the tree: {stderr}"
    );
    assert!(
        stderr.contains("d73f789ebddaa96436237df93f2cc9edad781f33a1cac0c87bd6e0c57c41d93f"),
        "stderr should name the declared digest: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&scratch);
}

/// Copy a directory tree, recursively.
fn copy_tree(src: &Path, dst: &Path) {
    for entry in std::fs::read_dir(src).expect("read dir") {
        let entry = entry.expect("dir entry");
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            std::fs::create_dir_all(&to).expect("mkdir");
            copy_tree(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copy");
        }
    }
}

#[test]
fn a_malformed_manifest_exits_two() {
    let scratch = std::env::temp_dir().join(format!("mav-cli-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    let bad = scratch.join("bad.mav");
    std::fs::write(&bad, "MAV1\nmanifest demo-crate@0.1.0\nnonsense here\n").expect("write");
    let out = Command::new(bin())
        .arg(&bad)
        .output()
        .expect("run mav-verify");
    assert_eq!(out.status.code(), Some(2), "malformed manifest must exit 2");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("line 3"),
        "stderr should name the line: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn no_arguments_is_a_usage_error() {
    let out = Command::new(bin()).output().expect("run mav-verify");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn an_unknown_option_is_a_usage_error() {
    let out = Command::new(bin())
        .arg("--nonsense")
        .output()
        .expect("run mav-verify");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_missing_manifest_file_is_an_io_error() {
    let out = Command::new(bin())
        .arg("/nonexistent/manifest.mav")
        .output()
        .expect("run mav-verify");
    assert_eq!(out.status.code(), Some(2));
}
