//! `mav-verify`: verify a set of `MAV1` consumption manifests.
//!
//! Usage:
//!
//! ```text
//! mav-verify <manifest> [<manifest>...] [--registry <snapshot>] [--root <dir>]
//! mav-verify --version
//! ```
//!
//! Exit codes: `0` — every manifest verified with no errors; `1` — the
//! verification found errors; `2` — usage or I/O error.
//!
//! The binary performs no network access. Registry agreement is checked
//! against a pre-fetched snapshot file passed with `--registry`.

use std::path::Path;
use std::process::ExitCode;

use manifest_audit_verifier::fs::{file_name, parent_dir, FsSource};
use manifest_audit_verifier::manifest::parse_manifest;
use manifest_audit_verifier::registry::Registry;
use manifest_audit_verifier::verify::{verify, ArtifactSource, ManifestEntry, VerifyInput};

const TOOL: &str = "mav-verify";
const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
usage:
  mav-verify <manifest> [<manifest>...] [--registry <snapshot>] [--root <dir>]
  mav-verify --version
  mav-verify --help

options:
  --registry <snapshot>  verify versions against a pre-fetched crates.io
                         snapshot file ('<crate> <version>' per line)
                         (there is no --online mode: this tool never opens a
                         network connection)
  --root <dir>           resolve artifact paths against <dir> instead of
                         each manifest's own directory
  --version              print the version and exit
  --help                 print this help and exit
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("{TOOL} {VERSION}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let mut manifests: Vec<String> = Vec::new();
    let mut registry_path: Option<String> = None;
    let mut root_override: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--registry" => {
                i += 1;
                match args.get(i) {
                    Some(v) => registry_path = Some(v.clone()),
                    None => return usage_error("--registry needs a file path"),
                }
            }
            "--root" => {
                i += 1;
                match args.get(i) {
                    Some(v) => root_override = Some(v.clone()),
                    None => return usage_error("--root needs a directory path"),
                }
            }
            other if other.starts_with("--") => {
                return usage_error(&format!("unknown option {other}"));
            }
            other => manifests.push(other.to_string()),
        }
        i += 1;
    }

    if manifests.is_empty() {
        return usage_error("no manifest given");
    }

    let registry = match &registry_path {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => match Registry::parse(&text) {
                Ok(reg) => Some(reg),
                Err(err) => {
                    eprintln!("{TOOL}: registry snapshot {path}: {err}");
                    return ExitCode::from(2);
                }
            },
            Err(err) => {
                eprintln!("{TOOL}: cannot read registry snapshot {path}: {err}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let source = FsSource::new();
    let mut entries: Vec<ManifestEntry> = Vec::new();
    for path in &manifests {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(err) => {
                eprintln!("{TOOL}: cannot read manifest {path}: {err}");
                return ExitCode::from(2);
            }
        };
        let manifest = match parse_manifest(&text) {
            Ok(m) => m,
            Err(err) => {
                eprintln!("{TOOL}: {path}: {err}");
                return ExitCode::from(2);
            }
        };
        let root = match &root_override {
            Some(r) => r.clone(),
            None => parent_dir(path),
        };
        entries.push(ManifestEntry {
            label: file_name(path),
            root,
            manifest,
        });
    }

    let input = VerifyInput {
        entries: &entries,
        registry: registry.as_ref(),
        source: &source as &dyn ArtifactSource,
    };
    let report = verify(&input);

    print!("{}", report.text());
    println!("report-digest: {}", report.digest());
    for finding in &report.findings {
        eprintln!(
            "{TOOL}: {}:{}: {} {}: {}",
            finding.manifest,
            finding.line,
            finding.code.as_str(),
            finding.artifact,
            finding.detail
        );
    }

    if report.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("{TOOL}: {message}");
    eprint!("{USAGE}");
    ExitCode::from(2)
}

/// Unused in the binary, but keeps the path dependency explicit for readers.
#[allow(dead_code)]
fn _path_type_hint(p: &Path) -> bool {
    p.exists()
}
