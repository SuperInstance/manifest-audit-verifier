//! Filesystem-backed artifact source (feature `std`).
//!
//! The core never touches a filesystem; this module supplies the one
//! implementation the host binary uses: it resolves an artifact path
//! against the manifest's root directory and reads the bytes, and it walks
//! a directory tree for the MAV2 `tree` directive.

use std::path::{Path, PathBuf};

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::verify::{ArtifactError, ArtifactSource};

/// Reads artifact bytes from a directory tree.
#[derive(Clone, Debug, Default)]
pub struct FsSource;

impl FsSource {
    /// A filesystem artifact source.
    pub fn new() -> Self {
        Self
    }
}

impl ArtifactSource for FsSource {
    fn read(&self, root: &str, path: &str) -> Result<Vec<u8>, ArtifactError> {
        let full = Path::new(root).join(path);
        match std::fs::read(&full) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(ArtifactError::NotFound),
            Err(err) => Err(ArtifactError::Io(err.to_string())),
        }
    }

    fn list_dir(&self, root: &str, path: &str) -> Result<Vec<String>, ArtifactError> {
        let base = Path::new(root).join(path);
        let mut out: Vec<String> = Vec::new();
        walk(&base, &base, &mut out)?;
        Ok(out)
    }
}

/// Collect the files under `dir`, relative to `base`.
///
/// The paths use `/` as the separator, whatever the platform, and are
/// collected in directory-walk order: the tree digest sorts before it
/// folds, so the order does not matter.
fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), ArtifactError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ArtifactError::NotFound)
        }
        Err(err) => return Err(ArtifactError::Io(err.to_string())),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => return Err(ArtifactError::Io(err.to_string())),
        };
        let path = entry.path();
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(err) => return Err(ArtifactError::Io(err.to_string())),
        };
        if kind.is_dir() {
            walk(base, &path, out)?;
        } else if kind.is_file() {
            let relative = match path.strip_prefix(base) {
                Ok(relative) => relative,
                Err(err) => return Err(ArtifactError::Io(err.to_string())),
            };
            let mut text = String::new();
            for component in relative.components() {
                if !text.is_empty() {
                    text.push('/');
                }
                text.push_str(&component.as_os_str().to_string_lossy());
            }
            out.push(text);
        }
        // Symlinks and other special entries are skipped: a tree digest
        // covers regular files.
    }
    Ok(())
}

/// The parent directory of a path, as a string.
///
/// A path with no parent resolves to the current directory's `.`.
pub fn parent_dir(path: &str) -> String {
    match Path::new(path).parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_string_lossy().to_string(),
        _ => ".".to_string(),
    }
}

/// The file name of a path, as a string.
pub fn file_name(path: &str) -> String {
    match PathBuf::from(path).file_name() {
        Some(n) => n.to_string_lossy().to_string(),
        None => path.to_string(),
    }
}
