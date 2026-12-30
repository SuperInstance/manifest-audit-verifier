//! Filesystem-backed artifact source (feature `std`).
//!
//! The core never touches a filesystem; this module supplies the one
//! implementation the host binary uses: it resolves an artifact path
//! against the manifest's root directory and reads the bytes.

use std::path::{Path, PathBuf};

use alloc::string::{String, ToString};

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
