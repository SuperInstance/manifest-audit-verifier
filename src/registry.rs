//! The registry snapshot.
//!
//! The verifier never talks to the network. It checks versions against a
//! *snapshot*: a text file, one `<crate> <version>` pair per line, that
//! somebody fetched from the crates.io API beforehand. Blank lines and `#`
//! comments are ignored; a comment is the natural place to record the fetch
//! date and the URL.
//!
//! ```text
//! # crates.io snapshot, fetched 2026-12-30
//! # source: https://crates.io/api/v1/crates/weight-journal
//! weight-journal 0.1.0
//! ```
//!
//! The snapshot is the only place a registry fact enters the crate, which
//! keeps the verifier free of TLS, HTTP and rate-limit handling.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::RegistryError;
use crate::version::{Version, VersionReq};

/// A pre-fetched view of the crates.io registry.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Registry {
    entries: Vec<(String, Version)>,
}

impl Registry {
    /// An empty registry.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Parse a registry snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::MalformedLine`] with the line number of the
    /// first line that is not `<crate> <version>`.
    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        let mut entries: Vec<(String, Version)> = Vec::new();
        for (index, raw) in text.split('\n').enumerate() {
            let line = (index + 1) as u32;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            if tokens.len() != 2 {
                return Err(RegistryError::MalformedLine {
                    line,
                    detail: alloc::format!(
                        "expected '<crate> <version>', found {} token(s)",
                        tokens.len()
                    ),
                });
            }
            let version = Version::parse(tokens[1]).map_err(|e| RegistryError::MalformedLine {
                line,
                detail: alloc::format!("bad version {:?}: {}", tokens[1], e),
            })?;
            entries.push((tokens[0].to_string(), version));
        }
        Ok(Self { entries })
    }

    /// Add one `<crate> <version>` entry.
    pub fn insert(&mut self, crate_name: &str, version: Version) {
        self.entries.push((crate_name.to_string(), version));
    }

    /// Whether the registry contains this exact version of this crate.
    pub fn has_version(&self, crate_name: &str, version: &Version) -> bool {
        self.entries
            .iter()
            .any(|(n, v)| n == crate_name && v == version)
    }

    /// Every version of this crate that the snapshot knows about, ascending.
    pub fn versions_of(&self, crate_name: &str) -> Vec<Version> {
        let mut out: Vec<Version> = self
            .entries
            .iter()
            .filter(|(n, _)| n == crate_name)
            .map(|(_, v)| *v)
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether the registry knows this crate at all.
    pub fn knows_crate(&self, crate_name: &str) -> bool {
        self.entries.iter().any(|(n, _)| n == crate_name)
    }

    /// Whether some published version of this crate satisfies the range.
    pub fn satisfies(&self, crate_name: &str, range: &VersionReq) -> bool {
        self.versions_of(crate_name)
            .iter()
            .any(|v| range.matches(v))
    }

    /// The number of `<crate> <version>` entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the snapshot holds no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
