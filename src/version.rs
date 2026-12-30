//! Versions and version ranges.
//!
//! The registry versions in this workspace are all `major.minor.patch`, so
//! the version type here is deliberately narrow: three decimal components and
//! nothing else. Pre-release and build metadata are rejected rather than
//! half-supported, because a range check that silently ignores a
//! pre-release suffix is exactly the kind of check that produces a wrong
//! "pass".
//!
//! A version range is a conjunction of comparators, written the way
//! Cargo writes them: `^`, `=`, `>=`, `>`, `<=`, `<`, or `*` for
//! "any version", several of them separated by commas.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::error::VersionError;

/// A `major.minor.patch` version.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Version {
    /// Major component.
    pub major: u64,
    /// Minor component.
    pub minor: u64,
    /// Patch component.
    pub patch: u64,
}

impl Version {
    /// Parse a `major.minor.patch` string.
    ///
    /// # Errors
    ///
    /// Returns [`VersionError`] when the text is not exactly three
    /// non-empty decimal components.
    pub fn parse(text: &str) -> Result<Self, VersionError> {
        let mut parts = text.split('.');
        let major = parse_component(parts.next())?;
        let minor = parse_component(parts.next())?;
        let patch = parse_component(parts.next())?;
        if parts.next().is_some() {
            return Err(VersionError::TooManyParts);
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    /// The canonical text of this version.
    pub fn to_text(self) -> String {
        alloc::format!("{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl core::str::FromStr for Version {
    type Err = VersionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Version::parse(text)
    }
}

fn parse_component(part: Option<&str>) -> Result<u64, VersionError> {
    let part = part.ok_or(VersionError::TooFewParts)?;
    if part.is_empty() {
        return Err(VersionError::EmptyPart);
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VersionError::NonNumeric);
    }
    part.parse::<u64>().map_err(|_| VersionError::Overflow)
}

/// A comparison operator in a version range.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// `=` — exactly this version.
    Exact,
    /// `>=` — this version or newer.
    GreaterEq,
    /// `>` — strictly newer.
    Greater,
    /// `<=` — this version or older.
    LessEq,
    /// `<` — strictly older.
    Less,
}

impl Op {
    fn matches(self, v: &Version, bound: &Version) -> bool {
        match self {
            Op::Exact => v == bound,
            Op::GreaterEq => v >= bound,
            Op::Greater => v > bound,
            Op::LessEq => v <= bound,
            Op::Less => v < bound,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Op::Exact => "=",
            Op::GreaterEq => ">=",
            Op::Greater => ">",
            Op::LessEq => "<=",
            Op::Less => "<",
        }
    }
}

/// One comparator in a version range.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Comparator {
    /// The operator.
    pub op: Op,
    /// The bound it compares against.
    pub version: Version,
}

impl Comparator {
    /// Whether `v` satisfies this comparator.
    pub fn matches(&self, v: &Version) -> bool {
        self.op.matches(v, &self.version)
    }
}

/// A version range: `*`, or a conjunction of comparators.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum VersionReq {
    /// Any version at all.
    Any,
    /// A conjunction of comparators; a version matches when it satisfies all
    /// of them.
    Comparators(Vec<Comparator>),
}

impl VersionReq {
    /// Parse a version range.
    ///
    /// # Errors
    ///
    /// Returns [`VersionError`] when a comparator or a bound is malformed.
    pub fn parse(text: &str) -> Result<Self, VersionError> {
        let trimmed = text.trim();
        if trimmed == "*" {
            return Ok(VersionReq::Any);
        }
        if trimmed.is_empty() {
            return Err(VersionError::EmptyPart);
        }
        let mut comparators: Vec<Comparator> = Vec::new();
        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(VersionError::EmptyPart);
            }
            let (op, rest) = if let Some(r) = part.strip_prefix(">=") {
                (Op::GreaterEq, r)
            } else if let Some(r) = part.strip_prefix("<=") {
                (Op::LessEq, r)
            } else if let Some(r) = part.strip_prefix('>') {
                (Op::Greater, r)
            } else if let Some(r) = part.strip_prefix('<') {
                (Op::Less, r)
            } else if let Some(r) = part.strip_prefix('=') {
                (Op::Exact, r)
            } else if let Some(r) = part.strip_prefix('^') {
                (Op::GreaterEq, r)
            } else {
                // A bare version is a caret requirement, the way Cargo reads
                // it: "0.3.0" means "0.3.0 or a compatible 0.3.x".
                (Op::GreaterEq, part)
            };
            let bound = Version::parse(rest.trim())?;
            comparators.push(Comparator { op, version: bound });
            if op == Op::GreaterEq && !part.starts_with(">=") {
                // Cargo's caret: compatible with the bound, but the next
                // incompatible release stops it.
                comparators.push(Comparator {
                    op: Op::Less,
                    version: caret_upper(bound),
                });
            }
        }
        Ok(VersionReq::Comparators(comparators))
    }

    /// Whether `v` satisfies this range.
    pub fn matches(&self, v: &Version) -> bool {
        match self {
            VersionReq::Any => true,
            VersionReq::Comparators(comparators) => comparators.iter().all(|c| c.matches(v)),
        }
    }

    /// The canonical text of this range.
    pub fn to_text(&self) -> String {
        match self {
            VersionReq::Any => alloc::string::ToString::to_string("*"),
            VersionReq::Comparators(comparators) => {
                let mut out = alloc::string::String::new();
                for (i, c) in comparators.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(c.op.as_str());
                    out.push_str(&c.version.to_text());
                }
                out
            }
        }
    }

    /// The canonical text of this range, without whitespace.
    ///
    /// This is the form a manifest directive uses: the format separates
    /// its fields by whitespace, so a range that needs to round-trip
    /// through a directive line cannot carry a space.
    pub fn to_compact_text(&self) -> String {
        match self {
            VersionReq::Any => alloc::string::ToString::to_string("*"),
            VersionReq::Comparators(comparators) => {
                let mut out = alloc::string::String::new();
                for (i, c) in comparators.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(c.op.as_str());
                    out.push_str(&c.version.to_text());
                }
                out
            }
        }
    }
}

impl core::str::FromStr for VersionReq {
    type Err = VersionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        VersionReq::parse(text)
    }
}

fn caret_upper(bound: Version) -> Version {
    if bound.major > 0 {
        Version {
            major: bound.major + 1,
            minor: 0,
            patch: 0,
        }
    } else if bound.minor > 0 {
        Version {
            major: 0,
            minor: bound.minor + 1,
            patch: 0,
        }
    } else {
        Version {
            major: 0,
            minor: 0,
            patch: bound.patch + 1,
        }
    }
}
