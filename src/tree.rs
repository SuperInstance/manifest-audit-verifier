//! Canonical tree digests (MAV2).
//!
//! A tree digest certifies a *directory* of files with one number, so a
//! corpus of hundreds of files can be pinned without pinning each file.
//!
//! The fold is defined here, in full, so that a verifier and a producer
//! cannot disagree:
//!
//! 1. Collect every regular file under the tree root.
//! 2. For each file compute its SHA-256 digest (FIPS 180-4).
//! 3. Sort the files by their path *relative to the tree root*, ascending
//!    byte order (UTF-8 code point order).
//! 4. Concatenate, for each file in that order, the bytes
//!    `"<relpath>\n<sha256hex>\n"` — the path, one newline, the
//!    64 lowercase hex characters of the digest, one newline.
//! 5. The tree digest is the SHA-256 of that concatenation.
//!
//! The relative path uses "/" as the separator and never starts with
//! "./", so the digest does not depend on where the tree is mounted, and
//! it does not depend on the order the filesystem hands out directory
//! entries.
//!
//! This module is "no_std"-compatible (it needs only "alloc"): a caller
//! that already has a file list can compute the fold without a filesystem.

use alloc::string::String;
use alloc::vec::Vec;

use crate::sha256::sha256;

/// One file of a tree: its path relative to the tree root, and its SHA-256
/// digest.
pub type TreeFile = (String, [u8; 32]);

/// The canonical byte string a tree digest is computed over.
///
/// The files are sorted by relative path (ascending byte order) before the
/// concatenation, so the result does not depend on the order the caller
/// supplies. Duplicate paths are *not* removed: two entries with the same
/// path are two entries, and the fold reflects that.
pub fn canonical_bytes(files: &[TreeFile]) -> Vec<u8> {
    let mut sorted: Vec<&TreeFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut out: Vec<u8> = Vec::new();
    for (path, digest) in sorted {
        out.extend_from_slice(path.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(hex(digest).as_bytes());
        out.push(b'\n');
    }
    out
}

/// The tree digest of a set of files: the SHA-256 of
/// [canonical_bytes].
pub fn tree_digest(files: &[TreeFile]) -> [u8; 32] {
    sha256(&canonical_bytes(files))
}

/// The tree digest of a set of files, as lowercase hex.
pub fn tree_digest_hex(files: &[TreeFile]) -> String {
    hex(&tree_digest(files))
}

/// Lowercase hex encoding of a 32-byte digest.
pub fn hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
