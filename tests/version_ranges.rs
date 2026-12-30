//! The version-range algebra.
//!
//! The range semantics have to match the way Cargo reads a requirement,
//! because a manifest is written by people who already think in Cargo
//! version requirements.

use manifest_audit_verifier::version::{Version, VersionReq};

fn v(text: &str) -> Version {
    Version::parse(text).expect("valid version")
}

fn r(text: &str) -> VersionReq {
    VersionReq::parse(text).expect("valid range")
}

#[test]
fn caret_matches_the_compatible_range() {
    let range = r("^0.1.4");
    assert!(range.matches(&v("0.1.4")));
    assert!(range.matches(&v("0.1.9")));
    assert!(!range.matches(&v("0.2.0")));
    assert!(!range.matches(&v("0.1.3")));

    let range = r("^1.2.3");
    assert!(range.matches(&v("1.2.3")));
    assert!(range.matches(&v("1.9.0")));
    assert!(!range.matches(&v("2.0.0")));
}

#[test]
fn a_bare_version_reads_as_a_caret() {
    let range = r("0.1.4");
    assert!(range.matches(&v("0.1.4")));
    assert!(!range.matches(&v("0.2.0")));
}

#[test]
fn comparators_combine_with_commas() {
    let range = r(">=0.1.0, <0.2.0");
    assert!(range.matches(&v("0.1.0")));
    assert!(range.matches(&v("0.1.7")));
    assert!(!range.matches(&v("0.2.0")));
    assert!(!range.matches(&v("0.0.9")));
}

#[test]
fn star_matches_every_version() {
    let range = r("*");
    assert!(range.matches(&v("0.0.1")));
    assert!(range.matches(&v("99.0.0")));
}

#[test]
fn exact_versions_match_only_themselves() {
    let range = r("=0.1.4");
    assert!(range.matches(&v("0.1.4")));
    assert!(!range.matches(&v("0.1.5")));
}

#[test]
fn the_caret_bound_follows_the_minor_for_zero_major() {
    let range = r("^0.0.3");
    assert!(range.matches(&v("0.0.3")));
    assert!(!range.matches(&v("0.0.4")));
    assert!(!range.matches(&v("0.1.0")));
}

#[test]
fn versions_reject_malformed_text() {
    assert!(Version::parse("").is_err());
    assert!(Version::parse("1.2").is_err());
    assert!(Version::parse("1.2.3.4").is_err());
    assert!(Version::parse("1.2.x").is_err());
    assert!(Version::parse("1..3").is_err());
    assert!(Version::parse("-1.2.3").is_err());
}

#[test]
fn ranges_reject_malformed_text() {
    assert!(VersionReq::parse("").is_err());
    assert!(VersionReq::parse(">=1.0").is_err());
    assert!(VersionReq::parse(">>1.0.0").is_err());
    assert!(VersionReq::parse(">=1.0.0,").is_err());
}

#[test]
fn versions_order_naturally() {
    let mut list = [v("0.2.0"), v("0.1.4"), v("0.10.0"), v("1.0.0")];
    list.sort();
    let text: Vec<String> = list.iter().map(|x| x.to_text()).collect();
    assert_eq!(text, vec!["0.1.4", "0.2.0", "0.10.0", "1.0.0"]);
}
