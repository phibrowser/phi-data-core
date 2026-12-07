//! Native scope-mirror initialization policy. This never changes physical rows
//! or grants account authority; the Store owns provenance and transition receipts.
use crate::pins::Scope;

pub const fn name(scope: Scope) -> &'static str {
    match scope {
        Scope::App => "app",
        Scope::Profile => "profile",
        Scope::Space => "space",
    }
}

pub fn parse(value: &str) -> Option<Scope> {
    match value {
        "app" => Some(Scope::App),
        "profile" => Some(Scope::Profile),
        "space" => Some(Scope::Space),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reseed {
    Noop,
    /// A readable physical value seeds an absent native mirror with stamp zero.
    Seed(Scope),
    /// An existing account decision remains authoritative until rows follow it.
    Follow(Scope),
    Unavailable,
}

/// The pinned native mirror treats an unrecognized preference as absent. The
/// common Store must retain unsupported account evidence separately: this policy
/// cannot authorize replacing a known register or invent a readable default.
pub fn reseed(actual: Option<Scope>, mirrored: Option<&str>) -> Reseed {
    let Some(actual) = actual else {
        return Reseed::Unavailable;
    };
    match mirrored.and_then(parse) {
        None => Reseed::Seed(actual),
        Some(scope) if scope == actual => Reseed::Noop,
        Some(scope) => Reseed::Follow(scope),
    }
}
