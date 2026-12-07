//! Pinned identity primitives, not runtime claim/owner admission.
//!
//! A legacy account lineage need not have UUID shape. Incoming bytes must never
//! pass through local lowercasing or be replaced with a newly allocated UUID.
//! Internal tuple keys retain owner kind and exact components. A concatenated
//! client tag alone cannot authorize a cursor/row association.
#[path = "pin_key.rs"]
mod key;
use crate::{
    ids::PinLineage,
    text,
    wire::{PinOwner, PinTabEntity},
};
pub use key::{Error as KeyError, Key};
#[path = "pin_conflict_index.rs"]
mod conflict_index;
pub use conflict_index::{ConflictIndex, ConflictMap};
#[path = "pin_seed.rs"]
mod seed;
pub use seed::Seed;
#[path = "pin_allocation.rs"]
pub mod allocation;
#[path = "pin_components.rs"]
pub mod components;
#[path = "pin_projection.rs"]
pub mod projection;
#[path = "pin_resolution.rs"]
pub mod resolution;
use sha1::{Digest, Sha1};
use unicode_segmentation::UnicodeSegmentation;
#[path = "identity_unicode.rs"]
mod unicode;

fn in_ranges(value: char, ranges: &[(u32, u32)]) -> bool {
    let value = value as u32;
    let index = ranges.partition_point(|(_, end)| *end < value);
    ranges.get(index).is_some_and(|(start, _)| *start <= value)
}
fn case_map(input: &str, table: &[(u32, &str)]) -> String {
    let mut result = String::with_capacity(input.len());
    for c in input.chars() {
        match table.binary_search_by_key(&(c as u32), |(cp, _)| *cp) {
            Ok(i) => result.push_str(table[i].1),
            Err(_) => result.push(c),
        }
    }
    result
}
fn uppercase(character: &str) -> bool {
    let mut scalars = character.chars();
    let Some(first) = scalars.next() else {
        return false;
    };
    if scalars.next().is_none() {
        return in_ranges(first, unicode::UPPERCASE);
    }
    // Swift Character uses canonically equivalent full-character case mapping,
    // not just an uppercase test of its first scalar (except its scalar fast path).
    text::content_equal(character, &case_map(character, unicode::UPPER))
        && !text::content_equal(character, &case_map(character, unicode::LOWER))
}

/// Bookmark/URL-rule native shape guard only. Owner resolution, kind-specific
/// rules and client-tag verification remain mandatory; this is not a UUID parser.
pub fn accepts_owned_id(value: &str) -> bool {
    !value.is_empty()
        && !value.graphemes(true).any(|g| {
            uppercase(g)
                || g.chars()
                    .next()
                    .is_some_and(|c| in_ranges(c, unicode::WHITESPACE))
        })
}
/// Exact native guard, not proof that the concatenated key is reversible. Swift
/// tests a colon Character: a colon with combining marks can pass this guard.
/// Runtime association must retain/check both components and reject tag aliases;
/// it cannot recover a tuple by splitting this string or trust this guard alone.
pub fn accepts_lineage(value: &str) -> bool {
    accepts_owned_id(value) && !value.graphemes(true).any(|g| g == ":") && !value.contains('\0')
}
/// Only for the legacy local-to-wire boundary. Never normalize an incoming key.
pub fn local_lineage_key(value: &str) -> String {
    case_map(value, unicode::LOWER)
}

/// Native local lookup equivalence. This validates an already bound row/claim;
/// it does not establish a claim or change either stored spelling.
pub fn local_lineages_equal(a: &str, b: &str) -> bool {
    text::content_equal(&local_lineage_key(a), &local_lineage_key(b))
}

/// Conflict-only identity relation shared by finite planning and runtime gates.
/// Native lookup lowercases lineage and compares canonical strings; legacy tags
/// can also alias across owner kinds or delimiter boundaries. Retain exact tuples
/// and payloads: this relation never authorizes a merge or cursor association.
pub fn conflicts(a: &Key, b: &Key) -> bool {
    a == b
        || text::content_equal(&a.client_tag(), &b.client_tag())
        || (local_lineages_equal(a.lineage(), b.lineage())
            && text::content_equal(a.owner_key(), b.owner_key()))
}

fn owner_key(owner: &PinOwner) -> &str {
    match owner {
        PinOwner::App => "app",
        PinOwner::Space(id) | PinOwner::Profile(id) => id,
    }
}
/// Exact native key construction, without validation or mapping. In particular,
/// Space/Profile owner kinds sharing the same owner string share the same tag.
pub fn wire_identity(entity: &PinTabEntity) -> String {
    if entity.pin_uuid.is_empty() {
        String::new()
    } else {
        format!("{}:{}", entity.pin_uuid, owner_key(&entity.owner))
    }
}
pub fn client_tag(entity: &PinTabEntity) -> String {
    format!("phi-pin:{}:{}", entity.pin_uuid, owner_key(&entity.owner))
}

/// Frozen A11 formula applied once by a finite validated plan, never a collision
/// probing loop. It does not validate or normalize the supplied legacy seed.
pub fn derived_lineage(normalized_seed: &str, ordinal: u64) -> PinLineage {
    let mut hash = Sha1::new();
    hash.update(b"phi-pin-variant|");
    hash.update(normalized_seed.as_bytes());
    hash.update(b"|");
    hash.update(ordinal.to_string().as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Legacy output is UUID-shaped SHA-1, without RFC version/variant bit edits.
    PinLineage::from_uuid_bytes(bytes)
}
