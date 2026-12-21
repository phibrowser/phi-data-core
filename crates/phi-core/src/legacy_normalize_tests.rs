use super::*;
use crate::legacy_import::plist::{Value, decode};

/// The defaults writer's property list is one Data object that the legacy
/// reader decodes to the same bytes, for every length class of the object's
/// marker (inline, one-, two- and four-byte lengths).
#[test]
fn a_rewritten_default_is_a_property_list_of_its_bytes() {
    for len in [0usize, 1, 14, 15, 255, 256, 65_535, 65_536, 70_000] {
        let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            decode(&sync_parts::plist_data(&bytes)).unwrap(),
            Value::Data(bytes),
            "{len}"
        );
    }
}

/// The derived identities are UUID-shaped, lowercase and depend on every
/// part and on the parts' boundaries.
#[test]
fn derived_identities_are_stable_and_separate_their_parts() {
    let a = derived(&[b"lineage", b"ab"]);
    assert_eq!(a, derived(&[b"lineage", b"ab"]));
    assert_ne!(a, derived(&[b"lineagea", b"b"]));
    assert_eq!(a.len(), 36);
    assert!(a.chars().all(|c| c == '-' || c.is_ascii_hexdigit()));
    assert_eq!(a, a.to_lowercase());
    assert!(crate::pin_identity::accepts_lineage(
        &crate::pin_identity::local_lineage_key(&a)
    ));
}

/// The action codes are stable and never reused.
#[test]
fn action_codes_are_stable() {
    let codes: Vec<i64> = Action::ALL.iter().map(|a| a.code()).collect();
    assert_eq!(codes, [1, 2, 3, 4, 5]);
    for action in Action::ALL {
        assert_eq!(Action::from_code(action.code()), Some(action));
    }
    assert_eq!(Action::from_code(6), None);
}
