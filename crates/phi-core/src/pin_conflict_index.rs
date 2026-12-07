//! Comparison-only acceleration of `conflicts`. Original identities are never
//! rewritten and an index hit grants no merge, claim or allocation authority.
use super::{Key, local_lineage_key};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;
#[derive(Default)]
pub struct ConflictIndex {
    tags: BTreeSet<String>,
    tuples: BTreeSet<(String, String)>,
}
fn tag(key: &Key) -> String {
    key.client_tag().nfc().collect()
}
fn tuple(key: &Key) -> (String, String) {
    (
        local_lineage_key(key.lineage()).nfc().collect(),
        key.owner_key().nfc().collect(),
    )
}
impl ConflictIndex {
    pub fn insert(&mut self, key: &Key) {
        self.tags.insert(tag(key));
        self.tuples.insert(tuple(key));
    }
    pub fn conflicts(&self, key: &Key) -> bool {
        self.tags.contains(&tag(key)) || self.tuples.contains(&tuple(key))
    }
}

/// Attach caller-owned references to both conflict relations. The references
/// identify evidence to check, not authority to use the corresponding identity.
pub struct ConflictMap<T> {
    tags: BTreeMap<String, BTreeSet<T>>,
    tuples: BTreeMap<(String, String), BTreeSet<T>>,
}
impl<T> Default for ConflictMap<T> {
    fn default() -> Self {
        Self {
            tags: BTreeMap::new(),
            tuples: BTreeMap::new(),
        }
    }
}
impl<T: Clone + Ord> ConflictMap<T> {
    pub fn insert(&mut self, key: &Key, reference: T) {
        self.tags
            .entry(tag(key))
            .or_default()
            .insert(reference.clone());
        self.tuples.entry(tuple(key)).or_default().insert(reference);
    }
    /// A reference may occur twice when both relations match. Callers must
    /// check every returned reference; the first hit is not an ownership proof.
    pub fn conflicting(&self, key: &Key) -> impl Iterator<Item = &T> {
        self.tags
            .get(&tag(key))
            .into_iter()
            .flatten()
            .chain(self.tuples.get(&tuple(key)).into_iter().flatten())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::PinOwner;
    #[test]
    fn conflict_index_preserves_exact_native_lookup_and_tag_alias_relations() {
        let strings = [
            "a",
            "A",
            "é",
            "e\u{301}",
            "İ",
            "i\u{307}",
            "a:\u{301}b",
            "a:\u{301}",
            "app",
            "owner",
        ];
        let mut keys = Vec::new();
        for lineage in strings {
            for owner in strings {
                for o in [
                    PinOwner::App,
                    PinOwner::Profile(owner.into()),
                    PinOwner::Space(owner.into()),
                ] {
                    keys.push(Key::new(lineage.into(), o).unwrap());
                }
            }
        }
        for left in &keys {
            let mut index = ConflictIndex::default();
            index.insert(left);
            for right in &keys {
                assert_eq!(
                    index.conflicts(right),
                    super::super::conflicts(left, right),
                    "{left:?} vs {right:?}"
                );
            }
        }
        let mut index = ConflictIndex::default();
        let mut references = ConflictMap::default();
        for (i, key) in keys.iter().enumerate().step_by(17) {
            index.insert(key);
            references.insert(key, i);
            references.insert(key, i);
        }
        for key in &keys {
            assert_eq!(
                index.conflicts(key),
                keys.iter()
                    .step_by(17)
                    .any(|old| super::super::conflicts(old, key))
            );
            assert_eq!(
                references
                    .conflicting(key)
                    .copied()
                    .collect::<BTreeSet<_>>(),
                keys.iter()
                    .enumerate()
                    .step_by(17)
                    .filter(|(_, old)| super::super::conflicts(old, key))
                    .map(|(i, _)| i)
                    .collect()
            );
        }
    }
}
