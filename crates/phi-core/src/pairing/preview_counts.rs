//! Account-side item counts for the "Use your account's data" comparison card.
//!
//! A direct port of the Mac preview post-pass (`PhiSyncEngine.swift:2084-2145`
//! at the reviewed revision) over the latest record per client-tag hash. It is
//! display evidence, not pairing authority, and it does not run the landing
//! planners: they need local Spaces, cursors and eligibility that do not exist
//! before a replace. The rules are documented in `docs/reset-flows.md`
//! ("Account preview counts").
use crate::{
    merge::{client_tag_hash, space_refuses},
    pins::Scope,
    settings::{self, pin_scope},
    sync::prepared::EntityKey,
    wire::SettingEntity,
    wire::{EntityKind, PhiEntity, PinOwner, value},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Account bookmarks, pinned tabs and URL rules that would land after a replace.
/// Field names parallel the local `Inventory` of the replace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ItemCounts {
    pub bookmarks: usize,
    pub pins: usize,
    pub rules: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Item {
    Bookmark {
        uuid: String,
        parent: String,
        space: String,
        folder: bool,
    },
    Pin(PinOwner),
    Rule {
        target: String,
    },
    Space {
        refused: bool,
    },
    Deleted,
    Uncounted,
    Unreadable,
}

#[derive(Clone, Debug)]
struct Record {
    version: i64,
    /// Digest of what the server sent at this version; None for a tombstone.
    digest: Option<[u8; 32]>,
    item: Item,
}

/// The latest classified record per client-tag hash. Bounded by the scan's
/// existing entity and byte limits: one record per accepted entry, holding
/// the hash, a version, a digest and at most three identifiers from the entry.
#[derive(Default)]
pub(super) struct Ledger {
    latest: BTreeMap<String, Record>,
    /// An entry that cannot be keyed by a hash and version (empty tag or
    /// negative version) makes the counts unknown.
    malformed: bool,
    /// The account's settings entity at its highest version, reduced to the
    /// Pin scope it names: none when it is deleted, does not open, names no
    /// scope or one this build does not know, or two deliveries of one
    /// version disagree (finding V10).
    pin_scope: Option<(i64, Option<Scope>)>,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

impl Ledger {
    pub(super) fn clear(&mut self) {
        self.latest.clear();
        self.malformed = false;
        self.pin_scope = None;
    }
    /// The account's settings entity (`phi-settings`): only the Pin scope it
    /// names is kept. It is never an item, and a settings entity that cannot
    /// be read does not make the counts unknown (it never did): the Pins of
    /// every scope count then, as before finding V10.
    pub(super) fn settings(&mut self, version: i64, scope: Option<Scope>) {
        match self.pin_scope {
            Some((seen, _)) if seen > version => {}
            Some((seen, known)) if seen == version => {
                if known != scope {
                    self.pin_scope = Some((version, None));
                }
            }
            _ => self.pin_scope = Some((version, scope)),
        }
    }
    pub(super) fn malformed(&mut self) {
        self.malformed = true;
    }
    fn note(&mut self, tag: &str, version: i64, digest: Option<[u8; 32]>, item: Item) {
        match self.latest.get_mut(tag) {
            Some(seen) if seen.version > version => {}
            // The same version with different content cannot be ordered.
            Some(seen) if seen.version == version => {
                if seen.digest != digest {
                    seen.item = Item::Unreadable;
                }
            }
            _ => {
                self.latest.insert(
                    tag.to_owned(),
                    Record {
                        version,
                        digest,
                        item,
                    },
                );
            }
        }
    }
    pub(super) fn deleted(&mut self, tag: &str, version: i64) {
        self.note(tag, version, None, Item::Deleted);
    }
    /// Ciphertext that does not open or decode.
    pub(super) fn unreadable(&mut self, tag: &str, version: i64, ciphertext: &[u8]) {
        self.note(tag, version, Some(digest(ciphertext)), Item::Unreadable);
    }
    /// A decoded payload. `valid` is false when its known scalars do not have
    /// their declared kinds.
    pub(super) fn decoded(
        &mut self,
        tag: &str,
        version: i64,
        plain: &[u8],
        entity: &PhiEntity,
        valid: bool,
    ) {
        let item = classify(tag, plain, entity, valid);
        self.note(tag, version, Some(digest(plain)), item);
    }

    /// None when any latest record is unreadable or any entry was malformed.
    pub(super) fn counts(&self) -> Option<ItemCounts> {
        if self.malformed
            || self
                .latest
                .values()
                .any(|r| matches!(r.item, Item::Unreadable))
        {
            return None;
        }
        let state = |tag: String| self.latest.get(&client_tag_hash(&tag)).map(|r| &r.item);
        let deleted = |tag: String| matches!(state(tag), Some(Item::Deleted));
        let space_lands = |uuid: &str| {
            !uuid.is_empty()
                && match state(format!("phi-space:{uuid}")) {
                    Some(Item::Deleted) => false,
                    Some(Item::Space { refused }) => !refused,
                    _ => true,
                }
        };
        let nodes: BTreeMap<&str, (&str, &str)> = self
            .latest
            .values()
            .filter_map(|r| match &r.item {
                Item::Bookmark {
                    uuid,
                    parent,
                    space,
                    ..
                } => Some((uuid.as_str(), (parent.as_str(), space.as_str()))),
                _ => None,
            })
            .collect();
        let lands = bookmark_outcomes(&nodes, &space_lands, &|parent| {
            deleted(format!("phi-bookmark:{parent}"))
        });
        // Finding V10 (M5, the coordinator's ruling on the implementer's
        // design): after a change of the Pin scope the account keeps the Pins
        // of the scopes it had before, so only the Pins of the scope that the
        // account's setting names are the pinned tabs a user sees. Without a
        // readable scope in that setting (no settings entity, no scope value,
        // or a value this build does not know) every scope counts, as before.
        let scope = self.pin_scope.and_then(|(_, scope)| scope);
        let in_scope = |owner: &PinOwner| match (scope, owner) {
            (None, _)
            | (Some(Scope::App), PinOwner::App)
            | (Some(Scope::Profile), PinOwner::Profile(_))
            | (Some(Scope::Space), PinOwner::Space(_)) => true,
            (Some(_), _) => false,
        };
        let mut out = ItemCounts {
            bookmarks: 0,
            pins: 0,
            rules: 0,
        };
        for record in self.latest.values() {
            match &record.item {
                Item::Bookmark {
                    uuid,
                    folder: false,
                    ..
                } if lands.get(uuid.as_str()) == Some(&true) => out.bookmarks += 1,
                Item::Pin(owner) => {
                    let counts = in_scope(owner)
                        && match owner {
                            PinOwner::App => true,
                            PinOwner::Space(space) => space_lands(space),
                            PinOwner::Profile(profile) => {
                                !deleted(format!("phi-profile:{profile}"))
                            }
                        };
                    out.pins += usize::from(counts);
                }
                Item::Rule { target } => out.rules += usize::from(space_lands(target)),
                _ => {}
            }
        }
        Some(out)
    }
}

/// Mac `bookmarkLands`: a descendant follows its root ancestor's Space. A
/// deleted missing parent lifts the item to its own Space root; a missing parent
/// the account does not hold parks it. On a cycle (or a chain into one) the
/// walk stops and the starting item's own Space decides. Linear in the number
/// of bookmarks: every walk stops at the first node already decided.
fn bookmark_outcomes<'a>(
    nodes: &BTreeMap<&'a str, (&'a str, &'a str)>,
    space_lands: &dyn Fn(&str) -> bool,
    parent_deleted: &dyn Fn(&str) -> bool,
) -> BTreeMap<&'a str, bool> {
    #[derive(Clone, Copy)]
    enum Outcome {
        Lands(bool),
        Cycle,
    }
    let mut decided: BTreeMap<&str, Outcome> = BTreeMap::new();
    for &start in nodes.keys() {
        let mut path: Vec<&str> = Vec::new();
        let mut on_path = std::collections::BTreeSet::new();
        let mut current = start;
        let outcome = loop {
            if let Some(outcome) = decided.get(current) {
                break *outcome;
            }
            if !on_path.insert(current) {
                break Outcome::Cycle;
            }
            path.push(current);
            let (parent, space) = nodes[current];
            if parent.is_empty() {
                break Outcome::Lands(space_lands(space));
            }
            match nodes.get_key_value(parent) {
                Some((&next, _)) => current = next,
                None => break Outcome::Lands(parent_deleted(parent) && space_lands(space)),
            }
        };
        for id in path {
            decided.insert(id, outcome);
        }
    }
    decided
        .into_iter()
        .map(|(id, outcome)| {
            let lands = match outcome {
                Outcome::Lands(lands) => lands,
                Outcome::Cycle => space_lands(nodes[id].1),
            };
            (id, lands)
        })
        .collect()
}

fn classify(tag: &str, plain: &[u8], entity: &PhiEntity, valid: bool) -> Item {
    // An unknown kind is newer than this build and none of the counted kinds.
    let Some(kind) = &entity.kind else {
        return Item::Uncounted;
    };
    if !valid
        || EntityKey::from_payload(plain)
            .and_then(|key| key.tag())
            .ok()
            .as_deref()
            != Some(tag)
    {
        return Item::Unreadable;
    }
    match kind {
        EntityKind::Bookmark(b) => Item::Bookmark {
            uuid: b.bookmark_uuid.clone(),
            parent: value(&b.parent_uuid).str().into(),
            space: value(&b.space_uuid).str().into(),
            folder: b.is_folder,
        },
        EntityKind::PinTab(p) => Item::Pin(p.owner.clone()),
        EntityKind::UrlRule(r) => Item::Rule {
            target: value(&r.target_space_uuid).str().into(),
        },
        EntityKind::Space(s) => Item::Space {
            refused: space_refuses(s),
        },
        EntityKind::Profile(_) | EntityKind::Setting(_) => Item::Uncounted,
    }
}

/// The Pin scope that the account's settings entity names, if this build
/// knows it.
pub(super) fn named_pin_scope(settings_entity: &SettingEntity) -> Option<Scope> {
    settings_entity
        .values
        .get(settings::Key::PinScope.as_str())
        .and_then(|v| pin_scope::parse(v.str()))
}
