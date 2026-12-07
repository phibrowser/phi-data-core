//! Kept Pins whose identity the account deleted (M5 slice S6k, finding V11;
//! the design is the implementer's under the coordinator's ruling on the
//! owner's decisions of 2026-11-25). A row that a cleanup kept is an unsigned
//! row whose seed is the version it last synced; these witnesses make one by
//! giving an unpublished row the seed of its own identity, then deliver the
//! account's death of that identity on a page.
use super::*;
use phi_core::{
    pin_identity::{Key, resolution},
    sync::prepared::EntityKey,
    wire::{EntityKind, PhiEntity, PinOwner, PinTabEntity, SettingValue},
};

fn key_of(store: &Store<'_, '_>, row: &LocalTabId) -> Key {
    Key::new(lineage_of(store, row), PinOwner::App).unwrap()
}
fn lineage_of(store: &Store<'_, '_>, row: &LocalTabId) -> String {
    let bytes: Vec<u8> = store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [row.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    String::from_utf8(bytes).unwrap()
}
fn url(n: usize) -> String {
    format!("https://new-pin.test/{n}")
}
/// The account's copy of an App Pin, as a seed: `partner` and `layout` for a
/// half of a pair.
fn synced(
    lineage: &str,
    partner: &str,
    layout: Option<&str>,
    title: &str,
    url: &str,
    stamp: i64,
) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: lineage.into(),
            owner: PinOwner::App,
            title: Some(SettingValue::string(title, stamp)),
            url: Some(SettingValue::string(url, stamp)),
            split_partner_uuid: Some(SettingValue::string(partner, stamp)),
            rank: Some(SettingValue::string("V", stamp)),
            created_at_ms: 12,
            source: 3,
            split_pane_uuids: None,
            split_layout: layout.map(|l| SettingValue::string(l, stamp)),
            unknown: Vec::new(),
        })),
        unknown: Vec::new(),
    }
    .encode()
}
fn set_seed(store: &Store<'_, '_>, row: &LocalTabId, raw: Vec<u8>) {
    let seed = phi_core::pin_identity::Seed::new(raw).unwrap();
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
            params![crate::values::PinSeedValue(seed), row.as_str()],
        )
        .unwrap();
}
fn death_of(key: &Key, version: u64) -> Vec<u8> {
    let pin = EntityKey {
        kind: Kind::Pin,
        identity: key.encode(),
    };
    entity(&pin.tag().unwrap(), version, true, &[])
}
fn keep_deaths(keep: bool) {
    crate::data::tests::KEEP_KEPT_DEATHS.with(|k| k.set(keep));
}
fn titles(store: &Store<'_, '_>) -> Vec<String> {
    store
        .db
        .prepare("SELECT title FROM tab_rows WHERE row_kind=3 ORDER BY title")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn has_seed(store: &Store<'_, '_>, row: &LocalTabId) -> bool {
    store
        .db
        .query_row(
            "SELECT pin_projection_seed IS NOT NULL FROM tab_rows WHERE local_id=?",
            [row.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}
/// The death's raw entry: its disposition, and whether an unmatched tombstone
/// still holds the tag.
fn held(store: &Store<'_, '_>, key: &Key) -> (i64, bool) {
    let tag = EntityKey {
        kind: Kind::Pin,
        identity: key.encode(),
    }
    .tag()
    .unwrap();
    store
        .db
        .query_row(
            "SELECT disposition,EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?1) FROM unreadable_arrivals WHERE tag_hash=?1 AND reason=5",
            [&tag],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
/// The cursor of `key`: its claim, server version and whether it is deleted.
fn cursor_of(store: &Store<'_, '_>, key: &Key) -> Option<(Option<String>, i64, bool)> {
    store
        .db
        .query_row(
            "SELECT local_claim,server_version,deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap()
}
fn published(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) -> Vec<Vec<u8>> {
    let (attempt, j) = issue(store, h, private, 210);
    drop(attempt);
    j.artifact
        .record()
        .entries
        .iter()
        .map(|e| e.snapshot.key.identity.clone())
        .collect()
}

struct Kept {
    rows: Vec<LocalTabId>,
    keys: Vec<Key>,
    private: DevicePrivateKey,
    proof: DeviceAuthorization,
}
/// A paired App-scope store with two Pins (`new pin 0`, `new pin 1`; a pair
/// of the layout `horizontal` with `pair`) that a cleanup kept: each row's
/// seed is its own identity's copy, titled `seeds[n]`, with the edit stamp
/// `stamp`.
fn kept(store: &mut Store<'_, '_>, pair: bool, seeds: [&str; 2], stamp: i64) -> Kept {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(store, &private, &proof, &[]);
    claim_tests::settle_empty(store, &h, &private);
    let rows = claim_tests::create(store, 2, pair, 230);
    let keys: Vec<Key> = rows.iter().map(|r| key_of(store, r)).collect();
    for n in 0..2 {
        let (partner, layout) = if pair {
            (keys[1 - n].lineage(), Some("horizontal"))
        } else {
            ("", None)
        };
        set_seed(
            store,
            &rows[n],
            synced(keys[n].lineage(), partner, layout, seeds[n], &url(n), stamp),
        );
    }
    Kept {
        rows,
        keys,
        private,
        proof,
    }
}

/// Only the account changed the Pin since its seed (the device kept it as
/// it last synced it) and the account deleted it: the deletion stands, as it
/// would have on a paired device. The row goes, the death becomes the
/// ordinary deleted, unclaimed cursor of the identity, and the mount checks
/// that receipt. The kept row whose identity the account did not delete is
/// untouched. Neither the seed's stamps nor the death's version decide it.
#[test]
fn an_unchanged_kept_pin_whose_identity_the_account_deleted_goes() {
    for stamp in [1, i64::MAX / 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let k = kept(&mut store, false, ["new pin 0", "new pin 1"], stamp);
        let h = drain(&mut store, &k.private, &k.proof, &[death_of(&k.keys[0], 2)]);
        assert_eq!(titles(&store), ["new pin 1"], "{stamp}");
        assert_eq!(cursor_of(&store, &k.keys[0]), Some((None, 2, true)));
        assert_eq!(held(&store, &k.keys[0]), (7, false));
        // The other kept row: its seed and identity stand, nothing at it.
        assert!(has_seed(&store, &k.rows[1]));
        assert_eq!(lineage_of(&store, &k.rows[1]), k.keys[1].lineage());
        assert_eq!(cursor_of(&store, &k.keys[1]), None);
        let sent = published(&mut store, &h, &k.private);
        assert!(!sent.contains(&k.keys[0].encode()), "{stamp}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(titles(&store), ["new pin 1"]);
    }
}

/// This device changed the Pin since its seed and the account deleted it:
/// the row stays and becomes a Pin of its own at the identity that every
/// device derives from the dead identity and the content it keeps, and that
/// identity is published as a new Pin; the dead identity is never published
/// again. The stamps decide nothing.
#[test]
fn a_kept_pin_changed_here_whose_identity_the_account_deleted_is_kept_under_a_new_identity() {
    for stamp in [1, i64::MAX / 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let k = kept(&mut store, false, ["Base", "new pin 1"], stamp);
        let h = drain(&mut store, &k.private, &k.proof, &[death_of(&k.keys[0], 2)]);
        assert_eq!(titles(&store), ["new pin 0", "new pin 1"], "{stamp}");
        let signature =
            crate::data::pin_settlement::copy_signature(("new pin 0", &url(0)), None, None);
        let lineage = resolution::kept_copy_lineage(&k.keys[0], &signature);
        assert_eq!(lineage_of(&store, &k.rows[0]), lineage.as_str());
        assert!(!has_seed(&store, &k.rows[0]));
        assert_eq!(cursor_of(&store, &k.keys[0]), Some((None, 2, true)));
        assert_eq!(held(&store, &k.keys[0]), (7, false));
        let new = Key::new(lineage.as_str().into(), PinOwner::App).unwrap();
        let sent = published(&mut store, &h, &k.private);
        assert!(sent.contains(&new.encode()), "{stamp}: {sent:?}");
        assert!(!sent.contains(&k.keys[0].encode()), "{stamp}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(titles(&store), ["new pin 0", "new pin 1"]);
    }
}

/// A pair is judged whole. Both halves unchanged and both identities
/// deleted: the pair goes. One half changed here: both halves stay, linked,
/// under new identities, and the pair is published. Only one half's identity
/// deleted (the account removed one pane): the pair is left as it is (a
/// residual of the slice, `docs/testing.md`).
#[test]
fn a_kept_pair_whose_identities_the_account_deleted_is_judged_whole() {
    for (seeds, both, expected) in [
        (["new pin 0", "new pin 1"], true, vec![]),
        (["new pin 0", "Base"], true, vec!["new pin 0", "new pin 1"]),
        (
            ["new pin 0", "new pin 1"],
            false,
            vec!["new pin 0", "new pin 1"],
        ),
    ] {
        let ctx = format!("{seeds:?} both {both}");
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let k = kept(&mut store, true, seeds, 1);
        let mut deaths = vec![death_of(&k.keys[0], 2)];
        if both {
            deaths.push(death_of(&k.keys[1], 2));
        }
        let h = drain(&mut store, &k.private, &k.proof, &deaths);
        assert_eq!(titles(&store), expected, "{ctx}");
        if !both {
            // Left as it is: the seeds and identities stand, the death holds.
            for (row, key) in k.rows.iter().zip(&k.keys) {
                assert!(has_seed(&store, row), "{ctx}");
                assert_eq!(lineage_of(&store, row), key.lineage(), "{ctx}");
            }
            assert_eq!(held(&store, &k.keys[0]), (3, true), "{ctx}");
            assert_eq!(cursor_of(&store, &k.keys[0]), None, "{ctx}");
        } else if !expected.is_empty() {
            let sent = published(&mut store, &h, &k.private);
            let new: Vec<_> = k
                .rows
                .iter()
                .map(|r| Key::new(lineage_of(&store, r), PinOwner::App).unwrap())
                .collect();
            for ((new, old), row) in new.iter().zip(&k.keys).zip(&k.rows) {
                assert_ne!(new, old, "{ctx}");
                assert!(!has_seed(&store, row), "{ctx}");
                assert!(sent.contains(&new.encode()), "{ctx}: {sent:?}");
                assert!(!sent.contains(&old.encode()), "{ctx}");
                assert_eq!(cursor_of(&store, old), Some((None, 2, true)));
            }
            let partners: Vec<Option<String>> = k
                .rows
                .iter()
                .map(|r| {
                    store
                        .db
                        .query_row(
                            "SELECT split_partner FROM tab_rows WHERE local_id=?",
                            [r.as_str()],
                            |row| row.get(0),
                        )
                        .unwrap()
                })
                .collect();
            assert_eq!(partners[0].as_deref(), Some(k.rows[1].as_str()), "{ctx}");
            assert_eq!(partners[1].as_deref(), Some(k.rows[0].as_str()), "{ctx}");
        } else {
            for n in 0..2 {
                assert_eq!(cursor_of(&store, &k.keys[n]), Some((None, 2, true)));
            }
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// A store of the build before slice S6k holds the row and the held death
/// (finding V11: nothing published, nothing deleted, the death at
/// disposition 3). Its next mount, or its next page, heals it.
#[test]
fn a_store_that_holds_such_a_row_heals_on_its_next_mount_or_page() {
    for mount in [true, false] {
        for seeds in [["new pin 0", "new pin 1"], ["Base", "new pin 1"]] {
            let ctx = format!("mount {mount} {seeds:?}");
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let k = kept(&mut store, false, seeds, 1);
            keep_deaths(true);
            let h = drain(&mut store, &k.private, &k.proof, &[death_of(&k.keys[0], 2)]);
            // The page variant pulls again later, so it sends nothing now.
            if mount {
                let sent = published(&mut store, &h, &k.private);
                assert!(!sent.contains(&k.keys[0].encode()), "{ctx}: limbo");
            }
            keep_deaths(false);
            // Finding V11 at Store level.
            assert_eq!(titles(&store), ["new pin 0", "new pin 1"], "{ctx}");
            assert!(has_seed(&store, &k.rows[0]), "{ctx}");
            assert_eq!(held(&store, &k.keys[0]), (3, true), "{ctx}");
            assert_eq!(cursor_of(&store, &k.keys[0]), None, "{ctx}");
            if mount {
                drop(store);
                store = Store::open(&mut control, &f.path).unwrap();
            } else {
                // The next page of the same session, with nothing new.
                drain(&mut store, &k.private, &k.proof, &[]);
            }
            let expected: &[&str] = if seeds[0] == "Base" {
                &["new pin 0", "new pin 1"]
            } else {
                &["new pin 1"]
            };
            assert_eq!(titles(&store), expected, "{ctx}");
            assert_eq!(held(&store, &k.keys[0]), (7, false), "{ctx}");
            assert_eq!(
                cursor_of(&store, &k.keys[0]),
                Some((None, 2, true)),
                "{ctx}"
            );
        }
    }
}

/// The death's receipt is the ordinary one of a deleted, unclaimed cursor:
/// a cursor tampered with after the settlement refuses the mount.
#[test]
fn a_tampered_receipt_of_the_death_refuses_the_mount() {
    for seeds in [["new pin 0", "new pin 1"], ["Base", "new pin 1"]] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let k = kept(&mut store, false, seeds, 1);
        drain(&mut store, &k.private, &k.proof, &[death_of(&k.keys[0], 2)]);
        assert_eq!(held(&store, &k.keys[0]), (7, false));
        store
            .db
            .execute(
                "UPDATE entity_cursors SET server_id='another' WHERE kind=4 AND identity=?",
                [k.keys[0].encode()],
            )
            .unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{seeds:?}");
    }
}
