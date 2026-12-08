//! The bookmark root of a Space that sync lands (finding 2 of the replica
//! witnesses, fixed 2026-11-23): the landing of a Space makes the Space's
//! root in the same transaction, with the ID and shape that the bookmark
//! landing gives a root, so whichever comes first the store holds one root.
//! The two-device witness is `a_bookmark_is_made_in_a_space_that_arrived_empty`
//! in the runtime.
use super::*;
use sha2::{Digest, Sha256};

const DESK: &str = "desk-space";

/// The Space `DESK` of the account's mapped Profile.
fn desk(store: &Store<'_, '_>) -> Vec<u8> {
    let (profile, _) = metadata_tests::mapped(store);
    desk_of(&profile)
}

/// The Space `DESK` of the account Profile `profile`.
fn desk_of(profile: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Space(phi_core::wire::SpaceEntity {
            space_uuid: DESK.into(),
            name: Some(SettingValue::string("Desk", 10)),
            color_hex: Some(SettingValue::string("#123456", 10)),
            icon_name: Some(SettingValue::string("circle", 10)),
            rank: Some(SettingValue::string("W", 10)),
            profile_uuid: Some(SettingValue::string(profile, 10)),
            created_at_ms: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}

/// A top-level bookmark of `DESK`.
fn first_bookmark(id: &str) -> Vec<u8> {
    let mut entity = PhiEntity::decode(&bookmark(id, "", false, 100)).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut entity.kind else {
        panic!()
    };
    b.space_uuid = Some(SettingValue::string(DESK, 100));
    entity.encode()
}

/// The local ID of `DESK`, if it landed.
fn desk_local(store: &Store<'_, '_>) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT local_ref_id FROM space_mappings WHERE local_ref_kind=1 AND global_uuid=CAST(? AS BLOB)",
            [DESK],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}

/// The root ID derived as the bookmark landing derives it, computed here
/// independently: SHA-256 over the domain, a zero byte, the store's UUID and
/// each part with its length as eight big-endian bytes.
fn derived_root(store: &Store<'_, '_>, profile: &str, space: &str) -> String {
    let uuid: Vec<u8> = store
        .db
        .query_row(
            "SELECT store_uuid FROM store_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut hash = Sha256::new();
    hash.update(b"phi-bookmark-root-v1\0");
    hash.update(uuid);
    for part in [profile.as_bytes(), space.as_bytes()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let hex: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("phi-bookmark-root-v1-{hex}")
}

/// Every root of `space`, as `(root, profile)`.
fn roots(store: &Store<'_, '_>, space: &str) -> Vec<(String, String)> {
    store
        .db
        .prepare("SELECT root_id,profile_id FROM bookmark_roots WHERE space_ref_kind=1 AND space_ref_id=? ORDER BY root_id")
        .unwrap()
        .query_map([space], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The one root of `DESK`: the derived ID and the shape of a landed root.
fn assert_one_root(store: &Store<'_, '_>, profile: &str) -> String {
    let space = desk_local(store).expect("the Space landed");
    let roots = roots(store, &space);
    let expected = derived_root(store, profile, &space);
    assert_eq!(roots, [(expected.clone(), profile.to_owned())]);
    // Kind, source type, title, URL, parent, identity, index, owner.
    let shape: String = store
        .db
        .query_row(
            "SELECT row_kind||'|'||source_type||'|'||title||'|'||url||'|'||coalesce(parent_id,'-')||'|'||CASE WHEN sync_uuid IS NULL THEN '-' ELSE hex(sync_uuid) END||'|'||local_index||'|'||profile_id||'|'||space_ref_kind||'|'||coalesce(space_id,'-') FROM tab_rows WHERE local_id=?",
            [&expected],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        shape,
        format!(
            "2|3||{}|-|-|0|{profile}|1|{space}",
            phi_core::bookmarks::creation::FOLDER_URL
        )
    );
    expected
}

fn parent_of(store: &Store<'_, '_>, identity: &str) -> String {
    store
        .db
        .query_row(
            "SELECT parent_id FROM tab_rows WHERE local_id=?",
            [local(&store.db, identity)],
            |r| r.get(0),
        )
        .unwrap()
}

/// A Space that arrives without bookmarks has its root at once: a bookmark
/// made in it with `UseRoot` is accepted. Its first bookmark that arrives
/// later lands under that root, and no second root is made.
#[test]
fn a_space_that_lands_empty_has_its_root_and_its_first_bookmark_lands_under_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let arrived = desk(&store);
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"empty-space",
                false,
                &[arrival(1, &space()), arrival(2, &arrived)]
            )
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 0 }
    );
    let root = assert_one_root(&store, "Default");
    let local_space = desk_local(&store).unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([77; 16]),
        expected_revision: None,
        command: Command::CreateBookmark(phi_core::bookmarks::creation::CreateBookmark {
            extra_panes: Vec::new(),
            title: Some("Lamp".into()),
            url: phi_core::bookmarks::creation::UrlInput::Serialized("https://lamp.test/".into()),
            destination: phi_core::bookmarks::movement::Destination {
                owner: phi_core::bookmarks::movement::Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: phi_core::commands::SpaceRef::Space(
                        LocalSpaceId::new(local_space.clone()).unwrap(),
                    ),
                },
                parent: phi_core::bookmarks::movement::Parent::UseRoot,
            },
            index: None,
            empty_title: phi_core::commands::EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
        }),
    };
    let outcome = store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(1_000_000),
        )
        .unwrap();
    let Outcome::Created { ids, .. } = outcome else {
        panic!("{outcome:?}")
    };
    let lamp: String = store
        .db
        .query_row(
            "SELECT parent_id FROM tab_rows WHERE local_id=?",
            [ids[0].as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(lamp, root);

    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"first-bookmark",
            false,
            &[arrival(3, &first_bookmark("remote-first"))],
        ),
    )
    .unwrap();
    assert_eq!(assert_one_root(&store, "Default"), root);
    assert_eq!(parent_of(&store, "remote-first"), root);
    validate_local_subset(&store.db).unwrap();
}

/// A Space and its first bookmark in one page, in either order of the
/// page: the store holds one root, the bookmark under it.
#[test]
fn a_space_and_its_first_bookmark_in_one_page_make_one_root_in_either_order() {
    for bookmark_first in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let arrived = arrival(2, &desk(&store));
        let first = arrival(3, &first_bookmark("remote-first"));
        let entries = if bookmark_first {
            [arrival(1, &space()), first, arrived]
        } else {
            [arrival(1, &space()), arrived, first]
        };
        let h = begin(&mut store, &private, &proof);
        assert_eq!(
            finish(
                &mut store,
                &h,
                &private,
                &page(b"one-page", false, &entries)
            )
            .unwrap(),
            sync::Progress::Drained { held_arrivals: 0 },
            "bookmark first: {bookmark_first}"
        );
        let root = assert_one_root(&store, "Default");
        assert_eq!(
            parent_of(&store, "remote-first"),
            root,
            "bookmark first: {bookmark_first}"
        );
        validate_local_subset(&store.db).unwrap();
    }
}

/// A Space of a Profile that is not available does not land, so it has no
/// root; when the Profile is available again the Space lands with its root.
/// The rule that governs the landing of such a Space is unchanged.
#[test]
fn a_space_of_an_unavailable_profile_has_no_root_until_it_lands() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    // A second mapped Profile, absent on this device.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Ordinary','guid-ordinary','Ordinary',1,0,0)",
                [],
            )?;
            db.execute(
                "INSERT INTO profile_mappings VALUES('Ordinary',CAST('ordinary-remote' AS BLOB),0,1)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let arrived = desk_of("ordinary-remote");
    // A round whose native Profile list is `natives`.
    let round = |store: &mut Store<'_, '_>, proof: &DeviceAuthorization, natives: &[&str]| {
        let now = store.sync_session.observed_time();
        store
            .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
            .unwrap();
        let inventory = store
            .begin_sync_round(store.token(), domain(), proof, &private, now)
            .unwrap();
        let handle = inventory.handle().clone();
        store
            .finish_sync_inventory(
                inventory,
                InventoryResult::Observed(
                    natives
                        .iter()
                        .map(|id| NativeProfile {
                            id: LocalProfileId::new((*id).into()).unwrap(),
                            name: (*id).into(),
                            device_only: false,
                        })
                        .collect(),
                ),
            )
            .unwrap();
        handle
    };
    let h = round(&mut store, &proof, &["Default"]);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"unavailable",
            false,
            &[arrival(1, &space()), arrival(2, &arrived)],
        ),
    )
    .unwrap();
    assert_eq!(desk_local(&store), None);
    let all: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM bookmark_roots WHERE space_ref_kind=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(all, 0);

    // The Profile is there again: the native list brings it back, and the
    // Space lands with its root.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE profiles SET availability=0 WHERE local_id='Ordinary'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = round(&mut store, &proof, &["Default", "Ordinary"]);
    finish(&mut store, &h, &private, &page(b"available", false, &[])).unwrap();
    assert_one_root(&store, "Ordinary");
    validate_local_subset(&store.db).unwrap();
}
