use super::*;
use crate::values::RankValue;
use phi_core::{
    sync::prepared::EntityKey,
    wire::{BookmarkEntity, EntityKind, PhiEntity, SettingValue, value},
};
#[path = "data_sync_bookmark_deletion_tests.rs"]
mod deletion_tests;
#[path = "data_sync_bookmark_identity_tests.rs"]
mod identity_tests;
#[path = "data_sync_bookmark_local_delete_tests.rs"]
mod local_delete_tests;
#[path = "data_sync_bookmark_orphan_tests.rs"]
mod orphan_tests;
#[path = "data_sync_bookmark_publish_tests.rs"]
mod publication_tests;
#[path = "data_sync_space_root_tests.rs"]
mod space_root_tests;

fn bookmark(id: &str, parent: &str, folder: bool, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: id.into(),
            is_folder: folder,
            space_uuid: Some(SettingValue::string("default-space", stamp)),
            parent_uuid: Some(SettingValue::string(parent, stamp)),
            rank: Some(SettingValue::string("V", stamp)),
            title: Some(SettingValue::string(id, stamp)),
            url: Some(SettingValue::string("https://example.test/remote", stamp)),
            secondary_url: Some(SettingValue::string("", stamp)),
            secondary_title: Some(SettingValue::string("", stamp)),
            source: 3,
            created_at_ms: 12,
            split_extra_panes: None,
            split_layout: None,
            unknown: vec![0x60, 7],
        })),
        unknown: vec![0xa0, 6, 1],
    }
    .encode()
}
pub(super) fn space() -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Space(wire::SpaceEntity {
            space_uuid: "default-space".into(),
            name: Some(SettingValue::string("Default", 10)),
            color_hex: Some(SettingValue::string("#123456", 10)),
            icon_name: Some(SettingValue::string("circle", 10)),
            rank: Some(SettingValue::string("V", 10)),
            created_at_ms: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn arrival(version: u64, payload: &[u8]) -> Vec<u8> {
    metadata_tests::arrival(version, payload)
}
fn local(db: &Connection, id: &str) -> String {
    db.query_row(
        "SELECT local_claim FROM entity_cursors WHERE kind=3 AND identity=?",
        [id.as_bytes()],
        |r| r.get(0),
    )
    .unwrap()
}
type Carriers = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);
fn cursor(db: &Connection, id: &str) -> Carriers {
    db.query_row("SELECT server_payload,reconciled_payload,pending_inbound FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
}
fn unsigned_tree(store: &mut Store<'_, '_>) -> (LocalTabId, LocalTabId) {
    use phi_core::bookmarks::{
        creation::CreateFolder,
        movement::{Destination, Owner, Parent},
    };
    let request = Request {
        operation: OperationId::from_bytes([211; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::CreateFolder(CreateFolder {
            title: "Adopted folder".into(),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
            index: Some(0),
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let folder = ids[0].clone();
    let mut request = super::super::bookmark_creation::command();
    request.expected_revision = None;
    let Command::CreateBookmark(b) = &mut request.command else {
        panic!()
    };
    b.title = Some("Local child title".into());
    b.url =
        phi_core::bookmarks::creation::UrlInput::Serialized("https://example.test/remote".into());
    b.destination.parent = Parent::Explicit(folder.clone());
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    (folder, ids[0].clone())
}

fn legacy_tree(store: &mut Store<'_, '_>) -> (LocalTabId, LocalTabId) {
    let ids = unsigned_tree(store);
    // Synthetic positive origin evidence for the Store matching boundary, not
    // an importer or a production permission to relabel newly created rows.
    mark_imported(store, &[&ids.0, &ids.1]);
    ids
}
fn mark_imported(store: &mut Store<'_, '_>, ids: &[&LocalTabId]) {
    store.commit_lifecycle(|db| {
        db.execute("UPDATE store_meta SET migration_uuid=?,imported_manifest_digest=? WHERE singleton=1", params![&[210u8;16][..], &[211u8;32][..]])?;
        for id in ids {
            db.execute("UPDATE tab_rows SET bookmark_adoption_manifest=? WHERE local_id=?",params![&[211u8;32][..],id.as_str()])?;
        }
        Ok(())
    }).unwrap();
}
fn adoption_page() -> Vec<u8> {
    let mut folder = PhiEntity::decode(&bookmark("adopted-folder", "", true, 100)).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut folder.kind else {
        panic!()
    };
    b.title = Some(SettingValue::string("Adopted folder", 100));
    b.url = Some(SettingValue::string(
        phi_core::bookmarks::creation::FOLDER_URL,
        100,
    ));
    page(
        b"atomic-bookmark",
        false,
        &[
            arrival(1, &bookmark("adopted-child", "adopted-folder", false, 101)),
            arrival(1, &folder.encode()),
            arrival(1, &space()),
        ],
    )
}

#[test]
fn unsigned_parent_and_child_adopt_top_down_preserving_local_fields_assets_and_exact_claims() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (folder, child) = legacy_tree(&mut store);
    let before: (TimestampValue, TimestampValue, TimestampValue) = store
        .db
        .query_row(
            "SELECT created_at,updated_at,content_edited_at FROM tab_rows WHERE local_id=?",
            [child.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &adoption_page()).unwrap();
    assert_eq!(local(&store.db, "adopted-folder"), folder.as_str());
    assert_eq!(local(&store.db, "adopted-child"), child.as_str());
    let after:(String,String,TimestampValue,TimestampValue,TimestampValue)=store.db.query_row("SELECT title,parent_id,created_at,updated_at,content_edited_at FROM tab_rows WHERE local_id=?",[child.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    assert_eq!(
        (after.0.as_str(), after.1.as_str()),
        ("Local child title", folder.as_str())
    );
    assert_eq!((after.2, after.3, after.4), before);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_assets WHERE tab_id=?",
                [child.as_str()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        4
    );
    assert!(store.db.query_row("SELECT pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('adopted-child' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(local(&store.db, "adopted-child"), child.as_str());
}

#[test]
fn every_bookmark_materialization_boundary_recovers_an_entire_page_or_the_previous_snapshot() {
    let mut visited = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..32).map(Failure::SyncBookmark))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (folder, child) = legacy_tree(&mut store);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(&mut store, &h, &private, &adoption_page());
        // Enumerate every callback actually reached by this whole-page path,
        // without coupling the assertion to incidental row iteration order.
        let exhausted = matches!(failure, Failure::SyncBookmark(_)) && result.is_ok();
        if !exhausted {
            assert_eq!(
                result,
                Err(if failure == Failure::Commit {
                    Error::CommitOutcomeUnknown
                } else {
                    Error::Storage(None)
                }),
                "{failure:?}"
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit || exhausted {
            assert_eq!(local(&store.db, "adopted-folder"), folder.as_str());
            assert_eq!(local(&store.db, "adopted-child"), child.as_str());
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"atomic-bookmark".to_vec())
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
            assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id IN(?,?) AND sync_uuid IS NOT NULL)",params![folder.as_str(),child.as_str()],|r|r.get::<_,bool>(0)).unwrap());
        }
        if exhausted {
            assert!(visited >= 6);
            return;
        }
        if matches!(failure, Failure::SyncBookmark(_)) {
            visited += 1;
        }
    }
    panic!("Bookmark callback enumeration did not terminate");
}
#[test]
fn bookmark_parent_and_child_land_with_spaces_exact_carriers_and_one_page_marker() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let folder = bookmark("remote-folder", "", true, 100);
    let mut child =
        PhiEntity::decode(&bookmark("remote-child", "remote-folder", false, 101)).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut child.kind else {
        panic!()
    };
    b.space_uuid = Some(SettingValue::string("old-unmapped-diagnostic", 1));
    b.url = Some(SettingValue::string("relative/path", 101));
    b.secondary_title = Some(SettingValue::string("retained without URL", 101));
    let child = child.encode();
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"bookmark-forest",
                false,
                &[
                    arrival(1, &child),
                    arrival(1, &folder),
                    arrival(1, &space())
                ]
            )
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 0 }
    );
    let parent_id = local(&store.db, "remote-folder");
    let child_id = local(&store.db, "remote-child");
    assert_ne!(parent_id, "remote-folder");
    assert_ne!(child_id, "remote-child");
    let (parent,profile,kind,source_type,url,secondary):(String,String,i64,i64,String,Option<String>)=store.db.query_row("SELECT parent_id,profile_id,row_kind,source_type,url,secondary_title FROM tab_rows WHERE local_id=?",[&child_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).unwrap();
    assert_eq!(
        (parent.as_str(), profile.as_str(), kind, source_type),
        (parent_id.as_str(), "Default", 1, 2)
    );
    assert_eq!(url, "relative/path");
    assert_eq!(secondary.as_deref(), Some("retained without URL"));
    assert_eq!(
        cursor(&store.db, "remote-child"),
        (Some(child.clone()), Some(child.clone()), None)
    );
    assert_eq!(
        cursor(&store.db, "remote-folder"),
        (Some(folder.clone()), Some(folder), None)
    );
    assert_eq!(
        store.sync_state(store.token()).unwrap().unwrap().marker,
        Some(b"bookmark-forest".to_vec())
    );
    validate_local_subset(&store.db).unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(local(&store.db, "remote-child"), child_id);
    assert_eq!(cursor(&store.db, "remote-child").0, Some(child));
}
#[test]
fn missing_bookmark_parent_parks_exactly_and_a_later_page_resolves_without_redelivery() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let child = bookmark("awaiting-child", "later-folder", false, 100);
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"parked-bookmark",
                true,
                &[arrival(1, &child), arrival(1, &space())]
            )
        )
        .unwrap(),
        sync::Progress::More
    );
    assert_eq!(
        cursor(&store.db, "awaiting-child"),
        (Some(child.clone()), None, Some(child.clone()))
    );
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('awaiting-child' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let parent = bookmark("later-folder", "", true, 101);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"resolved-bookmark", false, &[arrival(2, &parent)]),
    )
    .unwrap();
    let parent_id = local(&store.db, "later-folder");
    let child_id = local(&store.db, "awaiting-child");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT parent_id FROM tab_rows WHERE local_id=?",
                [&child_id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        parent_id
    );
    assert_eq!(
        cursor(&store.db, "awaiting-child"),
        (Some(child.clone()), Some(child), None)
    );
    validate_local_subset(&store.db).unwrap();
}
#[test]
fn bookmark_arrival_merges_current_local_fields_and_retains_remote_unknowns_without_restamping() {
    let f = Fixture::new();
    let id = BookmarkUuid::from_uuid_bytes([3; 16]);
    // Synthetic attributed Core baseline; production import attribution remains
    // its own owner. Exact field stamps are inputs, not wall-date reconstruction.
    let db = f.connection();
    let original: Vec<u8> = db
        .query_row(
            "SELECT reconciled_payload FROM entity_cursors WHERE kind=3",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut original = PhiEntity::decode(&original).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut original.kind else {
        panic!()
    };
    b.space_uuid = Some(SettingValue::string("default-space", 30));
    b.parent_uuid = Some(SettingValue::string("", 30));
    let baseline = original.encode();
    db.execute("UPDATE entity_cursors SET server_payload=?,reconciled_payload=?,server_provenance=3,reconciled_provenance=3",params![baseline,baseline]).unwrap();
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut rename = request(202, "local edit");
    rename.expected_revision = None;
    store.execute_at(store.token(), &rename, date()).unwrap();
    let mut remote = original;
    remote.unknown = vec![0xa0, 6, 9];
    let Some(EntityKind::Bookmark(b)) = &mut remote.kind else {
        panic!()
    };
    b.title = Some(SettingValue::string("older peer title", 5));
    b.url = Some(SettingValue::string("https://peer.test/new", 2000));
    let remote = remote.encode();
    // Reuse the retained server ID; changing it is contradictory identity evidence.
    let tag = EntityKey::from_payload(&remote).unwrap().tag().unwrap();
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE entity_cursors SET server_id=? WHERE kind=3 AND identity=?",
                params![format!("server-{tag}"), id.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"merged-bookmark",
            false,
            &[arrival(1, &space()), arrival(2, &remote)],
        ),
    )
    .unwrap();
    let (title, url, rank): (String, String, RankValue) = store
        .db
        .query_row(
            "SELECT title,url,rank FROM tab_rows WHERE local_id='a'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (title.as_str(), url.as_str()),
        ("local edit", "https://peer.test/new")
    );
    assert_eq!(rank.0.stamp(), 20);
    let c = cursor(&store.db, id.as_str());
    assert_eq!(c.0, Some(remote));
    assert!(c.2.is_none());
    let merged = PhiEntity::decode(&c.1.unwrap()).unwrap();
    assert_eq!(merged.unknown, vec![0xa0, 6, 9]);
    let Some(EntityKind::Bookmark(b)) = &merged.kind else {
        panic!()
    };
    assert_eq!(value(&b.title).updated_at_ms, 1123);
    assert_eq!(value(&b.url).updated_at_ms, 2000);
    assert_eq!(value(&b.parent_uuid).updated_at_ms, 30);
    let projected = crate::data::bookmark_projection::project(&store.db, "a")
        .unwrap()
        .unwrap();
    // The accepted merge retains the winning value's carrier. A publication
    // projection carries unknown fields from the latest server independently.
    let mut expected = merged.clone();
    let Some(EntityKind::Bookmark(expected_bookmark)) = &mut expected.kind else {
        panic!()
    };
    expected_bookmark.title.as_mut().unwrap().unknown.clear();
    assert_eq!(projected, expected);
    let Some(EntityKind::Bookmark(p)) = &projected.kind else {
        panic!()
    };
    assert!(value(&p.title).unknown.is_empty());
    assert_eq!(value(&b.title).unknown, vec![0x78, 9]);
    validate_local_subset(&store.db).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Schema 11, wider splits: a landed empty secondary URL clears the second
/// pane and with it the local panes 3 and 4; a landed edit that keeps the
/// secondary URL keeps them, and so does (slice 5) a landed other secondary
/// URL, as the Mac's landing keeps its extra panes then.
#[test]
fn landed_empty_secondary_url_clears_panes_three_and_four() {
    for (clear, other) in [(false, false), (true, false), (false, true)] {
        let f = Fixture::new();
        let id = BookmarkUuid::from_uuid_bytes([3; 16]);
        let db = f.connection();
        let original: Vec<u8> = db
            .query_row(
                "SELECT reconciled_payload FROM entity_cursors WHERE kind=3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut original = PhiEntity::decode(&original).unwrap();
        let Some(EntityKind::Bookmark(b)) = &mut original.kind else {
            panic!()
        };
        b.space_uuid = Some(SettingValue::string("default-space", 30));
        b.parent_uuid = Some(SettingValue::string("", 30));
        b.secondary_url = Some(SettingValue::string("https://s/", 30));
        let baseline = original.encode();
        db.execute("UPDATE entity_cursors SET server_payload=?,reconciled_payload=?,server_provenance=3,reconciled_provenance=3",params![baseline,baseline]).unwrap();
        db.execute("UPDATE tab_rows SET secondary_url='https://s/',pane3_url='https://three.test/',pane3_title='Three',pane4_url='https://four.test/' WHERE local_id='a'",[]).unwrap();
        db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
            .unwrap();
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let mut remote = original.clone();
        let Some(EntityKind::Bookmark(b)) = &mut remote.kind else {
            panic!()
        };
        if clear {
            b.secondary_url = Some(SettingValue::string("", 2000));
        } else if other {
            b.secondary_url = Some(SettingValue::string("https://s2/", 2000));
        } else {
            b.title = Some(SettingValue::string("peer title", 2000));
        }
        let remote = remote.encode();
        let tag = EntityKey::from_payload(&remote).unwrap().tag().unwrap();
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "UPDATE entity_cursors SET server_id=? WHERE kind=3 AND identity=?",
                    params![format!("server-{tag}"), id.as_bytes()],
                )?;
                Ok(())
            })
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"cleared-secondary",
                false,
                &[arrival(1, &space()), arrival(2, &remote)],
            ),
        )
        .unwrap();
        type Panes = (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
        );
        let panes: Panes = store
            .db
            .query_row(
                "SELECT secondary_url,pane3_url,pane3_title,pane4_url,pane4_title,title FROM tab_rows WHERE local_id='a'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap();
        if clear {
            assert_eq!(panes.0, None);
            assert_eq!(
                (panes.1, panes.2, panes.3, panes.4),
                (None, None, None, None)
            );
        } else if other {
            assert_eq!(
                (panes.0, panes.1, panes.2, panes.3, panes.4),
                (
                    Some("https://s2/".into()),
                    Some("https://three.test/".into()),
                    Some("Three".into()),
                    Some("https://four.test/".into()),
                    None,
                )
            );
        } else {
            assert_eq!(
                panes,
                (
                    Some("https://s/".into()),
                    Some("https://three.test/".into()),
                    Some("Three".into()),
                    Some("https://four.test/".into()),
                    None,
                    "peer title".into()
                )
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn invalid_bookmark_arrivals_keep_raw_evidence_and_a_newer_valid_version_resolves_them() {
    for invalid in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let good = bookmark("held-bookmark", "", false, 100);
        let key = EntityKey::from_payload(&good).unwrap();
        let mut bad = PhiEntity::decode(&good).unwrap();
        let Some(EntityKind::Bookmark(b)) = &mut bad.kind else {
            panic!()
        };
        match invalid {
            0 => b.rank = Some(SettingValue::string("!", 100)),
            1 => b.parent_uuid = Some(SettingValue::string("held-bookmark", 100)),
            2 => {
                b.title = Some(SettingValue {
                    value: Some(wire::Scalar::Int(2)),
                    updated_at_ms: 100,
                    ..Default::default()
                })
            }
            _ => b.url = Some(SettingValue::string("", 100)),
        }
        let raw = arrival(1, &bad.encode());
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"held", true, &[raw.clone(), arrival(1, &space())]),
        )
        .unwrap();
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=?)",
                    [key.identity.as_slice()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        let (envelope,disposition):(Vec<u8>,i64)=store.db.query_row("SELECT envelope,disposition FROM unreadable_arrivals WHERE tag_hash=? AND server_version=1",[key.tag().unwrap()],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(disposition, 0);
        assert_eq!(sync::arrivals::decode(&envelope).unwrap()[0].raw, raw);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"corrected", false, &[arrival(2, &good)]),
        )
        .unwrap();
        assert_eq!(
            cursor(&store.db, "held-bookmark"),
            (Some(good.clone()), Some(good), None)
        );
        let resolved:(i64,Option<i64>)=store.db.query_row("SELECT disposition,resolved_by_version FROM unreadable_arrivals WHERE tag_hash=? AND server_version=1",[key.tag().unwrap()],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(resolved, (4, Some(2)), "invalid variant {invalid}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn a_newer_unreadable_version_holds_parked_bookmarks_until_new_readable_evidence() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let old = bookmark("blocked-child", "future-parent", false, 100);
    let key = EntityKey::from_payload(&old).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"park", true, &[arrival(1, &old), arrival(1, &space())]),
    )
    .unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"opaque",
            true,
            &[
                entity(&key.tag().unwrap(), 2, false, b"unreadable"),
                arrival(1, &bookmark("future-parent", "", true, 100)),
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        cursor(&store.db, "blocked-child"),
        (Some(old.clone()), None, Some(old.clone()))
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=?)",
                [key.identity.as_slice()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let new = bookmark("blocked-child", "future-parent", false, 200);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"readable", false, &[arrival(3, &new)]),
    )
    .unwrap();
    assert_eq!(
        cursor(&store.db, "blocked-child"),
        (Some(new.clone()), Some(new), None)
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT disposition FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2",
                [key.tag().unwrap()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        4
    );
}

#[test]
fn malformed_parked_bookmark_evidence_refuses_mount_without_repairing_data() {
    for sql in [
        "UPDATE entity_cursors SET pending_owner_uuid=CAST('wrong-parent' AS BLOB) WHERE identity=CAST('parked' AS BLOB)",
        "UPDATE entity_cursors SET server_provenance=NULL WHERE identity=CAST('parked' AS BLOB)",
        "UPDATE entity_cursors SET server_id='invented' WHERE identity=CAST('parked' AS BLOB)",
        "UPDATE entity_cursors SET server_version=2 WHERE identity=CAST('parked' AS BLOB)",
        "DELETE FROM unreadable_arrivals WHERE inferred_kind=3",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"park",
                false,
                &[
                    arrival(1, &bookmark("parked", "absent", false, 100)),
                    arrival(1, &space()),
                ],
            ),
        )
        .unwrap();
        drop(store);
        let db = f.connection();
        db.execute(sql, []).unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn remote_folder_move_retags_the_complete_subtree_and_cursor_owners_without_child_restamps() {
    use phi_core::bookmarks::movement::Parent;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let child = bookmark("moving-child", "moving-folder", false, 101);
    let folder = bookmark("moving-folder", "", true, 100);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"original",
            true,
            &[
                arrival(1, &space()),
                arrival(1, &child),
                arrival(1, &folder),
            ],
        ),
    )
    .unwrap();
    let child_id = local(&store.db, "moving-child");
    let folder_id = local(&store.db, "moving-folder");
    let mut create = super::super::bookmark_creation::command();
    create.expected_revision = None;
    let Command::CreateBookmark(b) = &mut create.command else {
        panic!()
    };
    b.destination.parent = Parent::Explicit(LocalTabId::new(folder_id.clone()).unwrap());
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &create, date()).unwrap()
    else {
        panic!()
    };
    let unsigned = ids[0].clone();
    let prior = cursor(&store.db, "moving-child");
    let date_before:(TimestampValue,Option<TimestampValue>,Option<TimestampValue>,Option<i64>)=store.db.query_row("SELECT updated_at,content_edited_at,location_edited_at,location_stamp FROM tab_rows WHERE local_id=?",[&child_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    let mut destination = PhiEntity::decode(&space()).unwrap();
    let Some(EntityKind::Space(s)) = &mut destination.kind else {
        panic!()
    };
    s.space_uuid = "destination-space".into();
    s.profile_uuid = Some(SettingValue::string("account-default", 1));
    let mut moved = PhiEntity::decode(&folder).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut moved.kind else {
        panic!()
    };
    b.space_uuid = Some(SettingValue::string("destination-space", 500));
    b.parent_uuid = Some(SettingValue::string("", 500));
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"moved",
            false,
            &[
                arrival(2, &moved.encode()),
                arrival(1, &destination.encode()),
            ],
        ),
    )
    .unwrap();
    let destination:String=store.db.query_row("SELECT local_claim FROM entity_cursors WHERE kind=2 AND identity=CAST('destination-space' AS BLOB)",[],|r|r.get(0)).unwrap();
    for id in [&folder_id, &child_id, unsigned.as_str()] {
        let owner: (String, i64, Option<String>) = store
            .db
            .query_row(
                "SELECT profile_id,space_ref_kind,space_id FROM tab_rows WHERE local_id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(owner, ("Default".into(), 1, Some(destination.clone())));
    }
    assert_eq!(cursor(&store.db, "moving-child"), prior);
    let owner:Vec<u8>=store.db.query_row("SELECT owner_uuid FROM entity_cursors WHERE kind=3 AND identity=CAST('moving-child' AS BLOB)",[],|r|r.get(0)).unwrap();
    assert_eq!(owner, b"destination-space");
    let date_after=store.db.query_row("SELECT updated_at,content_edited_at,location_edited_at,location_stamp FROM tab_rows WHERE local_id=?",[&child_id],|r|Ok((r.get::<_,TimestampValue>(0)?,r.get::<_,Option<TimestampValue>>(1)?,r.get::<_,Option<TimestampValue>>(2)?,r.get::<_,Option<i64>>(3)?))).unwrap();
    assert_eq!(date_before, date_after);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn old_build_held_bookmark_retries_after_restart_without_server_redelivery() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let remote = bookmark("upgrade-bookmark", "", false, 100);
    // Reconstruct the exact durable state of the preceding handler version:
    // raw page evidence and marker retained, no Bookmark interpretation yet.
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"old-build-marker",
            false,
            &[arrival(1, &remote), arrival(1, &space())],
        ),
    )
    .unwrap();
    store.commit_lifecycle(|db|{
        db.execute("DELETE FROM tab_rows WHERE sync_uuid=CAST('upgrade-bookmark' AS BLOB)",[])?;
        db.execute("DELETE FROM entity_cursors WHERE kind=3 AND identity=CAST('upgrade-bookmark' AS BLOB)",[])?;
        db.execute("UPDATE unreadable_arrivals SET disposition=0,build_discriminator='phi-sync-landing-v8' WHERE inferred_kind=3",[])?;
        Ok(())
    }).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"upgrade-empty-page", false, &[]),
    )
    .unwrap();
    assert_eq!(
        cursor(&store.db, "upgrade-bookmark"),
        (Some(remote.clone()), Some(remote), None)
    );
    assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('upgrade-bookmark' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
}

#[test]
fn adoption_preserves_unattributed_rows_and_never_collapses_an_established_lookalike() {
    for unattributed in [true, false] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (_, child) = legacy_tree(&mut store);
        if unattributed {
            store
                .commit_lifecycle(|db| {
                    db.execute(
                        "UPDATE tab_rows SET content_stamp=NULL WHERE local_id=?",
                        [child.as_str()],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        let h = begin(&mut store, &private, &proof);
        // A fresh round is used for the second identity after the first drained.
        finish(&mut store, &h, &private, &adoption_page()).unwrap();
        if unattributed {
            assert_ne!(local(&store.db, "adopted-child"), child.as_str());
            let local: (String, Option<Vec<u8>>) = store
                .db
                .query_row(
                    "SELECT title,sync_uuid FROM tab_rows WHERE local_id=?",
                    [child.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(local, ("Local child title".into(), None));
        } else {
            assert_eq!(local(&store.db, "adopted-child"), child.as_str());
            let h = begin(&mut store, &private, &proof);
            let first = page(
                b"distinct",
                false,
                &[arrival(
                    1,
                    &bookmark("distinct-child", "adopted-folder", false, 200),
                )],
            );
            finish(&mut store, &h, &private, &first).unwrap();
            assert_ne!(local(&store.db, "distinct-child"), child.as_str());
            assert_eq!(local(&store.db, "adopted-child"), child.as_str());
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn cycle_repair_observes_its_derived_stamp_before_another_local_edit_can_reserve_time() {
    cycle_clock_case(0);
}
#[test]
fn failed_derived_clock_observation_rolls_back_the_entire_bookmark_page() {
    cycle_clock_case(1);
}
#[test]
fn uncertain_cycle_page_commit_keeps_its_observed_clock_across_reopen() {
    cycle_clock_case(2);
}
fn cycle_clock_case(fault: u8) {
    use phi_core::bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"acyclic",
            true,
            &[
                arrival(1, &space()),
                arrival(1, &bookmark("cycle-a", "", true, 100)),
                arrival(1, &bookmark("cycle-b", "", true, 101)),
            ],
        ),
    )
    .unwrap();
    let a = LocalTabId::new(local(&store.db, "cycle-a")).unwrap();
    let b = LocalTabId::new(local(&store.db, "cycle-b")).unwrap();
    let owner = Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    };
    let movement = Request {
        operation: OperationId::from_bytes([213; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::MoveBookmarks(MoveRequest {
            selection: Selection::new(vec![a.clone()]).unwrap(),
            source: owner.clone(),
            destination: Destination {
                owner,
                parent: Parent::Explicit(b),
            },
            index: Some(0),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &movement, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let packet = page(
        b"cycle-repaired",
        false,
        &[arrival(2, &bookmark("cycle-b", "cycle-a", true, 2000))],
    );
    let before = f.scan();
    let control_fault = Connection::open(f.dir.join("control.sqlite")).unwrap();
    if fault == 1 {
        control_fault.execute_batch("CREATE TRIGGER fail_repair_clock BEFORE UPDATE OF high_water ON control_meta WHEN NEW.high_water>2000 BEGIN SELECT RAISE(ABORT,'synthetic derived clock fault'); END").unwrap();
    } else if fault == 2 {
        store.failure = Some(Failure::Commit);
    }
    let result = finish(&mut store, &h, &private, &packet);
    if fault == 1 {
        assert!(matches!(result, Err(Error::Control(_))), "{result:?}");
        assert_eq!(f.scan(), before);
        assert_eq!(store.control.state().unwrap().high_water, 2000);
        control_fault
            .execute_batch("DROP TRIGGER fail_repair_clock")
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &packet).unwrap();
    } else if fault == 2 {
        assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.sync_state(store.token()).unwrap().unwrap().marker,
            Some(b"cycle-repaired".to_vec())
        );
    } else {
        result.unwrap();
    }
    let repaired: i64 = store
        .db
        .query_row(
            "SELECT location_stamp FROM tab_rows WHERE local_id=?",
            [a.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(repaired, 2001);
    assert!(store.control.state().unwrap().high_water >= repaired);
    let mut rename = request(214, "after cycle repair");
    rename.expected_revision = None;
    let Command::RenameBookmark(edit) = &mut rename.command else {
        panic!()
    };
    edit.id = a;
    store.execute_at(store.token(), &rename, date()).unwrap();
    let later: i64 = store
        .db
        .query_row(
            "SELECT content_stamp FROM tab_rows WHERE sync_uuid=CAST('cycle-a' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(later > repaired);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
