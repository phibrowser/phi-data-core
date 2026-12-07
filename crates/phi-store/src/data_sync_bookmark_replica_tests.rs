//! Actual independent Stores exchange only encrypted requests/service pages.
use super::replica_harness::*;
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, CreateFolder, UrlInput},
        movement::{Destination, Owner, Parent},
    },
    commands::SpaceRef,
    ids::LocalProfileId,
    wire::{EntityKind, PhiEntity, commits, value},
};

pub(super) fn tree(store: &mut Store<'_, '_>, ops: &mut Operations) -> (LocalTabId, LocalTabId) {
    let root = Destination {
        owner: Owner {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
        },
        parent: Parent::UseRoot,
    };
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::CreateFolder(CreateFolder {
            title: "independent folder".into(),
            destination: root.clone(),
            index: Some(0),
        }),
    };
    let Outcome::Created { ids, .. } = store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(1_000_000),
        )
        .unwrap()
    else {
        panic!()
    };
    let folder = ids[0].clone();
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            title: Some("equal content".into()),
            url: UrlInput::Serialized("https://replica.test/same".into()),
            destination: Destination {
                parent: Parent::Explicit(folder.clone()),
                ..root
            },
            index: Some(0),
            empty_title: phi_core::commands::EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
        }),
    };
    let Outcome::Created { ids, .. } = store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(1_000_001),
        )
        .unwrap()
    else {
        panic!()
    };
    (folder, ids[0].clone())
}

fn entities(store: &Store<'_, '_>) -> Vec<PhiEntity> {
    let mut rows:Vec<PhiEntity> = store.db.prepare("SELECT reconciled_payload FROM entity_cursors WHERE kind=3 AND reconciled_provenance=3 AND local_claim IS NOT NULL ORDER BY identity").unwrap().query_map([],|r|r.get::<_,Vec<u8>>(0)).unwrap().map(|r|PhiEntity::decode(&r.unwrap()).unwrap()).collect();
    rows.sort_by_key(|e| {
        let Some(EntityKind::Bookmark(b)) = &e.kind else {
            panic!()
        };
        b.bookmark_uuid.clone()
    });
    rows
}

#[test]
fn bookmark_independent_replicas_delete_a_real_subtree_after_losing_the_child_tombstone_ack() {
    for limit in [1, 25] {
        let fa = Fixture::new_replica("account", [81; 16]);
        let fb = Fixture::new_replica("account", [82; 16]);
        for fixture in [&fa, &fb] {
            fixture.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 111);
        let kb = initialize(&mut b, 112);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let own = tree(&mut a, &mut ops);
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert_eq!(entities(&a).len(), 2);
        assert_eq!(entities(&b), entities(&a));
        let tags: Vec<String> = [&own.0, &own.1]
            .into_iter()
            .map(|local| {
                let identity: Vec<u8> =
                    a.db.query_row(
                        "SELECT sync_uuid FROM tab_rows WHERE local_id=?",
                        [local.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                phi_core::sync::prepared::EntityKey {
                    kind: phi_core::projection::Kind::Bookmark,
                    identity,
                }
                .tag()
                .unwrap()
            })
            .collect();
        let change = Request {
            store: a.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::DeleteBookmarks(phi_core::bookmarks::deletion::DeleteRequest {
                selection: phi_core::bookmarks::movement::Selection::new(vec![own.0.clone()])
                    .unwrap(),
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
            }),
        };
        a.execute_at(
            a.token(),
            &change,
            LocalTimestamp::from_unix_milliseconds(2_000_000),
        )
        .unwrap();
        let h = pull(&mut a, &ka, &server, limit);
        let lost = next(&mut a, &h, &ka, &mut ops).unwrap();
        let exact = lost.body().to_vec();
        let sent = commits::Request::restore(&exact).unwrap();
        assert_eq!(sent.entries().len(), 1);
        assert!(sent.entries()[0].deleted);
        assert_eq!(sent.entries()[0].tag, tags[1]);
        server.commit(lost.device_id(), lost.body());
        assert!(server.rows[&tags[1]].deleted);
        assert!(!server.rows[&tags[0]].deleted);
        drop(lost);
        drop(a);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert!(server.deliveries.iter().filter(|d| d.body == exact).count() >= 2);
        assert!(server.entities(commits::Kind::Bookmark).is_empty());
        for store in [&a, &b] {
            assert!(entities(store).is_empty());
            assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=3 AND (local_claim IS NOT NULL OR pending_delete=1 OR pending_inbound IS NOT NULL OR pending_outbound IS NOT NULL)) OR EXISTS(SELECT 1 FROM prepared_batches WHERE status IN(0,1))",[],|r|r.get::<_,bool>(0)).unwrap());
            assert!(
                store
                    .bookmark_deletion_warnings(store.token(), None)
                    .unwrap()
                    .warnings
                    .is_empty()
            );
        }
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert!(entities(&a).is_empty());
        assert!(entities(&b).is_empty());
    }
}

#[test]
fn bookmark_independent_replicas_keep_new_equal_trees_distinct_and_recover_a_lost_create_ack() {
    for limit in [1, 25] {
        let fa = Fixture::new_replica("account", [81; 16]);
        let fb = Fixture::new_replica("account", [82; 16]);
        // Start with empty Bookmark roots. The generic fixture's unrelated
        // legacy row intentionally has unattributed cursor provenance, which
        // must remain held and is outside this Core-created replica scenario.
        for fixture in [&fa, &fb] {
            fixture.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 111);
        let kb = initialize(&mut b, 112);
        assert_ne!(ka.public_key().unwrap().id(), kb.public_key().unwrap().id());
        let mut server = Service::default();
        server.seed_profile(&a);
        // This synthetic legacy store has a Default root but no physical Space
        // row. Seed the reserved account owner so the real acceptance barrier
        // is exercised; a missing owner correctly authorizes no Bookmark create.
        server.seed(
            commits::Kind::Space,
            &PhiEntity {
                kind: Some(EntityKind::Space(wire::SpaceEntity {
                    space_uuid: "default-space".into(),
                    name: Some(wire::SettingValue::string("Default", 10)),
                    color_hex: Some(wire::SettingValue::string("#123456", 10)),
                    icon_name: Some(wire::SettingValue::string("circle", 10)),
                    rank: Some(wire::SettingValue::string("V", 10)),
                    created_at_ms: 1,
                    ..Default::default()
                })),
                ..Default::default()
            }
            .encode(),
        );
        let mut ops = Operations::default();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let own_a = tree(&mut a, &mut ops);
        let own_b = tree(&mut b, &mut ops);
        assert_ne!(own_a, own_b);
        let h = pull(&mut a, &ka, &server, limit);
        let lost = next(&mut a, &h, &ka, &mut ops).unwrap();
        let request = lost.body().to_vec();
        assert!(
            commits::Request::restore(&request)
                .unwrap()
                .entries()
                .iter()
                .all(|e| e.kind == commits::Kind::Bookmark)
        );
        server.commit(lost.device_id(), lost.body());
        drop(lost);
        drop(a);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert!(
            server
                .deliveries
                .iter()
                .filter(|d| d.body == request)
                .count()
                >= 2
        );
        let rows = entities(&a);
        assert_eq!(rows.len(), 4);
        assert_eq!(entities(&b), rows);
        let mut remote = server.entities(commits::Kind::Bookmark);
        remote.sort_by_key(|e| {
            let Some(EntityKind::Bookmark(b)) = &e.kind else {
                panic!()
            };
            b.bookmark_uuid.clone()
        });
        assert_eq!(remote, rows);
        let mut parents = std::collections::BTreeSet::new();
        let mut children = std::collections::BTreeSet::new();
        for e in &rows {
            let Some(EntityKind::Bookmark(b)) = &e.kind else {
                panic!()
            };
            if b.is_folder {
                assert!(value(&b.parent_uuid).str().is_empty());
                parents.insert(b.bookmark_uuid.clone());
            } else {
                assert_eq!(value(&b.url).str(), "https://replica.test/same");
                children.insert(value(&b.parent_uuid).str().to_owned());
            }
        }
        assert_eq!(parents.len(), 2);
        assert_eq!(children, parents);
        for (store, own) in [(&a, &own_a), (&b, &own_b)] {
            for (row, date) in [(&own.0, 1_000_000), (&own.1, 1_000_001)] {
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT created_at FROM tab_rows WHERE local_id=?",
                            [row.as_str()],
                            |r| r.get::<_, TimestampValue>(0)
                        )
                        .unwrap(),
                    TimestampValue(LocalTimestamp::from_unix_milliseconds(date))
                );
            }
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE status IN(0,1))",
                        [],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
            let pending:Vec<(String,Option<i64>)> = store.db.prepare("SELECT CAST(identity AS TEXT),reconciled_provenance FROM entity_cursors WHERE kind=3 AND (pending_inbound IS NOT NULL OR pending_outbound IS NOT NULL)").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
            assert!(pending.is_empty(), "pending identities: {pending:?}");
        }
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(entities(&a), rows);
        assert_eq!(entities(&b), rows);
    }
}

#[test]
fn bookmark_independent_replicas_converge_after_offline_edit_yields_a_death_and_loses_revival_ack()
{
    for limit in [1, 25] {
        let fa = Fixture::new_replica("account", [81; 16]);
        let fb = Fixture::new_replica("account", [82; 16]);
        for fixture in [&fa, &fb] {
            fixture.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 111);
        let kb = initialize(&mut b, 112);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let own = tree(&mut a, &mut ops);
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let identity: Vec<u8> =
            a.db.query_row(
                "SELECT sync_uuid FROM tab_rows WHERE local_id=?",
                [own.1.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let tag = phi_core::sync::prepared::EntityKey {
            kind: phi_core::projection::Kind::Bookmark,
            identity: identity.clone(),
        }
        .tag()
        .unwrap();
        let remote = server.rows[&tag].clone();
        let request = Request {
            store: a.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::RenameBookmark(phi_core::commands::RenameBookmark {
                id: own.1.clone(),
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
                title: "offline survivor".into(),
                empty_title: phi_core::commands::EmptyTitle::UseUrl,
            }),
        };
        a.execute_at(
            a.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(2_000_000),
        )
        .unwrap();
        // A synthetic remote/native writer sends an actual versioned tombstone.
        // Local hierarchical deletion publication is a separate acceptance gate.
        let death = commits::Request::new(
            &[commits::Entry {
                kind: commits::Kind::Bookmark,
                tag: &tag,
                server_id: Some(&remote.id),
                base_version: remote.version as i64,
                specifics: None,
                deleted: true,
            }],
            "birthday",
            "remote-native",
        )
        .unwrap();
        server.commit("remote-native", death.body());
        let death_version = server.rows[&tag].version;
        round(&mut b, &kb, &mut server, &mut ops, limit);
        assert_eq!(entities(&b).len(), 1);
        let h = pull(&mut a, &ka, &server, limit);
        let lost = next(&mut a, &h, &ka, &mut ops).unwrap();
        let exact = lost.body().to_vec();
        let sent = commits::Request::restore(&exact).unwrap();
        assert_eq!(sent.entries().len(), 1);
        assert_eq!(sent.entries()[0].base_version, death_version as i64);
        assert_eq!(
            sent.entries()[0].server_id.as_deref(),
            Some(remote.id.as_str())
        );
        assert!(!sent.entries()[0].deleted);
        server.commit(lost.device_id(), lost.body());
        drop(lost);
        drop(a);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert!(server.deliveries.iter().filter(|d| d.body == exact).count() >= 2);
        let rows = entities(&a);
        assert_eq!(rows.len(), 2);
        assert_eq!(entities(&b), rows);
        assert_eq!(server.rows[&tag].id, remote.id);
        assert!(server.rows[&tag].version > death_version);
        assert!(rows.iter().any(|e|matches!(&e.kind,Some(EntityKind::Bookmark(bookmark)) if bookmark.bookmark_uuid.as_bytes()==identity && value(&bookmark.title).str()=="offline survivor")));
        for store in [&a, &b] {
            assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=3 AND (pending_inbound IS NOT NULL OR pending_outbound IS NOT NULL OR deleted_at_ms IS NOT NULL))",[],|r|r.get::<_,bool>(0)).unwrap());
        }
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(entities(&a), rows);
        assert_eq!(entities(&b), rows);
    }
}

/// G3-F3 witness: creating a Bookmark at index 0 shifts the acknowledged
/// sibling's local index only. Its rank and wire projection are unchanged, so
/// the sibling must not carry a `pending_outbound` (publication would report
/// `NoChange` and never clear it) and must not be republished.
#[test]
fn bookmark_index_zero_insert_leaves_unchanged_sibling_without_pending_outbound() {
    for limit in [1, 25] {
        let fa = Fixture::new_replica("account", [83; 16]);
        let fb = Fixture::new_replica("account", [84; 16]);
        for fixture in [&fa, &fb] {
            fixture.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = initialize(&mut a, 113);
        let kb = initialize(&mut b, 114);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let (folder, sibling) = tree(&mut a, &mut ops);
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let cursor = |s: &Store<'_, '_>| -> (Option<Vec<u8>>, Option<Vec<u8>>, i64, i64) {
            s.db.query_row("SELECT c.pending_outbound,c.server_payload,c.server_version,t.local_index FROM entity_cursors c JOIN tab_rows t ON t.sync_uuid=c.identity WHERE c.kind=3 AND t.local_id=?",[sibling.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap()
        };
        let before = cursor(&a);
        assert_eq!(before.0, None, "limit={limit}: settled sibling");
        assert_eq!(before.3, 0);
        let request = Request {
            store: a.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                title: Some("first".into()),
                url: UrlInput::Serialized("https://replica.test/first".into()),
                destination: Destination {
                    owner: Owner {
                        profile: LocalProfileId::new("Default".into()).unwrap(),
                        space: SpaceRef::Default,
                    },
                    parent: Parent::Explicit(folder.clone()),
                },
                index: Some(0),
                empty_title: phi_core::commands::EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
            }),
        };
        let Outcome::Created { .. } = a
            .execute_at(
                a.token(),
                &request,
                LocalTimestamp::from_unix_milliseconds(2_000_000),
            )
            .unwrap()
        else {
            panic!()
        };
        // Local index shifted; the wire projection did not.
        let local = cursor(&a);
        assert_eq!(local.3, 1, "limit={limit}: sibling shifted locally");
        let projected = crate::data::bookmark_projection::project(&a.db, sibling.as_str())
            .unwrap()
            .map(|e| e.encode());
        assert_eq!(projected, before.1, "limit={limit}: wire projection kept");
        assert_eq!(
            local.0, None,
            "limit={limit}: no spurious outbound before publication"
        );
        let deliveries = server.deliveries.len();
        settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert!(server.deliveries.len() > deliveries, "new child published");
        let after = cursor(&a);
        assert_eq!(after.0, None, "limit={limit}: no outbound after settle");
        assert_eq!(after.1, before.1, "limit={limit}: sibling not republished");
        assert_eq!(after.2, before.2, "limit={limit}: sibling version kept");
        for s in [&a, &b] {
            let residue: i64 =
                s.db.query_row(
                    "SELECT count(*) FROM entity_cursors WHERE pending_outbound IS NOT NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(residue, 0, "limit={limit}: no pending outbound");
        }
        assert_eq!(entities(&a).len(), 3);
        assert_eq!(entities(&b), entities(&a));
    }
}

#[path = "data_bookmark_deletion_preview_tests.rs"]
mod deletion_preview;
