use super::*;
use phi_core::{ids::SpaceUuid, numeric::RawNumber};

fn payload(id: &str, owner: &str, name: &str, rank: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: id.into(),
            profile_uuid: Some(SettingValue::string(owner, stamp)),
            name: Some(SettingValue::string(name, stamp)),
            color_hex: Some(SettingValue::string("#123456", stamp)),
            icon_name: Some(SettingValue::string("circle", stamp)),
            rank: Some(SettingValue::string(rank, stamp)),
            theme_id: Some(SettingValue::string("Remote theme", stamp)),
            overlay_opacity_light: Some(SettingValue {
                value: Some(Scalar::Int(875)),
                updated_at_ms: stamp,
                ..Default::default()
            }),
            overlay_opacity_dark: Some(SettingValue {
                value: Some(Scalar::Int(-1)),
                updated_at_ms: stamp,
                ..Default::default()
            }),
            created_at_ms: 123,
            unknown: vec![0xa0, 6, 7],
        })),
        unknown: vec![0xa8, 6, 8],
    }
    .encode()
}
fn local(store: &Store<'_, '_>, id: &str) -> String {
    store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=2 AND identity=?",
            [id.as_bytes()],
            |r| r.get(0),
        )
        .unwrap()
}
fn land(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    version: u64,
    payloads: &[Vec<u8>],
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"space",
            false,
            &payloads
                .iter()
                .map(|p| arrival(version, p))
                .collect::<Vec<_>>(),
        ),
    )
    .unwrap();
    h
}
type CursorBytes = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);
fn cursor(store: &Store<'_, '_>, id: &str) -> CursorBytes {
    store.db.query_row("SELECT server_payload,reconciled_payload,pending_inbound FROM entity_cursors WHERE kind=2 AND identity=?",[id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
}

#[test]
fn ordinary_space_adoption_atomically_materializes_mapping_preferences_and_exact_baselines() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let p = payload("remote-space", "account-default", "Remote", "V", 31);
    land(&mut store, &private, &proof, 1, std::slice::from_ref(&p));
    let id = local(&store, "remote-space");
    assert_ne!(id, "remote-space");
    let row: (String, String, i64, i64) = store
        .db
        .query_row(
            "SELECT profile_id,name,sort_order,display_order FROM spaces WHERE local_id=?",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(row, ("Default".into(), "Remote".into(), 0, 0));
    assert_eq!(
        cursor(&store, "remote-space"),
        (Some(p.clone()), Some(p.clone()), None)
    );
    let theme: String = store
        .db
        .query_row(
            "SELECT text_value FROM space_preferences WHERE space_id=? AND key='theme'",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(theme, "Remote theme");
    let opacity: Vec<u8> = store
        .db
        .query_row(
            "SELECT raw_number FROM space_preferences WHERE space_id=? AND key='opacity.light'",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        RawNumber::decode(&opacity).unwrap(),
        RawNumber::Binary64(0.875f64.to_bits())
    );
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM space_preferences WHERE space_id=? AND key='opacity.dark')",[&id],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let older = payload("remote-space", "account-default", "Old peer", "Z", 5);
    land(
        &mut store,
        &private,
        &proof,
        2,
        std::slice::from_ref(&older),
    );
    assert_eq!(local(&store, "remote-space"), id);
    assert_eq!(cursor(&store, "remote-space"), (Some(older), Some(p), None));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn unowned_spaces_park_and_resolve_changes_without_fabricating_a_default_owner() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut p = payload("later", "later-owner", "Waiting", "V", 40);
    land(&mut store, &private, &proof, 1, std::slice::from_ref(&p));
    assert_eq!(
        cursor(&store, "later"),
        (Some(p.clone()), None, Some(p.clone()))
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    // A subsequent remote change resolves the owner using the existing mapping.
    let mut e = PhiEntity::decode(&p).unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.profile_uuid = Some(SettingValue::string("account-default", 41));
    p = e.encode();
    land(&mut store, &private, &proof, 2, std::slice::from_ref(&p));
    assert_eq!(cursor(&store, "later"), (Some(p.clone()), Some(p), None));
    // Once adopted, unresolved owner changes retain the physical binding and
    // exact remote field/stamp as held evidence, without ping-pong publication.
    let held = payload("later", "unknown-again", "Other fields still land", "V", 50);
    land(&mut store, &private, &proof, 3, std::slice::from_ref(&held));
    let owner: String = store
        .db
        .query_row(
            "SELECT profile_id FROM spaces WHERE local_id=?",
            [local(&store, "later")],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(owner, "Default");
    let hold: (Vec<u8>, String) = store
        .db
        .query_row(
            "SELECT held_global_profile,held_local_profile FROM entity_cursors WHERE kind=2",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(hold, (b"unknown-again".to_vec(), "Default".into()));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"empty", false, &[])).unwrap();
    assert_eq!(
        cursor(&store, "later"),
        (Some(held.clone()), Some(held), None)
    );
}

pub(super) fn add_profile(store: &mut Store<'_, '_>, local: &str, remote: &str) {
    // Synthetic native enumeration/mapping fixture. Production profile claim
    // and creation are separate journaled owners, not authority from a Space.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO profiles VALUES(?,?,?,NULL,NULL,0,0,0)",
                params![local, format!("guid-{local}"), local],
            )?;
            db.execute(
                "INSERT INTO profile_mappings VALUES(?,?,0,1)",
                params![local, remote.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
}
pub(super) fn begin_inventory(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    store
        .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let rows=store.db.prepare("SELECT local_id,coalesce(display_name,local_id) FROM profiles WHERE availability=0 ORDER BY local_id").unwrap().query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
    let a = store
        .begin_sync_round(store.token(), domain(), proof, private, 0)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_sync_inventory(
            a,
            InventoryResult::Observed(
                rows.into_iter()
                    .map(|(id, name)| NativeProfile {
                        id: LocalProfileId::new(id).unwrap(),
                        name,
                        device_only: false,
                    })
                    .collect(),
            ),
        )
        .unwrap();
    h
}

#[test]
fn resolving_a_mapping_retries_past_marker_work_and_preserves_the_actual_server_copy() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let p = payload("held", "new-owner", "Newer name", "V", 40);
    land(&mut store, &private, &proof, 1, std::slice::from_ref(&p));
    add_profile(&mut store, "Other", "new-owner");
    let h = begin_inventory(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"resolve", false, &[])).unwrap();
    let id = local(&store, "held");
    assert_eq!(cursor(&store, "held"), (Some(p.clone()), Some(p), None));
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    store.commit_lifecycle(|db|{
        crate::data::tests::sync_tests::drop_landed_root(db, &id)?;
        for (row,parent,kind) in [("space-root",None,2),("space-child",Some("space-root"),1)]{
            db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,content_stamp,location_stamp,parent_id,revision) VALUES(?,?,0,'Child','https://example.test/',0,?,?,0,'',0,0,0,'Other',1,?,0,40,30,?,0)",params![row,kind,date,date,id,parent])?;
        }
        db.execute("INSERT INTO bookmark_roots VALUES('Other',1,?,'space-root')",[&id])?;Ok(())
    }).unwrap();
    let mut e =
        PhiEntity::decode(&payload("held", "third-owner", "Older peer name", "V", 60)).unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.name = Some(SettingValue::string("Older peer name", 5));
    let remote = e.encode();
    let h = begin_inventory(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"held", false, &[arrival(2, &remote)]),
    )
    .unwrap();
    let before = cursor(&store, "held");
    assert_eq!(before.0, Some(remote));
    assert_ne!(before.0, before.1);
    assert!(before.2.is_none());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    add_profile(&mut store, "Third", "third-owner");
    let h = begin_inventory(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"repark", false, &[])).unwrap();
    assert_eq!(cursor(&store, "held"), before);
    let row: (String, String) = store
        .db
        .query_row(
            "SELECT profile_id,name FROM spaces WHERE local_id=?",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row, ("Third".into(), "Newer name".into()));
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND held_global_profile IS NOT NULL)",[],|r|r.get::<_,bool>(0)).unwrap());
    let child:(String,i64,i64)=store.db.query_row("SELECT profile_id,content_stamp,location_stamp FROM tab_rows WHERE local_id='space-child'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(child, ("Third".into(), 40, 30));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT profile_id FROM bookmark_roots WHERE root_id='space-root'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Third"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn reorder_keeps_local_only_slots_and_newer_unreadable_evidence_blocks_pending_landing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[
            payload("a", "account-default", "A", "A", 30),
            payload("b", "account-default", "B", "Z", 30),
        ],
    );
    let a = local(&store, "a");
    let b = local(&store, "b");
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    store.commit_lifecycle(|db|{db.execute("UPDATE spaces SET sort_order=2,display_order=2 WHERE local_id=?",[&b])?;db.execute("INSERT INTO spaces VALUES('local-only','Default','Local','#ffffff','circle',1,1,?,?,0,0)",params![date,date])?;Ok(())}).unwrap();
    land(
        &mut store,
        &private,
        &proof,
        2,
        &[payload("b", "account-default", "B", "0V", 40)],
    );
    let ids: Vec<String> = store
        .db
        .prepare("SELECT local_id FROM spaces ORDER BY sort_order")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(ids, vec![b, "local-only".into(), a]);
    let p = payload("pending", "new-owner", "Pending", "V", 30);
    land(&mut store, &private, &proof, 1, std::slice::from_ref(&p));
    let key = EntityKey::from_payload(&p).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"unreadable",
            false,
            &[entity(&key.tag().unwrap(), 2, false, b"not-decryptable")],
        ),
    )
    .unwrap();
    add_profile(&mut store, "Other", "new-owner");
    let h = begin_inventory(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"must-park", false, &[])).unwrap();
    assert!(cursor(&store, "pending").1.is_none());
    assert_eq!(cursor(&store, "pending").2, Some(p));
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=CAST('pending' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn default_space_suppresses_remote_rebind_and_theme_but_applies_opacity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let p = payload("default-space", "unknown-owner", "Home", "A", 30);
    land(&mut store, &private, &proof, 1, &[p]);
    assert_eq!(local(&store, "default-space"), "default-space");
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO space_preferences VALUES('default-space','theme','Local theme',NULL)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let p = payload("default-space", "another-owner", "Home 2", "B", 40);
    land(&mut store, &private, &proof, 2, &[p]);
    let row: (String, String) = store
        .db
        .query_row(
            "SELECT profile_id,name FROM spaces WHERE local_id='default-space'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row, ("Default".into(), "Home 2".into()));
    assert_eq!(store.db.query_row("SELECT text_value FROM space_preferences WHERE space_id='default-space' AND key='theme'",[],|r|r.get::<_,String>(0)).unwrap(),"Local theme");
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=CAST('default-space' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn refused_agent_space_is_not_a_delete_and_a_later_allowed_version_can_land() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut p = PhiEntity::decode(&payload("agent", "account-default", "Agent", "V", 30)).unwrap();
    let Some(EntityKind::Space(s)) = &mut p.kind else {
        panic!()
    };
    s.icon_name = Some(SettingValue::string("emoji:1F916", 30));
    s.color_hex = Some(SettingValue::string("#5856D6", 30));
    // The frozen predicate decides which exact metadata is reserved.
    let s = match &p.kind {
        Some(EntityKind::Space(s)) => s,
        _ => panic!(),
    };
    if !phi_core::merge::space_refuses(s) {
        panic!("fixture must match the pinned predicate");
    }
    land(&mut store, &private, &proof, 1, &[p.encode()]);
    assert_eq!(
        store
            .db
            .query_row("SELECT refused FROM entity_cursors WHERE kind=2", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT pending_delete FROM entity_cursors WHERE kind=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        2,
        &[payload("agent", "account-default", "Ordinary", "V", 40)],
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT refused FROM entity_cursors WHERE kind=2", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(!local(&store, "agent").is_empty());
}

#[test]
fn all_space_page_boundaries_rollback_or_reopen_the_complete_landing() {
    for failure in [
        Failure::SyncSpace(0),
        Failure::SyncSpace(1),
        Failure::SyncSpace(2),
        Failure::SyncSpace(3),
        Failure::SyncSpace(4),
        Failure::SyncPage(1),
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let p = payload("fault", "account-default", "Remote", "V", 33);
        assert!(
            finish(
                &mut store,
                &h,
                &private,
                &page(b"fault", false, &[arrival(1, &p)])
            )
            .is_err()
        );
        store.failure = None;
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            assert_eq!(cursor(&store, "fault"), (Some(p.clone()), Some(p), None));
        } else {
            let proof = fresh(&mut store, &private);
            land(&mut store, &private, &proof, 1, &[p]);
        }
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }
}

#[test]
fn bounded_space_chunks_include_parked_keys_and_order_ties_use_account_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut all = Vec::new();
    for n in 0..28 {
        all.push(payload(
            &format!("s-{n:02}"),
            if n < 26 { "missing" } else { "account-default" },
            "Space",
            "V",
            30,
        ));
    }
    let h = land(&mut store, &private, &proof, 1, &all);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    let last = store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap();
    assert_eq!(last.examined, 3);
    assert_eq!(last.landed, 2);
    assert_eq!(last.parked, 1);
    assert!(!last.more);
    let before = f.scan();
    assert_eq!(
        store
            .materialize_sync_spaces(store.token(), &h, 1000)
            .unwrap()
            .examined,
        0
    );
    assert_eq!(f.scan(), before);
    let order:Vec<Vec<u8>>=store.db.prepare("SELECT c.identity FROM spaces s JOIN entity_cursors c ON c.kind=2 AND c.local_claim=s.local_id ORDER BY s.sort_order").unwrap().query_map([],|r|r.get(0)).unwrap().collect::<Result<_,_>>().unwrap();
    assert_eq!(order, vec![b"s-26".to_vec(), b"s-27".to_vec()]);
    assert_eq!(last.after, Some(SpaceUuid::new("s-27".into()).unwrap()));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn canonical_account_aliases_do_not_choose_an_arbitrary_mapping_and_rank_ties_are_native() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let names = ["é", "e\u{301}"];
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[
            payload(names[0], "account-default", "First", "V", 30),
            payload(names[1], "account-default", "Second", "V", 30),
            payload("a", "account-default", "A", "é", 30),
            payload("b", "account-default", "B", "e\u{301}", 30),
        ],
    );
    for id in names {
        assert!(cursor(&store, id).1.is_none());
        assert!(cursor(&store, id).2.is_some());
    }
    let identities:Vec<String>=store.db.prepare("SELECT CAST(c.identity AS TEXT) FROM spaces s JOIN entity_cursors c ON c.kind=2 AND c.local_claim=s.local_id ORDER BY s.display_order").unwrap().query_map([],|r|r.get(0)).unwrap().collect::<Result<_,_>>().unwrap();
    assert_eq!(identities, vec!["a", "b"]);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn refusal_uses_remote_metadata_before_lww_and_hidden_rows_remain_parked() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let first = payload("existing", "account-default", "Original", "V", 50);
    land(
        &mut store,
        &private,
        &proof,
        1,
        std::slice::from_ref(&first),
    );
    let id = local(&store, "existing");
    let mut e = PhiEntity::decode(&payload(
        "existing",
        "account-default",
        "Old remote",
        "V",
        1,
    ))
    .unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.icon_name = Some(SettingValue::string("emoji:1F916", 1));
    s.color_hex = Some(SettingValue::string("#5856D6", 1));
    land(&mut store, &private, &proof, 2, &[e.encode()]);
    assert_eq!(
        store
            .db
            .query_row("SELECT refused FROM entity_cursors WHERE kind=2", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(cursor(&store, "existing").1, Some(first));
    store
        .commit_lifecycle(|db| {
            db.execute("UPDATE spaces SET visibility=1 WHERE local_id=?", [&id])?;
            Ok(())
        })
        .unwrap();
    let newest = payload(
        "existing",
        "account-default",
        "Must remain pending",
        "V",
        60,
    );
    land(
        &mut store,
        &private,
        &proof,
        3,
        std::slice::from_ref(&newest),
    );
    assert_eq!(cursor(&store, "existing").2, Some(newest));
    assert_eq!(
        store
            .db
            .query_row("SELECT name FROM spaces WHERE local_id=?", [&id], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
        "Original"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[path = "data_sync_space_tombstone_tests.rs"]
mod tombstone_tests;

#[path = "data_sync_space_hide_tests.rs"]
mod hide_tests;

#[path = "data_default_space_tests.rs"]
mod default_role_tests;

#[path = "data_sync_space_rebind_tests.rs"]
mod rebind_tests;
