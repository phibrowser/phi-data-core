//! A remote window-retreat receipt remains distinct from parent physical removal.
use super::mapped_children::{child_payload, live_child, parent_complete, round, start_round};
use super::*;
use crate::data::space_deletion::{
    self as hide, Decision as HideDecision, Observation as HideObservation, Outcome as HideOutcome,
};
use phi_core::{ids::SpaceUuid, sync::space_deletion::RETENTION_MS};

#[test]
fn profile_remote_child_content_state_is_committed_and_removed_in_the_exact_cascade() {
    for fault in [None, Some(Failure::Commit)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = live_child(&mut store, &private, &proof);
        let request = Request {
            operation: OperationId::from_bytes([91; 16]),
            store: StoreId::from_bytes([2; 16]),
            expected_revision: None,
            command: Command::EditSpace(phi_core::commands::EditSpace {
                id: id.clone(),
                name: Some("Edited child".into()),
                color_hex: None,
                icon_name: None,
            }),
        };
        store.execute_at(store.token(), &request, date()).unwrap();
        hidden(&mut store, &private, &proof, false);
        reserve(&mut store);
        let seed: crate::values::MetadataSeedValue = store
            .db
            .query_row(
                "SELECT projection_seed FROM space_local_state WHERE local_id=?",
                [id.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let mut changed = seed.0.entity().clone();
        changed.unknown.extend([0xb0, 6, 1]);
        store
            .db
            .execute(
                "UPDATE space_local_state SET projection_seed=? WHERE local_id=?",
                params![
                    crate::values::MetadataSeedValue(
                        phi_core::metadata_intent::Seed::from_payload(&changed.encode()).unwrap()
                    ),
                    id.as_str()
                ],
            )
            .unwrap();
        // Valid codec/model data still invalidates the exact native cascade
        // reservation if any retained field provenance has changed.
        assert!(matches!(
            store.issue_profile_deletion(store.token(), op(), 0),
            Err(Error::StaleSession)
        ));
        store
            .db
            .execute(
                "UPDATE space_local_state SET projection_seed=? WHERE local_id=?",
                params![seed, id.as_str()],
            )
            .unwrap();
        let a = dispatch(&mut store);
        let before = f.scan();
        if fault.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_content_delete BEFORE DELETE ON space_local_state BEGIN SELECT RAISE(ABORT,'content fault'); END").unwrap();
        }
        store.failure = fault;
        assert!(
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                .is_err()
        );
        if fault.is_none() {
            assert_eq!(f.scan(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if fault.is_none() {
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                .unwrap();
        }
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM space_local_state WHERE local_id=?",
                    [id.as_str()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

fn remote_delete(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) {
    let key = EntityKey::from_payload(&child_payload("Child", 20)).unwrap();
    let h = start_round(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"remote-child-delete",
            false,
            &[entity(&key.tag().unwrap(), 2, true, &[])],
        ),
    )
    .unwrap();
}
fn hide_attempt(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    op: u8,
) -> hide::Attempt {
    let h = round(store, private, proof);
    let a = store
        .begin_sync_space_hide(
            store.token(),
            &h,
            OperationId::from_bytes([op; 16]),
            SpaceUuid::new("child-space".into()).unwrap(),
            0,
        )
        .unwrap();
    let observation = HideObservation::Present {
        local: a.local().clone(),
        importing: false,
    };
    let HideDecision::Dispatch(a) = store
        .finish_sync_space_hide_review(a, observation, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    a
}
pub(super) fn hidden(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    refused: bool,
) {
    remote_delete(store, private, proof);
    if refused {
        let a = hide_attempt(store, private, proof, 250);
        store
            .finish_sync_space_hide(a, HideOutcome::NotHidden, 0, 1000)
            .unwrap();
    }
    let a = hide_attempt(store, private, proof, 251);
    store
        .finish_sync_space_hide(a, HideOutcome::Hidden, 0, 1000)
        .unwrap();
}
#[test]
fn profile_remote_child_prior_refusal_and_applied_receipts_survive_parent_and_later_strict_retention()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = live_child(&mut store, &private, &proof);
    hidden(&mut store, &private, &proof, true);
    parent_complete(&mut store);
    assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=5 AND format_version=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for op in [250, 251] {
        assert!(matches!(
            store
                .lookup_sync_space_hide(store.token(), OperationId::from_bytes([op; 16]), 0)
                .unwrap(),
            hide::Work::Done(_)
        ));
    }
    let proof = fresh(&mut store, &private);
    let h = round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, 1000 + RETENTION_MS)
            .unwrap()
            .purged,
        0
    );
    let h = round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .purged,
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=5 AND format_version=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

pub(super) fn populated_child(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> LocalSpaceId {
    // Establish the synthetic imported physical scope before any account
    // Settings lands; later child construction cannot replace adopted evidence.
    store
        .commit_lifecycle(|db| fixture_pin_scope(db, 2))
        .unwrap();
    let id = live_child(store, private, proof);
    populated(store, &id);
    id
}
fn populated(store: &mut Store<'_, '_>, target: &LocalSpaceId) {
    // Common rows mirror the independently frozen Profile cascade's ownership
    // and survivor identities. Unknown local metadata is an additional child.
    store.commit_lifecycle(|db| {
        let revision=header(db)?.0+1;
        let date=TimestampValue(date());
        let other:String=db.query_row("SELECT local_ref_id FROM space_mappings WHERE global_uuid=CAST('survivor-space' AS BLOB)",[],|r|r.get(0))?;
        db.execute("DELETE FROM bookmark_roots WHERE root_id='root'",[])?;
        db.execute("DELETE FROM tab_rows WHERE local_id IN('root','a')",[])?;
        db.execute("DELETE FROM entity_cursors WHERE kind=3 AND local_claim='a'",[])?;
        assert_eq!(crate::data::pin_scope::state(db)?.unwrap().actual, phi_core::pins::Scope::Space);
        for (prefix,space,profile) in [("hidden",target.as_str(),"Ordinary"),("other-space",other.as_str(),"Default")] {
            crate::data::tests::sync_tests::drop_landed_root(db, space)?;
            for (suffix,kind,source,parent) in [("root",2,3,None),("bookmark",1,2,Some(format!("{prefix}-root"))),("ordinary",4,0,None)] {
                let id=format!("{prefix}-{suffix}");
                db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,parent_id,revision) VALUES(?,?,?,?,'https://example.test/',0,?,?,0,'',0,0,0,?,1,?,0,?,?)",params![id,kind,source,id,date,date,profile,space,parent,revision])?;
                db.execute("INSERT INTO tab_assets VALUES(?,0,0,x'0001ff',NULL,NULL)",[&id])?;
                if kind==2 {db.execute("INSERT INTO bookmark_roots VALUES(?,1,?,?)",params![profile,space,id])?;}
            }
            for (suffix,partner) in [("pin-a","pin-b"),("pin-b","pin-a")] {
                let id=format!("{prefix}-{suffix}");
                db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,split_partner,revision) VALUES(?,3,1,?,'https://pin.test/',0,?,?,0,'',0,0,0,?,1,?,?,0,2,?,?,?)",params![id,id,date,date,profile,space,id.as_bytes(),space,format!("{prefix}-{partner}"),revision])?;
                for pane in 0..2 {db.execute("INSERT INTO tab_assets VALUES(?,?,0,x'0002ff',NULL,NULL)",params![id,pane])?;}
            }
            for (suffix,deleted) in [("rule",false),("deleted-rule",true)] {
                db.execute("INSERT INTO url_rules(local_id,host,target_kind,space_id,ask,sort_order,created_at,deleted_at,delete_decided_at,pending_local_edit,revision) VALUES(?,'example.test',1,?,0,0,?,?,?,1,?)",params![format!("{prefix}-{suffix}"),space,date,deleted.then_some(date),deleted.then_some(1123),revision])?;
            }
        }
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_lineage,pin_dormant,revision) VALUES('hidden-unknown',5,99,'Opaque','',0,?,?,0,'',0,0,0,'Ordinary',1,?,CAST('opaque-lineage' AS BLOB),1,?)",params![date,date,target.as_str(),revision])?;
        for (id,profile,kind) in [("profile-pin",Some("Ordinary"),1),("global-pin",None,0)] {
            db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) VALUES(?,3,1,?,'https://pin.test/',0,?,?,0,'',0,0,0,?,?,0,?,?,?)",params![id,id,date,date,profile,id.as_bytes(),kind,profile.unwrap_or(""),revision])?;
            db.execute("INSERT INTO tab_assets VALUES(?,0,0,x'0003ff',NULL,NULL)",[id])?;
        }
        Ok(())
    }).unwrap();
    validate_local_subset(&store.db).unwrap();
}
pub(super) fn native_survivors(store: &Store<'_, '_>) {
    let native: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-profile-cascade.json"
    ))
    .unwrap();
    for (table, field) in [("tab_rows", "rows"), ("url_rules", "rules")] {
        let actual: Vec<String> = store
            .db
            .prepare(&format!("SELECT local_id FROM {table} ORDER BY local_id"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let expected: Vec<String> = native["cases"]["hidden"][field]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(actual, expected);
    }
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        8
    );
}
#[test]
fn profile_remote_child_full_cascade_matches_native_survivors_and_preserves_unknown_local_metadata_until_completion()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    populated_child(&mut store, &private, &proof);
    hidden(&mut store, &private, &proof, false);
    assert_eq!(store.db.query_row("SELECT source_type,pin_lineage,pin_dormant FROM tab_rows WHERE local_id='hidden-unknown'",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,bool>(2)?))).unwrap(),(99,b"opaque-lineage".to_vec(),true));
    parent_complete(&mut store);
    native_survivors(&store);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    native_survivors(&store);
}

type AcceptedChildren = Vec<(i64, Vec<u8>, Vec<u8>)>;
fn accepted_children(store: &mut Store<'_, '_>) -> AcceptedChildren {
    let mut originals = vec![];
    store.commit_lifecycle(|db| {
        let mut payloads=vec![];
        let bookmark=PhiEntity {kind:Some(EntityKind::Bookmark(wire::BookmarkEntity {
            bookmark_uuid:"hidden-bookmark-wire".into(),space_uuid:Some(SettingValue::string("child-space",1)),parent_uuid:Some(SettingValue::string("",1)),rank:Some(SettingValue::string("V",1)),title:Some(SettingValue::string("hidden-bookmark",1)),url:Some(SettingValue::string("https://example.test/",1)),unknown:vec![0x78,3],..Default::default()
        })),unknown:vec![0x78,8]};
        db.execute("UPDATE tab_rows SET sync_uuid=CAST('hidden-bookmark-wire' AS BLOB) WHERE local_id='hidden-bookmark'",[])?;
        payloads.push((bookmark,"hidden-bookmark",false));
        for (id,partner) in [("hidden-pin-a","hidden-pin-b"),("hidden-pin-b","hidden-pin-a")] {
            payloads.push((PhiEntity {kind:Some(EntityKind::PinTab(wire::PinTabEntity {
                pin_uuid:id.into(),owner:wire::PinOwner::Space("child-space".into()),title:Some(SettingValue::string(id,1)),url:Some(SettingValue::string("https://pin.test/",1)),rank:Some(SettingValue::string("V",1)),split_partner_uuid:Some(SettingValue::string(partner,1)),unknown:vec![0x78,4],..Default::default()
            })),unknown:vec![0x78,8]},id,false));
        }
        for (id,deleted) in [("hidden-rule",false),("hidden-deleted-rule",true)] {
            db.execute("UPDATE url_rules SET sync_uuid=? WHERE local_id=?",params![id.as_bytes(),id])?;
            payloads.push((PhiEntity {kind:Some(EntityKind::UrlRule(wire::UrlRuleEntity {
                rule_uuid:id.into(),host:Some(SettingValue::string("example.test",1)),path_prefix:Some(SettingValue::string("",1)),ask:Some(SettingValue {value:Some(Scalar::Bool(false)),updated_at_ms:1,..Default::default()}),target_space_uuid:Some(SettingValue::string("child-space",1)),rank:Some(SettingValue::string("V",1)),unknown:vec![0x78,5],..Default::default()
            })),unknown:vec![0x78,8]},id,deleted));
        }
        for (payload,local,deleted) in payloads {
            let bytes=payload.encode();
            let key=EntityKey::from_payload(&bytes).map_err(|_|Error::InvalidData)?;
            db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,pending_outbound,comparison_version,local_claim,owner_uuid,pending_tombstone,pending_delete,delete_decided_at,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(?,?,?,7,?,?,?,1,?,CAST('child-space' AS BLOB),0,?,?,0,0,0,0,0,0,0)",params![key.kind as u8,key.identity,format!("server-{local}"),bytes,bytes,(!deleted).then_some(&bytes),(!deleted).then_some(local),deleted,deleted.then_some(1123)])?;
            originals.push((i64::from(key.kind as u8),key.identity,bytes));
        }
        Ok(())
    }).unwrap();
    validate_local_subset(&store.db).unwrap();
    originals
}
fn retained_children(store: &Store<'_, '_>, originals: &AcceptedChildren) {
    for (kind, id, bytes) in originals {
        let (version,server,reconciled,released,delete):(i64,Vec<u8>,Vec<u8>,bool,bool)=store.db.query_row("SELECT server_version,server_payload,reconciled_payload,local_claim IS NULL AND pending_outbound IS NULL,pending_delete FROM entity_cursors WHERE kind=? AND identity=?",params![kind,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        assert_eq!(version, 7);
        assert_eq!(&server, bytes);
        assert_eq!(&reconciled, bytes);
        assert!(released);
        assert_eq!(delete, id == b"hidden-deleted-rule");
    }
}
#[test]
fn profile_remote_child_populated_unknown_recovery_releases_claims_without_changing_accepted_child_history()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    populated_child(&mut store, &private, &proof);
    let originals = accepted_children(&mut store);
    hidden(&mut store, &private, &proof, true);
    reserve(&mut store);
    let old = dispatch(&mut store);
    let exact = old.request().clone();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), op(), 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(a.request(), &exact);
    assert!(matches!(
        store.finish_profile_deletion_at(old, NativeResult::Deleted, 0, 1000),
        Err(Error::StaleSession)
    ));
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 1000)
        .unwrap();
    native_survivors(&store);
    retained_children(&store, &originals);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    retained_children(&store, &originals);
}

#[test]
fn profile_remote_child_cascade_faults_restore_complete_domain_or_finish_all_history() {
    for fault in [
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        populated_child(&mut store, &private, &proof);
        let originals = accepted_children(&mut store);
        hidden(&mut store, &private, &proof, true);
        reserve(&mut store);
        let a = dispatch(&mut store);
        let before = f.scan();
        if fault.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER parent_remote_abort BEFORE DELETE ON profiles BEGIN SELECT RAISE(ABORT,'populated parent'); END").unwrap();
        }
        store.failure = fault;
        assert!(
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 1000)
                .is_err()
        );
        if fault != Some(Failure::Commit) {
            assert_eq!(before, f.scan());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if fault != Some(Failure::Commit) {
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 1000)
                .unwrap();
        }
        native_survivors(&store);
        retained_children(&store, &originals);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn profile_remote_child_review_and_unknown_bind_full_assets_rules_and_local_metadata() {
    for sql in [
        "UPDATE tab_assets SET bytes=x'ffff' WHERE tab_id='hidden-bookmark'",
        "UPDATE url_rules SET host='changed.test' WHERE local_id='hidden-rule'",
        "UPDATE tab_rows SET source_type=100 WHERE local_id='hidden-unknown'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = populated_child(&mut store, &private, &proof);
        hidden(&mut store, &private, &proof, false);
        let a = store
            .begin_local_profile_deletion(store.token(), op(), &local(), 0)
            .unwrap();
        store.db.execute_batch(sql).unwrap();
        assert!(matches!(
            store.finish_profile_deletion_review(a, observed(), 0),
            Err(Error::StaleSession)
        ));
        reserve(&mut store);
        let _a = dispatch(&mut store);
        store
            .db
            .execute(
                "UPDATE spaces SET name='corrupt' WHERE local_id=?",
                [id.as_str()],
            )
            .unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(before, f.scan());
    }
}
#[test]
fn profile_remote_child_absent_domain_still_requires_original_arrival_cursor_and_native_history() {
    for sql in [
        "DELETE FROM host_effects WHERE kind=5 AND stage=3",
        "UPDATE host_effects SET response=x'00' WHERE kind=5 AND stage=4",
        "DELETE FROM entity_cursors WHERE kind=2 AND identity=CAST('child-space' AS BLOB)",
        "DELETE FROM unreadable_arrivals WHERE reason=5",
        "UPDATE entity_cursors SET deleted_at_ms=1001 WHERE kind=2 AND identity=CAST('child-space' AS BLOB)",
        "INSERT INTO space_mappings VALUES(1,'forged',CAST('child-space' AS BLOB),1,0)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        live_child(&mut store, &private, &proof);
        hidden(&mut store, &private, &proof, true);
        parent_complete(&mut store);
        store.db.execute_batch(sql).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}
#[test]
fn profile_remote_child_unknown_window_blocks_parent_and_pending_parent_defers_retention_and_reordering()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = populated_child(&mut store, &private, &proof);
    remote_delete(&mut store, &private, &proof);
    let a = hide_attempt(&mut store, &private, &proof, 251);
    assert!(matches!(
        store.begin_local_profile_deletion(store.token(), op(), &local(), 0),
        Err(Error::RecoveryRequired)
    ));
    store
        .finish_sync_space_hide(a, HideOutcome::Hidden, 0, 1000)
        .unwrap();
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE spaces SET sort_order=99,display_order=99,revision=? WHERE local_id=?",
                params![header(db)?.0 + 1, id.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    reserve(&mut store);
    let parent = dispatch(&mut store);
    let before: (i64, i64, i64) = store
        .db
        .query_row(
            "SELECT sort_order,display_order,revision FROM spaces WHERE local_id=?",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let h = start_round(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"parent-pending",
            false,
            &[arrival(5, &child_payload("Late live", 100))],
        ),
    )
    .unwrap();
    while store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap()
        .more
    {}
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT sort_order,display_order,revision FROM spaces WHERE local_id=?",
                [id.as_str()],
                |r| Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?
                ))
            )
            .unwrap(),
        before
    );
    let p = store
        .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1001)
        .unwrap();
    assert_eq!((p.purged, p.deferred), (0, 1));
    store
        .finish_profile_deletion_at(parent, NativeResult::Deleted, 0, 1000)
        .unwrap();
    native_survivors(&store);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn profile_remote_child_remote_parent_uses_exact_unknown_effect_and_preserves_both_arrival_histories()
 {
    use crate::data::profile_deletion::remote;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    populated_child(&mut store, &private, &proof);
    let originals = accepted_children(&mut store);
    hidden(&mut store, &private, &proof, true);
    let key = EntityKey::from_payload(&profile("ordinary", "Work", 1)).unwrap();
    let h = start_round(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"remote-parent",
            false,
            &[entity(&key.tag().unwrap(), 2, true, &[])],
        ),
    )
    .unwrap();
    let a = store
        .begin_sync_profile_deletion(
            store.token(),
            &h,
            op(),
            phi_core::ids::ProfileUuid::new("ordinary".into()).unwrap(),
            0,
        )
        .unwrap();
    let remote::Work::Delete(a) = store
        .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    let exact = a.request().clone();
    store
        .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), op(), 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(a.request(), &exact);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 2000)
        .unwrap();
    native_survivors(&store);
    retained_children(&store, &originals);
    assert_eq!(store.db.query_row("SELECT pending_delete,deleted_at_ms FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[],|r|Ok((r.get::<_,bool>(0)?,r.get::<_,i64>(1)?))).unwrap(),(false,2000));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn profile_remote_child_unknown_owned_requests_keep_parent_closed_even_after_native_retreat() {
    use phi_core::sync::prepared::{Artifact, Context, Snapshot};
    for kind in [3, 4, 5] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        populated_child(&mut store, &private, &proof);
        let originals = accepted_children(&mut store);
        let (_, identity, bytes) = originals.iter().find(|(k, _, _)| *k == kind).unwrap();
        let claim = match kind {
            3 => "hidden-bookmark",
            4 => "hidden-pin-a",
            _ => "hidden-rule",
        };
        let state = store.sync_state(store.token()).unwrap().unwrap();
        let artifact = Artifact::prepare(
            Context {
                store: store.token().store,
                batch: BatchId::from_bytes([232; 16]),
                request: OperationId::from_bytes([231; 16]),
                parent: None,
                security_generation: store.token.security,
                enrollment_epoch: state.enrollment_epoch,
            },
            vec![Snapshot {
                key: EntityKey {
                    kind: Kind::from_number(u8::try_from(kind).unwrap()).unwrap(),
                    identity: identity.clone(),
                },
                local_claim: Some(claim.into()),
                projection: Some(bytes.clone()),
                local_revision: header(&store.db).unwrap().0,
                base_server_id: Some(format!("server-{claim}")),
                base_server_version: 7,
                scope_generation: (kind == 4).then_some(0),
                deleted: false,
                dependencies: vec![],
            }],
            state.birthday.as_deref().unwrap(),
            "current-device",
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap();
        let mut pending = journal::Journal::new(artifact);
        pending.begin_attempt().unwrap();
        store
            .commit_lifecycle(|db| journal::insert(db, &pending, |_| Ok(())))
            .unwrap();
        hidden(&mut store, &private, &proof, false);
        let before = f.scan();
        assert!(matches!(
            store.begin_local_profile_deletion(store.token(), op(), &local(), 0),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(before, f.scan());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn profile_remote_child_strict_purge_faults_preserve_original_receipts_and_history_after_reopen() {
    for fault in [
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        live_child(&mut store, &private, &proof);
        hidden(&mut store, &private, &proof, true);
        parent_complete(&mut store);
        let h = round(&mut store, &private, &proof);
        let before = f.scan();
        if fault.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER remote_trim_abort BEFORE UPDATE ON entity_cursors WHEN NEW.kind=2 AND NEW.purged_at_ms IS NOT NULL BEGIN SELECT RAISE(ABORT,'remote trim'); END").unwrap();
        }
        store.failure = fault;
        assert!(
            store
                .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1001)
                .is_err()
        );
        if fault != Some(Failure::Commit) {
            assert_eq!(before, f.scan());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = round(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1001)
                .unwrap()
                .purged,
            usize::from(fault != Some(Failure::Commit))
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn profile_remote_child_and_local_shell_share_one_manifest_and_one_atomic_parent_result() {
    use crate::data::space_deletion::local as local_delete;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let id = populated_child(&mut store, &private, &proof);
    let local_child = LocalSpaceId::new("offline-child".into()).unwrap();
    store.commit_lifecycle(|db| {db.execute("INSERT INTO spaces VALUES('offline-child','Ordinary','Offline','#fff','x',8,8,?,?,0,?)",params![TimestampValue(date()),TimestampValue(date()),header(db)?.0+1])?;Ok(())}).unwrap();
    let local_delete::Start::Review(a) = store
        .request_local_space_deletion(
            store.token(),
            OperationId::from_bytes([248; 16]),
            local_child.clone(),
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    let local_delete::Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            HideObservation::Present {
                local: local_child.clone(),
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(a, HideOutcome::Hidden, 0, date())
        .unwrap();
    hidden(&mut store, &private, &proof, true);
    parent_complete(&mut store);
    assert!(sync::metadata::space_retention::absent(&store.db, id.as_str()).unwrap());
    assert!(sync::metadata::space_retention::absent(&store.db, local_child.as_str()).unwrap());
    native_survivors(&store);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .lookup_local_space_deletion(store.token(), OperationId::from_bytes([248; 16]), 0)
            .unwrap(),
        local_delete::Work::Done(_)
    ));
    assert!(matches!(
        store
            .lookup_sync_space_hide(store.token(), OperationId::from_bytes([251; 16]), 0)
            .unwrap(),
        hide::Work::Done(_)
    ));
}

#[test]
fn profile_remote_child_parent_history_survives_account_retirement_before_or_after_strict_purge() {
    use crate::data::cleanup::{Artifact, ArtifactResult, ArtifactState, Mode};
    for purged in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        live_child(&mut store, &private, &proof);
        hidden(&mut store, &private, &proof, true);
        parent_complete(&mut store);
        if purged {
            let h = round(&mut store, &private, &proof);
            assert_eq!(
                store
                    .sweep_sync_space_retention(store.token(), &h, RETENTION_MS + 1001)
                    .unwrap()
                    .purged,
                1
            );
        }
        let cleanup = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                cleanup,
                OperationId::from_bytes([191; 16]),
                Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        let a = store
            .issue_cleanup_artifact_lookup(store.token(), cleanup)
            .unwrap();
        let c = a.cleanup();
        let mut host = ArtifactState {
            reference: c.host_reference.clone().unwrap(),
            enrollment_epoch: c.enrollment_epoch,
            retired_revision: c.retired_revision.unwrap(),
            manifest_version: 1,
            quiesced: true,
            receipt: false,
            removed: vec![],
        };
        store
            .finish_cleanup_artifacts(a, ArtifactResult::State(host.clone()))
            .unwrap();
        let a = store
            .issue_cleanup_artifact_removal(store.token(), cleanup)
            .unwrap();
        host.removed = Artifact::ALL.to_vec();
        host.receipt = true;
        store
            .finish_cleanup_artifacts(a, ArtifactResult::State(host))
            .unwrap();
        store.complete_sync_cleanup(store.token(), cleanup).unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unreadable_arrivals", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM entity_cursors", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap(),
            Work::Done(_)
        ));
        for op in [250, 251] {
            assert!(matches!(
                store
                    .lookup_sync_space_hide(store.token(), OperationId::from_bytes([op; 16]), 0)
                    .unwrap(),
                hide::Work::Done(_)
            ));
        }
    }
}

fn future_child_repair(store: &mut Store<'_, '_>) -> crate::pin_repairs::Record {
    use phi_core::pin_identity::{Key, allocation as a, components as c};
    let revision = StoreRevision::new(header(&store.db).unwrap().0).unwrap();
    let image = crate::pin_evidence::capture_in_view(
        &store.db,
        store.token().store,
        revision,
        &[LocalTabId::new("global-pin".into()).unwrap()],
    )
    .unwrap()
    .remove(0);
    let source = Key::new("global-pin".into(), wire::PinOwner::App).unwrap();
    let target = Key::new(
        "global-pin".into(),
        wire::PinOwner::Space("child-space".into()),
    )
    .unwrap();
    let signature = a::Signature::new("global-pin".into(), "https://pin.test/".into(), None);
    let candidates = [a::Candidate {
        id: 1,
        row: LocalTabId::new("future-target".into()).unwrap(),
        source_row: image.row.clone(),
        source_revision: image.revision,
        source_identity: source.clone(),
        base: target,
        index: 0,
        signature: signature.clone(),
    }];
    let proposals = a::plan(
        &a::Context {
            operation: OperationId::from_bytes([193; 16]),
            generation: phi_core::ids::Generation::new(0).unwrap(),
            evidence_digest: [4; 32],
        },
        &candidates,
        &[],
        &[],
    )
    .unwrap();
    let mut component = c::plan(
        &proposals,
        &[c::Binding {
            candidate: 1,
            sources: vec![image.row.clone()],
        }],
        &[c::RowEvidence {
            row: image.row,
            revision: image.revision,
            identity: source,
            signature,
            partner: None,
            original: image.original,
            comparable: image.comparable,
        }],
        &[],
    )
    .unwrap()
    .remove(0);
    component
        .reasons
        .insert(c::Reason::Allocation(a::Reason::OccupiedIdentity));
    crate::pin_repairs::Record::new(
        store.token().store,
        OperationId::from_bytes([192; 16]),
        revision,
        component,
        vec![],
    )
    .unwrap()
}

#[test]
fn profile_remote_child_future_pin_repair_destination_and_parent_cannot_acquire_each_other() {
    for parent_first in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        populated_child(&mut store, &private, &proof);
        hidden(&mut store, &private, &proof, false);
        if parent_first {
            reserve(&mut store);
            let _a = dispatch(&mut store);
        }
        let record = future_child_repair(&mut store);
        drop(store);
        let mut db = f.connection();
        let mut tx = db.transaction().unwrap();
        let result = crate::pin_repairs::stage(&mut tx, &record);
        if parent_first {
            assert!(matches!(
                result,
                Err(crate::pin_repairs::Error::StaleEvidence)
            ));
        } else {
            result.unwrap();
        }
        tx.commit().unwrap();
        drop(db);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if parent_first {
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 1000)
                .unwrap();
        } else {
            assert!(matches!(
                store.begin_local_profile_deletion(store.token(), op(), &local(), 0),
                Err(Error::RecoveryRequired)
            ));
        }
    }
}
