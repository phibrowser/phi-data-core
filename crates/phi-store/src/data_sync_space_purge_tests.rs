use super::*;
use phi_core::sync::space_deletion::RETENTION_MS;

fn sweep_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"space-retention", false, &[])).unwrap();
    h
}
fn hidden(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    id: &str,
) {
    remote_delete(store, private, proof, id);
    let r = review(store, private, proof, 240, id);
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!("eligible")
    };
    store
        .finish_sync_space_hide(a, Outcome::Hidden, 0, 1000)
        .unwrap();
}
fn purge_time(store: &Store<'_, '_>, id: &str) -> Option<i64> {
    store
        .db
        .query_row(
            "SELECT purged_at_ms FROM entity_cursors WHERE kind=2 AND identity=?",
            [id.as_bytes()],
            |r| r.get(0),
        )
        .unwrap()
}
#[test]
fn space_retention_preserves_landed_pin_history_and_releases_missing_partner_waits() {
    use phi_core::{
        pin_identity::Key,
        wire::{PinOwner, PinTabEntity},
    };
    for default in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = if default { "default-space" } else { "s" };
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload(id, "account-default", "Retained", "V", 10)],
        );
        if default {
            // The real deletion policy keeps the last visible default Space.
            land(
                &mut store,
                &private,
                &proof,
                1,
                &[payload("other-space", "account-default", "Other", "W", 10)],
            );
        }
        store
            .commit_lifecycle(|db| {
                fixture_pin_scope(db, 2)?;
                Ok(())
            })
            .unwrap();
        let owner = PinOwner::Space(id.into());
        let key = Key::new("retained-pin".into(), owner.clone())
            .unwrap()
            .encode();
        let raw = PhiEntity {
            kind: Some(EntityKind::PinTab(PinTabEntity {
                pin_uuid: "retained-pin".into(),
                owner,
                title: Some(SettingValue::string("Retained Pin", 20)),
                url: Some(SettingValue::string("https://pin.test/retained", 20)),
                split_partner_uuid: Some(SettingValue::string("missing-peer", 20)),
                rank: Some(SettingValue::string("V", 20)),
                created_at_ms: 12,
                source: 3,
                split_pane_uuids: None,
                split_layout: None,
                unknown: vec![0xa0, 6, 71],
            })),
            unknown: vec![0xa0, 6, 72],
        }
        .encode();
        land(&mut store, &private, &proof, 1, std::slice::from_ref(&raw));
        let row: (String, Vec<u8>) = store.db.query_row("SELECT local_claim,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?", [&key], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(row.1, b"missing-peer");
        hidden(&mut store, &private, &proof, id);
        // Hiding the reserved default Space must not invalidate its binding.
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = sweep_round(&mut store, &private, &proof);
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [&row.0],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
                    [&key],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        // Both exact comparison carriers, including their unknown fields, move
        // into the completed owner capture; no SQL cursor or partner wait remains.
        let evidence: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=29 AND target_identity=?",
                [&key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            evidence
                .windows(raw.len())
                .filter(|bytes| *bytes == raw.as_slice())
                .count(),
            2
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn space_retention_requires_strict_age_and_keeps_exact_window_history_after_reopen() {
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
        &[payload("s", "account-default", "Retained", "V", 10)],
    );
    let local = local(&store, "s");
    // The local linked palette goes with the purged Space.
    store
        .commit_lifecycle(|db| {
            for key in ["palette.hue", "palette.saturation", "palette.brightness"] {
                db.execute(
                    "INSERT INTO space_preferences(space_id,key,raw_number) VALUES(?,?,?)",
                    rusqlite::params![
                        local,
                        key,
                        crate::values::RawNumberValue(phi_core::numeric::RawNumber::Binary64(
                            0.5f64.to_bits()
                        ))
                    ],
                )?;
            }
            db.execute(
                "INSERT INTO space_preferences(space_id,key,text_value) VALUES(?,'palette.harmony','single')",
                [&local],
            )?;
            Ok(())
        })
        .unwrap();
    hidden(&mut store, &private, &proof, "s");
    let h = sweep_round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, 1000 + RETENTION_MS)
            .unwrap()
            .purged,
        0
    );
    assert_eq!(purge_time(&store, "s"), None);
    let h = sweep_round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .purged,
        1
    );
    assert_eq!(purge_time(&store, "s"), Some(1001 + RETENTION_MS));
    for table in ["spaces", "space_preferences"] {
        let column = if table == "spaces" {
            "local_id"
        } else {
            "space_id"
        };
        assert_eq!(
            store
                .db
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE {column}=?"),
                    [&local],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM space_mappings WHERE global_uuid=?",
                [b"s".as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=5 AND stage=3",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .lookup_sync_space_hide(store.token(), OperationId::from_bytes([240; 16]), 0)
            .unwrap(),
        Work::Done(_)
    ));
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        3,
        &[payload(
            "s",
            "account-default",
            "Must not resurrect",
            "V",
            99,
        )],
    );
    assert_eq!(purge_time(&store, "s"), Some(1001 + RETENTION_MS));
    assert_eq!(cursor(&store, "s"), (None, None, None));
}
#[test]
fn space_retention_atomic_faults_preserve_or_complete_mapping_cursor_and_receipt_together() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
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
            &[payload("s", "account-default", "Retained", "V", 10)],
        );
        hidden(&mut store, &private, &proof, "s");
        let h = sweep_round(&mut store, &private, &proof);
        store.failure = Some(failure);
        assert!(
            store
                .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            purge_time(&store, "s").is_some(),
            failure == Failure::Commit
        );
        assert!(
            store
                .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
                .is_err()
        );
        let proof = fresh(&mut store, &private);
        let h = sweep_round(&mut store, &private, &proof);
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        assert_eq!(purge_time(&store, "s"), Some(1001 + RETENTION_MS));
    }
}

fn children(db: &Connection, target: &str, ordinary: bool) -> Result<(), Error> {
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute("DELETE FROM bookmark_roots WHERE root_id='root'", [])?;
    db.execute("DELETE FROM tab_rows WHERE local_id IN ('root','a')", [])?;
    db.execute(
        "DELETE FROM entity_cursors WHERE kind=3 AND local_claim='a'",
        [],
    )?;
    db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Other','other-guid','Other',1,0,0)",[])?;
    db.execute(
        "INSERT INTO spaces VALUES('other-space','Default','Other','#fff','circle',1,1,?,?,0,0)",
        params![date, date],
    )?;
    fixture_pin_scope(db, 2)?;
    for (prefix, space, profile) in [
        ("target", target, "Default"),
        ("other-space", "other-space", "Default"),
        ("alias", target, "Other"),
    ] {
        if prefix == "alias" && target != "default-space" {
            continue;
        }
        crate::data::tests::sync_tests::drop_landed_root(db, space)?;
        let k = i64::from(space != "default-space");
        let space_id = if k == 0 { None } else { Some(space) };
        for (suffix, row_kind, parent) in [
            ("root", 2, None),
            ("bookmark", 1, Some(format!("{prefix}-root"))),
            ("ordinary", 4, None),
        ] {
            if row_kind == 4 && !ordinary {
                continue;
            }
            let id = format!("{prefix}-{suffix}");
            db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,parent_id,revision) VALUES(?,?,0,'Child','https://example.test/',0,?,?,0,'',0,0,0,?,?,?,0,?,0)",params![id,row_kind,date,date,profile,k,space_id,parent])?;
            db.execute(
                "INSERT INTO tab_assets VALUES(?,0,0,X'0102',NULL,NULL)",
                [&id],
            )?;
            if suffix == "root" {
                db.execute(
                    "INSERT INTO bookmark_roots VALUES(?,?,?,?)",
                    params![profile, k, space_id.unwrap_or(""), id],
                )?;
            }
        }
        for suffix in ["pin-a", "pin-b"] {
            let id = format!("{prefix}-{suffix}");
            let partner = format!(
                "{prefix}-{}",
                if suffix == "pin-a" { "pin-b" } else { "pin-a" }
            );
            db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,split_partner,revision) VALUES(?,3,1,'Pin','https://pin.test/',0,?,?,0,'',0,0,0,?,?,?,?,0,2,?,?,0)",params![id,date,date,profile,k,space_id,id.as_bytes(),space,partner])?;
        }
        if prefix != "alias" {
            for (suffix, deleted, pending) in [
                ("rule", false, true),
                ("clean-rule", false, false),
                ("deleted-rule", true, true),
            ] {
                db.execute("INSERT INTO url_rules(local_id,host,target_kind,space_id,ask,sort_order,created_at,deleted_at,delete_decided_at,pending_local_edit,revision) VALUES(?,'example.test',?,?,0,0,?,?,?,?,0)",params![format!("{prefix}-{suffix}"),k,space_id,date,if deleted{Some(date)}else{None},if deleted{Some(10)}else{None},pending])?;
            }
        }
    }
    for (id, profile, kind, dormant) in [
        ("global-pin", None, 0, false),
        ("profile-pin", Some("Default"), 1, false),
        ("dormant", Some("Other"), 1, true),
    ] {
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) VALUES(?,3,1,'Preserved','https://pin.test/',0,?,?,0,'',0,0,0,?,?,?,?,?,0)",params![id,date,date,profile,id.as_bytes(),dormant,kind,profile.unwrap_or("")])?;
    }
    Ok(())
}
fn ids(db: &Connection, table: &str) -> Vec<String> {
    db.prepare(&format!("SELECT local_id FROM {table} ORDER BY local_id"))
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}
fn expected(case: &str, field: &str, ordinary: bool) -> Vec<String> {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-space-cascade.json"
    ))
    .unwrap();
    reference["cases"][case][field]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .filter(|s| ordinary || !s.ends_with("-ordinary"))
        .collect()
}
#[test]
fn local_space_delete_user_cascade_matches_native_default_aliases_and_preserves_rule_dates() {
    use crate::data::space_deletion::local;
    for default in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let target = if default { "default-space" } else { "hidden" };
        store
            .commit_lifecycle(|db| {
                let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
                db.execute(
                    "INSERT INTO spaces VALUES(?,'Default','Target','#fff','circle',0,0,?,?,0,0)",
                    params![target, date, date],
                )?;
                children(db, target, false)
            })
            .unwrap();
        let old:(Vec<u8>,bool)=store.db.query_row("SELECT deleted_at,pending_local_edit FROM url_rules WHERE local_id='target-deleted-rule'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        let local::Start::Review(a) = store
            .request_local_space_deletion(
                store.token(),
                OperationId::from_bytes([211; 16]),
                LocalSpaceId::new(target.into()).unwrap(),
                0,
            )
            .unwrap()
        else {
            panic!()
        };
        let local::Decision::Dispatch(a) = store
            .finish_local_space_deletion_review(
                a,
                Observation::Present {
                    local: LocalSpaceId::new(target.into()).unwrap(),
                    importing: false,
                },
                0,
            )
            .unwrap()
        else {
            panic!()
        };
        store
            .finish_local_space_deletion(
                a,
                Outcome::Hidden,
                0,
                LocalTimestamp::from_unix_milliseconds(1000),
            )
            .unwrap();
        assert_eq!(ids(&store.db, "tab_rows"), expected("user", "rows", false));
        let retained:(Vec<u8>,bool)=store.db.query_row("SELECT deleted_at,pending_local_edit FROM url_rules WHERE local_id='target-deleted-rule'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(old, retained);
        for (suffix, pending) in [("rule", true), ("clean-rule", false)] {
            let actual: (TimestampValue, bool) = store
                .db
                .query_row(
                    "SELECT deleted_at,pending_local_edit FROM url_rules WHERE local_id=?",
                    [format!("target-{suffix}")],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                actual,
                (
                    TimestampValue(LocalTimestamp::from_unix_milliseconds(1000)),
                    pending
                )
            );
        }
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn local_space_delete_cleanup_waits_for_exact_window_outcome_and_retains_unmapped_history() {
    use crate::data::space_deletion::local;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let _keys = paired(&mut store);
    store
        .commit_lifecycle(|db| {
            let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
            for id in ["first", "second"] {
                db.execute(
                    "INSERT INTO spaces VALUES(?,'Default',?,'#fff','circle',0,0,?,?,0,0)",
                    params![id, id, date, date],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let operation = OperationId::from_bytes([211; 16]);
    let local::Start::Review(a) = store
        .request_local_space_deletion(
            store.token(),
            operation,
            LocalSpaceId::new("first".into()).unwrap(),
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    let local::Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            Observation::Present {
                local: LocalSpaceId::new("first".into()).unwrap(),
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    let cleanup = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup);
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), cleanup),
        Err(Error::CleanupPendingNativeEffects)
    ));
    store
        .finish_local_space_deletion(
            a,
            Outcome::Hidden,
            0,
            LocalTimestamp::from_unix_milliseconds(1000),
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .lookup_local_space_deletion(store.token(), operation, 0)
            .unwrap(),
        local::Work::Done(_)
    ));
}
#[test]
fn space_retention_cascades_default_aliases_assets_and_rules_but_preserves_nil_space_pins() {
    for default in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let id = if default { "default-space" } else { "s" };
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload(id, "account-default", "Retained", "V", 10)],
        );
        let local = local(&store, id);
        store
            .commit_lifecycle(|db| children(db, &local, false))
            .unwrap();
        validate_local_subset(&store.db).expect("seed subset");
        hidden(&mut store, &private, &proof, id);
        let h = sweep_round(&mut store, &private, &proof);
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        assert_eq!(
            ids(&store.db, "tab_rows"),
            expected("retention", "rows", false)
        );
        assert_eq!(
            ids(&store.db, "url_rules"),
            expected("retention", "rules", false)
        );
        assert_eq!(
            ids(&store.db, "spaces"),
            expected("retention", "spaces", false)
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn space_retention_sql_cascade_matches_all_native_row_families_and_rolls_back() {
    // The SQL primitive covers ordinary tabs too; the current mounted command
    // subset still refuses ordinary rows until their separate M2 owner lands.
    for default in [false, true] {
        let f = Fixture::new();
        let mut db = f.connection();
        let target = if default { "default-space" } else { "hidden" };
        let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
        db.execute(
            "INSERT INTO spaces VALUES(?,'Default','Target','#fff','circle',0,0,?,?,0,0)",
            params![target, date, date],
        )
        .unwrap();
        let seed = db.transaction().unwrap();
        children(&seed, target, true).unwrap();
        seed.commit().unwrap();
        let before = ids(&db, "tab_rows");
        let tx = db.transaction().unwrap();
        sync::metadata::space_retention::reference_cascade(&tx, target).unwrap();
        assert_eq!(ids(&tx, "tab_rows"), expected("retention", "rows", true));
        assert_eq!(ids(&tx, "url_rules"), expected("retention", "rules", true));
        assert_eq!(
            tx.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
        tx.rollback().unwrap();
        assert_eq!(ids(&db, "tab_rows"), before);
    }
}
#[test]
fn space_retention_rejects_tampered_purge_proof_and_cursor_without_changing_files() {
    for sql in [
        "UPDATE entity_cursors SET purged_at_ms=deleted_at_ms WHERE kind=2",
        "UPDATE entity_cursors SET hidden=0 WHERE kind=2",
        "UPDATE entity_cursors SET refused=1 WHERE kind=2",
        "UPDATE entity_cursors SET server_version=99 WHERE kind=2",
        "UPDATE host_effects SET format_version=1 WHERE kind=5",
        "UPDATE host_effects SET response=substr(response,1,length(response)-1) WHERE kind=5",
        "UPDATE entity_cursors SET deleted_at_ms=deleted_at_ms+1 WHERE kind=2",
    ] {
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
            &[payload("s", "account-default", "Retained", "V", 10)],
        );
        hidden(&mut store, &private, &proof, "s");
        let h = sweep_round(&mut store, &private, &proof);
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}
#[test]
fn space_retention_clears_refused_agent_metadata_and_keeps_the_delete_guard() {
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
    land(&mut store, &private, &proof, 1, &[p.encode()]);
    assert!(
        store
            .db
            .query_row("SELECT refused FROM entity_cursors WHERE kind=2", [], |r| r
                .get::<_, bool>(0))
            .unwrap()
    );
    remote_delete(&mut store, &private, &proof, "agent");
    let deleted: i64 = store
        .db
        .query_row(
            "SELECT deleted_at_ms FROM entity_cursors WHERE kind=2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let h = sweep_round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, deleted + RETENTION_MS + 1)
            .unwrap()
            .purged,
        1
    );
    assert!(
        !store
            .db
            .query_row("SELECT refused FROM entity_cursors WHERE kind=2", [], |r| r
                .get::<_, bool>(0))
            .unwrap()
    );
    assert_eq!(cursor(&store, "agent"), (None, None, None));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        3,
        &[payload("agent", "account-default", "Ordinary", "V", 99)],
    );
    assert_eq!(cursor(&store, "agent"), (None, None, None));
}

#[test]
fn space_retention_default_without_model_keeps_purge_history_through_actual_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    assert!(ids(&store.db, "spaces").is_empty());
    hidden(&mut store, &private, &proof, "default-space");
    let h = sweep_round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .purged,
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let cleanup = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .lookup_sync_space_hide(store.token(), OperationId::from_bytes([240; 16]), 0)
            .unwrap(),
        Work::Done(_)
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=5 AND stage=3 AND format_version=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM entity_cursors", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    // Terminal history remains evidence after cleanup, not permanent authority
    // to fence a future account incarnation's reserved default aliases.
    assert!(
        writable_owner(
            &store.db,
            &LocalProfileId::new("Default".into()).unwrap(),
            &SpaceRef::Default,
        )
        .unwrap()
    );
    // Defensive predicate checks: an unknown receipt cannot borrow retirement
    // coverage, and a different unretired epoch is not an old-account exemption.
    store
        .db
        .execute_batch("SAVEPOINT fence_check; UPDATE host_effects SET stage=2 WHERE kind=5")
        .unwrap();
    assert!(!space_deletion::writable(&store.db, "default-space").unwrap());
    store.db.execute_batch("ROLLBACK TO fence_check; UPDATE host_effects SET enrollment_epoch=enrollment_epoch+100 WHERE kind=5").unwrap();
    assert!(!space_deletion::writable(&store.db, "default-space").unwrap());
    store
        .db
        .execute_batch("ROLLBACK TO fence_check; RELEASE fence_check")
        .unwrap();
}
#[test]
fn space_retention_preserves_pending_window_work_despite_extreme_elapsed_wall_time() {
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
        &[payload("s", "account-default", "Retained", "V", 10)],
    );
    remote_delete(&mut store, &private, &proof, "s");
    let r = review(&mut store, &private, &proof, 240, "s");
    let observed = eligible(&r);
    let Decision::Dispatch(a) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_space_hide(a, Outcome::Unknown, 0, 1000)
        .unwrap();
    let h = sweep_round(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, i64::MAX)
            .unwrap()
            .purged,
        0
    );
    assert_eq!(purge_time(&store, "s"), None);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_retention_keeps_nil_owner_rule_intent_after_its_soft_deleted_row_is_purged() {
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
        &[payload("s", "account-default", "Retained", "V", 10)],
    );
    let local = local(&store, "s");
    store.commit_lifecycle(|db|{
        children(db,&local,false)?;
        db.execute("UPDATE url_rules SET sync_uuid=CAST('rule-retention' AS BLOB) WHERE local_id='target-deleted-rule'",[])?;
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,pending_tombstone,pending_delete,delete_decided_at,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(5,CAST('rule-retention' AS BLOB),'rule-server',1,1,0,1,10,0,0,0,0,0,0,0)",[])?;
        Ok(())
    }).unwrap();
    validate_local_subset(&store.db).unwrap();
    hidden(&mut store, &private, &proof, "s");
    let h = sweep_round(&mut store, &private, &proof);
    store
        .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_delete FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert!(!ids(&store.db, "url_rules").contains(&"target-deleted-rule".into()));
    assert_eq!(store.db.query_row("SELECT count(*) FROM lifecycle_journals WHERE kind=17 AND format_version=2 AND target_identity=CAST('rule-retention' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_retention_unmapped_cursor_chunks_restart_and_recompute_owned_candidates() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let lives = (0..30)
        .map(|n| {
            arrival(
                1,
                &payload(
                    &format!("remote-{n:02}"),
                    "missing-profile",
                    "Remote",
                    "V",
                    10,
                ),
            )
        })
        .collect::<Vec<_>>();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"unknown-live", false, &lives),
    )
    .unwrap();
    let tombs = (0..30)
        .map(|n| {
            entity(
                &EntityKey::from_payload(&payload(
                    &format!("remote-{n:02}"),
                    "missing-profile",
                    "",
                    "V",
                    0,
                ))
                .unwrap()
                .tag()
                .unwrap(),
                2,
                true,
                &[],
            )
        })
        .collect::<Vec<_>>();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"unknown-delete", false, &tombs),
    )
    .unwrap();
    let h = sweep_round(&mut store, &private, &proof);
    let first = store
        .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!((first.examined, first.purged, first.more), (25, 25, true));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = sweep_round(&mut store, &private, &proof);
    let rest = store
        .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!((rest.examined, rest.purged, rest.more), (5, 5, false));
    // A stale owner on a surviving bookmark is retained while unresolved, then
    // refreshed by the next sweep even though no new Space expires.
    store
        .db
        .execute(
            "UPDATE entity_cursors SET owner_uuid=CAST('remote-00' AS BLOB) WHERE kind=3",
            [],
        )
        .unwrap();
    let h = sweep_round(&mut store, &private, &proof);
    let next = store
        .sweep_sync_space_retention(store.token(), &h, 1002 + RETENTION_MS)
        .unwrap();
    assert_eq!(next.purged, 0);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT owner_uuid FROM entity_cursors WHERE kind=3",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        b"default-space"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_retention_sql_keeps_parked_retarget_before_testing_absence() {
    // Exercise the same SQL owner against pending owned work. Mounted inbound
    // owned landing remains a separate gate; this is not acceptance of it.
    let f = Fixture::new();
    let db = f.connection();
    db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish,purged_at_ms) VALUES(2,CAST('expired' AS BLOB),0,1,0,0,0,0,1,0,0,0,0,999)",[]).unwrap();
    for (id, owner, pending) in [
        (
            "pending",
            Some(b"expired".as_slice()),
            Some(b"retarget".as_slice()),
        ),
        ("drop", Some(b"expired".as_slice()), None),
        ("nil-owner", None, None),
        ("unpurged", Some(b"other".as_slice()), None),
    ] {
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish,owner_uuid,pending_inbound) VALUES(3,?,'server',7,1,0,0,0,0,0,0,0,0,0,?,?)",params![id.as_bytes(),owner,pending]).unwrap();
    }
    db.execute(
        "UPDATE entity_cursors SET owner_uuid=CAST('expired' AS BLOB) WHERE local_claim='a'",
        [],
    )
    .unwrap();
    sync::metadata::space_retention::reference_owned_sweep(&db).unwrap();
    let exists = |id: &str| {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=3 AND identity=?)",
            [id.as_bytes()],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
    };
    assert!(!exists("drop"));
    assert!(exists("nil-owner"));
    assert!(exists("unpurged"));
    assert!(exists("pending"));
    assert_eq!(db.query_row("SELECT server_version,pending_inbound FROM entity_cursors WHERE identity=CAST('pending' AS BLOB)",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?))).unwrap(),(7,b"retarget".to_vec()));
    assert_eq!(
        db.query_row(
            "SELECT owner_uuid FROM entity_cursors WHERE local_claim='a'",
            [],
            |r| r.get::<_, Vec<u8>>(0)
        )
        .unwrap(),
        b"default-space"
    );
    db.execute(
        "UPDATE entity_cursors SET pending_inbound=NULL WHERE identity=CAST('pending' AS BLOB)",
        [],
    )
    .unwrap();
    sync::metadata::space_retention::reference_owned_sweep(&db).unwrap();
    assert!(!exists("pending"));
}

#[test]
fn space_retention_mid_cascade_sql_failure_restores_children_assets_and_receipt() {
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
        &[payload("s", "account-default", "Retained", "V", 10)],
    );
    let local = local(&store, "s");
    store
        .commit_lifecycle(|db| children(db, &local, false))
        .unwrap();
    hidden(&mut store, &private, &proof, "s");
    let h = sweep_round(&mut store, &private, &proof);
    let before = f.scan();
    store.db.execute_batch("CREATE TEMP TRIGGER fail_space_purge BEFORE DELETE ON url_rules BEGIN SELECT RAISE(ABORT,'synthetic retention failure'); END;").unwrap();
    assert!(
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .is_err()
    );
    assert_eq!(f.scan(), before);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = sweep_round(&mut store, &private, &proof);
    store
        .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!(
        ids(&store.db, "tab_rows"),
        expected("retention", "rows", false)
    );
}

#[test]
fn space_retention_sql_uses_typed_pin_owner_before_dropping_a_cursor() {
    use phi_core::{pin_identity::Key, wire::PinOwner};
    let f = Fixture::new();
    let db = f.connection();
    for space in ["expired", "app"] {
        db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish,purged_at_ms) VALUES(2,?,0,1,0,0,0,0,1,0,0,0,0,999)",[space.as_bytes()]).unwrap();
    }
    let cases = [
        ("profile", PinOwner::Profile("expired".into()), false, true),
        ("app", PinOwner::App, false, true),
        ("owned", PinOwner::Space("expired".into()), false, false),
        ("parked", PinOwner::Space("expired".into()), true, true),
        ("other", PinOwner::Space("elsewhere".into()), false, true),
    ];
    for (lineage, owner, pending, _) in &cases {
        let key = Key::new((*lineage).into(), owner.clone()).unwrap();
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish,owner_uuid,pending_inbound) VALUES(4,?,'server',7,1,0,0,0,0,0,0,0,0,0,?,?)",params![key.encode(),key.owner_key().as_bytes(),pending.then_some(b"retarget".as_slice())]).unwrap();
    }
    sync::metadata::space_retention::reference_owned_sweep(&db).unwrap();
    for (lineage, owner, _, retained) in cases {
        let key = Key::new(lineage.into(), owner).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
                [key.encode()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap(),
            retained,
            "{lineage}"
        );
    }
}

#[test]
fn space_retention_sql_unknown_pin_guard_uses_owner_kind_and_physical_containment() {
    use phi_core::{
        pin_identity::Key, projection::Kind, sync::prepared::EntityKey, wire::PinOwner,
    };
    // These isolated SQL rows exercise routing only. Exact transport admission
    // and recovery are covered by the mounted publication/retention tests.
    for (owner, claim, guarded) in [
        (PinOwner::Space("default-space".into()), None, true),
        (PinOwner::Profile("default-space".into()), None, false),
        (PinOwner::Profile("default-space".into()), Some("a"), true),
        (PinOwner::App, None, false),
        (PinOwner::App, Some("a"), true),
    ] {
        let f = Fixture::new();
        let db = f.connection();
        let pin = Key::new("unknown-pin".into(), owner).unwrap();
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish,owner_uuid,local_claim) VALUES(4,?,'server',7,1,0,0,0,0,0,0,0,0,0,?,?)",params![pin.encode(),pin.owner_key().as_bytes(),claim]).unwrap();
        db.execute("INSERT INTO prepared_batches(batch_uuid,request_uuid,birthday,exact_request,request_digest,status,attempt_number,security_generation,enrollment_epoch) VALUES(zeroblob(16),zeroblob(16),'birthday',x'01',zeroblob(32),1,1,0,1)",[]).unwrap();
        db.execute("INSERT INTO prepared_commits(batch_uuid,kind,identity,ordinal,comparison_fields,local_revision,base_server_id,base_server_version,is_deleted,intent_digest,status) VALUES(zeroblob(16),4,?,0,x'01',1,'server',7,0,zeroblob(32),0)",[pin.encode()]).unwrap();
        let space = EntityKey {
            kind: Kind::Space,
            identity: b"default-space".to_vec(),
        };
        assert_eq!(
            sync::metadata::space_retention::guarded(&db, &space, Some("default-space")).unwrap(),
            guarded,
            "{:?} {claim:?}",
            pin.owner()
        );
    }
}
