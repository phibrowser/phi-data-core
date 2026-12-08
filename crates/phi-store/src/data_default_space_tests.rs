use super::*;

fn role(value: SettingValue) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Setting(wire::SettingEntity {
            values: [("PhiDefaultSpaceUuid".into(), value)].into(),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn register(store: &Store<'_, '_>) -> SettingValue {
    let (bytes, stamp): (Vec<u8>, i64) = store
        .db
        .query_row(
            "SELECT stamped_signature,stamp FROM setting_values WHERE key='PhiDefaultSpaceUuid'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let mut v = SettingValue::decode(&bytes).unwrap();
    v.updated_at_ms = stamp;
    v
}
fn saved(store: &Store<'_, '_>) -> Option<String> {
    let b: Option<Vec<u8>> = store
        .db
        .query_row(
            "SELECT stand_in FROM setting_values WHERE key='PhiDefaultSpaceUuid'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    b.map(|b| SettingValue::decode(&b[1..]).unwrap().str().into())
}
fn select(store: &Store<'_, '_>, op: u8, local: &str) -> Request {
    Request {
        operation: OperationId::from_bytes([op; 16]),
        store: store.token().store,
        expected_revision: None,
        command: Command::SetDefaultSpace(LocalSpaceId::new(local.into()).unwrap()),
    }
}

fn issue_role(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    operation: u8,
) -> sync::publish::Attempt {
    let sync::publish::Preparation::Ready(p) = store
        .prepare_sync_settings(
            store.token(),
            h,
            OperationId::from_bytes([operation; 16]),
            private,
        )
        .unwrap()
    else {
        panic!("role publication must be ready")
    };
    store.issue_sync_commit(store.token(), p, private).unwrap()
}

#[test]
fn default_role_unknown_publication_reopens_exactly_and_old_ack_preserves_newer_choice() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = land(
        &mut store,
        &private,
        &proof,
        1,
        &[
            payload("a-space", "account-default", "A", "V", 10),
            payload("b-space", "account-default", "B", "W", 10),
        ],
    );
    let a = local(&store, "a-space");
    let b = local(&store, "b-space");
    let r = select(&store, 220, &a);
    store.execute_at(store.token(), &r, date()).unwrap();
    let attempt = issue_role(&mut store, &h, &private, 222);
    let exact = attempt.body().to_vec();
    store.fail_sync_commit(attempt).unwrap();
    let r = select(&store, 221, &b);
    store.execute_at(store.token(), &r, date()).unwrap();
    let newer = register(&store);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = land(&mut store, &private, &proof, 2, &[]);
    let attempt = issue_role(&mut store, &h, &private, 223);
    assert_eq!(attempt.body(), exact);
    let response = [
        bytes(
            1,
            &[
                vec![11],
                int(2, 1),
                bytes(3, b"role-server"),
                int(6, 1),
                vec![12],
            ]
            .concat(),
        ),
        int(4, 0),
        bytes(6, b"birthday"),
    ]
    .concat();
    store
        .finish_sync_commit(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &response,
            },
        )
        .unwrap();
    assert_eq!(register(&store), newer);
    assert_eq!(saved(&store), Some(b));
    assert!(store.db.query_row("SELECT pending_intent IS NOT NULL FROM setting_values WHERE key='PhiDefaultSpaceUuid'",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn default_role_fallback_after_hide_preserves_register_and_cleanup_preserves_local_holder() {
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
            payload("a-space", "account-default", "A", "V", 10),
            payload("b-space", "account-default", "B", "W", 10),
            role(SettingValue::string("a-space", 50)),
        ],
    );
    let a = local(&store, "a-space");
    let b = local(&store, "b-space");
    hide_tests::remote_delete(&mut store, &private, &proof, "a-space");
    let r = hide_tests::review(&mut store, &private, &proof, 240, "a-space");
    let observed = hide_tests::eligible(&r);
    let space_deletion::Decision::Dispatch(attempt) = store
        .finish_sync_space_hide_review(r, observed, 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_space_hide(attempt, space_deletion::Outcome::Hidden, 0, 1000)
        .unwrap();
    assert_eq!(
        store.current_default_space(store.token()).unwrap().as_str(),
        b
    );
    assert_eq!(saved(&store), Some(a.clone()));
    assert_eq!(register(&store), SettingValue::string("a-space", 50));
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
    assert_eq!(register(&store), SettingValue::default());
    assert_eq!(saved(&store), Some(a));
    let remaining = crate::data::settings::sync::publication(&store.db)
        .unwrap()
        .unwrap();
    let Some(EntityKind::Setting(settings)) =
        PhiEntity::decode(remaining.projection.as_deref().unwrap())
            .unwrap()
            .kind
    else {
        panic!()
    };
    assert_eq!(
        settings.values,
        [(
            "PhiPinnedTabScope".into(),
            SettingValue::string("profile", 0)
        )]
        .into()
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.current_default_space(store.token()).unwrap().as_str(),
        b
    );
}

#[test]
fn default_role_preserves_existing_pin_scope_and_rejects_corrupt_role_state_without_writes() {
    for sql in [
        "UPDATE data_settings SET default_space_uuid=CAST('wrong' AS BLOB)",
        "UPDATE setting_values SET stand_in=X'010801' WHERE key='PhiDefaultSpaceUuid'",
        "UPDATE setting_values SET pending_intent=X'010801' WHERE key='PhiDefaultSpaceUuid'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        store
            .commit_lifecycle(|db| {
                db.execute("INSERT INTO data_settings VALUES(1,2,2,17,0,NULL,NULL)", [])?;
                Ok(())
            })
            .unwrap();
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[role(SettingValue::string("unmapped", 40))],
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT actual_pin_scope,desired_pin_scope,scope_generation FROM data_settings",
                    [],
                    |r| Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?
                    ))
                )
                .unwrap(),
            (2, 2, 17)
        );
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}
#[test]
fn default_role_lands_unmapped_then_resolves_without_stamping_the_account_register() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let v = SettingValue {
        unknown: vec![0xa0, 6, 7],
        ..SettingValue::string("later", 40)
    };
    land(&mut store, &private, &proof, 1, &[role(v.clone())]);
    assert_eq!(register(&store), v);
    assert_eq!(saved(&store), None);
    assert_eq!(
        store.current_default_space(store.token()).unwrap().as_str(),
        "default-space"
    );
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("later", "account-default", "Later", "V", 10)],
    );
    let target = local(&store, "later");
    assert_eq!(saved(&store), Some(target.clone()));
    assert_eq!(
        store.current_default_space(store.token()).unwrap().as_str(),
        target
    );
    assert_eq!(register(&store), v);
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_intent IS NULL FROM setting_values WHERE key='PhiDefaultSpaceUuid'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(saved(&store), Some(target));
}
#[test]
fn default_role_mapped_local_command_is_atomic_idempotent_and_preserves_unknown_fields() {
    for failure in [
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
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
            &[
                payload("s", "account-default", "S", "V", 10),
                role(SettingValue {
                    unknown: vec![0xa0, 6, 7],
                    ..SettingValue::string("missing", 40)
                }),
            ],
        );
        let target = local(&store, "s");
        let request = select(&store, 220, &target);
        store.failure = Some(failure);
        assert!(store.execute_at(store.token(), &request, date()).is_err());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(register(&store).str() == "s", failure == Failure::Commit);
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        let v = register(&store);
        assert_eq!(v.str(), "s");
        assert!(v.updated_at_ms > 40);
        assert_eq!(v.unknown, vec![0xa0, 6, 7]);
        assert_eq!(saved(&store), Some(target));
        let mut wrong = request.clone();
        wrong.command = Command::SetDefaultSpace(LocalSpaceId::new("different".into()).unwrap());
        assert!(matches!(
            store.execute_at(store.token(), &wrong, date()),
            Err(Error::OperationIdConflict)
        ));
    }
}
#[test]
fn default_role_unmapped_local_choice_and_invalid_remote_keep_separate_local_and_account_values() {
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
            payload("s", "account-default", "S", "V", 10),
            role(SettingValue::string("s", 40)),
        ],
    );
    let d = TimestampValue(LocalTimestamp::from_unix_milliseconds(1));
    store.commit_lifecycle(|db|{db.execute("INSERT INTO spaces VALUES('unmapped','Default','Local','#fff','circle',1,1,?,?,0,0)",params![d,d])?;Ok(())}).unwrap();
    let before = register(&store);
    let r = select(&store, 220, "unmapped");
    store.execute_at(store.token(), &r, date()).unwrap();
    assert_eq!(register(&store), before);
    assert_eq!(saved(&store).as_deref(), Some("unmapped"));
    land(&mut store, &private, &proof, 2, &[]);
    assert_eq!(saved(&store).as_deref(), Some("unmapped"));
    let invalid = SettingValue {
        value: Some(Scalar::Int(9)),
        updated_at_ms: 99,
        unknown: vec![0xa0, 6, 8],
    };
    land(&mut store, &private, &proof, 2, &[role(invalid.clone())]);
    assert_eq!(register(&store), invalid);
    assert_eq!(saved(&store).as_deref(), Some("unmapped"));
    assert_eq!(
        store.current_default_space(store.token()).unwrap().as_str(),
        "unmapped"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn default_role_unmapped_first_choice_is_local_only_and_ineligible_rows_cannot_take_the_role() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let d = TimestampValue(LocalTimestamp::from_unix_milliseconds(1));
    store
        .commit_lifecycle(|db| {
            for (local, name, color, icon, visibility) in [
                ("local", "Local", "#fff", "circle", 0),
                ("hidden", "Hidden", "#fff", "circle", 1),
                ("space.incognito.test", "Private", "#fff", "circle", 0),
                ("agent", "Agent", "#5856D6", "emoji:1F916", 0),
            ] {
                db.execute(
                    "INSERT INTO spaces VALUES(?,'Default',?,?,?,0,0,?,?,?,0)",
                    params![local, name, color, icon, d, d, visibility],
                )?;
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store.current_default_space(store.token()).unwrap().as_str(),
        "local"
    );
    let r = select(&store, 220, "local");
    store.execute_at(store.token(), &r, date()).unwrap();
    assert_eq!(register(&store), SettingValue::default());
    assert!(
        crate::data::settings::sync::publication(&store.db)
            .unwrap()
            .is_none()
    );
    for (i, local) in ["hidden", "space.incognito.test", "agent", "missing"]
        .iter()
        .enumerate()
    {
        let r = select(&store, 221 + i as u8, local);
        assert!(matches!(
            store.execute_at(store.token(), &r, date()).unwrap(),
            Outcome::Rejected {
                reason: Rejection::NotFound,
                ..
            }
        ));
    }
    let mut r = select(&store, 230, "local");
    r.command = Command::EditSetting {
        key: phi_core::settings::Key::DefaultSpaceRole,
        value: Scalar::String("any".into()),
    };
    assert!(matches!(
        store.execute_at(store.token(), &r, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::InvalidState,
            ..
        }
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(saved(&store).as_deref(), Some("local"));
}

#[test]
fn default_role_mirror_sql_abort_rolls_back_register_local_holder_and_command_receipt() {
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
            payload("s", "account-default", "S", "V", 10),
            role(SettingValue::string("unmapped", 40)),
        ],
    );
    let target = local(&store, "s");
    let request = select(&store, 220, &target);
    store.db.execute_batch("CREATE TEMP TRIGGER fail_role_mirror BEFORE UPDATE OF default_space_uuid ON data_settings BEGIN SELECT RAISE(ABORT,'synthetic mirror failure'); END;").unwrap();
    let before = f.scan();
    assert!(store.execute_at(store.token(), &request, date()).is_err());
    assert_eq!(before, f.scan());
    assert!(
        store
            .receipt(store.token(), request.operation)
            .unwrap()
            .is_none()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(register(&store).str(), "s");
    assert_eq!(saved(&store), Some(target));
}

#[test]
fn default_role_seed_is_zero_stamp_durable_without_user_intent_or_clock_reservation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let high = store.control.state().unwrap().high_water;
    let h = land(&mut store, &private, &proof, 1, &[]);
    assert_eq!(register(&store), SettingValue::string("default-space", 0));
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert!(!store.db.query_row("SELECT pending_intent IS NOT NULL FROM setting_values WHERE key='PhiDefaultSpaceUuid'",[],|r|r.get::<_,bool>(0)).unwrap());
    let a = issue_role(&mut store, &h, &private, 240);
    let exact = a.body().to_vec();
    store.fail_sync_commit(a).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = land(&mut store, &private, &proof, 2, &[]);
    assert_eq!(register(&store), SettingValue::string("default-space", 0));
    let a = issue_role(&mut store, &h, &private, 241);
    assert_eq!(a.body(), exact);
}

#[test]
fn default_role_seed_uses_account_mapping_and_never_exports_unmapped_local_choice() {
    for mapped in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let d = TimestampValue(date());
        // A synthetic already-imported Space. Runtime creation is a separate owner.
        store.commit_lifecycle(|db| {
            db.execute("INSERT INTO spaces VALUES('private-local','Default','Local','#fff','circle',0,0,?,?,0,0)", params![d,d])?;
            if mapped { db.execute("INSERT INTO space_mappings VALUES(1,'private-local',CAST('account-space' AS BLOB),0,0)",[])?; }
            Ok(())
        }).unwrap();
        if !mapped {
            let r = select(&store, 220, "private-local");
            store.execute_at(store.token(), &r, date()).unwrap();
        }
        land(&mut store, &private, &proof, 1, &[]);
        assert_eq!(
            register(&store),
            SettingValue::string(
                if mapped {
                    "account-space"
                } else {
                    "default-space"
                },
                0
            )
        );
        assert_eq!(
            store.current_default_space(store.token()).unwrap().as_str(),
            "private-local"
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn default_role_seed_transaction_faults_reopen_absent_or_complete_and_retry_at_zero() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let inventory = store
            .begin_sync_round(store.token(), domain(), &proof, &private, 0)
            .unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .finish_sync_inventory(
                    inventory,
                    InventoryResult::Observed(vec![NativeProfile {
                        id: LocalProfileId::new("Default".into()).unwrap(),
                        name: "Local".into(),
                        device_only: false
                    }])
                )
                .is_err()
        );
        store.failure = None;
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let exists = store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM setting_values WHERE key='PhiDefaultSpaceUuid')",
                [],
                |r| r.get::<_, bool>(0),
            )
            .unwrap();
        assert_eq!(exists, failure == Failure::Commit);
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, 1, &[]);
        assert_eq!(register(&store), SettingValue::string("default-space", 0));
    }
}

#[test]
fn default_role_seed_does_not_replace_existing_invalid_or_unknown_account_register() {
    for value in [
        SettingValue::string("unknown-target", 0),
        SettingValue {
            value: Some(Scalar::Int(9)),
            updated_at_ms: 0,
            unknown: vec![0xa0, 6, 8],
        },
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        // An attributable pre-existing account register, not absence.
        store.commit_lifecycle(|db| {
            let (kind, integer, text) = match &value.value {
                Some(Scalar::String(s)) => (3, None, Some(s.as_str())),
                Some(Scalar::Int(n)) => (2, Some(*n), None),
                _ => unreachable!(),
            };
            db.execute("INSERT INTO setting_values(key,value_kind,integer_value,text_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiDefaultSpaceUuid',?,?,?,0,?,0,2,?)", params![kind,integer,text,phi_core::merge::value_signature(&value),header(db)?.0+1])?;
            db.execute("INSERT INTO data_settings(singleton,actual_pin_scope,desired_pin_scope,scope_generation,desired_revision,default_space_uuid) VALUES(1,1,1,0,0,?) ON CONFLICT(singleton) DO UPDATE SET default_space_uuid=excluded.default_space_uuid",[text.map(str::as_bytes)])?;
            Ok(())
        }).unwrap();
        land(&mut store, &private, &proof, 1, &[]);
        assert_eq!(register(&store), value);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, 1, &[]);
        assert_eq!(register(&store), value);
    }
}

fn seed_mapped_space(store: &mut Store<'_, '_>, global: &str) {
    let d = TimestampValue(date());
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO spaces VALUES('private-holder','Default','Local','#fff','circle',0,0,?,?,0,0)",params![d,d])?;
        db.execute("INSERT INTO space_mappings VALUES(1,'private-holder',?,0,0)",[global.as_bytes()])?;
        Ok(())
    }).unwrap();
}

#[test]
fn default_role_seed_two_file_backed_replicas_converge_by_zero_stamp_tie_then_real_edit() {
    let fa = Fixture::new();
    let fb = Fixture::new();
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let (ka, pa) = paired(&mut a);
    let (kb, pb) = paired(&mut b);
    seed_mapped_space(&mut a, "a-space");
    seed_mapped_space(&mut b, "z-space");
    land(&mut a, &ka, &pa, 1, &[]);
    land(&mut b, &kb, &pb, 1, &[]);
    let va = crate::data::settings::sync::publication(&a.db)
        .unwrap()
        .unwrap()
        .projection
        .unwrap();
    let vb = crate::data::settings::sync::publication(&b.db)
        .unwrap()
        .unwrap()
        .projection
        .unwrap();
    land(&mut a, &ka, &pa, 1, &[vb]);
    land(&mut b, &kb, &pb, 1, &[va]);
    assert_eq!(register(&a), register(&b));
    assert_eq!(register(&a), SettingValue::string("z-space", 0));
    let changed = SettingValue::string("a-space", 1);
    land(&mut a, &ka, &pa, 2, &[role(changed.clone())]);
    land(&mut b, &kb, &pb, 2, &[role(changed.clone())]);
    assert_eq!(register(&a), changed);
    assert_eq!(register(&b), changed);
    drop(a);
    drop(b);
    let a = Store::open(&mut ca, &fa.path).unwrap();
    let b = Store::open(&mut cb, &fb.path).unwrap();
    assert_eq!(register(&a), changed);
    assert_eq!(register(&b), changed);
}

#[test]
fn default_role_seed_ack_preserves_unmapped_choice_made_after_dispatch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let d = TimestampValue(date());
    store
        .commit_lifecycle(|db| {
            for id in ["default-space", "private-choice"] {
                db.execute(
                    "INSERT INTO spaces VALUES(?,'Default','Local','#fff','circle',0,0,?,?,0,0)",
                    params![id, d, d],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let h = land(&mut store, &private, &proof, 1, &[]);
    let a = issue_role(&mut store, &h, &private, 240);
    let r = select(&store, 220, "private-choice");
    store.execute_at(store.token(), &r, date()).unwrap();
    let response = [
        bytes(
            1,
            &[
                vec![11],
                int(2, 1),
                bytes(3, b"role-server"),
                int(6, 1),
                vec![12],
            ]
            .concat(),
        ),
        int(4, 0),
        bytes(6, b"birthday"),
    ]
    .concat();
    store
        .finish_sync_commit(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &response,
            },
        )
        .unwrap();
    assert_eq!(saved(&store).as_deref(), Some("private-choice"));
    assert_eq!(register(&store), SettingValue::string("default-space", 0));
    land(&mut store, &private, &proof, 2, &[]);
    assert_eq!(saved(&store).as_deref(), Some("private-choice"));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(saved(&store).as_deref(), Some("private-choice"));
}

#[test]
fn default_role_seed_existing_register_projects_on_new_mount_but_not_each_round() {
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
            payload("account-role", "account-default", "Role", "V", 10),
            role(SettingValue::string("account-role", 50)),
        ],
    );
    let target = local(&store, "account-role");
    let d = TimestampValue(date());
    store.commit_lifecycle(|db| {db.execute("INSERT INTO spaces VALUES('local-choice','Default','Local','#fff','circle',1,1,?,?,0,0)",params![d,d])?; Ok(())}).unwrap();
    let r = select(&store, 220, "local-choice");
    store.execute_at(store.token(), &r, date()).unwrap();
    land(&mut store, &private, &proof, 2, &[]);
    assert_eq!(saved(&store).as_deref(), Some("local-choice"));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    land(&mut store, &private, &proof, 2, &[]);
    assert_eq!(saved(&store).as_deref(), Some(target.as_str()));
    assert_eq!(register(&store), SettingValue::string("account-role", 50));
    let r = select(&store, 221, "local-choice");
    store.execute_at(store.token(), &r, date()).unwrap();
    land(&mut store, &private, &proof, 2, &[]);
    assert_eq!(saved(&store).as_deref(), Some("local-choice"));
    assert_eq!(register(&store), SettingValue::string("account-role", 50));
}
