//! Immutable provenance is read-only and distinct from a current server claim.
use super::*;
use crate::data::pin_allocation::scope_origins;

#[test]
fn scope_origin_binds_positive_ordinal_receipts_and_survives_later_edits() {
    let f = variant_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(scope_origins(&store.db).unwrap().is_empty());
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)));
    let snapshot = f.scan();
    let origins = scope_origins(&store.db).unwrap();
    assert_eq!(f.scan().digest(), snapshot.digest());
    assert_eq!(origins.len(), 1);
    let origin = &origins[0];
    assert_eq!(origin.store, store.token.store);
    assert_eq!(origin.completion, apply.operation);
    assert_eq!(origin.transition, choice.operation);
    assert_eq!(
        origin.row,
        phi_core::ids::generate_local_tab_id(store.token.store, choice.operation, 1)
    );
    assert_eq!(origin.source.as_str(), "other-pin");
    assert_eq!(origin.owner, Owner::App);
    assert_eq!(origin.base.as_str(), "00000000-0000-0000-0000-000000000000");
    assert_eq!(
        origin.target.as_str(),
        "31244946-3f53-b84e-cc83-2960d660e534"
    );
    assert_eq!(origin.ordinal, 1);
    assert_eq!(origin.rule_version, 1);
    assert_eq!(origin.generation.get(), generation.get() + 1);
    assert_eq!(origin.revision, outcome.revision());
    assert_eq!(origin.sequence, header(&store.db).unwrap().1);
    let digest: Vec<u8> = store
        .db
        .query_row(
            "SELECT decision_digest FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(origin.completion_digest.as_slice(), digest);
    let edit = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([203; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: origin.row.clone(),
            owner: Owner::App,
            scope_generation: origin.generation,
            title: Some("edited after allocation".into()),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &edit, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(scope_origins(&store.db).unwrap(), origins);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(scope_origins(&store.db).unwrap(), origins);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[test]
fn scope_origin_keeps_offline_owner_local_without_inventing_a_wire_mapping() {
    let f = variant_fixture();
    let db = f.connection();
    db.execute("INSERT INTO spaces SELECT 'home',profile_id,'Home',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    db.execute(
        "UPDATE data_settings SET actual_pin_scope=2,desired_pin_scope=2",
        [],
    )
    .unwrap();
    db.execute("UPDATE tab_rows SET pin_owner_kind=2,profile_id='Default',space_ref_kind=1,space_id=CASE local_id WHEN 'pin-a' THEN 'work' ELSE 'home' END,pin_owner_id=CASE local_id WHEN 'pin-a' THEN 'work' ELSE 'home' END WHERE row_kind=3",[]).unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 215);
    let apply = application(&choice, &result, 216);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let origins = scope_origins(&store.db).unwrap();
    assert_eq!(origins.len(), 1);
    assert_eq!(
        origins[0].owner,
        Owner::Profile(LocalProfileId::new("Default".into()).unwrap())
    );
    assert_eq!(
        origins[0].target.as_str(),
        "31244946-3f53-b84e-cc83-2960d660e534"
    );
    assert_eq!(store.db.query_row("SELECT (SELECT count(*) FROM profile_mappings)+(SELECT count(*) FROM space_mappings)+(SELECT count(*) FROM entity_cursors WHERE kind=4)",[],|r|r.get::<_,i64>(0)).unwrap(),0);
}

#[test]
fn scope_origin_refuses_rehashed_false_allocation_and_missing_receipts_without_writing() {
    for corruption in 0..4 {
        let f = variant_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 201);
        let apply = application(&choice, &result, 202);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        match corruption {
            0 => {
                let mut raw: Vec<u8> = store
                    .db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(raw.starts_with(b"phi-pin-scope-conversion-v3\0"));
                let last_ordinal_byte = raw.len() - 3;
                assert_eq!(raw[last_ordinal_byte], 1);
                raw[last_ordinal_byte] = 2;
                let digest: [u8; 32] = Sha256::digest(&raw).into();
                store
                    .db
                    .execute(
                        "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
                        params![raw, digest.as_slice()],
                    )
                    .unwrap();
            }
            1 | 2 => {
                let op = if corruption == 1 {
                    choice.operation
                } else {
                    apply.operation
                };
                store
                    .db
                    .execute(
                        "DELETE FROM command_receipts WHERE operation_uuid=?",
                        [op.as_bytes().as_slice()],
                    )
                    .unwrap();
            }
            3 => {
                store
                    .db
                    .execute(
                        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=31",
                        [],
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let before = f.scan();
        assert!(scope_origins(&store.db).is_err(), "{corruption}");
        assert_eq!(f.scan().digest(), before.digest());
    }
}
