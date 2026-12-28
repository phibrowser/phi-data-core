//! Imported Mac (provenance 1) baselines of the Settings, Space and Profile
//! cursors (M6-4, coordinator rulings R3 (a) and P3 of 2026-12-02): the mount
//! admits them, and a full replay that delivers the same server version
//! replaces an equivalent imported server carrier with the server's own
//! envelope, so that a field the legacy client did not keep is published again.
//! The imports here are synthetic: a replica's own cursors rewritten as the
//! import writes them, the bare entity in the core's envelope.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use phi_core::{
    commands::EditSpace,
    ids::LocalSpaceId,
    legacy_sync,
    settings::Key,
    wire::{EntityKind, PhiEntity, Scalar, commits},
};

const KINDS: [u8; 3] = [1, 2, 6];
/// Field 102 of the envelope and field 99 inside the entity (varint 1), which
/// neither the core nor the legacy client knows.
const ENVELOPE_UNKNOWN: [u8; 3] = [0xb0, 0x06, 0x01];
const ENTITY_UNKNOWN: [u8; 3] = [0x98, 0x06, 0x01];
const SPACE: &[u8] = b"default-space";

fn varint(input: &mut &[u8]) -> u64 {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let byte = input[0];
        *input = &input[1..];
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return value;
        }
    }
    panic!("varint")
}
/// The bare entity that the Mac keeps: the inner bytes of the core envelope's
/// field `kind`, without the envelope's other fields.
fn bare(kind: u8, mut envelope: &[u8]) -> Vec<u8> {
    assert_eq!(varint(&mut envelope), (u64::from(kind) << 3) | 2);
    let len = varint(&mut envelope) as usize;
    envelope[..len].to_vec()
}
/// What the import writes for a core carrier of this kind.
fn imported(kind: u8, carrier: &[u8]) -> Vec<u8> {
    legacy_sync::envelope(u32::from(kind), &bare(kind, carrier))
}
fn with_unknown(payload: &[u8]) -> Vec<u8> {
    let mut entity = PhiEntity::decode(payload).unwrap();
    entity.unknown.extend(ENVELOPE_UNKNOWN);
    match entity.kind.as_mut().unwrap() {
        EntityKind::Setting(s) => s.unknown.extend(ENTITY_UNKNOWN),
        EntityKind::Space(s) => s.unknown.extend(ENTITY_UNKNOWN),
        EntityKind::Profile(p) => p.unknown.extend(ENTITY_UNKNOWN),
        _ => unreachable!(),
    }
    entity.encode()
}
fn carries_unknown(entity: &PhiEntity) -> bool {
    entity.unknown.ends_with(&ENVELOPE_UNKNOWN)
        && match entity.kind.as_ref().unwrap() {
            EntityKind::Setting(s) => s.unknown.ends_with(&ENTITY_UNKNOWN),
            EntityKind::Space(s) => s.unknown.ends_with(&ENTITY_UNKNOWN),
            EntityKind::Profile(p) => p.unknown.ends_with(&ENTITY_UNKNOWN),
            _ => false,
        }
}
fn commit_kind(kind: u8) -> commits::Kind {
    match kind {
        1 => commits::Kind::Settings,
        2 => commits::Kind::Space,
        _ => commits::Kind::Profile,
    }
}
/// The service holds `payload` for the row of this cursor at the row's
/// current server ID and version: what the server stored at that version.
fn serve_at_same_version(server: &mut Service, kind: u8, identity: &[u8], payload: &[u8]) {
    let row = server
        .rows
        .get_mut(&replica::tag_of(i64::from(kind), identity))
        .unwrap();
    let sealed =
        phi_core::keys::seal_symmetric(payload, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap();
    row.specifics = commits::specifics(&sealed).unwrap();
}
type Carriers = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, Option<i64>, Option<i64>);
/// Identity, server and reconciled carriers and their provenance.
fn cursors(store: &Store<'_, '_>, kind: u8) -> Vec<Carriers> {
    store
        .db
        .prepare("SELECT identity,server_payload,reconciled_payload,server_provenance,reconciled_provenance FROM entity_cursors WHERE kind=? ORDER BY identity")
        .unwrap()
        .query_map([kind], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn held(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE disposition=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
/// Deliveries that name this cursor's tag.
fn deliveries(server: &Service, kind: u8, identity: &[u8]) -> usize {
    let tag = replica::tag_of(i64::from(kind), identity);
    server
        .deliveries
        .iter()
        .filter(|d| d.body.windows(tag.len()).any(|w| w == tag.as_bytes()))
        .count()
}
fn served(server: &Service, kind: u8, identity: &[u8]) -> PhiEntity {
    server
        .entities(commit_kind(kind))
        .into_iter()
        .find(|e| {
            phi_core::sync::prepared::EntityKey::from_payload(&e.encode())
                .unwrap()
                .identity
                == identity
        })
        .unwrap()
}
fn settle(
    store: &mut Store<'_, '_>,
    key: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    for _ in 0..8 {
        if replica::round(store, key, server, ops, 25) == 0 {
            return;
        }
    }
    panic!("rounds did not drain");
}
fn run(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    let outcome = store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(5_000_000),
        )
        .unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
}
/// Local edits of the Space's name and of a synced setting.
fn edit(store: &mut Store<'_, '_>, ops: &mut Operations) {
    run(
        store,
        ops,
        Command::EditSpace(EditSpace {
            id: LocalSpaceId::new("default-space".into()).unwrap(),
            name: Some("Edited".into()),
            color_hex: None,
            icon_name: None,
        }),
    );
    run(
        store,
        ops,
        Command::EditSetting {
            key: Key::SelectionTint,
            value: Scalar::Bool(true),
        },
    );
}
fn fixture(uuid: u8) -> Fixture {
    let f = Fixture::new_replica("account", [uuid; 16]);
    let db = f.connection();
    db.execute_batch(
        "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
    )
    .unwrap();
    fixture_pin_scope(&db, 0).unwrap();
    let v = phi_core::wire::SettingValue {
        value: Some(Scalar::Bool(false)),
        ..Default::default()
    };
    db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)", [phi_core::merge::value_signature(&v)]).unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    f
}
/// A replica synced with the service, then its Settings, Space and Profile
/// cursors rewritten as the import writes a Mac store's: each carrier the
/// bare entity in the core's envelope at provenance 1 (the envelope's own
/// fields are lost, as the Mac never kept them). A full replay is armed, as
/// the import leaves the store.
fn synced_then_imported(
    store: &mut Store<'_, '_>,
    key: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    server.seed_profile(store);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    settle(store, key, server, ops);
    for kind in KINDS {
        assert!(!cursors(store, kind).is_empty(), "kind {kind}");
    }
    store
        .commit_lifecycle(|db| {
            for kind in KINDS {
                let mut q = db.prepare("SELECT identity,server_payload,reconciled_payload FROM entity_cursors WHERE kind=? AND server_payload IS NOT NULL")?;
                let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = q
                    .query_map([kind], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<Result<_, _>>()?;
                for (identity, server, reconciled) in rows {
                    db.execute("UPDATE entity_cursors SET server_payload=?,server_provenance=1,reconciled_payload=?,reconciled_provenance=1 WHERE kind=? AND identity=?",rusqlite::params![imported(kind,&server),imported(kind,&reconciled),kind,identity])?;
                    // The imported store never received these records; the
                    // replica's own records of its landings go with them.
                    db.execute(
                        "DELETE FROM unreadable_arrivals WHERE tag_hash=?",
                        [replica::tag_of(i64::from(kind), &identity)],
                    )?;
                }
            }
            db.execute("UPDATE sync_state SET marker=NULL,replay_in_progress=1,full_replay_complete=0,replay_generation=replay_generation+1",[])?;
            db.execute("UPDATE kind_sync_state SET replay_required=1,replayed_for_empty=0", [])?;
            Ok(())
        })
        .unwrap();
}
macro_rules! replica {
    ($f:ident, $store:ident, $key:ident, $uuid:expr) => {
        let $f = fixture($uuid);
        let mut lock = locking::AccountLock::acquire(&$f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &$f.identity).unwrap();
        #[allow(unused_mut)]
        let mut $store = Store::open(&mut control, &$f.path).unwrap();
        let $key = replica::initialize(&mut $store, $uuid);
    };
}

#[test]
fn imported_mac_baselines_mount_and_other_provenance_values_are_refused() {
    let f = fixture(231);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let key = replica::initialize(&mut store, 231);
    let (mut server, mut ops) = (Service::default(), Operations::default());
    synced_then_imported(&mut store, &key, &mut server, &mut ops);
    let before: Vec<_> = KINDS.iter().map(|&k| cursors(&store, k)).collect();
    drop(store);
    // The imported carriers mount, unchanged, at provenance 1.
    let store = Store::open(&mut control, &f.path).unwrap();
    for (kind, rows) in KINDS.iter().zip(&before) {
        assert_eq!(&cursors(&store, *kind), rows);
        assert!(rows.iter().all(|r| r.3 == Some(1) && r.4 == Some(1)));
    }
    drop(store);
    let set = |sql: String| {
        let db = f.connection();
        db.execute(&sql, []).unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
    };
    for kind in KINDS {
        for column in ["server_provenance", "reconciled_provenance"] {
            for value in ["0", "4", "NULL"] {
                set(format!(
                    "UPDATE entity_cursors SET {column}={value} WHERE kind={kind}"
                ));
                assert!(
                    Store::open(&mut control, &f.path).is_err(),
                    "{kind} {column} {value}"
                );
                // The same raw write of an admitted value mounts again.
                set(format!(
                    "UPDATE entity_cursors SET {column}=1 WHERE kind={kind}"
                ));
                drop(Store::open(&mut control, &f.path).unwrap());
            }
        }
    }
}

/// The P3 witness: an imported Mac server carrier met again at its own
/// version by a full replay, where the server's payload holds fields that the
/// legacy client dropped (field 102 of the envelope and field 99 inside the
/// entity). With or without a local edit made before the replay.
#[test]
fn a_full_replay_at_the_imported_version_takes_the_servers_envelope_and_publishes_its_unknown_fields()
 {
    for edit_before in [false, true] {
        replica!(f, store, key, if edit_before { 233 } else { 232 });
        let (mut server, mut ops) = (Service::default(), Operations::default());
        synced_then_imported(&mut store, &key, &mut server, &mut ops);
        let mut expected = Vec::new();
        for kind in KINDS {
            for (identity, carrier, reconciled, _, _) in cursors(&store, kind) {
                // What the server holds at this version: the core's envelope
                // with the dropped fields, the known content unchanged.
                let original = served(&server, kind, &identity).encode();
                assert_eq!(imported(kind, &original), carrier);
                let full = with_unknown(&original);
                serve_at_same_version(&mut server, kind, &identity, &full);
                expected.push((kind, identity, full, reconciled));
            }
        }
        if edit_before {
            edit(&mut store, &mut ops);
        }
        let sent: Vec<usize> = expected
            .iter()
            .map(|(k, id, ..)| deliveries(&server, *k, id))
            .collect();
        replica::round(&mut store, &key, &mut server, &mut ops, 25);
        assert_eq!(held(&store), 0, "an equal-version arrival was held");
        for (kind, identity, full, reconciled) in &expected {
            let row = cursors(&store, *kind)
                .into_iter()
                .find(|r| &r.0 == identity)
                .unwrap();
            let edited = edit_before && matches!(*kind, 1 | 2);
            if !edited {
                // The server's own envelope at provenance 3; the reconciled
                // baseline is the imported one, still provenance 1.
                assert_eq!(
                    (&row.1, row.3, row.2.as_ref(), row.4),
                    (full, Some(3), reconciled.as_ref(), Some(1)),
                    "kind {kind}"
                );
            }
        }
        if !edit_before {
            // Nothing changed locally: the replay publishes nothing.
            for ((kind, identity, ..), before) in expected.iter().zip(&sent) {
                assert_eq!(deliveries(&server, *kind, identity), *before);
            }
            edit(&mut store, &mut ops);
            replica::round(&mut store, &key, &mut server, &mut ops, 25);
        }
        // Each edit is published exactly once and carries the fields that
        // the legacy client had dropped; the Profile, not edited, stays.
        for ((kind, identity, full, _), before) in expected.iter().zip(&sent) {
            let after = deliveries(&server, *kind, identity);
            let entity = served(&server, *kind, identity);
            if *kind == 6 {
                assert_eq!(after, *before, "profile");
                assert_eq!(entity.encode(), *full);
                continue;
            }
            assert_eq!(after, before + 1, "kind {kind}");
            assert!(carries_unknown(&entity), "kind {kind}: {entity:?}");
            match entity.kind.as_ref().unwrap() {
                EntityKind::Space(s) => assert_eq!(phi_core::wire::value(&s.name).str(), "Edited"),
                EntityKind::Setting(s) => assert_eq!(
                    s.values["PhiSelectionTintEnabled"].value,
                    Some(Scalar::Bool(true))
                ),
                _ => unreachable!(),
            }
        }
        settle(&mut store, &key, &mut server, &mut ops);
        for ((kind, identity, ..), before) in expected.iter().zip(&sent) {
            let once = usize::from(*kind != 6);
            assert_eq!(deliveries(&server, *kind, identity), before + once);
        }
        drop(store);
        drop(f);
    }
}

/// An equal-version arrival whose known content differs from the imported
/// Mac carrier lands as a changed version would: applied, the server carrier
/// replaced at provenance 3, its content taken by the local Space, Profile
/// and setting.
#[test]
fn an_equal_version_arrival_with_other_content_lands_as_a_changed_version() {
    replica!(f, store, key, 234);
    let (mut server, mut ops) = (Service::default(), Operations::default());
    synced_then_imported(&mut store, &key, &mut server, &mut ops);
    let mut arrivals = Vec::new();
    for kind in KINDS {
        for (identity, carrier, ..) in cursors(&store, kind) {
            let mut entity = PhiEntity::decode(&carrier).unwrap();
            let changed = Some(phi_core::wire::SettingValue::string("Elsewhere", 9_000_000));
            match entity.kind.as_mut().unwrap() {
                EntityKind::Space(s) if identity == SPACE => s.name = changed,
                EntityKind::Profile(p) => p.name = changed,
                EntityKind::Setting(s) => {
                    s.values.insert(
                        "PhiSelectionTintEnabled".into(),
                        phi_core::wire::SettingValue {
                            value: Some(Scalar::Bool(true)),
                            updated_at_ms: 9_000_000,
                            ..Default::default()
                        },
                    );
                }
                _ => continue,
            }
            let payload = entity.encode();
            serve_at_same_version(&mut server, kind, &identity, &payload);
            arrivals.push((kind, identity, payload));
        }
    }
    assert_eq!(arrivals.len(), 3);
    let reconciled: Vec<_> = KINDS
        .iter()
        .map(|&k| cursors(&store, k)[0].2.clone())
        .collect();
    // The pull alone: the landing replaces the server carrier, and the
    // reconciled baseline that it keeps while the Profile's rename waits for
    // the host keeps its Mac provenance.
    let h = replica::pull(&mut store, &key, &server, 25);
    let row = &cursors(&store, 6)[0];
    assert_eq!((&row.1, row.3), (&arrivals[2].2, Some(3)));
    assert_eq!((&row.2, row.4), (&reconciled[2], Some(1)));
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=6",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    let now = store.sync_session.observed_time();
    store.end_sync_round(store.token(), &h, now).unwrap();
    replica::round(&mut store, &key, &mut server, &mut ops, 25);
    assert_eq!(held(&store), 0, "an equal-version arrival was held");
    for (kind, identity, payload) in &arrivals {
        let row = cursors(&store, *kind)
            .into_iter()
            .find(|r| &r.0 == identity)
            .unwrap();
        assert_eq!((&row.1, row.3), (payload, Some(3)), "kind {kind}");
    }
    let text = |sql: &str| -> String { store.db.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(
        text("SELECT name FROM spaces WHERE local_id='default-space'"),
        "Elsewhere"
    );
    assert_eq!(
        text("SELECT display_name FROM profiles WHERE local_id='Default'"),
        "Elsewhere"
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT bool_value FROM setting_values WHERE key='PhiSelectionTintEnabled'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
}

#[test]
fn windows_baselines_reopen_replay_and_publish_active_core_edits() {
    let f = fixture(239);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let key = replica::initialize(&mut store, 239);
    let (mut server, mut ops) = (Service::default(), Operations::default());
    synced_then_imported(&mut store, &key, &mut server, &mut ops);
    store.commit_lifecycle(|db| { db.execute_batch("UPDATE entity_cursors SET server_provenance=2,reconciled_provenance=2 WHERE kind IN (1,2,6)")?; Ok(()) }).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for kind in KINDS {
        assert!(
            cursors(&store, kind)
                .iter()
                .all(|r| r.3 == Some(2) && r.4 == Some(2))
        );
    }
    for kind in KINDS {
        for (identity, bytes, _, _, _) in cursors(&store, kind) {
            serve_at_same_version(&mut server, kind, &identity, &with_unknown(&bytes));
        }
    }

    edit(&mut store, &mut ops);
    settle(&mut store, &key, &mut server, &mut ops);
    assert_eq!(held(&store), 0);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(held(&store), 0);
    for kind in KINDS {
        for (identity, _, _, _, _) in cursors(&store, kind) {
            assert!(carries_unknown(&served(&server, kind, &identity)));
        }
    }
    assert!(
        server
            .entities(commits::Kind::Space)
            .iter()
            .any(|e| match &e.kind {
                Some(EntityKind::Space(s)) =>
                    s.name.as_ref().and_then(|v| v.value.as_ref())
                        == Some(&Scalar::String("Edited".into())),
                _ => false,
            })
    );
}
