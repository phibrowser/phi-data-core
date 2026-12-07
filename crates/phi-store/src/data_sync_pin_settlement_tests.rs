//! Settlement of Pin repair cases by the Store (M5 slice S2; the owner's
//! decisions of 2026-11-25, the design is the implementer's). One synthetic
//! store meets synthetic arrivals at the lineage of its own unpublished Pins.
use super::*;
use phi_core::{
    pin_identity::{Key, resolution},
    wire::{EntityKind, PhiEntity, PinOwner, PinTabEntity, SettingValue},
};

fn key(store: &Store<'_, '_>, row: &LocalTabId) -> Key {
    let bytes: Vec<u8> = store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [row.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    Key::new(String::from_utf8(bytes).unwrap(), PinOwner::App).unwrap()
}
/// The account's copy of a solo App Pin.
fn copy(lineage: &str, title: &str, url: &str, stamp: i64) -> Vec<u8> {
    copy_in_pair(lineage, "", title, url, stamp)
}
/// The account's copy of an App Pin whose split partner is `partner`, with
/// the default layout as the wire carries it (no value).
fn copy_in_pair(lineage: &str, partner: &str, title: &str, url: &str, stamp: i64) -> Vec<u8> {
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
            split_layout: None,
            unknown: Vec::new(),
        })),
        unknown: Vec::new(),
    }
    .encode()
}

/// A pair of the default layout (`"vertical"` in its rows) that was never
/// published here meets the account's copies of both halves with the same
/// content, the layout as no value on the wire: one pair, no copy (review of
/// S1: the comparison reads both sides in the wire's form).
#[test]
fn a_pair_of_the_default_layout_with_the_same_content_settles_as_one_pair() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([230; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: ["Left", "Right"]
                .iter()
                .enumerate()
                .map(|(n, title)| phi_core::pins::NewPin {
                    panes: Vec::new(),
                    title: (*title).into(),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                        "https://pair.test/{n}"
                    )),
                    partner: Some(1 - n),
                    layout: Some("vertical".into()),
                })
                .collect(),
            index: Some(0),
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let (left, right) = (key(&store, &ids[0]), key(&store, &ids[1]));
    let input = [
        copy_in_pair(
            left.lineage(),
            right.lineage(),
            "Left",
            "https://pair.test/0",
            300,
        ),
        copy_in_pair(
            right.lineage(),
            left.lineage(),
            "Right",
            "https://pair.test/1",
            300,
        ),
    ];
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &input[0]), arrival(1, &input[1])],
    );
    assert_eq!(statuses(&store), [5]);
    assert_eq!(titles(&store), ["Left", "Right"], "one pair, no copy");
    for (row, key) in [(&ids[0], &left), (&ids[1], &right)] {
        assert_eq!(cursor(&store, key).0.as_deref(), Some(row.as_str()));
    }
    let pending = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert!(
        pending[0]
            .decision
            .as_ref()
            .unwrap()
            .plan
            .created()
            .is_empty()
    );
}
fn keep_cases(keep: bool) {
    crate::data::tests::KEEP_PIN_REPAIR_CASES.with(|k| k.set(keep));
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
fn statuses(store: &Store<'_, '_>) -> Vec<i64> {
    store
        .db
        .prepare("SELECT status FROM pin_identity_repairs ORDER BY operation_uuid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
/// The claim, server payload, reconciled payload and outbound of `key`.
type Cursor = (Option<String>, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
fn cursor(store: &Store<'_, '_>, key: &Key) -> Cursor {
    store
        .db
        .query_row(
            "SELECT local_claim,server_payload,reconciled_payload,pending_outbound FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
}

/// A store with one unpublished App Pin `new pin 0` (and an unrelated one)
/// that meets the account's copy of its lineage, here a copy titled `title`.
/// With `keep`, the page commits its case as a build without the settle pass
/// (or a crash right after the page) leaves it.
struct Met {
    rows: Vec<LocalTabId>,
    key: Key,
    raw: Vec<u8>,
    h: sync::Handle,
    private: DevicePrivateKey,
}
fn meet(store: &mut Store<'_, '_>, title: &str, keep: bool) -> Met {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(store, &private, &proof, &[]);
    claim_tests::settle_empty(store, &h, &private);
    let rows = claim_tests::create(store, 2, false, 230);
    let key = key(store, &rows[0]);
    let raw = copy(key.lineage(), title, "https://new-pin.test/0", 300);
    keep_cases(keep);
    let h = drain(store, &private, &proof, &[arrival(1, &raw)]);
    keep_cases(false);
    Met {
        rows,
        key,
        raw,
        h,
        private,
    }
}

/// Equal content, never published on this device: a case written by a page
/// before the pass existed (or before a crash) settles once after the mount
/// as one Pin, with no copy and nothing at the identity but the account's.
#[test]
fn a_case_left_open_by_an_earlier_build_settles_after_mount_as_one_pin() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let met = meet(&mut store, "new pin 0", true);
    assert_eq!(statuses(&store), [0], "the page staged the case");
    assert!(store.pin_repair_cases(store.token()).unwrap().cases.len() == 1);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(statuses(&store), [5], "settled after the mount");
    assert!(
        store
            .pin_repair_cases(store.token())
            .unwrap()
            .cases
            .is_empty()
    );
    assert_eq!(titles(&store), ["new pin 0", "new pin 1"], "one Pin");
    let (claim, _, _, _) = cursor(&store, &met.key);
    assert_eq!(claim.as_deref(), Some(met.rows[0].as_str()));
    let pending = crate::pin_repairs::read(
        &store.db,
        crate::pin_repairs::pending_in_view(&store.db).unwrap()[0]
            .record
            .case(),
    )
    .unwrap()
    .unwrap();
    assert!(pending.settled && !pending.is_pending());
    assert!(pending.decision.unwrap().plan.created().is_empty());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Different content: the account's copy stands at its identity exactly as it
/// arrived (nothing owed there), and this device's version is a new Pin at
/// the lineage derived from the identity and its content. The next
/// publication carries the new Pin and the unrelated one, never the identity.
#[test]
fn a_renamed_pin_settles_as_two_pins_and_the_accounts_copy_stands() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let met = meet(&mut store, "AccountTitle", false);
    assert_eq!(statuses(&store), [5]);
    assert_eq!(titles(&store), ["AccountTitle", "new pin 0", "new pin 1"]);
    let title: String = store
        .db
        .query_row(
            "SELECT title FROM tab_rows WHERE local_id=?",
            [met.rows[0].as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(title, "AccountTitle", "the account's version takes the row");
    let (claim, server, reconciled, outbound) = cursor(&store, &met.key);
    assert_eq!(claim.as_deref(), Some(met.rows[0].as_str()));
    assert_eq!(server, met.raw);
    assert_eq!(
        reconciled.as_deref(),
        Some(met.raw.as_slice()),
        "arrival stands"
    );
    assert_eq!(outbound, None);
    let lineage = resolution::kept_copy_lineage(
        &met.key,
        &crate::data::pin_settlement::copy_signature(
            ("new pin 0", "https://new-pin.test/0"),
            None,
            None,
        ),
    );
    let copied: (String, Vec<u8>) = store
        .db
        .query_row(
            "SELECT title,pin_lineage FROM tab_rows WHERE row_kind=3 AND local_id NOT IN (?,?)",
            [met.rows[0].as_str(), met.rows[1].as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        copied,
        ("new pin 0".into(), lineage.as_str().as_bytes().to_vec())
    );
    let (attempt, j) = issue(&mut store, &met.h, &met.private, 210);
    let keys: Vec<_> = j
        .artifact
        .record()
        .entries
        .iter()
        .map(|e| e.snapshot.key.identity.clone())
        .collect();
    assert_eq!(keys.len(), 2, "{keys:?}");
    assert!(
        !keys.contains(&met.key.encode()),
        "nothing republished at K"
    );
    assert!(
        keys.contains(
            &Key::new(lineage.as_str().into(), PinOwner::App)
                .unwrap()
                .encode()
        )
    );
    complete(&mut store, attempt, &j, 1, 1).unwrap();
    // A second pass changes nothing.
    let before = header(&store.db).unwrap();
    store.settle_pin_repairs().unwrap();
    assert_eq!(header(&store.db).unwrap(), before);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(statuses(&store), [5]);
}

/// The mount recomputes a settlement from its record: an envelope whose
/// arrival was merged instead of standing, or whose bytes changed, is
/// refused, and so is a command receipt under the settlement's derived
/// operation.
#[test]
fn a_tampered_settlement_or_a_receipt_under_its_operation_refuses_the_mount() {
    for tamper in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        meet(&mut store, "AccountTitle", false);
        let (case, bytes): (Vec<u8>, Vec<u8>) = store
            .db
            .query_row(
                "SELECT operation_uuid,case_record FROM pin_identity_repairs WHERE status=5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let (record, decision, mut resolved) =
            crate::pin_repairs::codec::decode_settlement(&bytes).unwrap();
        match tamper {
            0 => {
                let arrival = resolved
                    .arrivals
                    .iter_mut()
                    .find(|a| a.reconciled.is_some())
                    .unwrap();
                let merged = phi_core::pin_identity::projection::merge_arrival(
                    &phi_core::pin_identity::Seed::new(arrival.projected.clone().unwrap()).unwrap(),
                    &phi_core::pin_identity::Seed::new(arrival.reconciled.clone().unwrap())
                        .unwrap(),
                )
                .unwrap();
                assert_ne!(
                    Some(merged.reconciled.payload().to_vec()),
                    arrival.reconciled
                );
                arrival.reconciled = Some(merged.reconciled.payload().to_vec());
                let forged = crate::pin_repairs::codec::encode_settlement(
                    &record,
                    &decision.plan,
                    &resolved,
                );
                store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![forged,Sha256::digest(&forged).as_slice(),case]).unwrap();
            }
            1 => {
                let mut forged = bytes.clone();
                let last = forged.len() - 1;
                forged[last] ^= 1;
                store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![forged,Sha256::digest(&forged).as_slice(),case]).unwrap();
            }
            _ => {
                let operation = resolution::automatic_operation(record.case());
                store.db.execute("INSERT INTO command_receipts(operation_uuid,command_digest,status,result_version,result,committed_revision,committed_sequence) SELECT ?,command_digest,status,result_version,result,committed_revision,committed_sequence FROM command_receipts LIMIT 1",[operation.as_bytes().as_slice()]).unwrap();
            }
        }
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "tamper {tamper} must refuse the mount"
        );
    }
}

/// Stages and quiesces a reconfiguration of the paired store.
fn quiesced_cleanup(store: &mut Store<'_, '_>) -> OperationId {
    let cleanup = OperationId::from_bytes([245; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            crate::data::cleanup::Mode::Reconfigure,
        )
        .unwrap();
    crate::data::tests::cleanup_tests::quiesce(store, cleanup);
    cleanup
}

/// Slice S3: the retirement of a cleanup runs the settle pass first, so a
/// case that a page left open (here with the pass off, as an earlier build
/// or a crash leaves it) is settled, not ended; the mount after the
/// retirement opens.
#[test]
fn a_cleanup_settles_an_open_case_before_it_retires() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    meet(&mut store, "AccountTitle", true);
    assert_eq!(statuses(&store), [0]);
    let cleanup = quiesced_cleanup(&mut store);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    assert_eq!(statuses(&store), [5], "settled, not ended");
    assert_eq!(titles(&store), ["AccountTitle", "new pin 0", "new pin 1"]);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Slice S3: a case that the pass does not settle at the retirement (here
/// the pass is off, as for a case the Store cannot settle) is ended with
/// status 6, its rows unchanged; the mount after the retirement opens, and
/// it refuses an end envelope whose bytes changed.
#[test]
fn a_cleanup_ends_a_case_it_cannot_settle_and_the_mount_checks_the_end() {
    for tamper in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        meet(&mut store, "AccountTitle", true);
        let before = titles(&store);
        let cleanup = quiesced_cleanup(&mut store);
        keep_cases(true);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        assert_eq!(statuses(&store), [6]);
        assert_eq!(titles(&store), before, "every row kept");
        assert!(
            store
                .pin_repair_cases(store.token())
                .unwrap()
                .cases
                .is_empty()
        );
        if tamper {
            let (case, mut bytes): (Vec<u8>, Vec<u8>) = store
                .db
                .query_row(
                    "SELECT operation_uuid,case_record FROM pin_identity_repairs",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            // An end after the store's view: canonical bytes, refused.
            let at = bytes.len() - 16;
            let later = header(&store.db).unwrap().0 + 1000;
            bytes[at..at + 8].copy_from_slice(&later.to_be_bytes());
            store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![bytes,Sha256::digest(&bytes).as_slice(),case]).unwrap();
        }
        drop(store);
        assert_eq!(Store::open(&mut control, &f.path).is_err(), tamper);
        keep_cases(false);
    }
}

/// Slice S4 (the owner's decision of 2026-11-25; how a change is read is the
/// implementer's design): the kept row's seed is the version both sides last
/// held, and the side that changed since stands whatever the stamps say. A
/// row that never synced has no seed, so it cannot be told and both are kept
/// (`a_renamed_pin_settles_as_two_pins_and_the_accounts_copy_stands`).
/// With `local` only this device's row changed; otherwise only the account's
/// copy changed. The account's stamp is older or newer than this device's
/// edit.
#[test]
fn the_side_that_changed_stands_whatever_the_stamps() {
    for local in [true, false] {
        for newer in [false, true] {
            let ctx = format!("local {local}, newer {newer}");
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            app_scope(&mut store);
            let h = drain(&mut store, &private, &proof, &[]);
            claim_tests::settle_empty(&mut store, &h, &private);
            let rows = claim_tests::create(&mut store, 2, false, 230);
            let key = key(&store, &rows[0]);
            let url = "https://new-pin.test/0";
            let edited: i64 = store
                .db
                .query_row(
                    "SELECT content_stamp FROM tab_rows WHERE local_id=?",
                    [rows[0].as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            // The version both last held: `Base` when this device renamed
            // it since (its row says `new pin 0`), else the row's own.
            let base_title = if local { "Base" } else { "new pin 0" };
            let base =
                phi_core::pin_identity::Seed::new(copy(key.lineage(), base_title, url, 1)).unwrap();
            store
                .db
                .execute(
                    "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
                    params![crate::values::PinSeedValue(base), rows[0].as_str()],
                )
                .unwrap();
            let stamp = if newer {
                edited + 1_000_000
            } else {
                edited - 1
            };
            let arrived_title = if local { "Base" } else { "Account" };
            let raw = copy(key.lineage(), arrived_title, url, stamp);
            let h = drain(&mut store, &private, &proof, &[arrival(1, &raw)]);
            assert_eq!(statuses(&store), [5], "{ctx}");
            let expected = if local { "new pin 0" } else { "Account" };
            assert_eq!(titles(&store), [expected, "new pin 1"], "{ctx}: one Pin");
            let (claim, server, reconciled, outbound) = cursor(&store, &key);
            assert_eq!(claim.as_deref(), Some(rows[0].as_str()), "{ctx}");
            assert_eq!(server, raw, "{ctx}");
            assert_eq!(reconciled.as_deref(), Some(raw.as_slice()), "{ctx}");
            assert_eq!(outbound, None, "{ctx}");
            let (attempt, j) = issue(&mut store, &h, &private, 210);
            let keys: Vec<_> = j
                .artifact
                .record()
                .entries
                .iter()
                .map(|e| e.snapshot.key.identity.clone())
                .collect();
            // This device's edit is published at the identity, stamped above
            // the arrival; the account's version is not published back.
            assert_eq!(keys.contains(&key.encode()), local, "{ctx}: {keys:?}");
            if local {
                let restamped: i64 = store
                    .db
                    .query_row(
                        "SELECT content_stamp FROM tab_rows WHERE local_id=?",
                        [rows[0].as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(restamped > stamp, "{ctx}");
            }
            drop((attempt, store));
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}

/// A settlement recorded by the build of slice S2 (the literal rule: a row
/// that only this device renamed was kept beside the account's copy) still
/// mounts under slice S4, whose rule would have made one Pin.
#[test]
fn a_settlement_recorded_under_the_literal_rule_still_mounts() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let rows = claim_tests::create(&mut store, 2, false, 230);
    let key = key(&store, &rows[0]);
    let url = "https://new-pin.test/0";
    let base = phi_core::pin_identity::Seed::new(copy(key.lineage(), "Base", url, 1)).unwrap();
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
            params![crate::values::PinSeedValue(base), rows[0].as_str()],
        )
        .unwrap();
    crate::data::tests::LITERAL_SETTLEMENT.with(|l| l.set(true));
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &copy(key.lineage(), "Base", url, 2))],
    );
    crate::data::tests::LITERAL_SETTLEMENT.with(|l| l.set(false));
    assert_eq!(statuses(&store), [5]);
    assert_eq!(
        titles(&store),
        ["Base", "new pin 0", "new pin 1"],
        "both kept"
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(statuses(&store), [5]);
}

/// The account's Pin scope setting with `scope` (another device's choice).
fn scope_setting(scope: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Setting(phi_core::wire::SettingEntity {
            values: [(
                "PhiPinnedTabScope".into(),
                SettingValue::string(scope, stamp),
            )]
            .into(),
            unknown: Vec::new(),
        })),
        unknown: Vec::new(),
    }
    .encode()
}

/// Slice S6a: a case that is still open when another device's scope choice
/// arrives (here left open by a page with the pass off, as an earlier build
/// or a crash leaves it) settles in the unchanged actual scope under the
/// scope fence: status 5 with the version-2 envelope, the choice still
/// pending, the account's version standing and this device's kept apart. The
/// mount checks the fence: a changed fence refuses it.
#[test]
fn a_case_open_under_a_pending_scope_choice_settles_under_the_fence() {
    for tamper in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let rows = claim_tests::create(&mut store, 2, false, 230);
        let key = key(&store, &rows[0]);
        let raw = copy(key.lineage(), "AccountTitle", "https://new-pin.test/0", 300);
        keep_cases(true);
        drain(&mut store, &private, &proof, &[arrival(1, &raw)]);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &scope_setting("profile", 2_000_000_000))],
        );
        keep_cases(false);
        assert_eq!(statuses(&store), [0]);
        let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert!(scope.pending.is_some(), "the choice is pending");
        // The settle pass of the mount settles it under the fence.
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(statuses(&store), [5]);
        assert_eq!(
            store.inspect_pin_scope(store.token()).unwrap().unwrap(),
            scope,
            "the choice is untouched"
        );
        assert_eq!(titles(&store), ["AccountTitle", "new pin 0", "new pin 1"]);
        let (case, mut bytes): (Vec<u8>, Vec<u8>) = store
            .db
            .query_row(
                "SELECT operation_uuid,case_record FROM pin_identity_repairs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(bytes.starts_with(b"phi-pin-repair-settlement-v2\0"));
        let (_, _, resolved) = crate::pin_repairs::codec::decode_settlement(&bytes).unwrap();
        assert_eq!(
            resolved.physical_scope.as_ref().map(|s| s.desired_revision),
            Some(scope.desired_revision)
        );
        if tamper {
            // The fence's last byte (the pending choice's digest or
            // sequence): canonical framing, another choice.
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![bytes,Sha256::digest(&bytes).as_slice(),case]).unwrap();
        }
        drop(store);
        assert_eq!(Store::open(&mut control, &f.path).is_err(), tamper);
    }
}

#[path = "data_sync_pin_unit_settlement_tests.rs"]
mod unit;

/// M5 slice S6j7: the settle pass's class (`settlement_class`) takes a stated
/// empty split layout as an absent one, the default layout in the wire's form
/// both: a settlement's copy carries its source's seed without the field and
/// its own publication states `""`. Nothing else is taken as equal: a stated
/// layout other than the default and an unknown field still differ, so two
/// versions that differ in an unknown field are both kept. The widening's
/// merge class (`row_class`) is unchanged and still tells the two forms apart.
#[test]
fn the_settlement_class_takes_a_stated_empty_layout_as_absent_and_nothing_else() {
    let seed = |layout: Option<&str>, unknown: &[u8]| {
        let pin = PinTabEntity {
            pin_uuid: "11111111-2222-8333-8444-555555555555".into(),
            owner: PinOwner::App,
            rank: Some(SettingValue::string("V", 0)),
            title: Some(SettingValue::string("Right", 5)),
            url: Some(SettingValue::string("https://right.example/", 5)),
            split_partner_uuid: Some(SettingValue::string(
                "66666666-7777-8888-8999-aaaaaaaaaaaa",
                5,
            )),
            split_layout: layout.map(|l| SettingValue::string(l, 7)),
            unknown: unknown.to_vec(),
            ..Default::default()
        };
        phi_core::pin_identity::Seed::new(
            PhiEntity {
                kind: Some(EntityKind::PinTab(pin)),
                unknown: Vec::new(),
            }
            .encode(),
        )
        .unwrap()
    };
    let settled = |s: &phi_core::pin_identity::Seed| {
        crate::data::pin_settlement::settlement_class(Some(s), None).unwrap()
    };
    let merged = |s: &phi_core::pin_identity::Seed| {
        crate::data::scope_conversion::merge::row_class(Some(s), None).unwrap()
    };
    let absent = seed(None, &[]);
    let empty = seed(Some(""), &[]);
    let stated = seed(Some("horizontal"), &[]);
    let unknown = seed(None, &[0x98, 0x06, 0x01]);
    assert_eq!(settled(&absent), settled(&empty));
    assert_ne!(merged(&absent), merged(&empty), "the widening's class");
    assert_ne!(settled(&absent), settled(&stated));
    assert_ne!(settled(&empty), settled(&stated));
    assert_ne!(settled(&absent), settled(&unknown));
    assert_ne!(
        settled(&empty),
        settled(&seed(Some(""), &[0x98, 0x06, 0x01]))
    );
}
