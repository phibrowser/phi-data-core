//! M4 acceptance G2.14 (2026-11-03): `LocalRecovery` is reported for each of
//! its documented shapes (three, plus the seed-NULL collision added by the M4
//! G2 fixes), survives a reopen, and the host's Cancel exits it; the
//! neighbouring shapes of the same fixture are classified elsewhere.
//! Synthetic temporary Stores and encrypted synthetic pages only.
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};

/// Held inputs for the pending Space->App choice of [`fixture`].
#[derive(Clone, Copy, Debug)]
enum Held {
    /// The P4 rejection variants of
    /// `pending_scope_p4_rejects_unproven_identity_signature_reference_and_latest_version`.
    Variant(u8),
    /// Two versions of the converting identity with different server IDs.
    ChangedServerAssociation,
}

fn variant(invalid: u8, original: &[u8]) -> Vec<Vec<u8>> {
    let raw = change(original, |pin| match invalid {
        0 => pin.pin_uuid = BASE.into(),
        1 => pin.title = Some(wire::SettingValue::string("different", 84)),
        2 => pin.pin_uuid = DERIVED.to_uppercase(),
        3 => pin.split_partner_uuid = Some(wire::SettingValue::string(BASE, 90)),
        4 => pin.split_partner_uuid = Some(wire::SettingValue::string("unrelated", 90)),
        7 => pin.owner = wire::PinOwner::Profile("app".into()),
        _ => (),
    });
    if invalid == 5 {
        vec![
            raw.clone(),
            change(&raw, |p| {
                p.title = Some(wire::SettingValue::string("Latest signature differs", 100))
            }),
        ]
    } else {
        vec![raw]
    }
}

fn private() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&[101; 32]).unwrap()
}

fn round(store: &mut Store<'_, '_>, marker: &[u8], entries: &[Vec<u8>]) {
    let private = private();
    let proof = sync_tests::fresh(store, &private);
    let h = sync_tests::begin(store, &private, &proof);
    sync_tests::finish(
        store,
        &h,
        &private,
        &sync_tests::page(marker, false, entries),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
}

/// Stage the pending Space->App choice with `held` input; returns the Apply.
fn held(store: &mut Store<'_, '_>, held: Held) -> Request {
    let original = payload(store);
    match held {
        Held::Variant(invalid) => {
            if invalid == 6 {
                store
                    .db
                    .execute("UPDATE tab_rows SET pin_projection_seed=NULL", [])
                    .unwrap();
            }
            stage(store, &variant(invalid, &original))
        }
        Held::ChangedServerAssociation => {
            let (enrolled, _) = enroll(store);
            assert_eq!(
                enrolled.public_key().unwrap(),
                private().public_key().unwrap()
            );
            let (choice, result) = choose(store, Scope::App, 201);
            let first = entry(&original, 1);
            let latest = entry(&original, 2);
            let decoded = wire::updates::decode_entity(&latest).unwrap();
            let prefix = sync_tests::bytes(1, decoded.id.as_bytes());
            let latest = [
                sync_tests::bytes(1, b"different-server"),
                latest[prefix.len()..].to_vec(),
            ]
            .concat();
            round(store, b"changed-server", &[first, latest]);
            application(&choice, &result, 202)
        }
    }
}

fn follow(store: &mut Store<'_, '_>, now: u64) -> Progress {
    store
        .follow_pin_scope_at(store.token(), now, Trigger::Wake, Some(date()))
        .unwrap()
}

fn dependencies(progress: &Progress) -> Option<&[Dependency]> {
    match progress {
        Progress::Waiting(wait) => Some(&wait.dependencies),
        _ => None,
    }
}

/// The documented shapes: held input that is a cross-owner tag alias of a
/// converting identity (an owner `Profile("app")` spelling), an incoming split
/// reference into a local lineage, a changed server association for a
/// converting identity, and (M4 G2 fixes, 2026-11-03) the seed-NULL collision:
/// held input that collides with a converting identity whose local rows carry
/// no projection seed, for which the case planner finds no case. Each is
/// reported as exactly `LocalRecovery`, the
/// category is reconstructed after a reopen, and Cancel (the documented host
/// action) ends the wait: the choice is gone, the follower is stable and the
/// original Pin images are unchanged.
#[test]
fn local_recovery_is_reported_for_each_named_shape_and_cancel_exits_it() {
    for shape in [
        Held::Variant(7),
        Held::Variant(3),
        Held::ChangedServerAssociation,
        Held::Variant(6),
    ] {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let apply = held(&mut store, shape);
        let before = images(&store);
        let progress = follow(&mut store, 0);
        assert_eq!(
            dependencies(&progress),
            Some(&[Dependency::LocalRecovery][..]),
            "{shape:?}: {progress:?}"
        );
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "{shape:?}: reopen alone writes nothing");
        let progress = follow(&mut store, 0);
        assert_eq!(
            dependencies(&progress),
            Some(&[Dependency::LocalRecovery][..]),
            "{shape:?}: reconstructed from durable state: {progress:?}"
        );
        // Sync is not promised to help: another empty round keeps the category.
        round(&mut store, b"no-help", &[]);
        let progress = follow(&mut store, 1);
        assert_eq!(
            dependencies(&progress),
            Some(&[Dependency::LocalRecovery][..]),
            "{shape:?}: {progress:?}"
        );
        // Host action: Cancel.
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let pending = state.pending.clone().unwrap();
        let cancel = Request {
            operation: OperationId::from_bytes([247; 16]),
            store: store.token.store,
            expected_revision: None,
            command: Command::CancelPinScope(phi_core::pins::scope::CancelScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        };
        assert!(
            matches!(
                store.execute_at(store.token(), &cancel, date()).unwrap(),
                Outcome::Changed(_)
            ),
            "{shape:?}"
        );
        let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert!(after.pending.is_none(), "{shape:?}");
        assert_eq!(after.actual, state.actual, "{shape:?}");
        assert_eq!(follow(&mut store, 2), Progress::Stable, "{shape:?}");
        assert!(
            matches!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                Outcome::Rejected { .. }
            ),
            "{shape:?}: the cancelled choice cannot be applied"
        );
        for (id, image) in &before {
            assert_eq!(
                images(&store)[id].original,
                image.original,
                "{shape:?}: {id}"
            );
        }
        let scan = f.scan();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "{shape:?}");
    }
}

/// The other rejection variants of the same fixture never produce
/// `LocalRecovery`: a base-lineage identity, a changed signature and a newer
/// mismatching signature reach a repair case; a guard-rejected spelling does
/// not hold Apply; held input whose split partner has not arrived is
/// `PartnerInput` (M4 G2.14, fixed 2026-11-03). The missing projection seed
/// (variant 6), formerly a blocked wait with no category, is now the
/// seed-NULL `LocalRecovery` shape above.
#[test]
fn local_recovery_is_not_reported_for_neighbouring_shapes() {
    for invalid in [0, 1, 2, 4, 5] {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        held(&mut store, Held::Variant(invalid));
        let progress = follow(&mut store, 0);
        match invalid {
            0 | 1 | 5 => assert!(
                matches!(progress, Progress::RepairRequired { .. }),
                "{invalid}: {progress:?}"
            ),
            2 => assert!(
                matches!(progress, Progress::Applied { .. }),
                "{invalid}: {progress:?}"
            ),
            _ => assert_eq!(
                dependencies(&progress),
                Some(&[Dependency::PartnerInput][..]),
                "{invalid}: {progress:?}"
            ),
        }
    }
}

/// M4 G2.14 resume witness (fixed 2026-11-03): held input whose split partner
/// has not arrived is `PartnerInput` (owner: the partner's arrival), never
/// `LocalRecovery`. The category is reconstructed after a reopen; the arriving
/// partner ends it without Cancel (the follower then reports the current
/// repair case), and the choice is still pending.
#[test]
fn partner_input_is_reported_for_a_held_partner_that_has_not_arrived_and_its_arrival_resumes() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    held(&mut store, Held::Variant(4));
    let progress = follow(&mut store, 0);
    assert_eq!(
        dependencies(&progress),
        Some(&[Dependency::PartnerInput][..]),
        "{progress:?}"
    );
    let scan = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), scan, "reopen alone writes nothing");
    let progress = follow(&mut store, 0);
    assert_eq!(
        dependencies(&progress),
        Some(&[Dependency::PartnerInput][..]),
        "reconstructed from durable state: {progress:?}"
    );
    // An unrelated empty round does not end the wait.
    round(&mut store, b"no-partner", &[]);
    assert_eq!(
        dependencies(&follow(&mut store, 1)),
        Some(&[Dependency::PartnerInput][..])
    );
    // Owner event: the partner arrives.
    let peer = change(&variant(4, &payload(&store))[0], |p| {
        p.pin_uuid = "unrelated".into();
        p.split_partner_uuid = Some(wire::SettingValue::string(DERIVED, 90));
    });
    round(&mut store, b"partner", &[entry(&peer, 1)]);
    let after = follow(&mut store, 2);
    assert!(
        matches!(after, Progress::RepairRequired { .. }),
        "the partner's arrival resumes the wait: {after:?}"
    );
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert!(state.pending.is_some(), "no Cancel was needed");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
