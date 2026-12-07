//! Dormant Pin copies parked for another pinned-tab scope (Mac `parkedForScope`).
//! They stay raw in the ledger but are never reported as held work.
use super::*;

fn owned(id: &str, owner: PinOwner) -> Vec<u8> {
    let mut entity = PhiEntity::decode(&pin(id, "", "V", 100)).unwrap();
    let Some(EntityKind::PinTab(p)) = entity.kind.as_mut() else {
        unreachable!()
    };
    p.owner = owner;
    entity.encode()
}
fn raw_pins(db: &Connection) -> i64 {
    db.query_row(
        "SELECT count(*) FROM unreadable_arrivals WHERE reason=3 AND inferred_kind=4 AND disposition=0",
        [],
        |r| r.get(0),
    )
    .unwrap()
}
fn pin_rows(db: &Connection) -> i64 {
    db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
        r.get(0)
    })
    .unwrap()
}

#[test]
fn a_copy_for_another_resolved_scope_stays_raw_but_is_not_held_work() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    // A mapped Profile resolves locally but belongs to Profile scope: a dormant
    // copy under App scope. An unmapped Space owner is ordinary held input.
    let dormant = owned(
        "dormant",
        PinOwner::Profile(metadata_tests::mapped(&store).0),
    );
    let unmapped = owned(
        "unmapped",
        PinOwner::Space("0b7a4f3c-56d4-4d62-9d2e-61b1b0a1c001".into()),
    );
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"dormant-1",
                false,
                &[arrival(1, &dormant), arrival(1, &unmapped)]
            ),
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 1 }
    );
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    // Both stay raw with their original envelopes; neither became a visible row.
    assert_eq!(raw_pins(&store.db), 2);
    assert_eq!(pin_rows(&store.db), 0);
    // The read model lists rows only, so it shows neither raw copy.
    assert!(matches!(
        store
            .read(store.token(), crate::data::read::Family::Pins)
            .unwrap()
            .content,
        crate::data::read::Content::Pins {
            scope: phi_core::pins::Scope::App,
            pending: None,
            ref pins,
            ..
        } if pins.is_empty()
    ));

    // The classification is recomputed on every page pass, including after a
    // remount and on a page that carries no Pin input.
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(&mut store, &h, &private, &page(b"dormant-2", false, &[])).unwrap(),
        sync::Progress::Drained { held_arrivals: 1 }
    );
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    assert_eq!(raw_pins(&store.db), 2);
    assert_eq!(pin_rows(&store.db), 0);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn input_held_by_a_pending_scope_choice_is_held_work_not_a_dormant_copy() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    request_scope(&mut store, phi_core::pins::Scope::Profile);
    let dormant_shape = owned("held", PinOwner::Profile(metadata_tests::mapped(&store).0));
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(b"pending-1", false, &[arrival(1, &dormant_shape)]),
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 1 }
    );
    assert_eq!(raw_pins(&store.db), 1);
    assert_eq!(pin_rows(&store.db), 0);
}

fn held(store: &Store<'_, '_>) -> crate::data::held_input::HeldInput {
    store.held_input(store.token()).unwrap()
}
fn inbound(
    store: &Store<'_, '_>,
) -> Vec<(
    Option<crate::data::read::Family>,
    crate::data::held_input::InboundHold,
    u64,
)> {
    held(store)
        .inbound
        .into_iter()
        .map(|c| (c.family, c.reason, c.count))
        .collect()
}

/// M5 O31: the held-by-reason read counts held Pin input as the Store's
/// `held_arrivals` does: a copy parked for another scope is never counted.
/// After a remount and before the first page, held Pin input that waits for
/// landing is left out and said to be unclassified.
#[test]
fn held_input_never_counts_a_dormant_copy_and_waits_for_the_first_page_after_a_mount() {
    use crate::data::{held_input::InboundHold::AwaitingLanding, read::Family::Pins};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let first = held(&store);
    assert!(first.inbound.is_empty() && first.outbound.is_empty());
    assert!(!first.pin_input_unclassified);
    let dormant = owned(
        "dormant",
        PinOwner::Profile(metadata_tests::mapped(&store).0),
    );
    let unmapped = owned(
        "unmapped",
        PinOwner::Space("0b7a4f3c-56d4-4d62-9d2e-61b1b0a1c001".into()),
    );
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"dormant-1",
                false,
                &[arrival(1, &dormant), arrival(1, &unmapped)]
            ),
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 1 }
    );
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    assert_eq!(raw_pins(&store.db), 2);
    let report = held(&store);
    assert_eq!(report.store, store.token().store());
    assert_eq!(
        report.revision.get(),
        store
            .read(store.token(), crate::data::read::Family::Pins)
            .unwrap()
            .revision
            .get()
    );
    assert!(!report.pin_input_unclassified);
    assert_eq!(inbound(&store), vec![(Some(Pins), AwaitingLanding, 1)]);

    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let report = held(&store);
    assert!(report.pin_input_unclassified);
    assert!(report.inbound.is_empty());
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(&mut store, &h, &private, &page(b"dormant-2", false, &[])).unwrap(),
        sync::Progress::Drained { held_arrivals: 1 }
    );
    assert!(!held(&store).pin_input_unclassified);
    assert_eq!(inbound(&store), vec![(Some(Pins), AwaitingLanding, 1)]);
}

/// M5 O31: input held by a pending scope choice is held work and counted.
#[test]
fn held_input_counts_pin_input_held_by_a_pending_scope_choice() {
    use crate::data::{held_input::InboundHold::AwaitingLanding, read::Family::Pins};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    request_scope(&mut store, phi_core::pins::Scope::Profile);
    let shape = owned("held", PinOwner::Profile(metadata_tests::mapped(&store).0));
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"pending-1", false, &[arrival(1, &shape)]),
    )
    .unwrap();
    assert_eq!(inbound(&store), vec![(Some(Pins), AwaitingLanding, 1)]);
}

/// M5 O31: server versions that the key cannot open and equal-version
/// contradictions are counted by their ledger reason, with no family; a
/// version that a newer tombstone resolved and the tombstone evidence are
/// not held.
#[test]
fn held_input_counts_unreadable_versions_and_contradictions_by_reason() {
    use crate::data::held_input::InboundHold::{Contradictory, Unreadable};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let entries = vec![
        entity("w", 1, false, b"unreadable"),
        entity("x", 1, false, b"unreadable"),
        entity("x", 2, true, b""),
        entity("y", 7, false, b"one"),
        entity("y", 7, false, b"two"),
        entity("z", 3, false, b"live"),
        entity("z", 3, true, b""),
    ];
    assert_eq!(
        finish(&mut store, &h, &private, &page(b"next", false, &entries)).unwrap(),
        sync::Progress::Drained { held_arrivals: 3 }
    );
    assert_eq!(
        inbound(&store),
        vec![(None, Unreadable, 1), (None, Contradictory, 2)]
    );
    assert!(held(&store).outbound.is_empty());
}
