//! A Profile taken out of the account and kept on the device, in the Store
//! (ABI 1.71). The expectations are stated by hand from the legacy Mac
//! client at `ea473d12`: `ProfileManager.setProfileAgentOnly`
//! (`Sources/States/ProfileManager.swift:301-372`) for the order of the
//! refusals, `PhiSpaceSyncState.detachLocalProfileFromAccount`
//! (`Sources/Sync/Phi/PhiSpaceSyncState.swift:696-708`) and
//! `PhiSyncEngine.reconcileProfileDeletionIntents` for the tombstone. The
//! Mac has no test of this feature to record a reference set from.
use super::*;
use crate::data::profile_deletion::removal::{Outcome, Refusal};
use crate::data::read::{Content, Family};

fn make(store: &mut Store<'_, '_>, id: &str, remove: bool) -> Outcome {
    store
        .make_profile_device_only(
            store.token(),
            &LocalProfileId::new(id.into()).unwrap(),
            remove,
        )
        .unwrap()
}

fn dump(db: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    for (table, order) in [
        ("profiles", "local_id"),
        ("profile_mappings", "local_id"),
        ("entity_cursors", "kind,identity"),
        ("lifecycle_journals", "operation_uuid"),
        ("tab_rows", "local_id"),
        ("store_meta", "singleton"),
    ] {
        let mut q = db
            .prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))
            .unwrap();
        let columns = q.column_count();
        let mut rows = q.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values: Vec<String> = (0..columns)
                .map(|i| format!("{:?}", row.get_ref(i).unwrap()))
                .collect();
            out.push(format!("{table}:{}", values.join("|")));
        }
    }
    out
}

/// `(device_only, in_account, leaving_account)` of the row in the read model.
fn row(store: &Store<'_, '_>, id: &str) -> (bool, bool, bool) {
    let Content::Profiles(profiles) = store.read(store.token(), Family::Profiles).unwrap().content
    else {
        panic!("profiles")
    };
    let p = profiles.iter().find(|p| p.id.as_str() == id).unwrap();
    (p.device_only, p.in_account, p.leaving_account)
}

fn refused_with(store: &mut Store<'_, '_>, apply: &str, undo: &str, remove: bool) -> Outcome {
    store
        .commit_lifecycle(|db| Ok(db.execute_batch(apply)?))
        .unwrap();
    let before = dump(&store.db);
    let outcome = make(store, "Ordinary", remove);
    assert!(dump(&store.db) == before, "{apply}: {outcome:?} wrote");
    store
        .commit_lifecycle(|db| Ok(db.execute_batch(undo)?))
        .unwrap();
    outcome
}

#[test]
fn removal_refusals_follow_the_legacy_order_and_change_nothing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let before = dump(&store.db);
    // ProfileManager.swift:303 unknown_profile.
    assert_eq!(
        make(&mut store, "Nobody", true),
        Outcome::Refused(Refusal::NotFound)
    );
    // ProfileManager.swift:307 default_profile.
    assert_eq!(
        make(&mut store, "Default", true),
        Outcome::Refused(Refusal::DefaultProfile)
    );
    // ProfileManager.swift:316 profile_synced, without the confirmation.
    assert_eq!(
        make(&mut store, "Ordinary", false),
        Outcome::Refused(Refusal::InAccount)
    );
    assert_eq!(dump(&store.db), before);
    // Absent natively: refused before anything else.
    assert_eq!(
        refused_with(
            &mut store,
            "UPDATE profiles SET availability=2 WHERE local_id='Ordinary'",
            "UPDATE profiles SET availability=0 WHERE local_id='Ordinary'",
            true
        ),
        Outcome::Refused(Refusal::Absent)
    );
    assert_eq!(
        refused_with(
            &mut store,
            "UPDATE profiles SET availability=1 WHERE local_id='Ordinary'",
            "UPDATE profiles SET availability=0 WHERE local_id='Ordinary'",
            true
        ),
        Outcome::Refused(Refusal::DeletionOpen)
    );
    // ProfileManager.swift:308-311 profile_in_use: a Space of this store.
    // The legacy rule ignores a Space that the account deleted; the core
    // does too, but only for a row that counts as hidden for a Profile
    // tombstone (mapped, its cursor hidden or deleted). Every other row
    // refuses: unmapped (shown or hidden), mapped without a cursor, live,
    // pending deletion, and an agent Space even when hidden.
    let space = |visibility: i64, agent: bool| {
        let (color, icon) = if agent {
            ("#5856D6", "emoji:1F916")
        } else {
            ("#000000", "")
        };
        format!(
            "INSERT INTO spaces(local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision) VALUES('bound','Ordinary','Bound','{color}','{icon}',9,9,x'0101000000000000000a',x'0101000000000000000a',{visibility},1);"
        )
    };
    let mapped = "INSERT INTO space_mappings VALUES(1,'bound',CAST('bound-space' AS BLOB),0,0);";
    let cursor = |tombstone: i64, hidden: i64, deleted: &str| {
        format!(
            "INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish,deleted_at_ms) VALUES(2,CAST('bound-space' AS BLOB),'server-bound',3,1,{tombstone},0,0,0,{hidden},0,0,0,0,{deleted});"
        )
    };
    let undo = "DELETE FROM entity_cursors WHERE kind=2 AND identity=CAST('bound-space' AS BLOB); DELETE FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id='bound'; DELETE FROM spaces WHERE local_id='bound';";
    for apply in [
        space(0, false),
        space(1, false),
        space(1, false) + mapped,
        space(0, false) + mapped + &cursor(0, 0, "NULL"),
        space(1, false) + mapped + &cursor(1, 0, "NULL"),
        space(1, true) + mapped + &cursor(0, 1, "10"),
    ] {
        assert_eq!(
            refused_with(&mut store, &apply, undo, true),
            Outcome::Refused(Refusal::InUse),
            "{apply}"
        );
    }
    // PhiSpaceSyncState.swift:757-771: a Space of the account names the
    // account Profile.
    assert_eq!(
        refused_with(
            &mut store,
            &format!(
                "INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(2,CAST('remote-space' AS BLOB),'server-space',3,x'{}',1,0,0,0,0,0,0,0,0,0)",
                hex(&mapped_children::child_payload("Remote", 3))
            ),
            "DELETE FROM entity_cursors WHERE kind=2 AND identity=CAST('remote-space' AS BLOB)",
            true
        ),
        Outcome::Refused(Refusal::InUse)
    );
    // ProfileManager.swift:322 profile_syncing: not drained.
    assert_eq!(
        refused_with(
            &mut store,
            "UPDATE sync_state SET full_replay_complete=0",
            "UPDATE sync_state SET full_replay_complete=1",
            true
        ),
        Outcome::Refused(Refusal::SyncPending)
    );
    // A claim or registration of a Profile is open.
    assert_eq!(
        refused_with(
            &mut store,
            "INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,evidence,attempt_count) VALUES(x'ee000000000000000000000000000000',12,1,1,1,0,x'00',0)",
            "DELETE FROM lifecycle_journals WHERE operation_uuid=x'ee000000000000000000000000000000'",
            true
        ),
        Outcome::Refused(Refusal::SetupOpen)
    );
    assert_eq!(row(&store, "Ordinary"), (false, true, false));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

/// A round whose native list names the Profile, marked as the host marks it
/// after the command (`marked`), or not (a crash before the host's mark).
fn begin_listing(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    marked: bool,
) -> sync::Handle {
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let inventory = store
        .begin_sync_round(store.token(), domain(), proof, private, now)
        .unwrap();
    let handle = inventory.handle().clone();
    store
        .finish_sync_inventory(inventory, InventoryResult::Observed(list(marked)))
        .unwrap();
    handle
}

fn list(marked: bool) -> Vec<NativeProfile> {
    vec![
        NativeProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Local".into(),
            device_only: false,
        },
        NativeProfile {
            id: local(),
            name: "Work".into(),
            device_only: marked,
        },
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_profile_outside_the_account_becomes_device_only_at_once_and_only_once() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Ordinary','ordinary-guid','Work',0,?,0)",[header(db)?.0+1])?;
        Ok(())
    }).unwrap();
    assert_eq!(row(&store, "Ordinary"), (false, false, false));
    let revision = header(&store.db).unwrap().0 + 1;
    // ProfileManager.swift:318-319 `.local`: the mark only, with or without
    // the confirmation.
    assert_eq!(
        make(&mut store, "Ordinary", false),
        Outcome::Marked(StoreRevision::new(revision).unwrap())
    );
    assert_eq!(row(&store, "Ordinary"), (true, false, false));
    let before = dump(&store.db);
    // ProfileManager.swift:305-306: already in the target state.
    assert_eq!(make(&mut store, "Ordinary", true), Outcome::Already);
    assert_eq!(dump(&store.db), before);
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=43)",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

fn removed(store: &mut Store<'_, '_>) -> StoreRevision {
    let Outcome::Removed(revision) = make(store, "Ordinary", true) else {
        panic!("removed")
    };
    revision
}

fn record_count(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=43",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn removal_unmaps_owes_the_tombstones_keeps_the_pins_and_marks_the_row_in_one_transaction() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    profile_pins(&mut store);
    assert_eq!(row(&store, "Ordinary"), (false, true, false));
    let revision = removed(&mut store);
    assert_eq!(revision.get(), header(&store.db).unwrap().0);
    // The mapping is gone, its history is the record, the row is device-only.
    assert_eq!(row(&store, "Ordinary"), (true, false, true));
    assert_eq!(record_count(&store), 1);
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE local_id='Ordinary')",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    // The account Profile is deleted locally: its tombstone is owed.
    assert_eq!(state(&store), (true, None, 0, None));
    // PhiSyncEngine.swift:5147, 8572 deadOwnerDeletions: the Profile-scope
    // Pins' account records are owed as tombstones, the rows stay without
    // a claim.
    let pins: Vec<(Option<String>, bool, Option<i64>)> = store
        .db
        .prepare("SELECT local_claim,pending_delete,delete_decided_at FROM entity_cursors WHERE kind=4 AND owner_uuid=CAST('ordinary' AS BLOB) ORDER BY identity")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(pins.len(), 2);
    assert!(
        pins.iter()
            .all(|(claim, pending, decided)| claim.is_none() && *pending && decided.is_some())
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_owner_id='Ordinary'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    // The Chromium passphrase follows the mapping: none is served.
    assert!(
        crate::data::profile_deletion::removal::leaving(&store.db)
            .unwrap()
            .contains("Ordinary")
    );
    // Idempotent.
    let before = dump(&store.db);
    assert_eq!(make(&mut store, "Ordinary", true), Outcome::Already);
    assert_eq!(dump(&store.db), before);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(row(&store, "Ordinary"), (true, false, true));
    // The next round publishes the Profile tombstone; its acceptance ends
    // the leaving.
    let proof = fresh(&mut store, &private);
    let h = begin_listing(&mut store, &private, &proof, true);
    finish(&mut store, &h, &private, &page(b"removal-pull", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 170);
    let sent = retained(&store, 170);
    let profile_entry = sent
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.key.identity == b"ordinary")
        .unwrap();
    assert!(profile_entry.snapshot.deleted);
    assert!(profile_entry.snapshot.projection.is_none());
    assert_eq!(profile_entry.snapshot.base_server_version, 1);
    assert_eq!(sent.artifact.record().entries.len(), 1);
    complete(&mut store, a, &results(&sent, 1, 2));
    // PhiSyncEngine pinTombstones (deadOwnerDeletions): the Profile's own
    // Pins that the account holds are sent as tombstones, in the Pin batch
    // after the metadata batch.
    let b = issue(&mut store, &h, &private, 173);
    let pins = retained(&store, 173);
    let entries = &pins.artifact.record().entries;
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .all(|e| e.snapshot.deleted && e.snapshot.key.kind == Kind::Pin)
    );
    complete(&mut store, b, &results(&pins, 1, 8));
    assert_eq!(state(&store), (false, Some(0), 0, None));
    assert_eq!(row(&store, "Ordinary"), (true, false, false));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(row(&store, "Ordinary"), (true, false, false));
}

#[test]
fn three_refused_tombstones_end_the_leaving() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    removed(&mut store);
    for index in 0..3u8 {
        let h = begin_listing(&mut store, &private, &proof, false);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"removal-invalid", false, &[]),
        )
        .unwrap();
        let a = issue(&mut store, &h, &private, 180 + index);
        let j = retained(&store, 180 + index);
        complete(&mut store, a, &results(&j, 4, 0));
        assert_eq!(row(&store, "Ordinary").2, index < 2);
    }
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn a_newer_live_version_after_the_removal_is_an_account_profile_the_device_does_not_have() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    removed(&mut store);
    let h = begin_listing(&mut store, &private, &proof, true);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"removal-commit", false, &[]),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 171);
    let sent = retained(&store, 171);
    complete(&mut store, a, &results(&sent, 1, 2));
    assert_eq!(row(&store, "Ordinary"), (true, false, false));
    // A peer protected its copy and published it again (facts 1.6): the
    // record ends, and the account Profile is one this device does not have.
    let h = begin_listing(&mut store, &private, &proof, true);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"removal-republished",
            false,
            &[arrival(3, &profile("ordinary", "Work", 30))],
        ),
    )
    .unwrap();
    assert!(
        crate::data::profile_deletion::removal::leaving(&store.db)
            .unwrap()
            .is_empty()
    );
    assert!(
        crate::data::profile_deletion::dispositions(&store.db)
            .unwrap()
            .is_empty()
    );
    // The device-only row is never taken up for it.
    assert_eq!(row(&store, "Ordinary"), (true, false, false));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn a_follow_waits_while_the_profile_leaves_the_account_and_unmarks_it_after() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    removed(&mut store);
    // ProfileManager.swift:345-346: back to user is refused while the
    // tombstone is not committed. The core's follow waits instead.
    assert_eq!(
        store
            .reconcile_native_profiles(store.token(), &list(false))
            .unwrap(),
        crate::data::profile_reconcile::Reconciliation::Unchanged
    );
    assert_eq!(row(&store, "Ordinary"), (true, false, true));
    assert_eq!(
        store
            .reconcile_native_profiles(store.token(), &list(true))
            .unwrap(),
        crate::data::profile_reconcile::Reconciliation::Unchanged
    );
    let h = begin_listing(&mut store, &private, &proof, true);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"removal-follow", false, &[]),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 172);
    let sent = retained(&store, 172);
    complete(&mut store, a, &results(&sent, 1, 2));
    store.end_sync_round(store.token(), &h, 0).unwrap();
    // After the commit a list without the mark makes the row ordinary; it
    // is not mapped, so sync registers it as a new account Profile.
    let crate::data::profile_reconcile::Reconciliation::Changed { changed, .. } = store
        .reconcile_native_profiles(store.token(), &list(false))
        .unwrap()
    else {
        panic!("changed")
    };
    assert_eq!(changed.unmarked, vec![local()]);
    assert_eq!(row(&store, "Ordinary"), (false, false, false));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}
