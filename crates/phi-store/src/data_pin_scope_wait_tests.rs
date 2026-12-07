//! Follower wait categories reached through the production path (review G2-F3).
//! Each witness asserts the category, that no catch-all is reported, and the
//! owner event that clears it. Synthetic temporary Stores only.
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};

fn choose(store: &mut Store<'_, '_>, target: Scope, op: u8) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
}

fn waiting(store: &mut Store<'_, '_>, now: u64) -> Vec<Dependency> {
    let progress = store
        .follow_pin_scope_at(store.token(), now, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::Waiting(wait) = progress else {
        panic!("expected a wait: {progress:?}")
    };
    wait.dependencies
}

fn applied(store: &mut Store<'_, '_>, now: u64) {
    let progress = store
        .follow_pin_scope_at(store.token(), now, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
}

/// `RequestOutcome` (owner: request owner; resume: the in-flight request's
/// ACK). A dispatched Pin request blocks the conversion until it settles.
#[test]
fn wait_request_outcome_clears_on_the_request_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("wait-request", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    edit(&mut store, "wait-request", 205);
    let h = empty_round(&mut store, &private, &proof);
    let (attempt, journal) = issue(&mut store, &h, &private, 210);
    choose(&mut store, Scope::Profile, 242);
    let deps = waiting(&mut store, 0);
    assert!(deps.contains(&Dependency::RequestOutcome), "{deps:?}");
    assert!(!deps.contains(&Dependency::LocalRecovery), "{deps:?}");
    complete(&mut store, attempt, &journal, 2, 1).unwrap();
    applied(&mut store, 1);
}

/// `RequestSize` (owner: request owner's oversize policy; resume: a changed
/// local snapshot, which needs Cancel while the choice holds local commands).
#[test]
fn wait_request_size_reports_the_oversized_request_owner() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("wait-size", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    edit(&mut store, "wait-size", 205);
    let h = empty_round(&mut store, &private, &proof);
    let (attempt, _) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        store
            .finish_sync_commit(
                attempt,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 1000,
                        monotonic_ms: store.sync_session.observed_time(),
                    },
                    status: 413,
                    body: b"encoded request too large",
                },
            )
            .unwrap(),
        publish::Progress::Blocked(publish::Block::Oversized)
    );
    choose(&mut store, Scope::Profile, 242);
    let deps = waiting(&mut store, 0);
    assert!(deps.contains(&Dependency::RequestSize), "{deps:?}");
    assert!(!deps.contains(&Dependency::LocalRecovery), "{deps:?}");
}

/// Pin rows and cursors as owner kind, title, partnered, claimed server version
/// and pending wait: identity-free so two Stores compare.
fn pin_shape(store: &Store<'_, '_>) -> Vec<(i64, String, bool, Option<i64>, bool)> {
    let mut q = store
        .db
        .prepare("SELECT t.pin_owner_kind,t.title,t.split_partner IS NOT NULL,c.server_version,c.pending_partner_lineage IS NOT NULL FROM tab_rows t LEFT JOIN entity_cursors c ON c.kind=4 AND c.local_claim=t.local_id WHERE t.row_kind=3 ORDER BY 1,2,3,4,5")
        .unwrap();
    q.query_map([], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get::<_, Option<bool>>(4)?.unwrap_or(false),
        ))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// Run `inputs` first under the stable scope (`pending=false`) or while an
/// App->Profile choice is pending (`pending=true`); then Apply and one page.
fn split_partner_run(pending: bool) -> Vec<(i64, String, bool, Option<i64>, bool)> {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("wait-left", "wait-right", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    let partner = [arrival(1, &pin("wait-right", "wait-left", "W", 100))];
    if pending {
        choose(&mut store, Scope::Profile, 242);
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"partner", &partner);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1,
            "the partner is held while the choice is pending"
        );
        // No Cancel: the held partner completes a conversion source and lands.
        applied(&mut store, 0);
    } else {
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"partner", &partner);
        choose(&mut store, Scope::Profile, 242);
        applied(&mut store, 0);
    }
    let proof = fresh(&mut store, &private);
    land(&mut store, &private, &proof, b"after-apply", &[]);
    let shape = pin_shape(&store);
    let scan = f.scan();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), scan, "pending={pending}: reopen is stable");
    assert_eq!(pin_shape(&store), shape);
    shape
}

/// `PartnerInput` ends without Cancel (owner decision 2026-10-31): the held
/// partner of a claimed, waiting source lands through the ordinary page landing
/// immediately before Apply. The result equals the stable-scope result for the
/// same input. The category remains only for a partner that has not arrived.
#[test]
fn wait_partner_input_ends_when_the_held_partner_lands_before_apply() {
    let pending = split_partner_run(true);
    assert_eq!(pending, split_partner_run(false));
    assert!(pending.iter().all(|row| !row.4), "{pending:?}");
}

/// A partner that has not arrived is genuinely still arriving: `PartnerInput`.
#[test]
fn wait_partner_input_names_a_partner_that_has_not_arrived() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("wait-left", "wait-right", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    choose(&mut store, Scope::Profile, 242);
    let deps = waiting(&mut store, 0);
    assert!(deps.contains(&Dependency::PartnerInput), "{deps:?}");
    assert!(!deps.contains(&Dependency::LocalRecovery), "{deps:?}");
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"partner",
        &[arrival(1, &pin("wait-right", "wait-left", "W", 100))],
    );
    applied(&mut store, 1);
}

/// Deaths that are not of a claimed Pin cannot change the conversion's sources
/// (owner decision 2026-10-31): an unmatched death, held or already recorded,
/// neither blocks Apply nor produces a wait; after Apply it stays unmatched
/// exactly as the stable-scope page leaves it.
#[test]
fn unmatched_death_never_blocks_apply_and_matches_the_stable_result() {
    let run = |pending: bool| {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &pin("wait-live", "", "V", 100)),
                deletion_tests::death("wait-ghost", 2),
            ],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        let late = [deletion_tests::death("wait-late-ghost", 3)];
        let proof = fresh(&mut store, &private);
        if pending {
            choose(&mut store, Scope::Profile, 242);
            land(&mut store, &private, &proof, b"late-death", &late);
            applied(&mut store, 0);
        } else {
            land(&mut store, &private, &proof, b"late-death", &late);
            choose(&mut store, Scope::Profile, 242);
            applied(&mut store, 0);
        }
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"after-apply", &[]);
        let unmatched: Vec<(String, i64)> = store
            .db
            .prepare("SELECT tag_hash,server_version FROM unmatched_tombstones ORDER BY 1")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let ledger: Vec<(String, i64, i64)> = store
            .db
            .prepare("SELECT tag_hash,reason,disposition FROM unreadable_arrivals WHERE reason=5 ORDER BY 1")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let shape = pin_shape(&store);
        let scan = f.scan();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "pending={pending}: reopen is stable");
        (unmatched, ledger, shape)
    };
    let pending = run(true);
    assert_eq!(pending.0.len(), 2, "both deaths stay unmatched");
    assert_eq!(pending, run(false));
}

fn scope_setting(scope: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Setting(phi_core::wire::SettingEntity {
            values: [(
                "PhiPinnedTabScope".into(),
                phi_core::wire::SettingValue::string(scope, stamp),
            )]
            .into(),
            unknown: vec![],
        })),
        unknown: vec![],
    }
    .encode()
}

/// `Settings` (owner: Settings owner; resume: a supported newer Settings
/// version is accepted). An unsupported held scope Setting holds the
/// conversion; a newer supported version resolves it and the follower applies.
#[test]
fn wait_settings_clears_when_a_supported_setting_is_accepted() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("wait-settings", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    choose(&mut store, Scope::Profile, 242);
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"future-setting",
        &[arrival(3, &scope_setting("future-scope", 3_000_000_000))],
    );
    let deps = waiting(&mut store, 0);
    assert!(deps.contains(&Dependency::Settings), "{deps:?}");
    assert!(!deps.contains(&Dependency::LocalRecovery), "{deps:?}");
    land(
        &mut store,
        &private,
        &proof,
        b"supported-setting",
        &[arrival(4, &scope_setting("profile", 4_000_000_000))],
    );
    let progress = store
        .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
    assert_eq!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .actual,
        Scope::Profile
    );
}

/// The planner's size reason is per stage (owner decision 2026-10-31): an earlier
/// fallback stage that exceeded the budget never labels a later stage's refusal
/// with another cause, and a final size refusal is still reported.
#[test]
fn size_reason_belongs_to_the_final_planning_stage_only() {
    use crate::data::scope_conversion::budget::{SizeProbe, spend_for, staged};
    let probe = SizeProbe::default();
    let over = |probe: &SizeProbe| -> Result<(), Error> {
        let mut remaining = 1;
        spend_for(probe, &mut remaining, 2)
    };
    // Stage one refuses for size; stage two refuses for another reason.
    assert_eq!(
        staged(&probe, || over(&probe)),
        Err(Error::UnsupportedState)
    );
    assert!(probe.refused());
    assert_eq!(
        staged(&probe, || Err::<(), _>(Error::UnsupportedState)),
        Err(Error::UnsupportedState)
    );
    assert!(
        !probe.refused(),
        "the earlier stage's size reason does not leak"
    );
    // A final size refusal is reported.
    assert_eq!(
        staged(&probe, || over(&probe)),
        Err(Error::UnsupportedState)
    );
    assert!(probe.refused());
    assert_eq!(staged(&probe, || Ok(())), Ok(()));
    assert!(!probe.refused());
}

#[path = "data_pin_scope_wait_g2_tests.rs"]
mod g2;
