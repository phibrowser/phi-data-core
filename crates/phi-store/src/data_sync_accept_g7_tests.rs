//! M4 acceptance interaction witnesses (2026-11-03): the post-freeze reset
//! flows against M4 obligations (G7.14), an account switch with an in-flight
//! request (G4.7) and the reset and key-removal dispatch issuers with a
//! transaction open (G4.8). Synthetic temporary stores and the in-process
//! synthetic transport only.
use super::super::claim_tests::settle_empty;
use super::*;
use crate::data::account_deletion::Phase as DeletionPhase;
use crate::data::cleanup::{Mode, Phase};
use crate::data::local_replace::ReplaceRefusal;
use crate::data::tests::cleanup_tests::completion_tests::finish_ready_cleanup;
use phi_core::keys::reset::Response;
use phi_core::pins::scope::repair::{Action, Choice, Decision};
use std::collections::BTreeSet;

fn reset_op() -> OperationId {
    OperationId::from_bytes([0x71; 16])
}
fn seal_op() -> OperationId {
    OperationId::from_bytes([0x72; 16])
}
fn replace_op() -> OperationId {
    OperationId::from_bytes([0x73; 16])
}
fn registration() -> OperationId {
    OperationId::from_bytes([191; 16])
}
fn n(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn held(store: &Store<'_, '_>) -> i64 {
    n(
        &store.db,
        "SELECT count(*) FROM unreadable_arrivals WHERE disposition=0",
    )
}
fn titled(store: &Store<'_, '_>, title: &str) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE title=?",
            [title],
            |r| r.get(0),
        )
        .unwrap()
}
fn change(store: &mut Store<'_, '_>, target: Scope, op: u8) -> (Request, Outcome) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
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
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(
        matches!(requested, Outcome::PinScopeRequested { .. }),
        "{requested:?}"
    );
    (choice, requested)
}
fn apply(store: &mut Store<'_, '_>, choice: &(Request, Outcome), op: u8) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
            transition: choice.0.operation,
            desired_revision: choice.1.revision(),
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap()
}
fn decide(
    store: &mut Store<'_, '_>,
    case: &crate::data::pin_scope::RepairInspection,
    op: u8,
) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case: case.case,
            evidence_digest: case.digest,
            generation: case.pending.intent.generation,
            sources: case.sources.clone(),
            choices: case
                .contributions
                .iter()
                .cloned()
                .map(|contribution| Choice {
                    contribution,
                    action: Action::Archive,
                })
                .collect(),
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap()
}
/// Target-owned Pin input that a page delivers while the choice is pending:
/// held raw under the owner decision of 2026-10-30.
fn held_input() -> Vec<u8> {
    let mut e = PhiEntity::decode(&owned(
        "g7-held",
        PinOwner::Profile("account-default".into()),
    ))
    .unwrap();
    let Some(EntityKind::PinTab(p)) = &mut e.kind else {
        panic!()
    };
    p.rank = Some(SettingValue::string("W", 200));
    e.encode()
}
/// Publishes earlier non-Pin batches, then leaves the Pin batch prepared and
/// never issued; returns its exact request bytes.
fn prepare_pin(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    operation: u8,
) -> Vec<u8> {
    for offset in 0..16u8 {
        let prepared = match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([operation + offset; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => panic!("Pin publication: {other:?}"),
        };
        let batch: Vec<u8> = store
            .db
            .query_row(
                "SELECT batch_uuid FROM prepared_batches WHERE status=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let j = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
            .unwrap()
            .unwrap();
        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Pin {
            return j.artifact.request().body().to_vec();
        }
        let a = store
            .issue_sync_commit(store.token(), prepared, private)
            .unwrap();
        assert_eq!(
            complete(store, a, &j, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
    }
    panic!("no Pin request")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Obligation {
    /// A pending scope choice holding target-owned Pin input raw.
    HeldChoice,
    /// A prepared, never issued commit batch.
    Prepared,
    /// An issued commit batch whose reply was lost (outcome unknown).
    Unknown,
    /// A pending scope choice with an open, undecided repair case.
    OpenCase,
}
struct Built {
    private: DevicePrivateKey,
    choice: Option<(Request, Outcome)>,
    case: Option<crate::data::pin_scope::RepairInspection>,
    exact: Option<Vec<u8>>,
}
fn build(store: &mut Store<'_, '_>, what: Obligation) -> Built {
    match what {
        Obligation::OpenCase => {
            // The accept_g2 recipe: actual Profile scope with retired history,
            // a Profile-owned page input, then a choice back to App.
            let (forward, private, _) = setup(store, 0, false);
            assert!(matches!(
                store.execute_at(store.token(), &forward, date()).unwrap(),
                Outcome::Changed(_)
            ));
            let proof = fresh(store, &private);
            settle_scope_setting(store, &private, &proof, 250);
            let owner = crate::data::pins::wire_owner(
                &store.db,
                &phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
            )
            .unwrap()
            .unwrap();
            land(
                store,
                &private,
                &proof,
                b"g7-profile-input",
                &[arrival(1, &owned("retired", owner))],
            );
            let choice = change(store, Scope::App, 245);
            let case = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .unwrap();
            assert!(case.current);
            Built {
                private,
                choice: Some(choice),
                case: Some(case),
                exact: None,
            }
        }
        Obligation::HeldChoice => {
            let (private, proof) = paired(store);
            app_scope(store);
            let h = drain(
                store,
                &private,
                &proof,
                &[arrival(1, &pin("g7-pending", "", "V", 100))],
            );
            settle_empty(store, &h, &private);
            let choice = change(store, Scope::Profile, 242);
            let proof = fresh(store, &private);
            let h = begin(store, &private, &proof);
            finish(
                store,
                &h,
                &private,
                &page(b"g7-pending-landing", false, &[arrival(1, &held_input())]),
            )
            .unwrap();
            assert_eq!(held(store), 1);
            assert!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .pending
                    .is_some()
            );
            Built {
                private,
                choice: Some(choice),
                case: None,
                exact: None,
            }
        }
        Obligation::Prepared | Obligation::Unknown => {
            let (private, proof) = paired(store);
            app_scope(store);
            let h = drain(
                store,
                &private,
                &proof,
                &[arrival(1, &pin("g7-batch", "", "V", 100))],
            );
            edit(store, "g7-batch", 231);
            let exact = if what == Obligation::Unknown {
                // The attempt is dropped: its reply is lost.
                let (attempt, _) = issue(store, &h, &private, 210);
                attempt.body().to_vec()
            } else {
                prepare_pin(store, &h, &private, 210)
            };
            let status = if what == Obligation::Unknown { 1 } else { 0 };
            assert_eq!(
                n(
                    &store.db,
                    &format!("SELECT count(*) FROM prepared_batches WHERE status={status}")
                ),
                1
            );
            Built {
                private,
                choice: None,
                case: None,
                exact: Some(exact),
            }
        }
    }
}
/// No orphaned M4 obligation: no raw held/unmatched input, no prepared or
/// unknown batch, no pending cursor flag (URL-rule cursors keep their
/// documented local-form intent and are excluded), no open Pin repair or scope
/// repair case, and no pending scope choice.
fn assert_no_orphan(store: &Store<'_, '_>, ctx: &str) {
    for (what, sql) in [
        ("raw arrivals", "SELECT count(*) FROM unreadable_arrivals"),
        (
            "unmatched tombstones",
            "SELECT count(*) FROM unmatched_tombstones",
        ),
        ("commit batches", "SELECT count(*) FROM prepared_batches"),
        ("commit entries", "SELECT count(*) FROM prepared_commits"),
        (
            "pending cursor flags",
            "SELECT count(*) FROM entity_cursors WHERE kind<>5 AND (pending_outbound IS NOT NULL OR pending_inbound IS NOT NULL OR pending_delete<>0 OR pending_owner_uuid IS NOT NULL OR pending_tombstone<>0 OR pending_partner_lineage IS NOT NULL OR held_global_profile IS NOT NULL)",
        ),
        (
            "open Pin identity repairs",
            "SELECT count(*) FROM pin_identity_repairs WHERE status IN(0,1)",
        ),
        ("sync state", "SELECT count(*) FROM sync_state"),
    ] {
        assert_eq!(n(&store.db, sql), 0, "{ctx}: {what}");
    }
    assert!(
        crate::data::scope_conversion::repair::active(&store.db)
            .unwrap()
            .is_none(),
        "{ctx}: open scope repair case"
    );
    if let Some(state) = store.inspect_pin_scope(store.token()).unwrap() {
        assert!(state.pending.is_none(), "{ctx}: pending scope choice");
        assert_eq!(state.actual, state.desired, "{ctx}: scope not stable");
    }
}
/// The obligation's durable evidence, for byte comparison across a refusal or
/// a seal: every table except the lifecycle journals and the header.
fn evidence(db: &Connection) -> Vec<(String, Vec<Vec<rusqlite::types::Value>>)> {
    let names: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('lifecycle_journals','store_meta') ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    names
        .into_iter()
        .map(|name| {
            let mut q = db
                .prepare(&format!("SELECT * FROM \"{name}\" ORDER BY 1"))
                .unwrap();
            let columns = q.column_count();
            let rows = q
                .query_map([], |r| (0..columns).map(|i| r.get(i)).collect())
                .unwrap()
                .map(Result::unwrap)
                .collect();
            (name, rows)
        })
        .collect()
}
/// No sync round can start: the fresh device authorization every round needs
/// (`issue_device_status`, then key use) or `request_sync` refuses.
fn round_refusal(store: &mut Store<'_, '_>) -> Error {
    let now = store.sync_session.observed_time();
    if let Err(e) = store.request_sync(store.token(), now, phi_core::sync::schedule::Demand::User) {
        return e;
    }
    match store.issue_device_status(store.token(), registration()) {
        Err(e) => e,
        Ok(_) => panic!("a fresh device authorization was issued"),
    }
}

/// G7.14, mode-3 reset: the reset is admitted with the obligation in place.
/// Every obligation is retired with the account's sync metadata. An open scope
/// repair case was a typed refusal of local retirement in M4; since M5 slice
/// S6c the retirement ends it (a terminal kind-35 envelope, every row kept)
/// and the pending choice stays as local intent that Apply still owns.
/// Afterwards nothing is orphaned and the store mounts.
fn reset_witness(what: Obligation) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let ctx = format!("reset x {what:?}");
    let built;
    let edit_title = "Accepted local title 231";
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        built = build(&mut store, what);
        let staged = store
            .stage_sync_cleanup(
                store.token(),
                reset_op(),
                registration(),
                Mode::ResetAccount,
            )
            .unwrap();
        assert_eq!(staged.phase, Phase::Prepared, "{ctx}");
        let a = store
            .issue_cleanup_reset(store.token(), reset_op())
            .unwrap();
        let ready = store
            .finish_cleanup_reset(
                a,
                &Response::Reset {
                    operation: staged.operation,
                    device: staged.device.id(),
                },
            )
            .unwrap();
        assert_eq!(ready.phase, Phase::Ready, "{ctx}");
        if built.case.is_some() {
            // M5 slice S6c: the admission read of a new cleanup (finding V8)
            // no longer names the scope repair case.
            assert!(
                store.require_sync_cleanup_admissible(store.token()).is_ok(),
                "{ctx}"
            );
        }
    }
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let outcome = finish_ready_cleanup(&mut store, reset_op());
    if let Some(case) = &built.case {
        // The retirement ended the case; the choice is still local intent.
        // Its cause is local (the retired Profile copy's history), so Apply is
        // still blocked and a capture records a fresh current case linked to
        // the ended one; the user's decision then applies the choice, as the
        // M4 witness did while the reset waited.
        let now = store
            .inspect_pin_scope_repair(store.token(), case.case)
            .unwrap()
            .unwrap();
        assert!(!now.current && now.completion.is_none(), "{ctx}");
        let fresh = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert!(fresh.current && fresh.case != case.case, "{ctx}");
        assert!(
            matches!(
                decide(&mut store, &fresh, 246),
                Outcome::PinRepairDecisionRecorded { .. }
            ),
            "{ctx}"
        );
        let applied = apply(&mut store, built.choice.as_ref().unwrap(), 247);
        assert!(matches!(applied, Outcome::Changed(_)), "{ctx}: {applied:?}");
    }
    let done = store
        .inspect_sync_cleanup(store.token(), reset_op())
        .unwrap()
        .unwrap();
    assert_eq!(done.phase, Phase::Complete, "{ctx}");
    if matches!(what, Obligation::Prepared | Obligation::Unknown) {
        // The local edit behind the dropped request is kept as local data.
        assert_eq!(titled(&store, edit_title), 1, "{ctx}");
    }
    if what == Obligation::HeldChoice {
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        eprintln!("G7.14 {ctx}: scope after reset {state:?}");
        // reset-flows.md "M4 obligations at admission": a pending scope choice
        // stays as local intent that Apply or Cancel still owns (R-g7-2: now
        // asserted unconditionally).
        let choice = built.choice.as_ref().unwrap();
        let pending = state
            .pending
            .as_ref()
            .expect("the pending choice survives the reset");
        assert_eq!(pending.operation, choice.0.operation, "{ctx}");
        // The local choice still has its owner: Apply converts locally.
        let applied = apply(&mut store, choice, 244);
        assert!(matches!(applied, Outcome::Changed(_)), "{ctx}: {applied:?}");
        assert_eq!(titled(&store, "g7-held"), 0, "{ctx}: held input landed");
    }
    assert_no_orphan(&store, &ctx);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_no_orphan(&store, &format!("{ctx} after reopen"));
    assert_eq!(
        store
            .complete_sync_cleanup(store.token(), reset_op())
            .unwrap(),
        outcome
    );
    assert!(store.require_sync_available().is_ok(), "{ctx}");
    let _ = built.private;
}

/// G7.14, kind-37 seal: admitted with the obligation in place. The seal
/// withdraws every M4 obligation instead of completing it: their evidence
/// stays byte-identical (no partial cleanup), every sync round, reset and
/// replace refuses with `AccountDeleted` durably across reopen, and the host's
/// data-root wipe owns what remains.
fn seal_witness(what: Obligation) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let ctx = format!("seal x {what:?}");
    let before;
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        build(&mut store, what);
        before = evidence(&store.db);
        let sealed = store
            .seal_account_deletion(store.token(), seal_op())
            .unwrap();
        assert_eq!(sealed.phase, DeletionPhase::Sealed, "{ctx}");
        assert_eq!(evidence(&store.db), before, "{ctx}: the seal changed rows");
    }
    for pass in 0..2 {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let ctx = format!("{ctx} pass {pass}");
        assert_eq!(
            store
                .inspect_account_deletion(store.token())
                .unwrap()
                .unwrap()
                .phase,
            DeletionPhase::Sealed,
            "{ctx}"
        );
        let refusal = round_refusal(&mut store);
        assert!(
            matches!(refusal, Error::AccountDeleted),
            "{ctx}: {refusal:?}"
        );
        assert!(
            matches!(
                store.stage_sync_cleanup(
                    store.token(),
                    reset_op(),
                    registration(),
                    Mode::ResetAccount
                ),
                Err(Error::AccountDeleted)
            ),
            "{ctx}"
        );
        assert!(
            matches!(
                store.replace_local_data(store.token(), replace_op(), &BTreeSet::new()),
                Err(Error::AccountDeleted)
            ),
            "{ctx}"
        );
        assert_eq!(evidence(&store.db), before, "{ctx}");
    }
}

/// G7.14, kind-38 replace: refused on any synced store (`SyncHistory`) with
/// nothing changed; after reopen the obligation is still retryable through its
/// own owner.
fn replace_witness(what: Obligation) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let ctx = format!("replace x {what:?}");
    let built;
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        built = build(&mut store, what);
        let before = f.scan();
        let refused = store.replace_local_data(store.token(), replace_op(), &BTreeSet::new());
        assert!(
            matches!(
                refused,
                Err(Error::LocalReplaceRefused(ReplaceRefusal::SyncHistory))
            ),
            "{ctx}: {refused:?}"
        );
        assert_eq!(f.scan(), before, "{ctx}");
        assert!(
            store
                .inspect_local_replace(store.token(), replace_op())
                .unwrap()
                .is_none()
        );
    }
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = &built.private;
    match what {
        Obligation::HeldChoice => {
            let applied = apply(&mut store, built.choice.as_ref().unwrap(), 244);
            assert!(matches!(applied, Outcome::Changed(_)), "{ctx}: {applied:?}");
            let proof = fresh(&mut store, private);
            let h = begin(&mut store, private, &proof);
            finish(
                &mut store,
                &h,
                private,
                &page(b"g7-after-apply", false, &[]),
            )
            .unwrap();
            assert_eq!(held(&store), 0, "{ctx}");
            assert_eq!(titled(&store, "g7-held"), 1, "{ctx}");
        }
        Obligation::OpenCase => {
            let case = built.case.as_ref().unwrap();
            assert!(
                matches!(
                    decide(&mut store, case, 246),
                    Outcome::PinRepairDecisionRecorded { .. }
                ),
                "{ctx}"
            );
            let applied = apply(&mut store, built.choice.as_ref().unwrap(), 247);
            assert!(matches!(applied, Outcome::Changed(_)), "{ctx}: {applied:?}");
        }
        Obligation::Prepared | Obligation::Unknown => {
            let proof = fresh(&mut store, private);
            let h = drain(&mut store, private, &proof, &[]);
            let (retry, j) = issue(&mut store, &h, private, 220);
            assert_eq!(
                &retry.body().to_vec(),
                built.exact.as_ref().unwrap(),
                "{ctx}"
            );
            assert_eq!(
                complete(&mut store, retry, &j, 2, 1).unwrap(),
                publish::Progress::Accepted,
                "{ctx}"
            );
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([240; 16]),
                        private
                    )
                    .unwrap(),
                Preparation::NoChange
            ));
        }
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn accept_g7_14_reset_with_held_scope_choice() {
    reset_witness(Obligation::HeldChoice)
}
#[test]
fn accept_g7_14_reset_with_prepared_batch() {
    reset_witness(Obligation::Prepared)
}
#[test]
fn accept_g7_14_reset_with_unknown_outcome_batch() {
    reset_witness(Obligation::Unknown)
}
#[test]
fn accept_g7_14_reset_with_open_repair_case() {
    reset_witness(Obligation::OpenCase)
}
#[test]
fn accept_g7_14_seal_with_held_scope_choice() {
    seal_witness(Obligation::HeldChoice)
}
#[test]
fn accept_g7_14_seal_with_prepared_batch() {
    seal_witness(Obligation::Prepared)
}
#[test]
fn accept_g7_14_seal_with_unknown_outcome_batch() {
    seal_witness(Obligation::Unknown)
}
#[test]
fn accept_g7_14_seal_with_open_repair_case() {
    seal_witness(Obligation::OpenCase)
}
#[test]
fn accept_g7_14_replace_with_held_scope_choice() {
    replace_witness(Obligation::HeldChoice)
}
#[test]
fn accept_g7_14_replace_with_prepared_batch() {
    replace_witness(Obligation::Prepared)
}
#[test]
fn accept_g7_14_replace_with_unknown_outcome_batch() {
    replace_witness(Obligation::Unknown)
}
#[test]
fn accept_g7_14_replace_with_open_repair_case() {
    replace_witness(Obligation::OpenCase)
}

// M5 slice S6c (the coordinator's rulings I6 and I7 on the implementer's
// design, under the owner's principle of 2026-11-25): a cleanup and a local
// replace are never refused because of a Pin scope repair case or a pending
// Pin scope choice. This changes G7.14 (the reset's refusal above, M4) and the
// replace admission of M4.

const ENDED_MAGIC: &[u8] = b"phi-pin-scope-repair-ended-v1\0";
/// Every Pin row's identity and content, which a retirement keeps.
fn pin_rows(db: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = db
        .prepare("SELECT local_id,title,url,pin_owner_kind,pin_owner_id,pin_lineage,split_partner,split_anchor FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
        .unwrap();
    q.query_map([], |r| (0..8).map(|i| r.get(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// The case's journal: format, stage, evidence.
fn scope_journal(db: &Connection, case: OperationId) -> (i64, i64, Vec<u8>) {
    db.query_row(
        "SELECT format_version,stage,evidence FROM lifecycle_journals WHERE kind=35 AND operation_uuid=?",
        [case.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap()
}
/// An ended envelope read from its documented layout: the framed source, the
/// ending revision and sequence, nothing else.
fn ended_parts(raw: &[u8]) -> (&[u8], i64, i64) {
    let body = raw.strip_prefix(ENDED_MAGIC).expect("an ended envelope");
    let n = u64::from_be_bytes(body[..8].try_into().unwrap()) as usize;
    let rest = &body[8 + n..];
    assert_eq!(rest.len(), 16, "revision and sequence, nothing else");
    (
        &body[8..8 + n],
        i64::from_be_bytes(rest[..8].try_into().unwrap()),
        i64::from_be_bytes(rest[8..].try_into().unwrap()),
    )
}
fn ended_envelope(source: &[u8], revision: i64, sequence: i64) -> Vec<u8> {
    let mut raw = ENDED_MAGIC.to_vec();
    raw.extend((source.len() as u64).to_be_bytes());
    raw.extend(source);
    raw.extend(revision.to_be_bytes());
    raw.extend(sequence.to_be_bytes());
    raw
}
fn stage_reset(store: &mut Store<'_, '_>) {
    let staged = store
        .stage_sync_cleanup(
            store.token(),
            reset_op(),
            registration(),
            Mode::ResetAccount,
        )
        .unwrap();
    let a = store
        .issue_cleanup_reset(store.token(), reset_op())
        .unwrap();
    let ready = store
        .finish_cleanup_reset(
            a,
            &Response::Reset {
                operation: staged.operation,
                device: staged.device.id(),
            },
        )
        .unwrap();
    assert_eq!(ready.phase, Phase::Ready);
}
struct Retired {
    built: Built,
    /// The case's source bytes before the retirement.
    source: Vec<u8>,
    rows: Vec<Vec<rusqlite::types::Value>>,
}
/// The G7.14 open case (optionally decided), then a reset run to its end. The
/// reset is admitted and the retirement ends the case.
fn retired_with_scope_case(store: &mut Store<'_, '_>, decided: bool) -> Retired {
    let built = build(store, Obligation::OpenCase);
    let case = built.case.as_ref().unwrap();
    if decided {
        assert!(matches!(
            decide(store, case, 246),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
    }
    let (_, stage, source) = scope_journal(&store.db, case.case);
    assert_eq!(stage, 1);
    stage_reset(store);
    assert!(store.require_sync_cleanup_admissible(store.token()).is_ok());
    let rows = pin_rows(&store.db);
    finish_ready_cleanup(store, reset_op());
    Retired {
        built,
        source,
        rows,
    }
}

/// A reset with a current scope repair case, undecided or with a recorded
/// decision (kind 36): admitted; the retirement ends the case in its own
/// transaction (format/stage 3, the original source bytes framed unchanged, the
/// retirement's revision), keeps every Pin row and the pending choice, and the
/// next mount validates the end from the record itself. The ended case is not
/// current and takes no decision. The choice's cause here is local, so Apply is
/// still blocked after the retirement and a capture records a fresh current
/// case with a previous-case link to the ended one.
#[test]
fn s6c_a_retirement_ends_the_current_scope_case_and_the_mount_validates_it() {
    for decided in [false, true] {
        let ctx = if decided { "decided" } else { "undecided" };
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let retired;
        {
            let mut store = Store::open(&mut control, &f.path).unwrap();
            retired = retired_with_scope_case(&mut store, decided);
            let case = retired.built.case.as_ref().unwrap();
            let (format, stage, raw) = scope_journal(&store.db, case.case);
            assert_eq!((format, stage), (3, 3), "{ctx}");
            let (inner, revision, sequence) = ended_parts(&raw);
            assert_eq!(inner, retired.source.as_slice(), "{ctx}: source bytes");
            let cleanup = store
                .inspect_sync_cleanup(store.token(), reset_op())
                .unwrap()
                .unwrap();
            assert_eq!(cleanup.retired_revision, Some(revision), "{ctx}");
            assert!(sequence <= header(&store.db).unwrap().1, "{ctx}");
            assert_eq!(
                pin_rows(&store.db),
                retired.rows,
                "{ctx}: every Pin row kept"
            );
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(
                state.pending.map(|p| p.operation),
                Some(retired.built.choice.as_ref().unwrap().0.operation),
                "{ctx}: the choice stays"
            );
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let case = retired.built.case.as_ref().unwrap();
        let now = store
            .inspect_pin_scope_repair(store.token(), case.case)
            .unwrap()
            .unwrap();
        assert!(!now.current && now.completion.is_none(), "{ctx}");
        assert_eq!(now.decision.is_some(), decided, "{ctx}");
        assert!(
            crate::data::scope_conversion::repair::active(&store.db)
                .unwrap()
                .is_none(),
            "{ctx}"
        );
        assert!(
            matches!(decide(&mut store, case, 248), Outcome::Rejected { .. }),
            "{ctx}"
        );
        let applied = apply(&mut store, retired.built.choice.as_ref().unwrap(), 249);
        assert!(
            matches!(
                applied,
                Outcome::Rejected {
                    reason: phi_core::commands::Rejection::ScopeApplicationBlocked,
                    ..
                }
            ),
            "{ctx}: {applied:?}"
        );
        let fresh = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert!(fresh.current && fresh.case != case.case, "{ctx}");
        assert_eq!(
            n(
                &store.db,
                "SELECT count(*) FROM lifecycle_journals WHERE kind=35"
            ),
            2,
            "{ctx}"
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// The mount validates an ended case from itself and refuses a tampered one:
/// an end that does not follow the capture, an end beyond the header, an end
/// that does not follow the recorded decision, a stage that does not match the
/// envelope, a digest that does not match. The untouched store mounts again.
#[test]
fn s6c_a_tampered_ended_scope_case_refuses_the_mount() {
    // Undecided, so that only the end's own rule refuses an end at the
    // capture's revision; decided, for an end before the decision.
    for decided in [false, true] {
        tampered_ended_case(decided);
    }
}
/// A tampered row: evidence, stage, digest.
type Tamper = (Vec<u8>, i64, Vec<u8>);
fn tampered_ended_case(decided: bool) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let (case, source, decision) = {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let retired = retired_with_scope_case(&mut store, decided);
        let case = retired.built.case.as_ref().unwrap();
        let decision = store
            .inspect_pin_scope_repair(store.token(), case.case)
            .unwrap()
            .unwrap()
            .decision;
        (case.case, retired.source, decision)
    };
    let db = f.connection();
    let (raw, captured, header_sequence): (Vec<u8>, i64, i64) = db
        .query_row(
            "SELECT evidence,expected_revision,(SELECT storage_commit_sequence FROM store_meta) FROM lifecycle_journals WHERE kind=35 AND operation_uuid=?",
            [case.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let (_, revision, sequence) = ended_parts(&raw);
    let digest = |raw: &[u8]| Sha256::digest(raw).to_vec();
    let ended = |revision: i64, sequence: i64| {
        let raw = ended_envelope(&source, revision, sequence);
        let d = digest(&raw);
        (raw, 3, d)
    };
    let mut tampers: Vec<(&str, Tamper)> = vec![
        ("end at the capture's revision", ended(captured, sequence)),
        (
            "end beyond the header",
            ended(revision, header_sequence + 1),
        ),
        ("stage of an open case", (raw.clone(), 1, digest(&raw))),
        ("digest", (raw.clone(), 3, digest(&source))),
    ];
    if let Some(decision) = &decision {
        tampers.push((
            "end before the decision",
            ended(decision.revision.get(), sequence),
        ));
    }
    for (what, (evidence, stage, decision_digest)) in tampers {
        db.execute(
            "UPDATE lifecycle_journals SET evidence=?,stage=?,decision_digest=? WHERE kind=35 AND operation_uuid=?",
            params![evidence, stage, decision_digest, case.as_bytes().as_slice()],
        )
        .unwrap();
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "{what} (decided {decided})"
        );
        db.execute(
            "UPDATE lifecycle_journals SET evidence=?,stage=3,decision_digest=? WHERE kind=35 AND operation_uuid=?",
            params![raw, digest(&raw), case.as_bytes().as_slice()],
        )
        .unwrap();
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// "Use your account's data" after the reset that ended the case, with the
/// choice still pending and a fresh current case captured from the local cause
/// that remains: admitted (before S6c it answered `PendingWork`). The replace
/// ends the current case (format/stage 3 at the replace's revision) and drops
/// the choice locally: the register returns to the actual scope at the next
/// generation, the Pin scope setting becomes a derived seed of that scope
/// (stamp zero, no intent), nothing is prepared for publication, and the case
/// that the reset ended stays as it is. The store mounts afterwards.
#[test]
fn s6c_a_replace_drops_the_pending_choice_locally() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let fresh_case;
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let retired = retired_with_scope_case(&mut store, false);
        let case = retired.built.case.as_ref().unwrap();
        let before = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert!(before.pending.is_some());
        let fresh = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert!(fresh.current);
        fresh_case = fresh.case;
        let (_, _, ended) = scope_journal(&store.db, case.case);
        let receipt = store
            .replace_local_data(store.token(), replace_op(), &BTreeSet::new())
            .unwrap();
        let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(after.pending, None);
        assert_eq!(after.desired, before.actual);
        assert_eq!(after.actual, before.actual);
        assert_eq!(after.generation.get(), before.generation.get() + 1);
        assert_eq!(Some(after.desired_revision.get()), receipt.revision);
        let setting: (String, i64, i64, Option<Vec<u8>>) = store
            .db
            .query_row(
                "SELECT text_value,stamp,adoption_state,pending_intent FROM setting_values WHERE key='PhiPinnedTabScope'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            setting,
            (
                crate::data::settings::pin_scope::name(before.actual).to_owned(),
                0,
                0,
                None
            )
        );
        assert_eq!(n(&store.db, "SELECT count(*) FROM prepared_batches"), 0);
        assert_eq!(scope_journal(&store.db, case.case).2, ended);
        let (format, stage, raw) = scope_journal(&store.db, fresh.case);
        assert_eq!((format, stage), (3, 3));
        assert_eq!(Some(ended_parts(&raw).1), receipt.revision);
        assert!(
            crate::data::scope_conversion::repair::active(&store.db)
                .unwrap()
                .is_none()
        );
    }
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        !store
            .inspect_pin_scope_repair(store.token(), fresh_case)
            .unwrap()
            .unwrap()
            .current
    );
}

/// A store of the build before slice S6c: an open case written under the
/// legacy ordinal order (a source-v2/v3 envelope, unchanged by S6c) mounts and
/// stays current; the retirement then ends it with those bytes framed
/// unchanged, and the store mounts.
#[test]
fn s6c_a_legacy_open_scope_case_mounts_unchanged_and_ends_with_its_bytes() {
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|legacy| legacy.set(true));
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let (built, source) = {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let built = build(&mut store, Obligation::OpenCase);
        let case = built.case.as_ref().unwrap().case;
        let (format, stage, source) = scope_journal(&store.db, case);
        assert!(
            source.starts_with(b"phi-pin-scope-repair-source-v2\0")
                || source.starts_with(b"phi-pin-scope-repair-source-v3\0"),
            "a legacy source"
        );
        assert_eq!((stage, format == 3 || format == 4), (1, true));
        (built, source)
    };
    let case = built.case.as_ref().unwrap().case;
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            scope_journal(&store.db, case).2,
            source,
            "mounted unchanged"
        );
        assert!(
            store
                .inspect_pin_scope_repair(store.token(), case)
                .unwrap()
                .unwrap()
                .current
        );
        stage_reset(&mut store);
        finish_ready_cleanup(&mut store, reset_op());
        let (format, stage, raw) = scope_journal(&store.db, case);
        assert_eq!((format, stage), (3, 3));
        assert_eq!(ended_parts(&raw).0, source.as_slice());
    }
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        !store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap()
            .current
    );
}

/// G4.8: the reset and account-key-removal dispatch issuers added after the
/// freeze, called with a SQLite transaction open, return `UnsupportedState`
/// from the A23 guard with no attempt, no session serial bump (an outstanding
/// reset Attempt still finishes) and no durable or clock change; once the
/// transaction ends the dispatch proceeds.
#[test]
fn accept_g4_8_reset_and_key_removal_dispatch_refuse_with_a_transaction_open() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    paired(&mut store);
    store
        .stage_sync_cleanup(
            store.token(),
            reset_op(),
            registration(),
            Mode::ResetAccount,
        )
        .unwrap();
    // An outstanding reset Attempt: the refused dispatch must not retire it.
    let outstanding = store
        .issue_cleanup_reset(store.token(), reset_op())
        .unwrap();
    let before = f.scan();
    let clock = store.control.state().unwrap();
    let serial = store.cleanup_session.serial();
    store.db.execute_batch("BEGIN").unwrap();
    let refused = store.issue_cleanup_reset(store.token(), reset_op());
    // A23 (data-schema.md): the reset issuer shares the pull/commit guard and
    // refuses before any session, journal or clock change.
    assert!(
        matches!(refused, Err(Error::UnsupportedState)),
        "reset dispatched inside a transaction: {refused:?}"
    );
    assert_eq!(store.cleanup_session.serial(), serial, "session serial");
    store.db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(f.scan(), before);
    assert_eq!(store.control.state().unwrap(), clock);
    let rejected = store
        .finish_cleanup_reset(outstanding, &Response::NotLastDevice)
        .unwrap();
    assert!(store.db.is_autocommit());
    assert_eq!(rejected.phase, Phase::Rejected);
    store
        .seal_account_deletion(store.token(), seal_op())
        .unwrap();
    let before = f.scan();
    let clock = store.control.state().unwrap();
    store.db.execute_batch("BEGIN").unwrap();
    let refused = store.issue_account_key_removal(store.token(), seal_op());
    // A23: the key-removal issuer shares the same guard.
    assert!(
        matches!(refused, Err(Error::UnsupportedState)),
        "key removal dispatched inside a transaction: {refused:?}"
    );
    store.db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(f.scan(), before);
    assert_eq!(store.control.state().unwrap(), clock);
    let a = store
        .issue_account_key_removal(store.token(), seal_op())
        .unwrap();
    assert!(store.db.is_autocommit());
    assert_eq!(a.deletion().phase, DeletionPhase::RemovalUncertain);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// G4.7: A -> B -> A account switch. A has an in-flight commit when the host
/// switches; B has the same store UUID and local IDs and its own request. A's
/// late reply delivered to B is refused without mutation, B settles its own
/// request, and A on return settles its request by exact retry. Neither
/// account's rows or requests reach the other.
#[test]
fn accept_g4_7_account_switch_settles_the_in_flight_request_with_its_owner() {
    let fa = Fixture::new_named("account-a");
    let fb = Fixture::new_named("account-b");
    let (attempt_a, journal_a, exact_a, local_a, private_a, store_a);
    {
        let mut lock = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fa.identity).unwrap();
        let mut a = Store::open(&mut control, &fa.path).unwrap();
        store_a = a.token().store;
        let (private, proof) = paired(&mut a);
        app_scope(&mut a);
        let h = drain(
            &mut a,
            &private,
            &proof,
            &[arrival(1, &pin("same-pin", "", "V", 100))],
        );
        edit(&mut a, "same-pin", 231);
        let (attempt, j) = issue(&mut a, &h, &private, 210);
        exact_a = attempt.body().to_vec();
        local_a = local(&a.db, "same-pin");
        attempt_a = attempt;
        journal_a = j;
        private_a = private;
    }
    // Switch to B: A's Store, control store and account lock are released.
    let after_b;
    {
        let mut lock = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fb.identity).unwrap();
        let mut b = Store::open(&mut control, &fb.path).unwrap();
        assert_eq!(b.token().store, store_a);
        let (private, proof) = paired(&mut b);
        app_scope(&mut b);
        let h = drain(
            &mut b,
            &private,
            &proof,
            &[arrival(1, &pin("same-pin", "", "V", 100))],
        );
        edit(&mut b, "same-pin", 232);
        assert_eq!(local(&b.db, "same-pin"), local_a);
        let (attempt_b, jb) = issue(&mut b, &h, &private, 210);
        assert_eq!(
            journal_a.artifact.record().context.batch,
            jb.artifact.record().context.batch,
            "identical batch IDs in both accounts"
        );
        assert_ne!(attempt_b.body(), exact_a.as_slice());
        let before = fb.scan();
        let late = complete(&mut b, attempt_a, &journal_a, 2, 1);
        assert!(matches!(late, Err(Error::StaleSession)), "{late:?}");
        assert_eq!(fb.scan(), before);
        assert_eq!(
            complete(&mut b, attempt_b, &jb, 2, 1).unwrap(),
            publish::Progress::Accepted
        );
        assert_eq!(titled(&b, "Accepted local title 232"), 1);
        assert_eq!(titled(&b, "Accepted local title 231"), 0);
        after_b = fb.scan();
    }
    // Back to A: its request is still outcome-unknown and retries exactly.
    let mut lock = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fa.identity).unwrap();
    let mut a = Store::open(&mut control, &fa.path).unwrap();
    assert_eq!(
        journal::read(&a.db, journal_a.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::OutcomeUnknown
    );
    assert_eq!(titled(&a, "Accepted local title 231"), 1);
    assert_eq!(titled(&a, "Accepted local title 232"), 0);
    let proof = fresh(&mut a, &private_a);
    let h = drain(&mut a, &private_a, &proof, &[]);
    let (retry, j) = issue(&mut a, &h, &private_a, 220);
    assert_eq!(retry.body(), exact_a.as_slice());
    assert_eq!(
        complete(&mut a, retry, &j, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    assert!(matches!(
        a.prepare_sync_next(
            a.token(),
            &h,
            OperationId::from_bytes([241; 16]),
            &private_a
        )
        .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(fb.scan(), after_b, "A's settlement touched B");
    drop(a);
    Store::open(&mut control, &fa.path).unwrap();
}
