//! M4 acceptance G5.4 (repair- and claim-heavy conversion cost) and the G2.15
//! repair-prompt witnesses. Registered under the pending-scope P4 suite to
//! reuse its Space-scope variant fixture, page staging and Pin payloads.
use super::*;
use crate::data::pin_scope::follower::{self, Dependency, Progress, Trigger};

/// Lineage groups of two Space copies each (work and home): 100 Pins.
const GROUPS: usize = 50;

/// The pending-P4 fixture (`pin-a` and `other-pin` sharing BASE, placed as in
/// `fixture` so `other-pin` wins ordinal zero under the active order) plus 49
/// more groups shaped the same way, before the seed pass: each `-b` copy sits
/// with `other-pin` and wins its group's ordinal zero.
fn heavy_fixture() -> Fixture {
    let f = scope_variant_fixture_in(false, false, pin_space());
    let other_space = if pin_space() == "work" {
        "home"
    } else {
        "work"
    };
    let db = f.connection();
    db.execute(
        "UPDATE tab_rows SET pin_lineage=? WHERE local_id IN ('pin-a','other-pin')",
        [BASE.as_bytes()],
    )
    .unwrap();
    for i in 1..GROUPS {
        let lineage = format!("00000000-0000-0000-0001-{i:012}");
        let (a, b) = (format!("heavy-{i}-a"), format!("heavy-{i}-b"));
        copy(&db, &a, &lineage, i as i64, None);
        copy(&db, &b, &format!("{lineage}-pending"), i as i64, None);
        let title = format!("second variant {i}");
        let mut value = intents(&db);
        value.edit(Field::Title, title.clone(), 81, None).unwrap();
        db.execute(
            "UPDATE tab_rows SET space_id=?5,pin_owner_id=?5,pin_lineage=?1,title=?2,content_stamp=81,content_intent=?3 WHERE local_id=?4",
            params![lineage.as_bytes(), title, ContentIntentValue(value), b, other_space],
        )
        .unwrap();
    }
    let pins: i64 = db
        .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(pins, 2 * GROUPS as i64);
    drop(db);
    super::super::super::seeded::with_seeds(f)
}

/// The converted App targets of [`heavy_fixture`] from an identical twin
/// conversion without input: `(lineage, title, url, ordinal_zero)`. The twin
/// is enrolled like the real conversion, so it records the same Space
/// bindings and therefore the same A27 ordinal order.
fn heavy_targets() -> Vec<(String, String, String, bool)> {
    let f = heavy_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    enroll(&mut store);
    let bases: std::collections::BTreeSet<Vec<u8>> = store
        .db
        .prepare("SELECT DISTINCT pin_lineage FROM tab_rows WHERE row_kind=3")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let targets: Vec<(String, String, String, bool)> = store
        .db
        .prepare("SELECT pin_lineage,title,url FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_dormant=0 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .map(|(lineage, title, url)| {
            let zero = bases.contains(&lineage);
            (String::from_utf8(lineage).unwrap(), title, url, zero)
        })
        .collect();
    assert_eq!(targets.len(), 2 * GROUPS);
    assert_eq!(targets.iter().filter(|t| t.3).count(), GROUPS);
    assert!(targets.iter().any(|t| t.0 == DERIVED));
    targets
}

fn arrival(store: &Store<'_, '_>, lineage: &str, title: &str, url: &str) -> Vec<u8> {
    change(&payload(store), |p| {
        p.pin_uuid = lineage.into();
        p.title = Some(wire::SettingValue::string(title, 84));
        p.url = Some(wire::SettingValue::string(url, 84));
    })
}

/// SQLite VM steps and rows changed by `run` (as in the budget suite).
fn counted<'a, 'b, T>(
    store: &mut Store<'a, 'b>,
    run: impl FnOnce(&mut Store<'a, 'b>) -> T,
) -> (T, u64, u64) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    let steps = Arc::new(AtomicU64::new(0));
    let hook = steps.clone();
    store
        .db
        .progress_handler(
            1,
            Some(move || {
                hook.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )
        .unwrap();
    let changes = store.db.total_changes();
    let value = run(store);
    store.db.progress_handler(0, None::<fn() -> bool>).unwrap();
    (
        value,
        steps.load(Ordering::Relaxed),
        store.db.total_changes() - changes,
    )
}

#[derive(Debug)]
struct HeavyCost {
    apply_steps: u64,
    apply_rows_changed: u64,
    kind31_format: i64,
    latest_proof_bytes: i64,
    case_bytes: i64,
    claims: i64,
}

fn journal_bytes(store: &Store<'_, '_>, kind: i64) -> i64 {
    store
        .db
        .query_row(
            "SELECT COALESCE(sum(length(evidence)),0) FROM lifecycle_journals WHERE kind=?",
            [kind],
            |r| r.get(0),
        )
        .unwrap()
}

/// Runs the 100-Pin Space -> App conversion of [`heavy_fixture`] with
/// `arrivals` held by the pending choice. With `decide`, the follower must
/// first report one coupled case; every contribution then gets `KeepNew`.
/// The Apply itself is counted.
fn heavy_conversion(conflicting: bool) -> HeavyCost {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    let clock = std::time::Instant::now();
    let lap = |what: &str| {
        eprintln!(
            "M4_HEAVY_MS {what} {:.0}",
            clock.elapsed().as_secs_f64() * 1000.0
        )
    };
    let targets = heavy_targets();
    lap("twin");
    let f = heavy_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let raws: Vec<Vec<u8>> = targets
        .iter()
        .filter(|t| !(conflicting && t.3))
        .map(|(lineage, title, url, _)| {
            if conflicting {
                arrival(&store, lineage, &format!("remote conflict {lineage}"), url)
            } else {
                arrival(&store, lineage, title, url)
            }
        })
        .collect();
    assert_eq!(raws.len(), if conflicting { GROUPS } else { 2 * GROUPS });
    let apply = stage(&mut store, &raws);
    lap("staged");
    if conflicting {
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        lap("follow");
        let Progress::RepairRequired { case, .. } = progress else {
            panic!("half the Pins need explicit choices: {progress:?}")
        };
        let inspected = store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap();
        lap("inspect");
        assert_eq!(inspected.inputs.len(), GROUPS, "every conflict is retained");
        eprintln!(
            "G5.4 coupled case: {} contributions, {} members",
            inspected.contributions.len(),
            inspected.members.len()
        );
        let decision = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([233; 16]),
            expected_revision: None,
            command: Command::RecordPinRepairDecision(Decision {
                case,
                evidence_digest: inspected.digest,
                generation: inspected.pending.intent.generation,
                sources: inspected.sources.clone(),
                choices: inspected
                    .contributions
                    .iter()
                    .cloned()
                    .map(|contribution| Choice {
                        contribution,
                        action: Action::KeepNew { partner: None },
                    })
                    .collect(),
            }),
        };
        let recorded = store.execute_at(store.token(), &decision, date()).unwrap();
        lap("decision");
        assert!(
            matches!(recorded, Outcome::PinRepairDecisionRecorded { .. }),
            "{recorded:?}"
        );
    }
    let (outcome, apply_steps, apply_rows_changed) = counted(&mut store, |store| {
        store.execute_at(store.token(), &apply, date()).unwrap()
    });
    lap("apply");
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    let kind31_format: i64 = store
        .db
        .query_row(
            "SELECT format_version FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let claims: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let cost = HeavyCost {
        apply_steps,
        apply_rows_changed,
        kind31_format,
        latest_proof_bytes: journal_bytes(&store, 31),
        case_bytes: journal_bytes(&store, 35),
        claims,
    };
    eprintln!("M4_HEAVY conflicting={conflicting} {cost:?}");
    // Remount validates the whole history, and the exact Apply replays.
    let scan = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
    assert_eq!(f.scan().digest(), scan.digest());
    lap("remount and replay");
    cost
}

/// G5.4 claimed-target-heavy: every one of the 100 converted targets has a
/// same-signature arrival (50 ordinal-zero rule (b) fan-ins and 50
/// positive-ordinal matches), so the conversion claims all of them and names
/// them in one kind-31 v21 list. Bounds are the 100-Pin thresholds.
#[test]
fn accept_g15_claimed_target_heavy_conversion_stays_within_the_100_pin_bounds() {
    let cost = heavy_conversion(false);
    assert_eq!(cost.kind31_format, 21, "{cost:?}");
    assert_eq!(cost.claims, 2 * GROUPS as i64, "{cost:?}");
    assert_eq!(cost.case_bytes, 0, "no repair case: {cost:?}");
    assert!(cost.apply_steps <= 3_100_000, "{cost:?}");
    assert!(cost.apply_rows_changed <= 2_500, "{cost:?}");
    assert!(cost.latest_proof_bytes <= 1_050_000, "{cost:?}");
}

/// G5.4 repair-heavy: the 50 positive-ordinal targets each receive a
/// different-signature arrival, so half the Pins need explicit choices in one
/// coupled scope case. After a `KeepNew` decision for every contribution the
/// Apply stays within the 100-Pin bounds; the case record is bounded like a
/// proof.
#[test]
fn accept_g15_repair_heavy_conversion_stays_within_the_100_pin_bounds() {
    let cost = heavy_conversion(true);
    assert_eq!(cost.claims, GROUPS as i64, "{cost:?}");
    assert!(cost.case_bytes > 0, "{cost:?}");
    assert!(cost.apply_steps <= 3_100_000, "{cost:?}");
    assert!(cost.apply_rows_changed <= 2_500, "{cost:?}");
    assert!(cost.latest_proof_bytes <= 1_050_000, "{cost:?}");
    assert!(cost.case_bytes <= 1_050_000, "{cost:?}");
}

/// The different-signature positive-ordinal arrival of
/// `accept_g1_failed_p4_predicates_route_to_durable_repair`, staged once.
fn conflicting_case() -> (Fixture, Request) {
    let f = fixture();
    let apply = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let raw = change(&payload(&store), |p| {
            p.title = Some(wire::SettingValue::string("different signature", 84))
        });
        stage(&mut store, &[raw])
    };
    (f, apply)
}
fn scope_cases(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// The single held arrival of `conflicting_case` at `version` with `title`,
/// landed in its own sync round.
fn conflicting_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &crate::data::registration::DeviceAuthorization,
    version: u64,
    title: &str,
) {
    let raw = change(&payload(store), |p| {
        p.title = Some(wire::SettingValue::string(title, 84))
    });
    let entity = wire::PhiEntity::decode(&raw).unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = entity.kind else {
        panic!("Pin")
    };
    let tag = phi_core::merge::client_tag_hash(&Key::from_entity(&pin).unwrap().client_tag());
    let encrypted =
        phi_core::keys::seal_symmetric(&raw, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap();
    let h = sync_tests::begin(store, private, proof);
    sync_tests::finish(
        store,
        &h,
        private,
        &sync_tests::page(
            format!("pending-p4-v{version}").as_bytes(),
            false,
            &[sync_tests::entity(&tag, version, false, &encrypted)],
        ),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
}

/// The typed wait of an already reported, undecided current case: its owner
/// is the pending user decision, named by the case.
fn awaits_decision(progress: &Progress, case: OperationId) -> bool {
    matches!(
        progress,
        Progress::Waiting(w)
            if w.failure == follower::Failure::Blocked(Rejection::ScopeApplicationBlocked)
                && w.dependencies.contains(&Dependency::IdentityRepair { case: Some(case) })
    )
}

/// G2.15: a repeated Wake on an open, undecided case is idempotent. The first
/// Wake reports the case; later Wakes return the same typed wait on that case,
/// write nothing and create no second kind-35 record (review G2-F4).
#[test]
fn accept_g15_repeated_wake_on_an_open_case_is_idempotent() {
    let (f, _) = conflicting_case();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let first = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::RepairRequired { case, .. } = first else {
        panic!("{first:?}")
    };
    assert_eq!(scope_cases(&store), 1);
    let scan = f.scan();
    let wait = store
        .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(awaits_decision(&wait, case), "{wait:?}");
    for now in 2..5 {
        assert_eq!(
            store
                .follow_pin_scope_at(store.token(), now, Trigger::Wake, Some(date()))
                .unwrap(),
            wait
        );
    }
    assert_eq!(f.scan(), scan, "repeated Wakes write nothing");
    assert_eq!(scope_cases(&store), 1);
}

/// G2.15 / review G2-F4 (owner principle: never prompt the user twice for the
/// same decision). `RepairRequired` is returned only when a case is newly
/// captured; the durable kind-35 record is the "reported" marker, so a reopen
/// does not re-prompt either. Changed evidence captures a fresh linked case and
/// re-prompts exactly once; a decision clears the wait.
#[test]
fn accept_g15_open_case_is_not_re_prompted_on_every_wake() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let private = {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = enroll(&mut store);
        choose(&mut store, Scope::App, 201);
        conflicting_round(&mut store, &private, &proof, 1, "different signature");
        private
    };
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let first = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::RepairRequired {
        case: old,
        evidence_digest: old_digest,
    } = first
    else {
        panic!("{first:?}")
    };
    let scan = f.scan();
    let again = store
        .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(
        awaits_decision(&again, old),
        "the same open case is prompted again on the next Wake: {again:?}"
    );
    // Past the backoff deadline the wait is re-planned, still without a prompt.
    let later = store
        .follow_pin_scope_at(store.token(), 600_000, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(awaits_decision(&later, old), "{later:?}");
    // A reopen between Wakes does not re-prompt: the marker is durable.
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let reopened = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(awaits_decision(&reopened, old), "{reopened:?}");
    assert_eq!(f.scan(), scan, "waiting Wakes and the reopen write nothing");
    assert_eq!(scope_cases(&store), 1);
    // The host's explicit retry asks for the current state and reports it.
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
            .unwrap(),
        first
    );
    // Changed evidence: a newer version of the held arrival supersedes the case
    // with a fresh linked case, reported exactly once.
    let proof = sync_tests::fresh(&mut store, &private);
    conflicting_round(&mut store, &private, &proof, 2, "another signature");
    let fresh = store
        .follow_pin_scope_at(store.token(), 2, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::RepairRequired {
        case,
        evidence_digest,
    } = fresh
    else {
        panic!("changed evidence must re-prompt once: {fresh:?}")
    };
    assert_ne!(case, old);
    assert_ne!(evidence_digest, old_digest);
    assert_eq!(scope_cases(&store), 2);
    let scan = f.scan();
    let wait = store
        .follow_pin_scope_at(store.token(), 3, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(awaits_decision(&wait, case), "{wait:?}");
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let wait = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(awaits_decision(&wait, case), "{wait:?}");
    assert_eq!(f.scan(), scan);
    // A decision clears the wait: the next Wake applies without a prompt.
    let inspected = store
        .inspect_pin_scope_repair(store.token(), case)
        .unwrap()
        .unwrap();
    let decision = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([235; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case,
            evidence_digest,
            generation: inspected.pending.intent.generation,
            sources: inspected.sources.clone(),
            choices: inspected
                .contributions
                .iter()
                .cloned()
                .map(|contribution| Choice {
                    contribution,
                    action: Action::KeepNew { partner: None },
                })
                .collect(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &decision, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let applied = store
        .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(applied, Progress::Applied { .. }), "{applied:?}");
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 2, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Stable
    );
}

// G1.10: positive-ordinal same-signature arrivals onto reserved or deleted
// targets, on the stable-scope Store page path.

mod targets {
    use super::*;
    use crate::data::sync::{
        self, journal,
        publish::{self, Preparation},
    };
    use phi_core::{ids::BatchId, projection::Kind};

    fn acknowledge(
        store: &mut Store<'_, '_>,
        prepared: publish::Prepared,
        private: &DevicePrivateKey,
        batch: BatchId,
    ) {
        use crate::data::tests::sync_tests::{bytes, int};
        let attempt = store
            .issue_sync_commit(store.token(), prepared, private)
            .unwrap();
        let j = journal::read(&store.db, batch).unwrap().unwrap();
        let entries: Vec<u8> = j
            .artifact
            .record()
            .entries
            .iter()
            .flat_map(|e| {
                let id = e
                    .snapshot
                    .base_server_id
                    .clone()
                    .unwrap_or_else(|| format!("server-{}", e.snapshot.key.tag().unwrap()));
                [
                    vec![11],
                    int(2, 1),
                    bytes(3, id.as_bytes()),
                    int(6, e.snapshot.base_server_version as u64 + 1),
                    vec![12],
                ]
                .concat()
            })
            .collect();
        store
            .finish_sync_commit(
                attempt,
                sync::HttpResponse {
                    headers: &[],
                    received: sync::ReceivedAt {
                        wall_ms: 1000,
                        monotonic_ms: store.sync_session.observed_time(),
                    },
                    status: 200,
                    body: &[bytes(1, &entries), int(4, 0), bytes(6, b"birthday")].concat(),
                },
            )
            .unwrap();
    }

    /// Prepares requests in one drained round, acknowledging every non-Pin
    /// request, until the first Pin request is prepared. Returns it unsent.
    fn prepare_first_pin(
        store: &mut Store<'_, '_>,
        private: &DevicePrivateKey,
        proof: &crate::data::registration::DeviceAuthorization,
    ) -> (publish::Prepared, BatchId) {
        let mut h = sync_tests::begin(store, private, proof);
        sync_tests::finish(store, &h, private, &sync_tests::page(b"g1-10", false, &[])).unwrap();
        for operation in 150..200u8 {
            let batch = BatchId::from_bytes([operation; 16]);
            match store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([operation; 16]),
                    private,
                )
                .unwrap()
            {
                Preparation::Ready(p) => {
                    let j = journal::read(&store.db, batch).unwrap().unwrap();
                    if j.artifact
                        .record()
                        .entries
                        .iter()
                        .any(|e| e.snapshot.key.kind == Kind::Pin)
                    {
                        return (p, batch);
                    }
                    acknowledge(store, p, private, batch);
                }
                Preparation::Blocked(publish::Block::MetadataPending) => {
                    store.materialize_sync_spaces(store.token(), &h, 0).unwrap();
                }
                Preparation::ObserveProfiles(a) => {
                    let profiles: Vec<String> = store
                        .db
                        .prepare("SELECT local_id FROM profiles ORDER BY local_id")
                        .unwrap()
                        .query_map([], |r| r.get(0))
                        .unwrap()
                        .map(Result::unwrap)
                        .collect();
                    store
                        .finish_sync_profile_inventory(
                            a,
                            crate::data::pairing_review::InventoryResult::Observed(
                                profiles
                                    .into_iter()
                                    .map(|id| crate::data::pairing_review::NativeProfile {
                                        name: id.clone(),
                                        id: LocalProfileId::new(id).unwrap(),
                                        device_only: false,
                                    })
                                    .collect(),
                            ),
                        )
                        .unwrap();
                }
                Preparation::Blocked(publish::Block::PinScope) => {
                    // A dependency ACK lands; Pins publish from a fresh round.
                    h = sync_tests::begin(store, private, proof);
                    sync_tests::finish(
                        store,
                        &h,
                        private,
                        &sync_tests::page(&[b'r', operation], false, &[]),
                    )
                    .unwrap();
                }
                other => panic!("first Pin publication: {other:?}"),
            }
        }
        panic!("no Pin request")
    }

    fn target_cursor(store: &Store<'_, '_>, key: &Key) -> Option<(Option<String>, Option<i64>)> {
        store
            .db
            .query_row(
                "SELECT local_claim,server_version FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap()
    }
    fn held(store: &Store<'_, '_>) -> Vec<(i64, i64)> {
        store
            .db
            .prepare("SELECT reason,disposition FROM unreadable_arrivals WHERE inferred_kind=4")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// M4 acceptance G1.10 on the Store page path. After an offline
    /// Space -> App conversion, the ordinal-one row owns its derived App
    /// identity locally. A same-signature arrival at that identity would match
    /// it automatically (`derived_scope_arrival_matches_existing_row_*`).
    /// Here the target is first (a) reserved by the row's prepared but unsent
    /// first publication, (b) reserved by that request dispatched with a lost
    /// reply (unknown outcome, recovered on a new mount), or (c) tombstoned
    /// locally by deleting the never-published row. In each case the arrival
    /// is not associated: the cursor keeps its local reservation (server
    /// version 0) or deletion history, no kind-32 match or claim is written,
    /// rows are unchanged, and the input stays held raw (ledger reason 3,
    /// disposition 0) for the request owner, across a remount. No typed P4
    /// reason or repair case is surfaced for these holds.
    #[test]
    fn accept_g1_positive_ordinal_arrival_onto_a_reserved_or_tombstoned_target_is_not_matched() {
        for case in ["unsent request", "uncertain request", "local deletion"] {
            let f = offline_app_variant(true);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let origin = crate::data::pin_allocation::scope_origins(&store.db)
                .unwrap()
                .remove(0);
            let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
            let raw = incoming(&store, &origin);
            let (private, proof) = enroll(&mut store);
            match case {
                "unsent request" => {
                    let (_unsent, batch) = prepare_first_pin(&mut store, &private, &proof);
                    let j = journal::read(&store.db, batch).unwrap().unwrap();
                    assert!(
                        j.artifact
                            .record()
                            .entries
                            .iter()
                            .any(|e| e.snapshot.key.identity == key.encode()),
                        "the request carries the derived identity"
                    );
                }
                "uncertain request" => {
                    let (prepared, _) = prepare_first_pin(&mut store, &private, &proof);
                    drop(
                        store
                            .issue_sync_commit(store.token(), prepared, &private)
                            .unwrap(),
                    );
                    drop(store);
                    store = Store::open(&mut control, &f.path).unwrap();
                }
                _ => {
                    let generation = store
                        .inspect_pin_scope(store.token())
                        .unwrap()
                        .unwrap()
                        .generation;
                    let request = Request {
                        store: store.token.store,
                        operation: OperationId::from_bytes([240; 16]),
                        expected_revision: None,
                        command: Command::DeletePin(phi_core::pins::Delete {
                            only_this_pane: false,
                            id: origin.row.clone(),
                            owner: phi_core::pins::Owner::App,
                            scope_generation: generation,
                        }),
                    };
                    let done = store.execute_at(store.token(), &request, date()).unwrap();
                    assert!(matches!(done, Outcome::Changed(_)), "{case}: {done:?}");
                }
            }
            let proof = sync_tests::fresh(&mut store, &private);
            let reserved = target_cursor(&store, &key);
            let expected_claim = (case != "local deletion").then(|| origin.row.as_str().to_owned());
            assert_eq!(reserved, Some((expected_claim, Some(0))), "{case}");
            let before = images(&store);
            let h = sync_tests::begin(&mut store, &private, &proof);
            sync_tests::finish(
                &mut store,
                &h,
                &private,
                &sync_tests::page(b"g1-10-arrival", false, &[entry(&raw, 1)]),
            )
            .unwrap();
            for remounted in [false, true] {
                if remounted {
                    drop(store);
                    store = Store::open(&mut control, &f.path).unwrap();
                }
                let ctx = format!("{case} remounted={remounted}");
                assert_eq!(
                    target_cursor(&store, &key),
                    reserved,
                    "{ctx}: no association"
                );
                assert_eq!(count(&store), 0, "{ctx}: no automatic match");
                assert_eq!(images(&store), before, "{ctx}: rows unchanged");
                assert_eq!(held(&store), vec![(3, 0)], "{ctx}: input retained raw");
                assert!(
                    crate::pin_repairs::pending_in_view(&store.db)
                        .unwrap()
                        .is_empty(),
                    "{ctx}"
                );
            }
        }
    }
}
