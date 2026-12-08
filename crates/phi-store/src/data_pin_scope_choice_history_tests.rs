//! Reservations survive cancellation even when chosen rows were never created.
use super::*;
#[path = "data_pin_scope_choice_reservation_tests.rs"]
mod reservation_tests;
fn cancelled(store: &mut Store<'_, '_>) -> (Request, Outcome, OperationId, Request) {
    choose(store, Scope::App, 201);
    let record = capture(store);
    let decision_request = decide(&record, 210, true);
    let decision_result = store
        .execute_at(store.token(), &decision_request, date())
        .unwrap();
    let saved = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap()
        .decision
        .unwrap();
    let reserved = saved.plan.created()[0].clone();
    let cancel = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([203; 16]),
        expected_revision: None,
        command: Command::CancelPinScope(CancelScope {
            transition: record.pending.operation,
            desired_revision: record.pending.revision,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &cancel, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let remove = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([204; 16]),
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new("other-pin".into()).unwrap(),
            owner: Owner::Profile(LocalProfileId::new("Other".into()).unwrap()),
            scope_generation: generation,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &remove, date()).unwrap(),
        Outcome::Changed(_)
    ));
    // Synthetic later source identity; cancellation and deletion above are real
    // owners. This fixture does not claim authenticated remote input coverage.
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
            [reserved.identity.lineage.as_str().as_bytes()],
        )
        .unwrap();
    let (choice, chosen) = choose(store, Scope::App, 205);
    let apply = application(&choice, &chosen, 206);
    (decision_request, decision_result, record.case, apply)
}
pub(in crate::data::tests) fn complete_choice(store: &mut Store<'_, '_>, keep: bool) -> Request {
    let (_, _, _, mut apply) = cancelled(store);
    let next = capture(store);
    let request = decide(&next, 211, keep);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    apply.operation = OperationId::from_bytes([244; 16]);
    apply
}
#[test]
fn scope_choice_history_reserves_cancelled_new_identity_during_later_conversion() {
    for keep in [false, true] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (old_request, old_result, old_case, mut apply) = cancelled(&mut store);
        let before = images(&store);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(
                result,
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ),
            "{result:?}"
        );
        assert_eq!(images(&store), before);
        let next = capture(&mut store);
        assert_ne!(next.case, old_case);
        assert_eq!(next.contributions.len(), 1);
        let request = decide(&next, 211, keep);
        let selected = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(
            selected,
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        apply.operation = OperationId::from_bytes([244; 16]);
        let applied = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(applied, Outcome::Changed(_)), "{applied:?}");
        let old = store
            .inspect_pin_scope_repair(store.token(), old_case)
            .unwrap()
            .unwrap()
            .decision
            .unwrap();
        let new = store
            .inspect_pin_scope_repair(store.token(), next.case)
            .unwrap()
            .unwrap()
            .decision
            .unwrap();
        assert_eq!(new.plan.created().len(), usize::from(keep));
        for pin in new.plan.created() {
            assert!(
                old.plan
                    .created()
                    .iter()
                    .all(|p| !p.identity.conflicts(&pin.identity) && p.row != pin.row)
            );
        }
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT format_version FROM lifecycle_journals WHERE kind=31",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            15
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store
                .execute_at(store.token(), &old_request, date())
                .unwrap(),
            old_result
        );
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            selected
        );
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            applied
        );
        assert_eq!(f.scan(), before);
    }
}
#[test]
fn scope_choice_history_rolls_back_or_recovers_the_whole_explicit_conversion() {
    for failure in [
        Failure::PinScope(0),
        Failure::PinScope(2),
        Failure::PinScope(5),
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeRepairCompletion,
        Failure::PinScopeJournal,
        Failure::Commit,
    ] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let apply = complete_choice(&mut store, true);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{failure:?}: {result:?}"
        );
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}
#[test]
fn scope_choice_history_recovers_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = ambiguous();
        let apply = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            complete_choice(&mut store, true)
        };
        let before = f.scan();
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","data::tests::sync_tests::pin_tests::publication_tests::repair_page_tests::application_tests::scope_tests::history_tests::closed_repair_scope_crash_child","--nocapture"])
            .env("PHI_SCOPE_HISTORY_CRASH_DATA",&f.path).env("PHI_SCOPE_HISTORY_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan(), before);
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .receipt(store.token(), apply.operation)
                .unwrap()
                .is_some(),
            phase == "committed"
        );
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        let before = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), before);
    }
}

fn choice_offset(raw: &[u8]) -> usize {
    let magic = b"phi-pin-scope-conversion-v15\0";
    assert!(raw.starts_with(magic));
    let n = u64::from_be_bytes(raw[magic.len()..magic.len() + 8].try_into().unwrap()) as usize;
    let mut at = magic.len() + 8 + n;
    for _ in 0..3 {
        assert_eq!(&raw[at..at + 8], &[0; 8]);
        at += 8;
    }
    assert_eq!(u64::from_be_bytes(raw[at..at + 8].try_into().unwrap()), 1);
    at + 8
}
#[test]
fn scope_choice_history_refuses_missing_sources_choices_and_rehashed_references() {
    use sha2::{Digest, Sha256};
    for fault in 0..8 {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let apply = complete_choice(&mut store, true);
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        match fault {
            0 => {
                store.db.execute("DELETE FROM lifecycle_journals WHERE kind=36 AND expected_revision=(SELECT min(expected_revision) FROM lifecycle_journals WHERE kind=36)",[]).unwrap();
            }
            1 => {
                store.db.execute("DELETE FROM lifecycle_journals WHERE kind=35 AND expected_revision=(SELECT min(expected_revision) FROM lifecycle_journals WHERE kind=35)",[]).unwrap();
            }
            2 => {
                store.db.execute("UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=36 AND expected_revision=(SELECT min(expected_revision) FROM lifecycle_journals WHERE kind=36)",[]).unwrap();
            }
            3 => {
                store.db.execute("UPDATE lifecycle_journals SET expected_revision=expected_revision+1 WHERE kind=36 AND expected_revision=(SELECT min(expected_revision) FROM lifecycle_journals WHERE kind=36)",[]).unwrap();
            }
            _ => {
                let mut raw: Vec<u8> = store
                    .db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let at = choice_offset(&raw);
                let offset = match fault {
                    4 => at,
                    5 => at + 16,
                    6 => at + 16 + 32 + 16,
                    7 => at + 16 + 32 + 16 + 16,
                    _ => unreachable!(),
                };
                raw[offset] ^= 1;
                store
                    .db
                    .execute(
                        "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
                        params![raw, Sha256::digest(&raw).as_slice()],
                    )
                    .unwrap();
            }
        }
        let before = f.scan();
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "fault={fault}"
        );
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "fault={fault}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn scope_choice_history_keeps_the_original_cutoff_after_later_scope_choices() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let apply = complete_choice(&mut store, true);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    pair_profiles(&mut store, "account-default");
    let (choice, chosen) = choose(&mut store, Scope::Profile, 220);
    let back = application(&choice, &chosen, 221);
    let back_result = store.execute_at(store.token(), &back, date()).unwrap();
    assert!(
        matches!(back_result, Outcome::Changed(_)),
        "{back_result:?}"
    );
    // The two offline Profile clones share lineage. A synthetic local-only
    // difference makes their later App fan-in require a fresh complete decision.
    assert_eq!(store.db.execute("UPDATE tab_rows SET override_title='later distinct local data' WHERE pin_owner_kind=1 AND pin_owner_id='Other'",[]).unwrap(),1);
    choose(&mut store, Scope::App, 222);
    let later = capture(&mut store);
    let request = decide(&later, 223, false);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=36",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(
        store.execute_at(store.token(), &back, date()).unwrap(),
        back_result
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn scope_choice_history_does_not_exclude_unknown_wire_aliases_by_owner_kind() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let apply = complete_choice(&mut store, true);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let (choice, chosen) = choose(&mut store, Scope::Profile, 220);
    let back = application(&choice, &chosen, 221);
    let before = images(&store);
    let result = store.execute_at(store.token(), &back, date()).unwrap();
    assert!(
        matches!(
            result,
            Outcome::Rejected {
                reason: Rejection::ScopeApplicationBlocked,
                ..
            }
        ),
        "{result:?}"
    );
    assert_eq!(images(&store), before);
}

fn pair_profiles(
    store: &mut Store<'_, '_>,
    default_remote: &str,
) -> (
    phi_core::keys::DevicePrivateKey,
    crate::data::registration::DeviceAuthorization,
) {
    use crate::data::tests::{pairing_key_tests, pairing_preview_tests};
    use phi_core::{
        ids::ProfileUuid,
        keys::{DevicePrivateKey, SymmetricKey},
        pairing::profiles::Choice,
    };
    let (private, _, proof, ark) = pairing_preview_tests::setup_with_key(
        store,
        DevicePrivateKey::from_bytes(&[101; 32]).unwrap(),
    );
    let mut rows = Vec::new();
    let mut choices = crate::data::pairing_review::Choices::default();
    let mut native = Vec::new();
    for (local, remote, default) in [
        ("Default", default_remote, true),
        ("Other", "account-other", false),
    ] {
        if !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=?)",
                [local],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
        {
            continue;
        }
        let id = LocalProfileId::new(local.into()).unwrap();
        let remote = ProfileUuid::new(remote.into()).unwrap();
        let body = phi_core::keys::profiles::seal(
            &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
            local,
            Some(default),
            &ark,
        )
        .unwrap();
        rows.push((remote.clone(), body));
        choices.profiles.insert(id.clone(), Choice::Remote(remote));
        native.push(crate::data::pairing_review::NativeProfile {
            id,
            name: local.into(),
            device_only: false,
        });
    }
    let spaces: Vec<String> = store
        .db
        .prepare("SELECT local_id FROM spaces")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for space in spaces {
        choices.spaces.insert(
            SpaceRef::Space(LocalSpaceId::new(space).unwrap()),
            phi_core::pairing::spaces::Assignment::AddAsNew,
        );
    }
    let c =
        pairing_key_tests::confirm_registry(store, &proof, &private, &rows, 0, &native, choices);
    let operation = OperationId::from_bytes([229; 16]);
    let parent = store
        .begin_pairing_keys(store.token(), operation, &c, &private, 2)
        .unwrap();
    for i in 0..rows.len() {
        let step = parent.profile_step(i).unwrap();
        let body = &rows.iter().find(|(id, _)| id == &step.remote).unwrap().1;
        let a = store
            .issue_key_read(store.token(), step.key_operation, &proof)
            .unwrap();
        store
            .finish_key_read(
                a,
                crate::data::key_effects::ReadResult::Envelope(body),
                &private,
            )
            .unwrap();
    }
    store
        .complete_pairing(store.token(), operation, &private)
        .unwrap();
    (private, proof)
}

#[test]
fn scope_choice_history_checks_newly_mapped_aliases_without_rewriting_original_evidence() {
    let f = fixture(2);
    {
        let db = f.connection();
        db.execute("INSERT INTO spaces SELECT 'home',profile_id,'Home',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
        copy(&db, "other-pin", "other", 0, None);
        db.execute("UPDATE tab_rows SET pin_owner_id='home',space_id='home',pin_lineage=(SELECT pin_lineage FROM tab_rows WHERE local_id='pin-a'),override_title='distinct local data' WHERE local_id='other-pin'",[]).unwrap();
    }
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::Profile, 201);
    let record = capture(&mut store);
    let old_request = decide(&record, 210, true);
    let old_result = store
        .execute_at(store.token(), &old_request, date())
        .unwrap();
    let saved = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap()
        .decision
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profile_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let reserved = saved.plan.created()[0].identity.lineage.clone();
    let cancel = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([203; 16]),
        expected_revision: None,
        command: Command::CancelPinScope(CancelScope {
            transition: record.pending.operation,
            desired_revision: record.pending.revision,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &cancel, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let remove = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([204; 16]),
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new("other-pin".into()).unwrap(),
            owner: Owner::Space {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new("home".into()).unwrap()),
            },
            scope_generation: store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .generation,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &remove, date()).unwrap(),
        Outcome::Changed(_)
    ));
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
            [reserved.as_str().as_bytes()],
        )
        .unwrap();
    let original: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap();
    // Native tags omit owner kind: Profile("app") aliases App. The original
    // choice was genuinely unmapped; the real pairing owner now reveals it.
    pair_profiles(&mut store, "app");
    let (choice, chosen) = choose(&mut store, Scope::App, 205);
    let apply = application(&choice, &chosen, 206);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::ScopeApplicationBlocked,
            ..
        }
    ));
    let next = capture(&mut store);
    assert_eq!(next.contributions.len(), 1);
    let request = decide(&next, 211, true);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let mut apply = apply;
    apply.operation = OperationId::from_bytes([244; 16]);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=35 AND operation_uuid=?",
                [record.case.as_bytes().as_slice()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        original
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store
            .execute_at(store.token(), &old_request, date())
            .unwrap(),
        old_result
    );
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn scope_choice_history_reserves_superseded_choices_within_the_same_transition() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, chosen) = choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    let old_request = decide(&record, 210, true);
    let old_result = store
        .execute_at(store.token(), &old_request, date())
        .unwrap();
    let saved = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap()
        .decision
        .unwrap();
    // Synthetic later physical evidence, as in the existing source-refresh
    // tests. The desired transition and original choice remain unchanged.
    let tx = store.db.transaction().unwrap();
    tx.execute("DELETE FROM tab_assets WHERE tab_id='other-pin'", [])
        .unwrap();
    tx.execute("DELETE FROM tab_rows WHERE local_id='other-pin'", [])
        .unwrap();
    tx.execute("UPDATE store_meta SET view_revision=view_revision+1,storage_commit_sequence=storage_commit_sequence+1", []).unwrap();
    tx.execute("UPDATE tab_rows SET pin_lineage=?,revision=(SELECT view_revision FROM store_meta) WHERE local_id='pin-a'",[saved.plan.created()[0].identity.lineage.as_str().as_bytes()]).unwrap();
    tx.commit().unwrap();
    let mut apply = application(&choice, &chosen, 206);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(
        matches!(
            result,
            Outcome::Rejected {
                reason: Rejection::ScopeApplicationBlocked,
                ..
            }
        ),
        "{result:?}"
    );
    let next = capture(&mut store);
    assert_ne!(next.case, record.case);
    assert_eq!(next.pending, record.pending);
    assert_eq!(next.contributions.len(), 1);
    let request = decide(&next, 211, true);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    apply.operation = OperationId::from_bytes([244; 16]);
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store
            .execute_at(store.token(), &old_request, date())
            .unwrap(),
        old_result
    );
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}
