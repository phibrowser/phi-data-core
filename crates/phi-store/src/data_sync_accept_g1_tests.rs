//! Independent G1 acceptance probes (P4 identity, choices, whole-scope conversion).
//! Registered as a child of the pending-scope P4 suite to reuse its fixtures.
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};

fn pin_a_signature(store: &Store<'_, '_>) -> (String, String) {
    store
        .db
        .query_row(
            "SELECT title,url FROM tab_rows WHERE local_id='pin-a'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
fn repair_rows(store: &Store<'_, '_>) -> (i64, i64) {
    let cases: i64 = store
        .db
        .query_row("SELECT count(*) FROM pin_identity_repairs", [], |r| {
            r.get(0)
        })
        .unwrap();
    let scope_cases: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap();
    (cases, scope_cases)
}
fn stage_inputs(store: &mut Store<'_, '_>, raw: &[Vec<u8>]) {
    stage_tagged(store, raw, None);
}
/// `tag` overrides the server tag of every entry (synthetic wrong-tag input).
fn stage_tagged(
    store: &mut Store<'_, '_>,
    raw: &[Vec<u8>],
    tag: Option<&str>,
) -> (
    DevicePrivateKey,
    crate::data::registration::DeviceAuthorization,
) {
    let (private, proof) = enroll(store);
    let _ = choose(store, Scope::App, 201);
    let h = sync_tests::begin(store, &private, &proof);
    let entries: Vec<_> = raw
        .iter()
        .map(|r| {
            let Some(wire::EntityKind::PinTab(pin)) = wire::PhiEntity::decode(r).unwrap().kind
            else {
                panic!("Pin")
            };
            let tag = tag.map(str::to_owned).unwrap_or_else(|| {
                phi_core::merge::client_tag_hash(&Key::from_entity(&pin).unwrap().client_tag())
            });
            let encrypted =
                phi_core::keys::seal_symmetric(r, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
                    .unwrap();
            sync_tests::entity(&tag, 1, false, &encrypted)
        })
        .collect();
    sync_tests::finish(
        store,
        &h,
        &private,
        &sync_tests::page(b"g1", false, &entries),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    (private, proof)
}

/// A27: same derived identity and signature from another unacknowledged
/// replica, with differing rank/created/source and unknown carriers, completes
/// automatically through the real follower without a repair prompt.
#[test]
fn accept_g1_p4_follower_applies_without_prompt_and_merges_nonsignature_fields() {
    for page_order_reversed in [false, true] {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let raw = change(&payload(&store), |p| {
            p.rank = Some(wire::SettingValue::string("Wq", 91));
            p.created_at_ms = 7;
            p.source = 5;
            p.unknown = vec![0x78, 61, 0x80, 0x01, 9];
        });
        // An unrelated held input under an unmapped owner rides on the same page.
        let unrelated = change(&raw, |p| {
            p.pin_uuid = "g1-unrelated".into();
            p.owner = wire::PinOwner::Profile("unmapped-owner".into());
        });
        let inputs = if page_order_reversed {
            vec![unrelated, raw.clone()]
        } else {
            vec![raw.clone(), unrelated]
        };
        stage_inputs(&mut store, &inputs);
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "reversed={page_order_reversed}: {progress:?}"
        );
        assert_eq!(repair_rows(&store), (0, 0), "no repair gate");
        let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
        let row = claim(&store, &key).expect("one live identity for the derived key");
        let (server, reconciled): (Vec<u8>, Vec<u8>) = store
            .db
            .query_row(
                "SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(server, raw, "exact incoming server bytes are retained");
        let merged = wire::PhiEntity::decode(&reconciled).unwrap();
        assert_eq!(merged.unknown, vec![0x78, 62], "entity unknown preserved");
        let Some(wire::EntityKind::PinTab(pin)) = merged.kind else {
            panic!()
        };
        assert!(
            pin.unknown
                .windows(5)
                .any(|w| w == [0x78, 61, 0x80, 0x01, 9]),
            "pin unknown preserved: {:?}",
            pin.unknown
        );
        eprintln!(
            "G1 probe merged rank={:?} created={} source={}",
            pin.rank, pin.created_at_ms, pin.source
        );
        let claims: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4 AND local_claim=?",
                [&row],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(claims, 1);
        // The unrelated held input stays parked with its own disposition.
        let parked: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(parked, 1);
        let again = store
            .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert_eq!(again, Progress::Stable);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(claim(&store, &key), Some(row));
    }
}

/// Ordinal-zero, different-signature and alias collisions must reach a durable
/// repair case through the real follower, never adoption or an SQL failure.
#[test]
fn accept_g1_failed_p4_predicates_route_to_durable_repair() {
    for case in 0..2 {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (title, url) = pin_a_signature(&store);
        let raw = change(&payload(&store), |p| match case {
            // Same canonical base identity, but the signature of pin-a, which is
            // the ordinal-1 sibling variant ("second variant" other-pin holds
            // ordinal zero). Owner policy 2026-10-30, rule (b): with several
            // local copies of the lineage, ordinal zero associates only with an
            // equal zero-variant signature, so this still needs repair. The
            // automatic fan-in witness is `accept_g1_f2_*` below.
            0 => {
                p.pin_uuid = BASE.into();
                p.title = Some(wire::SettingValue::string(title.clone(), 84));
                p.url = Some(wire::SettingValue::string(url.clone(), 84));
            }
            _ => p.title = Some(wire::SettingValue::string("different signature", 84)),
        });
        stage_inputs(&mut store, &[raw]);
        let before = images(&store);
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        eprintln!("G1 failed-predicate case {case}: {progress:?}");
        assert!(
            matches!(progress, Progress::RepairRequired { .. }),
            "case {case}: {progress:?}"
        );
        assert_eq!(images(&store), before, "case {case}: rows unchanged");
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM entity_cursors WHERE kind=4",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0,
            "case {case}: no association"
        );
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .expect("durable case");
        assert!(record.current && record.decision.is_none());
        assert_eq!(record.inputs.len(), 1, "case {case}: input retained");
        let again = store
            .follow_pin_scope_at(store.token(), 10, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert!(
            matches!(&again, Progress::RepairRequired { case, .. } if *case == record.case),
            "case {case}: {again:?}"
        );
    }
}

/// Owner policy 2026-10-30 (G1-F2): anything that can be merged automatically
/// must be; an arrival at the ordinal-zero identity during scope conversion
/// must not prompt. Rule (b): several local copies share BASE, and the arrival
/// carries the ordinal-zero variant's signature. It commits in the v9
/// conversion transaction with a named kind-31 v20 provenance entry and replays
/// identically. Rule (a) with a published source is witnessed by the two-Store
/// test in `data_sync_accept_g1_f2_tests.rs`.
#[test]
fn accept_g1_f2_ordinal_zero_scope_fan_in_matches_without_prompt() {
    {
        let rule = 2u8; // Rule (b) byte in the v20 provenance entry.
        let f = fixture();
        let template = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            payload(&Store::open(&mut control, &f.path).unwrap())
        };
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let raw = change(&template, |p| {
            p.pin_uuid = BASE.into();
            p.title = Some(wire::SettingValue::string("second variant", 84));
        });
        stage_inputs(&mut store, std::slice::from_ref(&raw));
        let generation = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap()
            .intent
            .generation
            .get();
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "rule {rule}: {progress:?}"
        );
        assert_eq!(repair_rows(&store), (0, 0), "rule {rule}: no repair gate");
        let key = Key::new(BASE.into(), wire::PinOwner::App).unwrap();
        let row = claim(&store, &key).expect("one live identity for the ordinal-zero key");
        let server: Vec<u8> = store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(server, raw, "rule {rule}: exact incoming bytes retained");
        let (format, evidence): (i64, Vec<u8>) = store
            .db
            .query_row(
                "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(format, 20, "rule {rule}: named ordinal-zero provenance");
        assert!(evidence.starts_with(b"phi-pin-scope-conversion-v20\0"));
        // Trailing entry: ... rule byte, scope generation (i64 BE).
        let n = evidence.len();
        assert_eq!(evidence[n - 9], rule, "rule {rule}");
        assert_eq!(&evidence[n - 8..], &generation.to_be_bytes());
        let after = f.scan();
        let again = store
            .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert_eq!(again, Progress::Stable);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(claim(&store, &key), Some(row));
        assert_eq!(f.scan().digest(), after.digest());
        // The recorded name is checked against full recomputation at mount.
        let mut corrupt = evidence.clone();
        corrupt[n - 9] = 3 - rule;
        let digest: [u8; 32] = Sha256::digest(&corrupt).into();
        store
            .db
            .execute(
                "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
                params![corrupt, digest.as_slice()],
            )
            .unwrap();
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "rule {rule}: a renamed rule must refuse mount"
        );
    }
}

/// Rule (a) waives signature equality only for a disclosed lineage. Here the
/// sole BASE source was never published (no accepted association), so an
/// arrival at BASE cannot prove common origin and keeps the durable repair.
#[test]
fn accept_g1_f2_unpublished_sole_source_keeps_the_ordinal_zero_prompt() {
    let f = scope_variant_fixture(false, false);
    f.connection()
        .execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
            [BASE.as_bytes()],
        )
        .unwrap();
    let f = super::super::super::seeded::with_seeds(f);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let raw = change(&payload(&store), |p| {
        p.pin_uuid = BASE.into();
        p.title = Some(wire::SettingValue::string("remote-only title", 84));
    });
    stage_inputs(&mut store, std::slice::from_ref(&raw));
    let before = images(&store);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(
        matches!(progress, Progress::RepairRequired { .. }),
        "{progress:?}"
    );
    assert_eq!(images(&store), before);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .expect("durable case");
    assert_eq!(record.inputs.len(), 1);
}

/// Owner policy 2026-10-30: an automatic ordinal-zero match is atomic with the
/// conversion across process exit and replays to the identical result.
#[test]
fn accept_g1_f2_ordinal_zero_match_survives_process_exit_and_replays_identically() {
    for phase in ["uncommitted", "committed"] {
        let f = fixture();
        let (raw, apply, before) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let raw = change(&payload(&store), |p| {
                p.pin_uuid = BASE.into();
                p.title = Some(wire::SettingValue::string("second variant", 84));
            });
            stage_inputs(&mut store, std::slice::from_ref(&raw));
            let pending = store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending
                .unwrap();
            // Byte-identical to the child's request.
            let apply = Request {
                store: store.token.store,
                operation: OperationId::from_bytes([202; 16]),
                expected_revision: None,
                command: Command::ApplyPinScope(ApplyScope {
                    transition: pending.operation,
                    desired_revision: pending.revision,
                }),
            };
            (raw, apply, f.scan())
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::pins::scope::conversion::variants::page_matches::pending::pending_scope_p4_crash_child",
                "--nocapture",
            ])
            .env("PHI_PENDING_P4_CRASH_DIR", &f.dir)
            .env("PHI_PENDING_P4_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 76 } else { 75 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before.digest());
        }
        let key = Key::new(BASE.into(), wire::PinOwner::App).unwrap();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(claim(&store, &key).is_some(), phase == "committed");
        let committed = (phase == "committed").then(|| f.scan());
        // Uncommitted: runs the conversion now. Committed: replays the receipt.
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        if let Some(committed) = committed {
            assert_eq!(f.scan().digest(), committed.digest(), "replay is a no-op");
        }
        let row = claim(&store, &key).expect("ordinal-zero claim after replay");
        let server: Vec<u8> = store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(server, raw);
        assert_eq!(repair_rows(&store), (0, 0));
        let snapshot = f.scan();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(claim(&store, &key), Some(row));
        assert_eq!(f.scan().digest(), snapshot.digest(), "{phase}");
    }
}

/// Client-tag spelling `DERIVED.to_uppercase()` while scope conversion is
/// pending. Uppercase lineages fail the native lineage guard, so arrival
/// planning never yields a Pin plaintext for this entry, in stable scope too:
/// it is invalid wire input, not an alias. Owner decision 2026-10-30: such
/// guard-rejected input must not hold the Apply gate; it stays raw and is
/// never shown. The page owner records it as reason 6 (guard-rejected), which
/// `input::complete` excludes from the required proof set.
#[test]
fn accept_g1_pending_scope_alias_collision_reaches_repair_or_named_owner() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let raw = change(&payload(&store), |p| p.pin_uuid = DERIVED.to_uppercase());
    let (private, proof) = stage_tagged(&mut store, &[raw], None);
    let held = "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=6 AND disposition=0";
    let count = |store: &Store<'_, '_>, sql: &str| -> i64 {
        store.db.query_row(sql, [], |r| r.get(0)).unwrap()
    };
    assert_eq!(count(&store, held), 1);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
        .unwrap();
    assert!(
        matches!(progress, Progress::Applied { .. }),
        "guard-rejected input must not hold the Apply gate: {progress:?}"
    );
    assert_eq!(count(&store, held), 1, "the malformed entry stays raw");
    assert_eq!(repair_rows(&store), (0, 0));
    let key = Key::new(DERIVED.to_uppercase(), wire::PinOwner::App).unwrap();
    assert_eq!(claim(&store, &key), None, "never shown");
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, Scope::App);
    assert!(state.pending.is_none());
    // The next ordinary page under the stable scope keeps it raw as well.
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"g1-after", false, &[]),
    )
    .unwrap();
    assert_eq!(count(&store, held), 1);
    assert_eq!(claim(&store, &key), None);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(count(&store, held), 1);
}

/// G1-F1 with a genuine alias (owner decision 2026-10-30): the ordinal-zero base
/// lineage `é` (NFC) and an incoming same-owner `e\u{301}` (NFD) spelling are
/// canonically equal, exactly as in stable-scope alias repair. While the choice
/// is pending the follower captures a scope repair case carrying both spellings,
/// a keep/archive decision is recorded, and the follower then applies.
#[test]
fn accept_g1_pending_scope_canonical_alias_reaches_repair_and_records_decision() {
    for keep in [false, true] {
        canonical_alias(keep, false);
    }
}

/// Continuation of the alias case through Apply. Retained source backups are
/// closed rows outside the target scope and never veto the decided alias
/// (owner decision 2026-10-30): either choice completes the conversion.
#[test]
fn accept_g1_pending_scope_canonical_alias_reaches_repair_then_applies() {
    for keep in [false, true] {
        canonical_alias(keep, true);
    }
}

fn canonical_alias(keep: bool, through_apply: bool) {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    {
        let f = scope_variant_fixture(false, false);
        let db = f.connection();
        db.execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id IN ('pin-a','other-pin')",
            ["\u{e9}".as_bytes()],
        )
        .unwrap();
        drop(db);
        let f = super::super::super::seeded::with_seeds(f);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (title, url) = pin_a_signature(&store);
        let raw = change(&payload(&store), |p| {
            p.pin_uuid = "e\u{301}".into();
            p.title = Some(wire::SettingValue::string(title.clone(), 84));
            p.url = Some(wire::SettingValue::string(url.clone(), 84));
        });
        stage_inputs(&mut store, std::slice::from_ref(&raw));
        let before = images(&store);
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        let Progress::RepairRequired { case, .. } = progress else {
            panic!("keep={keep}: alias must reach a scope repair case: {progress:?}")
        };
        assert_eq!(images(&store), before, "keep={keep}: rows unchanged");
        assert_eq!(repair_rows(&store), (0, 1));
        let inspected = store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap();
        assert!(inspected.current && inspected.decision.is_none());
        // Both spellings are retained: the local rows keep `é`, the input `e\u{301}`.
        assert_eq!(inspected.inputs.len(), 1);
        assert_eq!(inspected.inputs[0].1, raw);
        assert!(
            inspected
                .rows
                .iter()
                .any(|r| r.row.lineage.as_str() == "\u{e9}")
        );
        // Repeated follower passes report the same case without a new record.
        let again = store
            .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert!(matches!(again, Progress::RepairRequired { case: c, .. } if c == case));
        assert_eq!(repair_rows(&store), (0, 1));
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
                        action: if keep {
                            Action::KeepNew { partner: None }
                        } else {
                            Action::Archive
                        },
                    })
                    .collect(),
            }),
        };
        let recorded = store.execute_at(store.token(), &decision, date()).unwrap();
        assert!(
            matches!(recorded, Outcome::PinRepairDecisionRecorded { case: c, .. } if c == case),
            "keep={keep}: {recorded:?}"
        );
        // Local Pin commands stay refused while the choice is pending.
        let edit = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([234; 16]),
            expected_revision: None,
            command: Command::EditPin(phi_core::pins::Edit {
                id: LocalTabId::new("pin-a".into()).unwrap(),
                owner: phi_core::pins::Owner::App,
                scope_generation: inspected.pending.intent.generation,
                title: Some("local edit".into()),
                url: None,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &edit, date()).unwrap(),
            Outcome::Rejected {
                reason: Rejection::StaleScope,
                ..
            }
        ));
        assert_eq!(
            store.execute_at(store.token(), &decision, date()).unwrap(),
            recorded,
            "keep={keep}: exact decision retry is idempotent"
        );
        if !through_apply {
            return;
        }
        let applied = store
            .follow_pin_scope_at(store.token(), 2, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert!(
            matches!(applied, Progress::Applied { .. }),
            "keep={keep}: {applied:?}"
        );
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, Scope::App);
        assert!(state.pending.is_none());
        let key = Key::new("e\u{301}".into(), wire::PinOwner::App).unwrap();
        let row = claim(&store, &key).expect("the alias tuple claims the converted row");
        let server: Vec<u8> = store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(server, raw, "exact incoming bytes retained");
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0,
            "keep={keep}: the alias input landed with the conversion"
        );
        let after = images(&store);
        assert!(after.contains_key(&row));
        // Parity with stable-scope alias repair (owner decision 2026-10-31):
        // the converted ordinal-zero row is always produced, keeps the local
        // `é` spelling and is claimed by the incoming tuple; the choice only
        // adds (keep-new) or omits (archive) an extra copy.
        let spelled = |lineage: &str, owner_kind: i64| -> i64 {
            store
                .db
                .query_row(
                    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_lineage=? AND pin_owner_kind=?",
                    params![lineage.as_bytes(), owner_kind],
                    |r| r.get(0),
                )
                .unwrap()
        };
        let lineage: Vec<u8> = store
            .db
            .query_row(
                "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                [&row],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            lineage,
            "\u{e9}".as_bytes(),
            "keep={keep}: local spelling kept"
        );
        assert_eq!(
            spelled("e\u{301}", 0),
            0,
            "keep={keep}: no separate alias row"
        );
        assert_eq!(spelled("\u{e9}", 0), 1, "keep={keep}: one converted row");
        assert_eq!(
            spelled("\u{e9}", 2),
            2,
            "keep={keep}: source backups retained"
        );
        let app_rows: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        // The other source converts to its derived ordinal-one variant.
        assert_eq!(app_rows, if keep { 3 } else { 2 }, "keep={keep}");
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "keep={keep}: reopen is stable");
        assert_eq!(
            store.execute_at(store.token(), &decision, date()).unwrap(),
            recorded,
            "keep={keep}: exact decision retry is idempotent"
        );
        assert_eq!(
            store
                .follow_pin_scope_at(store.token(), 3, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Stable
        );
        assert_eq!(f.scan(), scan);
    }
}

/// Follower category: `PinInput` names held Pin input with no admissible
/// kind-34 proof (owner: page owner; resume: a page replay or a newer version
/// for that tag). Input held only by the pending choice, with its proof, is
/// never reported as `PinInput`, nor is guard-rejected (reason 6) input.
#[test]
fn accept_g1_follower_reports_pin_input_only_for_unproven_held_input() {
    use crate::data::pin_scope::follower::Dependency;
    for valid in [false, true] {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let raw = change(&payload(&store), |p| {
            // Proof-backed held input whose owner has no local binding.
            p.owner = wire::PinOwner::Profile("unmapped-owner".into());
        });
        // A server tag that does not match the payload identity can never be
        // proven: arrival planning withholds its plaintext.
        let wrong = phi_core::merge::client_tag_hash("phi-pin:other:app");
        stage_tagged(&mut store, &[raw], (!valid).then_some(wrong.as_str()));
        let proofs: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=34",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(proofs, i64::from(valid));
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        match progress {
            Progress::Waiting(w) => {
                assert_eq!(
                    w.dependencies.contains(&Dependency::PinInput),
                    !valid,
                    "valid={valid}: {w:?}"
                );
                // M4 acceptance G2.12: a reopen mid-wait reconstructs the
                // same categories from durable state alone.
                let scan = f.scan();
                drop(store);
                let mut store = Store::open(&mut control, &f.path).unwrap();
                assert_eq!(f.scan(), scan);
                let again = store
                    .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
                    .unwrap();
                let Progress::Waiting(again) = again else {
                    panic!("valid={valid}: {again:?}")
                };
                assert_eq!(again.dependencies, w.dependencies, "valid={valid}");
            }
            other => assert!(valid, "unproven input cannot apply: {other:?}"),
        }
    }
}

/// Unsupported alias shapes (owner decision 2026-10-31): two spellings of one
/// identity, an alias of an ordinal-zero row that has a split partner, an alias
/// next to the exact tuple, and an alias carrying a split reference. Each
/// becomes an owned case reported as `RepairRequired`; after the decision the
/// conversion applies without consuming the aliases, which stay held raw for
/// the stable-scope alias repair owner. Reopen is stable.
#[test]
fn accept_g1_f1_unsupported_alias_shapes_reach_an_owned_case_and_apply() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    for shape in 0..4 {
        // (base, deferred aliases, exact tuple also arrives, alias references a partner)
        let split = shape == 1;
        let (base, spellings, exact, reference): (&str, &[&str], bool, bool) = match shape {
            0 => (
                "\u{1ea1}\u{301}",
                &["a\u{323}\u{301}", "a\u{301}\u{323}"],
                false,
                false,
            ),
            1 => ("\u{e9}", &["e\u{301}"], false, false),
            2 => ("\u{e9}", &["e\u{301}"], true, false),
            _ => ("\u{e9}", &["e\u{301}"], false, true),
        };
        let f = scope_variant_fixture(false, split);
        let db = f.connection();
        db.execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id IN ('pin-a','other-pin')",
            [base.as_bytes()],
        )
        .unwrap();
        drop(db);
        let f = super::super::super::seeded::with_seeds(f);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (title, url) = pin_a_signature(&store);
        let mut raws: Vec<_> = spellings
            .iter()
            .map(|l| {
                change(&payload(&store), |p| {
                    p.pin_uuid = (*l).into();
                    p.title = Some(wire::SettingValue::string(title.clone(), 84));
                    p.url = Some(wire::SettingValue::string(url.clone(), 84));
                    if reference {
                        p.split_partner_uuid = Some(wire::SettingValue::string("absent-peer", 84));
                    }
                })
            })
            .collect();
        if exact {
            raws.push(change(&payload(&store), |p| {
                p.pin_uuid = base.into();
                p.title = Some(wire::SettingValue::string(title.clone(), 84));
                p.url = Some(wire::SettingValue::string(url.clone(), 84));
            }));
        }
        stage_inputs(&mut store, &raws);
        let held = "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0";
        let count = |store: &Store<'_, '_>, sql: &str| -> i64 {
            store.db.query_row(sql, [], |r| r.get(0)).unwrap()
        };
        assert_eq!(count(&store, held), raws.len() as i64);
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        let Progress::RepairRequired { case, .. } = progress else {
            panic!("shape={shape}: owned case expected: {progress:?}")
        };
        let inspected = store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap();
        assert_eq!(inspected.inputs.len(), raws.len(), "shape={shape}");
        let decision = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([235; 16]),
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
                        action: Action::Archive,
                    })
                    .collect(),
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &decision, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let applied = store
            .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert!(
            matches!(applied, Progress::Applied { .. }),
            "shape={shape}: {applied:?}"
        );
        let deferred: i64 = spellings
            .iter()
            .map(|l| {
                let tag = phi_core::merge::client_tag_hash(
                    &Key::new((*l).into(), wire::PinOwner::App)
                        .unwrap()
                        .client_tag(),
                );
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM unreadable_arrivals WHERE tag_hash=? AND reason=3 AND disposition=0",
                        [tag],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap()
            })
            .sum();
        assert_eq!(
            deferred,
            spellings.len() as i64,
            "shape={shape}: aliases stay held"
        );
        for l in spellings {
            let key = Key::new((*l).into(), wire::PinOwner::App).unwrap();
            assert_eq!(claim(&store, &key), None, "shape={shape}: not consumed");
        }
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "shape={shape}: reopen is stable");
        assert_eq!(
            store
                .follow_pin_scope_at(store.token(), 2, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Stable
        );
    }
}

// G1-F3: positive-ordinal P4 provenance in the pending-scope path (kind-31 v21).

const V21: &[u8] = b"phi-pin-scope-conversion-v21\0";
/// A third source Pin with its own lineage: the sole candidate of its base.
const SOLO: &str = "00000000-0000-0000-0000-000000000005";

/// One parsed v21 entry; offsets index the whole evidence for corruption.
#[derive(Debug)]
struct Named {
    start: usize,
    end: usize,
    candidate: u64,
    row: String,
    key: Vec<u8>,
    rule: u8,
    rule_at: usize,
    generation: i64,
    baseline: [u8; 32],
    baseline_at: usize,
}
fn take_u64(raw: &[u8], at: &mut usize) -> u64 {
    let v = u64::from_be_bytes(raw[*at..*at + 8].try_into().unwrap());
    *at += 8;
    v
}
fn take_field(raw: &[u8], at: &mut usize) -> Vec<u8> {
    let n = take_u64(raw, at) as usize;
    let v = raw[*at..*at + n].to_vec();
    *at += n;
    v
}
/// Independent reader of the documented v21 layout. Returns the framed inner
/// body range, the count offset and every entry; the bytes must end exactly.
fn parse_v21(raw: &[u8]) -> (std::ops::Range<usize>, usize, Vec<Named>) {
    assert!(raw.starts_with(V21));
    let mut at = V21.len();
    let n = take_u64(raw, &mut at) as usize;
    let inner = at..at + n;
    // New conversions record the A27 owner-identity order: a v22 wrapper
    // around the v9 body.
    let v22 = b"phi-pin-scope-conversion-v22\0";
    assert!(raw[inner.clone()].starts_with(v22));
    assert!(raw[inner.start + v22.len() + 8..].starts_with(b"phi-pin-scope-conversion-v9\0"));
    at += n;
    let count_at = at;
    let count = take_u64(raw, &mut at);
    let mut entries = Vec::new();
    for _ in 0..count {
        let start = at;
        let candidate = take_u64(raw, &mut at);
        let row = String::from_utf8(take_field(raw, &mut at)).unwrap();
        let key = take_field(raw, &mut at);
        let _server_id = take_field(raw, &mut at);
        at += 8 + 32; // server version, payload digest
        let rule_at = at;
        let rule = raw[at];
        at += 1;
        let generation = take_u64(raw, &mut at) as i64;
        let baseline_at = at;
        let baseline: [u8; 32] = raw[at..at + 32].try_into().unwrap();
        at += 32;
        entries.push(Named {
            start,
            end: at,
            candidate,
            row,
            key,
            rule,
            rule_at,
            generation,
            baseline,
            baseline_at,
        });
    }
    assert_eq!(at, raw.len(), "v21 has no trailing bytes");
    (inner, count_at, entries)
}
fn scope_record(store: &Store<'_, '_>) -> (i64, Vec<u8>) {
    store
        .db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
fn rewrite_scope_record(db: &Connection, raw: &[u8], format: i64) {
    let digest: [u8; 32] = Sha256::digest(raw).into();
    db.execute(
        "UPDATE lifecycle_journals SET evidence=?,decision_digest=?,format_version=? WHERE kind=31",
        params![raw, digest.as_slice(), format],
    )
    .unwrap();
    // Data ahead of the control checkpoint: mount validates the record itself.
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
}
/// SHA-256 of the projected local payload of `candidate` from the identical
/// conversion run without any input: the baseline the arrival merges into.
fn twin_baseline(candidate: u64, key: &Key, f: Fixture) -> [u8; 32] {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let row = phi_core::ids::generate_local_tab_id(store.token.store, choice.operation, candidate);
    let image = &images(&store)[row.as_str()];
    let local = crate::pin_matches::project_image(&image.original, key, None, None).unwrap();
    Sha256::digest(local.payload()).into()
}

/// G1-F3 writer: a positive-ordinal same-signature P4 match during pending
/// scope conversion is named in kind-31 v21 (rule byte 4, scope generation and
/// local baseline digest), atomically across a real process exit before and
/// after COMMIT, and replays and reopens identically.
#[test]
fn accept_g1_f3_positive_ordinal_scope_match_writes_named_v21_provenance() {
    let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
    for phase in ["uncommitted", "committed"] {
        let f = fixture();
        let (apply, generation) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let raw = payload(&store);
            let apply = stage(&mut store, &[raw]);
            let generation = store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending
                .unwrap()
                .intent
                .generation
                .get();
            (apply, generation)
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::pins::scope::conversion::variants::page_matches::pending::pending_scope_p4_crash_child",
                "--nocapture",
            ])
            .env("PHI_PENDING_P4_CRASH_DIR", &f.dir)
            .env("PHI_PENDING_P4_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 76 } else { 75 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(claim(&store, &key).is_some(), phase == "committed");
        let committed = (phase == "committed").then(|| f.scan());
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        if let Some(committed) = committed {
            assert_eq!(f.scan().digest(), committed.digest(), "replay is a no-op");
        }
        let row = claim(&store, &key).expect("positive-ordinal claim");
        let (format, evidence) = scope_record(&store);
        assert_eq!(format, 21, "{phase}: named positive-ordinal provenance");
        let (_, _, entries) = parse_v21(&evidence);
        assert_eq!(entries.len(), 1, "{phase}: {entries:?}");
        let named = &entries[0];
        assert_eq!(named.rule, 4, "{phase}");
        assert_eq!(named.row, row);
        assert_eq!(named.key, key.encode());
        assert_eq!(named.generation, generation);
        assert_eq!(
            named.baseline,
            twin_baseline(named.candidate, &key, fixture()),
            "{phase}: baseline is the projected local payload"
        );
        assert_eq!(repair_rows(&store), (0, 0));
        let snapshot = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
        assert_eq!(f.scan().digest(), snapshot.digest(), "{phase}");
    }
}

/// The pending-P4 fixture plus a sole-candidate SOLO source Pin (a copy of
/// `pin-a` in the same Space), added before the seed pass. Ordinal zero of
/// the shared lineage: `other-pin` (Spaces placed as in `fixture`).
fn solo_fixture() -> Fixture {
    let f = scope_variant_fixture_in(false, false, pin_space());
    let db = f.connection();
    db.execute(
        "UPDATE tab_rows SET pin_lineage=? WHERE local_id IN ('pin-a','other-pin')",
        [BASE.as_bytes()],
    )
    .unwrap();
    copy(&db, "solo-pin", SOLO, 7, None);
    drop(db);
    super::super::super::seeded::with_seeds(f)
}

/// Rule (a) ordinal-zero plus a positive-ordinal match in one conversion. The
/// SOLO lineage is disclosed by an explicit synthetic accepted association of
/// its source row, as in the closed-source-claim test.
fn mixed_conversion(f: &Fixture) -> (Request, Outcome) {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let derived = payload(&store);
    let solo = change(&derived, |p| {
        p.pin_uuid = SOLO.into();
        p.title = Some(wire::SettingValue::string("solo remote title", 84));
    });
    let apply = stage(&mut store, &[derived, solo]);
    let owner = crate::data::pins::wire_owner(
        &store.db,
        &phi_core::pins::Owner::Space {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new(pin_space().into()).unwrap()),
        },
    )
    .unwrap()
    .unwrap();
    let source = Key::new(SOLO.into(), owner).unwrap();
    let seed = crate::pin_matches::project_image(
        &images(&store)["solo-pin"].original,
        &source,
        None,
        None,
    )
    .unwrap();
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,owner_uuid,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,'solo-server',1,?,?,3,3,1,?,'solo-pin',0,0,0,0,0,0,0,0,0)",params![source.encode(),seed.payload(),seed.payload(),source.owner_key().as_bytes()])?;Ok(())
    }).unwrap();
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    (apply, outcome)
}

/// G1-F3 mixed record: the rule (a) ordinal-zero entry and the positive-ordinal
/// entry are named together, in candidate order, in one v21 list.
#[test]
fn accept_g1_f3_ordinal_zero_and_positive_matches_share_one_v21_list() {
    let f = solo_fixture();
    let (apply, outcome) = mixed_conversion(&f);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    let (format, evidence) = scope_record(&store);
    assert_eq!(format, 21);
    let (_, _, entries) = parse_v21(&evidence);
    assert_eq!(
        entries
            .iter()
            .map(|e| e.rule)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([1, 4]),
        "{entries:?}"
    );
    assert!(entries.windows(2).all(|w| w[0].candidate < w[1].candidate));
    for (lineage, rule) in [(SOLO, 1), (DERIVED, 4)] {
        let key = Key::new(lineage.into(), wire::PinOwner::App).unwrap();
        let named = entries.iter().find(|e| e.rule == rule).unwrap();
        assert_eq!(named.key, key.encode());
        assert_eq!(Some(named.row.clone()), claim(&store, &key));
        assert_eq!(
            named.baseline,
            twin_baseline(named.candidate, &key, solo_fixture()),
            "rule {rule}"
        );
    }
    assert_eq!(repair_rows(&store), (0, 0));
    let snapshot = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
    assert_eq!(f.scan().digest(), snapshot.digest());
}

/// G1-F3 refusals: the v21 list is only a name for the recomputed matches.
/// Each rehashed corruption refuses mount; the original then mounts again.
#[test]
fn accept_g1_f3_v21_names_are_recomputed_and_corruptions_refuse_mount() {
    let f = solo_fixture();
    let (apply, outcome) = mixed_conversion(&f);
    let (format, original) = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        scope_record(&Store::open(&mut control, &f.path).unwrap())
    };
    assert_eq!(format, 21);
    let (inner, count_at, entries) = parse_v21(&original);
    let zero = entries.iter().find(|e| e.rule == 1).unwrap();
    let positive = entries.iter().find(|e| e.rule == 4).unwrap();
    let without = |drop: &Named| {
        let mut raw = original[..drop.start].to_vec();
        raw.extend(&original[drop.end..]);
        raw[count_at..count_at + 8].copy_from_slice(&1u64.to_be_bytes());
        raw
    };
    let mut cases: Vec<(&str, Vec<u8>, i64)> = Vec::new();
    let mut raw = original.clone();
    raw[zero.rule_at] = 2;
    cases.push(("renamed ordinal-zero rule", raw, 21));
    let mut raw = original.clone();
    raw[positive.rule_at] = 3;
    cases.push(("renamed positive rule", raw, 21));
    cases.push(("dropped ordinal-zero entry", without(zero), 21));
    let mut raw = original.clone();
    raw[positive.baseline_at] ^= 1;
    cases.push(("changed positive baseline digest", raw, 21));
    let mut raw = original.clone();
    raw[zero.baseline_at] ^= 1;
    cases.push(("changed ordinal-zero baseline digest", raw, 21));
    cases.push(("v21 with only ordinal-zero entries", without(positive), 21));
    let mut raw = original.clone();
    raw.push(0);
    cases.push(("trailing byte", raw, 21));
    let (first, second) = (&entries[0], &entries[1]);
    let mut raw = original[..first.start].to_vec();
    raw.extend(&original[second.start..second.end]);
    raw.extend(&original[first.start..first.end]);
    cases.push(("entries out of candidate order", raw, 21));
    // A bare (v22-ordered) body cannot omit a recomputed ordinal-zero name.
    cases.push((
        "unwrapped v22 body with an ordinal-zero match",
        original[inner.clone()].to_vec(),
        22,
    ));
    // Every v22 record postdates v21, so the pre-v21 leniency (a v20 naming
    // only the ordinal-zero match while the positive one stays bound by the
    // body) does not apply to it. That leniency for legacy v9 records stays
    // witnessed by `pending_scope_p4_v9_proof_bytes_are_frozen`.
    let mut v20 = b"phi-pin-scope-conversion-v20\0".to_vec();
    v20.extend((inner.len() as u64).to_be_bytes());
    v20.extend(&original[inner.clone()]);
    v20.extend(1u64.to_be_bytes());
    v20.extend(&original[zero.start..zero.baseline_at]);
    cases.push(("pre-v21 v20 shape around a v22 body", v20, 20));
    for (case, raw, format) in cases {
        rewrite_scope_record(&f.connection(), &raw, format);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        assert!(
            matches!(
                Store::open(&mut control, &f.path).err(),
                Some(Error::InvalidData)
            ),
            "{case}"
        );
    }
    rewrite_scope_record(&f.connection(), &original, 21);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
}

/// G1-F3 outer wrapper: a Space Pin lands and is remotely deleted before the
/// scope choice, so the conversion retains its unexpired terminal obligation
/// (v18). The positive-ordinal P4 match inside is named by the enclosed v21
/// body; the record mounts and replays.
#[test]
fn accept_g1_f3_v21_inside_the_v18_retained_wrapper_mounts_and_replays() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let owner = crate::data::pins::wire_owner(
        &store.db,
        &phi_core::pins::Owner::Space {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
        },
    )
    .unwrap()
    .unwrap();
    let derived = payload(&store);
    let doomed = change(&derived, |p| {
        p.pin_uuid = "00000000-0000-0000-0000-000000000009".into();
        p.owner = owner;
        p.title = Some(wire::SettingValue::string("doomed", 84));
        p.rank = Some(wire::SettingValue::string("Z", 90));
    });
    let tag = EntityKey::from_payload(&doomed).unwrap().tag().unwrap();
    for (marker, entity) in [
        (b"doomed-live".as_slice(), entry(&doomed, 1)),
        (
            b"doomed-death".as_slice(),
            sync_tests::entity(&tag, 2, true, &[]),
        ),
    ] {
        let h = sync_tests::begin(&mut store, &private, &proof);
        sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(marker, false, &[entity]),
        )
        .unwrap();
        store
            .end_sync_round(store.token(), &h, store.sync_session.observed_time())
            .unwrap();
    }
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"pending-p4", false, &[entry(&derived, 1)]),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
    let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
    let row = claim(&store, &key).expect("positive-ordinal claim");
    let (format, evidence) = scope_record(&store);
    assert_eq!(format, 18, "retained terminal wrapper");
    let outer = b"phi-pin-scope-conversion-v18\0";
    assert!(evidence.starts_with(outer));
    let n = u64::from_be_bytes(evidence[outer.len()..outer.len() + 8].try_into().unwrap());
    let body = &evidence[outer.len() + 8..outer.len() + 8 + n as usize];
    let (_, _, entries) = parse_v21(body);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rule, 4);
    assert_eq!(entries[0].row, row);
    assert_eq!(entries[0].key, key.encode());
    let snapshot = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
    assert_eq!(f.scan().digest(), snapshot.digest());
    drop(store);
    // The enclosed names are recomputed through the wrapper as well.
    let mut corrupt = evidence.clone();
    corrupt[outer.len() + 8 + entries[0].baseline_at] ^= 1;
    rewrite_scope_record(&f.connection(), &corrupt, 18);
    assert!(matches!(
        Store::open(&mut control, &f.path).err(),
        Some(Error::InvalidData)
    ));
    rewrite_scope_record(&f.connection(), &evidence, 18);
    Store::open(&mut control, &f.path).unwrap();
}
