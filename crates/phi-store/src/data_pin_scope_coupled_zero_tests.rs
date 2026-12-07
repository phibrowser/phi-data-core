//! Kind-35 v5 (2026-11-03): the explicit-repair (v16/v17) path evaluates the
//! v9 ordinal-zero rules. Only failing components and their closure stay in
//! the case; admitted ordinal-zero and positive matches merge automatically
//! and are named in a v20/v21 wrapper around the v16/v17 body. Legacy v4 cases
//! keep their recorded meaning. Registered under the pending-scope P4 suite to
//! reuse its fixtures.
use super::*;
use phi_core::pins::scope::repair::{Action, Choice, Decision};

const V20: &[u8] = b"phi-pin-scope-conversion-v20\0";
const V21: &[u8] = b"phi-pin-scope-conversion-v21\0";
const V16: &[u8] = b"phi-pin-scope-conversion-v16\0";
const SOURCE_V4: &[u8] = b"phi-pin-scope-repair-source-v4\0";
const SOURCE_V5: &[u8] = b"phi-pin-scope-repair-source-v5\0";
const THIRD: &str = "00000000-0000-0000-0000-000000000007";

fn legacy(on: bool) {
    crate::data::tests::LEGACY_COUPLED_POLICY.with(|p| p.set(on));
}
const SOURCE_V6: &[u8] = b"phi-pin-scope-repair-source-v6\0";
const V22: &[u8] = b"phi-pin-scope-conversion-v22\0";
/// Forces the legacy writer order (kind-35 v5, no kind-31 v22) for the rest
/// of this test thread; fixtures follow it (see `fixture`).
fn legacy_writer_order() {
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
}
/// Pending kind-35 format and magic of a new coupled automatic capture under
/// the active order: v6 (format 7) or, under the legacy writer, v5 (format 6).
fn coupled_source() -> (i64, &'static [u8]) {
    if legacy_order() {
        (6, SOURCE_V5)
    } else {
        (7, SOURCE_V6)
    }
}
/// Journal format of a v16/v17 Apply with nothing named: bare under the
/// legacy writer, the v22 wrapper otherwise.
fn bare_format(version: i64) -> i64 {
    if legacy_order() { version } else { 22 }
}
/// The body inside an optional v22 wrapper. The wrapper is present exactly
/// when the active order is the owner-identity order.
fn ordered(raw: &[u8]) -> &[u8] {
    if legacy_order() {
        assert!(!raw.starts_with(V22));
        return raw;
    }
    assert!(raw.starts_with(V22), "v22 wrapper");
    let n = u64::from_be_bytes(raw[V22.len()..V22.len() + 8].try_into().unwrap()) as usize;
    let body = &raw[V22.len() + 8..];
    assert_eq!(body.len(), n, "one framed body, no other field");
    body
}
pub(in crate::data::tests) fn decide(
    store: &Store<'_, '_>,
    record: &pin_scope::RepairInspection,
    operation: u8,
    keep: bool,
) -> Request {
    Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case: record.case,
            evidence_digest: record.digest,
            generation: record.pending.intent.generation,
            sources: record.sources.clone(),
            choices: record
                .contributions
                .iter()
                .map(|contribution| Choice {
                    contribution: contribution.clone(),
                    action: if keep {
                        Action::KeepNew {
                            partner: record
                                .rows
                                .iter()
                                .find(|r| r.row.id == contribution.source)
                                .and_then(|r| r.row.split_partner.as_ref())
                                .and_then(|id| {
                                    record.contributions.iter().find(|c| &c.source == id)
                                })
                                .cloned(),
                        }
                    } else {
                        Action::Archive
                    },
                })
                .collect(),
        }),
    }
}
fn sources(record: &pin_scope::RepairInspection) -> std::collections::BTreeSet<String> {
    record
        .contributions
        .iter()
        .map(|c| c.source.as_str().to_owned())
        .collect()
}
/// Latest kind-35 row: (format_version, evidence).
fn case_row(store: &Store<'_, '_>) -> (i64, Vec<u8>) {
    store
        .db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=35 ORDER BY expected_revision DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
fn cases(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
/// The latest kind-31 record: (format_version, evidence).
fn scope_record(store: &Store<'_, '_>) -> (i64, Vec<u8>) {
    store
        .db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
fn assets(store: &Store<'_, '_>, row: &str) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_assets WHERE tab_id=?",
            [row],
            |r| r.get(0),
        )
        .unwrap()
}
fn app_pins(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_dormant=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// One parsed v20/v21 entry; offsets index the whole evidence.
#[derive(Debug)]
struct Named {
    start: usize,
    end: usize,
    key: Vec<u8>,
    row: String,
    rule: u8,
    rule_at: usize,
    baseline_at: Option<usize>,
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
/// Independent reader of the documented v20/v21 wrapper layout. Returns the
/// framed inner body range, the count offset and every entry.
fn parse(raw: &[u8]) -> (std::ops::Range<usize>, usize, Vec<Named>) {
    let v21 = raw.starts_with(V21);
    assert!(v21 || raw.starts_with(V20));
    let mut at = V20.len();
    let n = take_u64(raw, &mut at) as usize;
    let inner = at..at + n;
    at += n;
    let count_at = at;
    let mut entries = Vec::new();
    for _ in 0..take_u64(raw, &mut at) {
        let start = at;
        let _candidate = take_u64(raw, &mut at);
        let row = String::from_utf8(take_field(raw, &mut at)).unwrap();
        let key = take_field(raw, &mut at);
        let _server = take_field(raw, &mut at);
        at += 8 + 32;
        let rule_at = at;
        let rule = raw[at];
        at += 1 + 8;
        let baseline_at = v21.then_some(at);
        if v21 {
            at += 32;
        }
        entries.push(Named {
            start,
            end: at,
            key,
            row,
            rule,
            rule_at,
            baseline_at,
        });
    }
    assert_eq!(at, raw.len(), "the wrapper ends exactly");
    (inner, count_at, entries)
}
/// Rewrite the kind-31 record and keep the kind-35 terminal digest of the
/// completed case consistent with it, so mount reaches name recomputation.
fn rewrite(db: &Connection, raw: &[u8], format: i64) {
    let digest: [u8; 32] = Sha256::digest(raw).into();
    assert_eq!(
        db.execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=?,format_version=? WHERE kind=31 AND operation_uuid=(SELECT operation_uuid FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1)",
            params![raw, digest.as_slice(), format],
        )
        .unwrap(),
        1
    );
    let mut case: Vec<u8> = db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=35 AND stage=2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let n = case.len();
    case[n - 32..].copy_from_slice(&digest);
    let case_digest: [u8; 32] = Sha256::digest(&case).into();
    db.execute(
        "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=35 AND stage=2",
        params![case, case_digest.as_slice()],
    )
    .unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
}
fn wrap(magic: &[u8], inner: &[u8], entries: &[&[u8]]) -> Vec<u8> {
    let mut out = magic.to_vec();
    out.extend((inner.len() as u64).to_be_bytes());
    out.extend(inner);
    out.extend((entries.len() as u64).to_be_bytes());
    for e in entries {
        out.extend(*e);
    }
    out
}

/// The zero variant (`other-pin`, "second variant") meets a signature-equal
/// arrival at BASE (rule (b)); its positive sibling (`pin-a`) meets a
/// mismatched arrival at DERIVED.
pub(in crate::data::tests) fn sibling_inputs(store: &Store<'_, '_>) -> Vec<Vec<u8>> {
    let derived = payload(store);
    let zero = change(&derived, |p| {
        p.pin_uuid = BASE.into();
        p.title = Some(wire::SettingValue::string("second variant", 84));
    });
    let bad = change(&derived, |p| {
        p.title = Some(wire::SettingValue::string("Different signature", 84))
    });
    vec![zero, bad]
}

/// Closure and label: the case lists only the failing positive sibling. The
/// zero variant merges under rule (b); the provenance keeps rule (b) although
/// `without` removes the selected sibling (this needs the complete-list label).
/// Ordinal zero: `other-pin` (see `fixture`). Runs as kind-35 v6 and, under
/// the legacy writer, as v5.
#[test]
fn coupled_zero_v5_selected_sibling_keeps_rule_b_and_only_the_failing_variant_is_prompted() {
    selected_sibling();
}
#[test]
fn coupled_zero_v5_selected_sibling_under_the_legacy_writer_order() {
    legacy_writer_order();
    selected_sibling();
}
fn selected_sibling() {
    for keep in [false, true] {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let inputs = sibling_inputs(&store);
        let apply = stage(&mut store, &inputs);
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert_eq!(sources(&record), ["pin-a".to_owned()].into());
        assert_eq!(record.inputs.len(), 2);
        let (format, raw) = case_row(&store);
        assert_eq!(format, coupled_source().0);
        assert!(raw.starts_with(coupled_source().1));
        let choice = decide(&store, &record, 210, keep);
        let chosen = store.execute_at(store.token(), &choice, date()).unwrap();
        assert!(matches!(chosen, Outcome::PinRepairDecisionRecorded { .. }));
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        let base = Key::new(BASE.into(), wire::PinOwner::App).unwrap();
        let derived = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
        let merged = claim(&store, &base).expect("rule (b) merge");
        let independent = claim(&store, &derived).expect("independent remote row");
        assert_eq!(
            assets(&store, &merged),
            assets(&store, "other-pin"),
            "the converted zero variant owns the arrival"
        );
        assert!(assets(&store, &merged) > 0);
        assert_eq!(assets(&store, &independent), 0);
        assert_eq!(app_pins(&store), if keep { 3 } else { 2 }, "no duplicate");
        let (format, evidence) = scope_record(&store);
        assert_eq!(format, 20, "keep={keep}: v20 around v16");
        let (inner, _, entries) = parse(&evidence);
        assert!(ordered(&evidence[inner]).starts_with(V16));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].rule, 2, "rule (b), not (a)");
        assert_eq!(entries[0].key, base.encode());
        assert_eq!(entries[0].row, merged);
        let after = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), after);
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
        assert_eq!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            chosen
        );
        assert_eq!(f.scan(), after);
    }
}

/// Closure: a split pair whose ordinal-zero side would match alone (rule (b))
/// stays whole in the case when its partner fails; nothing is named.
/// Ordinal zero: `other-pin`/`peer-b` (see `fixture`). Runs as kind-35 v6
/// and, under the legacy writer, as v5.
#[test]
fn coupled_zero_v5_split_pair_with_one_failing_side_stays_whole_in_the_case() {
    split_pair();
}
#[test]
fn coupled_zero_v5_split_pair_under_the_legacy_writer_order() {
    legacy_writer_order();
    split_pair();
}
fn split_pair() {
    let f = fixture_with_split(true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let derived = payload(&store);
    let zero = change(&derived, |p| {
        p.pin_uuid = BASE.into();
        p.title = Some(wire::SettingValue::string("second variant", 84));
        p.split_partner_uuid = Some(wire::SettingValue::string("lineage", 84));
    });
    let peer = change(&derived, |p| {
        p.pin_uuid = "lineage".into();
        p.title = Some(wire::SettingValue::string("Bad peer", 84));
        p.split_partner_uuid = Some(wire::SettingValue::string(BASE, 84));
    });
    let apply = stage(&mut store, &[zero, peer]);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_eq!(
        sources(&record),
        ["other-pin".to_owned(), "peer-b".to_owned()].into()
    );
    assert_eq!(case_row(&store).0, coupled_source().0);
    let choice = decide(&store, &record, 210, false);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    for lineage in [BASE, "lineage"] {
        let row = claim(
            &store,
            &Key::new(lineage.into(), wire::PinOwner::App).unwrap(),
        )
        .expect("independent remote row");
        assert_eq!(assets(&store, &row), 0, "{lineage}: not merged");
    }
    let (format, evidence) = scope_record(&store);
    assert_eq!(format, bare_format(16), "no automatic match, bare v16");
    assert!(ordered(&evidence).starts_with(V16));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
}

/// Process exit before and after the Apply COMMIT: reopen, byte-compare and
/// the same receipt.
#[test]
fn coupled_zero_v5_apply_survives_actual_process_exits() {
    for phase in ["uncommitted", "committed"] {
        let f = fixture();
        let apply = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let inputs = sibling_inputs(&store);
            let apply = stage(&mut store, &inputs);
            let record = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .unwrap();
            assert_eq!(sources(&record), ["pin-a".to_owned()].into());
            let choice = decide(&store, &record, 210, true);
            assert!(matches!(
                store.execute_at(store.token(), &choice, date()).unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            apply
        };
        let before = f.scan();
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
        let committed = (phase == "committed").then(|| f.scan());
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(outcome, Outcome::Changed(_)),
            "{phase}: {outcome:?}"
        );
        if let Some(committed) = committed {
            assert_eq!(f.scan().digest(), committed.digest(), "replay is a no-op");
        }
        let (format, evidence) = scope_record(&store);
        assert_eq!(format, 20, "{phase}");
        assert!(
            ordered(&evidence[parse(&evidence).0]).starts_with(V16),
            "{phase}: v22 inside v20"
        );
        assert_eq!(app_pins(&store), 3, "{phase}");
        let after = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan().digest(), after.digest(), "{phase}");
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
    }
}

/// v20 around v16: the name is recomputed at mount. A renamed rule, a dropped
/// entry, an unwrapped v16 body and a wrapper around a v4 case refuse mount;
/// the original then mounts and replays.
#[test]
fn coupled_zero_v20_around_v16_is_recomputed_and_tampering_refuses_mount() {
    // The same conversion decided under the legacy v4 policy: a bare v16.
    let legacy_inner = {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let inputs = sibling_inputs(&store);
        let apply = stage(&mut store, &inputs);
        legacy(true);
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        legacy(false);
        let choice = decide(&store, &record, 210, false);
        store.execute_at(store.token(), &choice, date()).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let (format, raw) = scope_record(&store);
        assert_eq!(format, 16);
        drop(store);
        (f, raw)
    };
    let f = fixture();
    let (apply, outcome) = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let inputs = sibling_inputs(&store);
        let apply = stage(&mut store, &inputs);
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        let choice = decide(&store, &record, 210, false);
        store.execute_at(store.token(), &choice, date()).unwrap();
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)));
        (apply, outcome)
    };
    let original = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let (format, raw) = scope_record(&Store::open(&mut control, &f.path).unwrap());
        assert_eq!(format, 20);
        raw
    };
    let (inner, count_at, entries) = parse(&original);
    assert_eq!(entries.len(), 1);
    let entry = &original[entries[0].start..entries[0].end];
    let mut cases: Vec<(&str, Vec<u8>, i64)> = Vec::new();
    let mut raw = original.clone();
    raw[entries[0].rule_at] = 1;
    cases.push(("renamed rule (b) as rule (a)", raw, 20));
    let mut raw = original[..count_at].to_vec();
    raw.extend(0u64.to_be_bytes());
    cases.push(("dropped entry", raw, 20));
    cases.push((
        "unwrapped v16 body",
        ordered(&original[inner.clone()]).to_vec(),
        16,
    ));
    // Kind-35 v6 (A27 order): the v22 wrapper inside the name is the order.
    // Without it the case recomputes the legacy order, which gives `pin-a`
    // ordinal zero here (Home's local ID sorts first), so the names differ.
    cases.push((
        "v22 order stripped inside the v20 name",
        wrap(V20, ordered(&original[inner.clone()]), &[entry]),
        20,
    ));
    cases.push((
        "v22 body without its v20 name",
        original[inner.clone()].to_vec(),
        22,
    ));
    // A different case policy is a different store; reusing the legacy store
    // proves a wrapper around a v4-case v16 body is refused.
    let (legacy_store, legacy_raw) = &legacy_inner;
    assert!(legacy_raw.starts_with(V16));
    let forged = wrap(V20, legacy_raw, &[entry]);
    rewrite(&legacy_store.connection(), &forged, 20);
    {
        let mut lock = locking::AccountLock::acquire(&legacy_store.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &legacy_store.identity).unwrap();
        assert!(
            matches!(
                Store::open(&mut control, &legacy_store.path).err(),
                Some(Error::InvalidData)
            ),
            "wrapper around a v4 case"
        );
    }
    rewrite(&legacy_store.connection(), legacy_raw, 16);
    {
        let mut lock = locking::AccountLock::acquire(&legacy_store.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &legacy_store.identity).unwrap();
        assert!(
            Store::open(&mut control, &legacy_store.path).is_ok(),
            "control: the v4 case record mounts after the rewrite"
        );
    }
    for (case, raw, format) in cases {
        rewrite(&f.connection(), &raw, format);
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
    rewrite(&f.connection(), &original, 20);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
}

/// The pending-P4 fixture plus a never-published sole THIRD Pin whose arrival
/// cannot satisfy rule (a): it alone needs a decision. Ordinal zero:
/// `other-pin`, placed as in `fixture` for the active order.
pub(in crate::data::tests) fn third_fixture() -> Fixture {
    let f = scope_variant_fixture_in(false, false, pin_space());
    let db = f.connection();
    db.execute(
        "UPDATE tab_rows SET pin_lineage=? WHERE local_id IN ('pin-a','other-pin')",
        [BASE.as_bytes()],
    )
    .unwrap();
    copy(&db, "third-pin", THIRD, 7, None);
    drop(db);
    super::super::super::seeded::with_seeds(f)
}
pub(in crate::data::tests) fn third_conversion(f: &Fixture) -> (Request, Outcome) {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let derived = payload(&store);
    let zero = change(&derived, |p| {
        p.pin_uuid = BASE.into();
        p.title = Some(wire::SettingValue::string("second variant", 84));
    });
    let third = change(&derived, |p| {
        p.pin_uuid = THIRD.into();
        p.title = Some(wire::SettingValue::string("foreign third", 84));
    });
    let apply = stage(&mut store, &[zero, derived, third]);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_eq!(sources(&record), ["third-pin".to_owned()].into());
    let choice = decide(&store, &record, 210, false);
    store.execute_at(store.token(), &choice, date()).unwrap();
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    (apply, outcome)
}

/// v21 around v16: positive and ordinal-zero matches share one list. A renamed
/// rule, a dropped entry, a changed baseline digest and an unwrapped body
/// refuse mount; the original then mounts and replays.
#[test]
fn coupled_zero_v21_around_v16_names_positive_and_zero_matches_and_refuses_tampering() {
    let f = third_fixture();
    let (apply, outcome) = third_conversion(&f);
    let original = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        let (format, raw) = scope_record(&store);
        assert_eq!(format, 21);
        let (_, _, entries) = parse(&raw);
        for (lineage, rule) in [(BASE, 2), (DERIVED, 4)] {
            let key = Key::new(lineage.into(), wire::PinOwner::App).unwrap();
            let named = entries.iter().find(|e| e.rule == rule).expect("named");
            assert_eq!(named.key, key.encode());
            assert_eq!(Some(named.row.clone()), claim(&store, &key));
        }
        assert_eq!(entries.len(), 2);
        let third = claim(
            &store,
            &Key::new(THIRD.into(), wire::PinOwner::App).unwrap(),
        )
        .expect("independent remote row");
        assert_eq!(assets(&store, &third), 0);
        raw
    };
    let (inner, count_at, entries) = parse(&original);
    assert!(ordered(&original[inner.clone()]).starts_with(V16));
    let zero = entries.iter().find(|e| e.rule == 2).unwrap();
    let positive = entries.iter().find(|e| e.rule == 4).unwrap();
    let without = |drop: &Named| {
        let mut raw = original[..drop.start].to_vec();
        raw.extend(&original[drop.end..]);
        raw[count_at..count_at + 8].copy_from_slice(&1u64.to_be_bytes());
        raw
    };
    let mut cases: Vec<(&str, Vec<u8>, i64)> = Vec::new();
    let mut raw = original.clone();
    raw[zero.rule_at] = 1;
    cases.push(("renamed ordinal-zero rule", raw, 21));
    cases.push(("dropped ordinal-zero entry", without(zero), 21));
    cases.push(("dropped positive entry", without(positive), 21));
    let mut raw = original.clone();
    raw[positive.baseline_at.unwrap()] ^= 1;
    cases.push(("changed positive baseline", raw, 21));
    let mut raw = original.clone();
    raw[zero.baseline_at.unwrap()] ^= 1;
    cases.push(("changed ordinal-zero baseline", raw, 21));
    cases.push((
        "unwrapped v16 body",
        ordered(&original[inner.clone()]).to_vec(),
        16,
    ));
    // The legacy order gives `pin-a` ordinal zero here: the names differ.
    let entries_raw: Vec<&[u8]> = entries.iter().map(|e| &original[e.start..e.end]).collect();
    cases.push((
        "v22 order stripped inside the v21 name",
        wrap(V21, ordered(&original[inner.clone()]), &entries_raw),
        21,
    ));
    cases.push((
        "v22 body without its v21 name",
        original[inner.clone()].to_vec(),
        22,
    ));
    for (case, raw, format) in cases {
        rewrite(&f.connection(), &raw, format);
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
    rewrite(&f.connection(), &original, 21);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let scan = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
    assert_eq!(f.scan(), scan);
}

/// What stays prompted: a never-published sole source (rule (a) disclosure)
/// and a rule (b) signature mismatch. Both are v5 cases.
#[test]
fn coupled_zero_v5_unpublished_sole_source_and_rule_b_mismatch_stay_prompted() {
    // Never-published sole source: only pin-a carries BASE.
    let f = scope_variant_fixture(false, false);
    f.connection()
        .execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
            [BASE.as_bytes()],
        )
        .unwrap();
    let f = super::super::super::seeded::with_seeds(f);
    {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let raw = change(&payload(&store), |p| {
            p.pin_uuid = BASE.into();
            p.title = Some(wire::SettingValue::string("remote-only title", 84));
        });
        let apply = stage(&mut store, std::slice::from_ref(&raw));
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .expect("prompted");
        assert_eq!(sources(&record), ["pin-a".to_owned()].into());
        assert_eq!(case_row(&store).0, coupled_source().0);
        let choice = decide(&store, &record, 210, true);
        store.execute_at(store.token(), &choice, date()).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(
            scope_record(&store).0,
            bare_format(16),
            "nothing merged automatically"
        );
    }
    // Rule (b) signature mismatch at the zero variant (`other-pin`, see
    // `fixture`).
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let raw = change(&payload(&store), |p| {
        p.pin_uuid = BASE.into();
        p.title = Some(wire::SettingValue::string("Mismatched remote", 84));
    });
    let apply = stage(&mut store, std::slice::from_ref(&raw));
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .expect("prompted");
    assert_eq!(sources(&record), ["other-pin".to_owned()].into());
    assert_eq!(case_row(&store).0, coupled_source().0);
    let choice = decide(&store, &record, 210, false);
    store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let row = claim(&store, &Key::new(BASE.into(), wire::PinOwner::App).unwrap()).unwrap();
    assert_eq!(assets(&store, &row), 0, "independent, not merged");
    assert_eq!(scope_record(&store).0, bare_format(16));
}

/// A decided v4 case is honored with its recorded semantics: every
/// ordinal-zero collision stays a choice and the arrival lands independently.
#[test]
fn coupled_zero_legacy_v4_decided_case_applies_with_the_old_semantics() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let inputs = sibling_inputs(&store);
    let apply = stage(&mut store, &inputs);
    legacy(true);
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    legacy(false);
    assert_eq!(
        sources(&record),
        ["other-pin".to_owned(), "pin-a".to_owned()].into()
    );
    let (format, raw) = case_row(&store);
    assert_eq!(format, 5);
    assert!(raw.starts_with(SOURCE_V4));
    let choice = decide(&store, &record, 210, false);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    // The current policy honors the decided v4 case instead of superseding it.
    let again = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_eq!(again.case, record.case);
    assert_eq!(cases(&store), 1);
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    let (format, evidence) = scope_record(&store);
    assert_eq!(format, 16, "bare v16, nothing named");
    assert!(evidence.starts_with(V16));
    let row = claim(&store, &Key::new(BASE.into(), wire::PinOwner::App).unwrap()).unwrap();
    assert_eq!(
        assets(&store, &row),
        0,
        "archived local copy, independent row"
    );
    assert_eq!(app_pins(&store), 2);
    let after = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), after);
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
}

/// An undecided v4 case is superseded by a v5 capture through the previous-case
/// link, or closed by the automatic v9 conversion when v9 can now proceed.
#[test]
fn coupled_zero_legacy_v4_undecided_case_is_superseded_by_v5_or_closed_by_v9() {
    superseded_v4();
}
/// The same under the legacy writer order: the superseding capture is v5.
#[test]
fn coupled_zero_legacy_v4_undecided_case_under_the_legacy_writer_order() {
    legacy_writer_order();
    superseded_v4();
}
/// A v4 case keeps the legacy order. The superseding capture is kind-35 v6
/// (v5 under the legacy writer); ordinal zero: `other-pin` (see `fixture`).
fn superseded_v4() {
    for v9 in [false, true] {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let mut inputs = sibling_inputs(&store);
        if v9 {
            inputs.truncate(1);
        }
        let apply = stage(&mut store, &inputs);
        legacy(true);
        let old = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        legacy(false);
        assert!(old.current && old.decision.is_none());
        // A v4 case keeps the legacy order: its ordinal zero is the row whose
        // Space sorts first by local ID (`home`), which holds `other-pin`
        // under the legacy writer and `pin-a` otherwise (see `fixture`).
        let legacy_zero = if legacy_order() { "other-pin" } else { "pin-a" };
        assert!(sources(&old).contains(legacy_zero), "v9={v9}");
        assert_eq!(case_row(&store).0, 5);
        if v9 {
            let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
            assert_eq!(scope_record(&store).0, 20, "automatic rule (b)");
            let stale = decide(&store, &old, 211, false);
            assert!(
                matches!(
                    store.execute_at(store.token(), &stale, date()).unwrap(),
                    Outcome::Rejected {
                        reason: Rejection::StaleRepairEvidence,
                        ..
                    }
                ),
                "the closed v4 case cannot be decided"
            );
        } else {
            let next = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .unwrap();
            assert_ne!(next.case, old.case);
            assert_eq!(sources(&next), ["pin-a".to_owned()].into());
            assert_eq!(cases(&store), 2);
            let (format, raw) = case_row(&store);
            assert_eq!(format, coupled_source().0);
            assert!(raw.starts_with(coupled_source().1));
            let stale = decide(&store, &old, 211, false);
            assert!(!matches!(
                store.execute_at(store.token(), &stale, date()).unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            let choice = decide(&store, &next, 212, false);
            assert!(matches!(
                store.execute_at(store.token(), &choice, date()).unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
            let (format, evidence) = scope_record(&store);
            assert_eq!(format, 20);
            let (inner, _, entries) = parse(&evidence);
            assert!(ordered(&evidence[inner]).starts_with(V16));
            assert_eq!(entries[0].rule, 2);
        }
        let after = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), after, "v9={v9}");
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
    }
}

/// An App Pin round trip through Space leaves an established target backup, so
/// the conversion back to App applies a v17 (retained-target) case. Its
/// rule (a) zero match and positive match share one v21 list around v17.
pub(in crate::data::tests) fn retained_conversion(f: &Fixture) -> (Request, Outcome, Key) {
    {
        let db = f.connection();
        db.execute(
            "UPDATE data_settings SET actual_pin_scope=0,desired_pin_scope=0",
            [],
        )
        .unwrap();
        db.execute("DELETE FROM tab_assets WHERE tab_id='pin-a'", [])
            .unwrap();
        db.execute("DELETE FROM tab_rows WHERE local_id='pin-a'", [])
            .unwrap();
        db.execute("UPDATE tab_rows SET pin_owner_kind=0,pin_owner_id='',profile_id=NULL,space_ref_kind=NULL,space_id=NULL WHERE local_id='other-pin'",[]).unwrap();
        db.execute("INSERT INTO spaces SELECT 'z-extra',profile_id,'Extra',color_hex,icon_name,2,2,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    }
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let original = change(&payload(&store), |p| {
        p.pin_uuid = "established-retained-target".into();
        p.title = Some(wire::SettingValue::string("Established target", 100));
    });
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"retained-zero-base", false, &[entry(&original, 1)]),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let (leave, outcome) = choose(&mut store, Scope::Space, 180);
    let leave = application(&leave, &outcome, 181);
    assert!(matches!(
        store.execute_at(store.token(), &leave, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let work: String = store.db.query_row("SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=2 AND pin_owner_id='work' AND pin_lineage=?",[BASE.as_bytes()],|r|r.get(0)).unwrap();
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let edit = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([183; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: LocalTabId::new(work).unwrap(),
            owner: Owner::Space {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
            },
            scope_generation: generation,
            title: Some("é".into()),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &edit, date()).unwrap(),
        Outcome::Changed(_)
    ));
    // A sole Space Pin created after the round trip, disclosed by an explicit
    // synthetic accepted association (as in the G1-F3 mixed witness): its
    // App ordinal-zero target has no App backup and admits rule (a).
    let work_owner = Owner::Space {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
    };
    let create = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([184; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: work_owner.clone(),
            scope_generation: generation,
            index: None,
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "solo local".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://zero.test/solo".into(),
                ),
                partner: None,
                layout: None,
            }],
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &create, date()).unwrap()
    else {
        panic!()
    };
    let solo_row = ids[0].clone();
    let lineage: Vec<u8> = store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [solo_row.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let lineage = String::from_utf8(lineage).unwrap();
    let owner = crate::data::pins::wire_owner(&store.db, &work_owner)
        .unwrap()
        .unwrap();
    let source = Key::new(lineage.clone(), owner).unwrap();
    let seed = crate::pin_matches::project_image(
        &images(&store)[solo_row.as_str()].original,
        &source,
        None,
        None,
    )
    .unwrap();
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,owner_uuid,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,'solo-server',1,?,?,3,3,1,?,?,0,0,0,0,0,0,0,0,0)",params![source.encode(),seed.payload(),seed.payload(),source.owner_key().as_bytes(),solo_row.as_str()])?;Ok(())
    }).unwrap();
    let (back, outcome) = choose(&mut store, Scope::App, 201);
    let apply = application(&back, &outcome, 202);
    let matched = payload(&store);
    let zero = change(&matched, |p| {
        p.pin_uuid = lineage.clone();
        p.title = Some(wire::SettingValue::string("solo remote title", 84));
        p.url = Some(wire::SettingValue::string("https://zero.test/solo", 84));
    });
    let updated = change(&original, |p| {
        p.title = Some(wire::SettingValue::string("Updated retained target", 300));
        p.rank = Some(wire::SettingValue::string("z", 301));
    });
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(
            b"retained-zero-update",
            false,
            &[entry(&zero, 1), entry(&matched, 1), entry(&updated, 2)],
        ),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert!(!record.retained_targets.is_empty());
    assert_eq!(case_row(&store).0, coupled_source().0);
    let choice = decide(&store, &record, 210, false);
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let result = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
    (
        apply,
        result,
        Key::new(lineage, wire::PinOwner::App).unwrap(),
    )
}

/// v21 around v17: positive and ordinal-zero names of a retained-target case
/// mount and replay; a renamed rule, a dropped entry and a changed baseline
/// refuse mount.
#[test]
fn coupled_zero_v21_around_v17_names_both_matches_and_refuses_tampering() {
    around_v17();
}
/// Legacy kind-35 v5 and v21 around a bare v17 still mount and replay under
/// the legacy order.
#[test]
fn coupled_zero_v21_around_v17_under_the_legacy_writer_order() {
    legacy_writer_order();
    around_v17();
}
/// Ordinal zero of the shared lineage: `other-pin` (see `fixture`).
fn around_v17() {
    let f = fixture();
    let (apply, outcome, solo) = retained_conversion(&f);
    let original = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        let established =
            Key::new("established-retained-target".into(), wire::PinOwner::App).unwrap();
        assert!(
            claim(&store, &established).is_some(),
            "existing claim retained"
        );
        let (format, raw) = scope_record(&store);
        assert_eq!(format, 21);
        let (inner, _, entries) = parse(&raw);
        assert!(ordered(&raw[inner]).starts_with(b"phi-pin-scope-conversion-v17\0"));
        assert_eq!(entries.len(), 2, "{entries:?}");
        for (key, rule) in [
            (solo.clone(), 1),
            (Key::new(DERIVED.into(), wire::PinOwner::App).unwrap(), 4),
        ] {
            let named = entries.iter().find(|e| e.rule == rule).expect("named");
            assert_eq!(named.key, key.encode());
            assert_eq!(Some(named.row.clone()), claim(&store, &key));
        }
        raw
    };
    let (_, count_at, entries) = parse(&original);
    let zero = entries.iter().find(|e| e.rule == 1).unwrap();
    let positive = entries.iter().find(|e| e.rule == 4).unwrap();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut raw = original.clone();
    raw[zero.rule_at] = 2;
    cases.push(("renamed ordinal-zero rule", raw));
    let mut raw = original[..zero.start].to_vec();
    raw.extend(&original[zero.end..]);
    raw[count_at..count_at + 8].copy_from_slice(&1u64.to_be_bytes());
    cases.push(("dropped ordinal-zero entry", raw));
    let mut raw = original.clone();
    raw[positive.baseline_at.unwrap()] ^= 1;
    cases.push(("changed positive baseline", raw));
    for (case, raw) in cases {
        rewrite(&f.connection(), &raw, 21);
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
    rewrite(&f.connection(), &original, 21);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
}
