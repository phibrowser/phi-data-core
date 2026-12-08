use super::*;

/// Deterministic host-cost sample for one conversion. VM steps are SQLite
/// virtual-machine instructions counted by a progress handler with period 1;
/// they depend only on the bundled SQLite build, the schema and the data, not
/// on host speed. Wall times are printed for the record and never asserted.
#[derive(Clone, Copy, Debug)]
struct ScopeCost {
    pins: usize,
    history: usize,
    plan_steps: u64,
    apply_steps: u64,
    apply_rows_changed: u64,
    mount_validation_steps: u64,
    retry_steps: u64,
    retry_rows_changed: u64,
    latest_proof_bytes: i64,
    cumulative_proof_bytes: i64,
    store_bytes: i64,
    latest_proof_format: i64,
    latest_proof_sha256: [u8; 32],
}

fn counted<'a, 'b, T>(
    store: &mut Store<'a, 'b>,
    run: impl FnOnce(&mut Store<'a, 'b>) -> T,
) -> (T, u64, u64, f64) {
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
    let start = std::time::Instant::now();
    let value = run(store);
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    store.db.progress_handler(0, None::<fn() -> bool>).unwrap();
    (
        value,
        steps.load(Ordering::Relaxed),
        store.db.total_changes() - changes,
        ms,
    )
}

/// Builds `pins` unclaimed local Pins, then runs App→Profile→App→Profile.
/// Each conversion is planned (rolled back), applied, remounted, mount
/// validation is re-run under the counter, and the exact receipt is retried.
fn measure_scope_costs(pins: usize) -> Vec<ScopeCost> {
    measure_scope_history(pins, 3)
}

/// Operation IDs of the history schedule: the original byte-repeated IDs while
/// they fit a byte (the first 28 conversions, so their proofs are unchanged),
/// then 16-bit IDs (review R-g5-3: the `u8` operation overflowed at the 29th).
fn history_operation(cycle: usize, apply: bool) -> OperationId {
    let n = 200 + 2 * cycle + usize::from(apply);
    if let Ok(byte) = u8::try_from(n) {
        return OperationId::from_bytes([byte; 16]);
    }
    let mut bytes = [0x5a; 16];
    bytes[..2].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
    OperationId::from_bytes(bytes)
}

/// [`measure_scope_costs`] with `conversions` alternating whole-scope
/// conversions (Profile, App, Profile, ...) on one Store. The first three
/// conversions are byte-identical to the three-conversion schedule.
fn measure_scope_history(pins: usize, conversions: usize) -> Vec<ScopeCost> {
    let f = fixture(0);
    let db = f.connection();
    for i in 1..pins {
        copy(
            &db,
            &format!("measure-pin-{i}"),
            &format!("00000000-0000-0000-0000-{i:012}"),
            i as i64,
            None,
        );
    }
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut samples = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (cycle, target) in [Scope::Profile, Scope::App]
        .into_iter()
        .cycle()
        .take(conversions)
        .enumerate()
    {
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let choice = Request {
            operation: history_operation(cycle, false),
            store: store.token.store,
            expected_revision: None,
            command: Command::ChangePinScope(ChangeScope {
                source: state.actual,
                target,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        };
        let result = store.execute_at(store.token(), &choice, date()).unwrap();
        assert!(matches!(result, Outcome::PinScopeRequested { .. }));
        let apply = Request {
            operation: history_operation(cycle, true),
            ..application(&choice, &result, 0)
        };
        let ((), plan_steps, _, plan_ms) = counted(&mut store, |store| {
            let tx = store.db.unchecked_transaction().unwrap();
            assert!(crate::data::plan(&tx, &apply).unwrap().is_ok());
            tx.rollback().unwrap();
        });
        let (result, apply_steps, apply_rows_changed, apply_ms) = counted(&mut store, |store| {
            store.execute_at(store.token(), &apply, date()).unwrap()
        });
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{pins}/{cycle}: {result:?}"
        );
        let cumulative_proof_bytes: i64 = store
            .db
            .query_row(
                "SELECT sum(length(evidence)) FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let latest_proof_bytes = cumulative_proof_bytes
            - samples
                .last()
                .map_or(0, |s: &ScopeCost| s.cumulative_proof_bytes);
        let mut latest = Vec::new();
        let mut statement = store
            .db
            .prepare("SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31")
            .unwrap();
        let rows = statement
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        drop(statement);
        for (format, evidence) in rows {
            let digest: [u8; 32] = Sha256::digest(&evidence).into();
            if seen.insert(digest) {
                latest.push((format, digest, evidence.len() as i64));
            }
        }
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].2, latest_proof_bytes);
        let (latest_proof_format, latest_proof_sha256, _) = latest[0];
        let store_bytes: i64 = store
            .db
            .query_row(
                "SELECT page_count*page_size FROM pragma_page_count(), pragma_page_size()",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(store);
        let start = std::time::Instant::now();
        store = Store::open(&mut control, &f.path).unwrap();
        let reopen_ms = start.elapsed().as_secs_f64() * 1000.0;
        // Mount runs this validation inside its own transaction; counting it
        // again on the mounted connection isolates the history-dependent part.
        let ((), mount_validation_steps, _, _) = counted(&mut store, |store| {
            let tx = store.db.unchecked_transaction().unwrap();
            validate_local_subset(&tx).unwrap();
            tx.rollback().unwrap();
        });
        let before = f.scan();
        let (retried, retry_steps, retry_rows_changed, retry_ms) = counted(&mut store, |store| {
            store.execute_at(store.token(), &apply, date()).unwrap()
        });
        assert_eq!(retried, result);
        assert_eq!(f.scan(), before);
        let cost = ScopeCost {
            pins,
            history: cycle + 1,
            plan_steps,
            apply_steps,
            apply_rows_changed,
            mount_validation_steps,
            retry_steps,
            retry_rows_changed,
            latest_proof_bytes,
            cumulative_proof_bytes,
            store_bytes,
            latest_proof_format,
            latest_proof_sha256,
        };
        println!(
            "M4_COST {cost:?} plan_ms={plan_ms:.3} apply_ms={apply_ms:.3} reopen_ms={reopen_ms:.3} retry_ms={retry_ms:.3}"
        );
        samples.push(cost);
    }
    samples
}

#[test]
#[ignore = "manual host-cost diagnostic with wall times; run scripts/measure_m4_scope.py"]
fn m4_scope_host_cost() {
    for pins in [10, 25, 50, 100] {
        measure_scope_costs(pins);
    }
}

/// Ordinary users keep at most a few dozen Pins (owner decision 2026-10-30),
/// so 100 Pins with three retained conversions is the bounded case. Bounds
/// are deterministic counts, never wall time; see docs/testing.md for the
/// measured values. VM steps get an order-of-magnitude margin because a SQLite
/// upgrade or query-plan change may legitimately move them; bytes and row
/// changes are fixed by the formats and schema, so they get a 3x margin. The
/// 10→100 ratios catch super-linear growth that an absolute bound would hide.
#[test]
fn m4_scope_host_cost_is_bounded_for_ordinary_pin_counts() {
    let small = measure_scope_costs(10);
    let large = measure_scope_costs(100);
    assert_eq!(large.len(), 3);
    for cost in &large {
        assert_eq!((cost.pins, cost.retry_rows_changed), (100, 0), "{cost:?}");
        assert!(cost.plan_steps <= 640_000, "{cost:?}");
        assert!(cost.apply_steps <= 3_100_000, "{cost:?}");
        assert!(cost.mount_validation_steps <= 190_000, "{cost:?}");
        assert!(cost.retry_steps <= 5_400, "{cost:?}");
        assert!(cost.apply_rows_changed <= 2_500, "{cost:?}");
        assert!(cost.latest_proof_bytes <= 1_050_000, "{cost:?}");
        assert!(cost.cumulative_proof_bytes <= 2_850_000, "{cost:?}");
        assert!(cost.store_bytes <= 4 * 1024 * 1024, "{cost:?}");
    }
    for (small, large) in small.iter().zip(&large) {
        assert_eq!(small.history, large.history);
        for (name, a, b) in [
            ("plan", small.plan_steps, large.plan_steps),
            ("apply", small.apply_steps, large.apply_steps),
            (
                "mount",
                small.mount_validation_steps,
                large.mount_validation_steps,
            ),
            ("rows", small.apply_rows_changed, large.apply_rows_changed),
            (
                "proof",
                small.latest_proof_bytes as u64,
                large.latest_proof_bytes as u64,
            ),
        ] {
            assert!(a > 0 && b <= a * 20, "{name}: {small:?} -> {large:?}");
        }
    }
}

/// M4 acceptance G5.3 (growing retained history). Eight whole-scope
/// conversions on one Store at 100 Pins. Kind-31 history is never truncated
/// (docs/storage-types.md), so every conversion stays retained and mount walks
/// all of it. Per conversion, the absolute 100-Pin bounds still hold; the
/// latest proof does not grow after the three-conversion schedule; and
/// cumulative proof bytes, store bytes, mount validation and receipt retry stay
/// under a linear bound built from the single-conversion sample (bytes 3x, VM
/// steps 10x, as above). Counts only, never wall time.
#[test]
fn m4_scope_growing_history_cost_is_bounded_at_100_pins() {
    let costs = measure_scope_history(100, 8);
    assert_eq!(costs.len(), 8);
    let first = costs[0];
    let third = costs[2];
    let latest_max = costs[..3]
        .iter()
        .map(|c| c.latest_proof_bytes)
        .max()
        .unwrap();
    let mount_step = costs[1].mount_validation_steps - first.mount_validation_steps;
    let retry_step = costs[1].retry_steps - first.retry_steps;
    for (k, cost) in costs.iter().enumerate() {
        let k = k as u64 + 1;
        assert_eq!(cost.history as u64, k, "{cost:?}");
        assert_eq!((cost.pins, cost.retry_rows_changed), (100, 0), "{cost:?}");
        assert!(cost.plan_steps <= 640_000, "{cost:?}");
        assert!(cost.apply_steps <= 3_100_000, "{cost:?}");
        assert!(cost.mount_validation_steps <= 190_000, "{cost:?}");
        assert!(cost.retry_steps <= 5_400, "{cost:?}");
        assert!(cost.apply_rows_changed <= 2_500, "{cost:?}");
        assert!(cost.latest_proof_bytes <= 1_050_000, "{cost:?}");
        assert_eq!(cost.latest_proof_format, 3, "{cost:?}");
        // Per-conversion work does not inherit the retained history.
        if k > 3 {
            assert!(
                cost.latest_proof_bytes <= third.latest_proof_bytes,
                "{cost:?}"
            );
            assert!(
                cost.apply_rows_changed <= third.apply_rows_changed,
                "{cost:?}"
            );
            assert!(cost.plan_steps <= 2 * third.plan_steps, "{cost:?}");
            assert!(cost.apply_steps <= 2 * third.apply_steps, "{cost:?}");
        }
        // Retained totals stay linear in the number of conversions.
        assert!(
            cost.cumulative_proof_bytes <= k as i64 * latest_max,
            "{cost:?}"
        );
        assert!(
            cost.store_bytes <= 3 * (first.store_bytes + (k as i64 - 1) * latest_max),
            "{cost:?}"
        );
        assert!(
            cost.mount_validation_steps
                <= 10 * (first.mount_validation_steps + (k - 1) * mount_step),
            "{cost:?}"
        );
        assert!(
            cost.retry_steps <= 10 * (first.retry_steps + (k - 1) * retry_step),
            "{cost:?}"
        );
    }
}

/// M4 acceptance G5.3 strict linearity: with every conversion retained, each
/// further conversion adds a constant amount of mount validation work.
///
/// Mount recomputes each kind-31 proof's completed-repair snapshot at that
/// proof's cutoff (`repair_history::Snapshot::verify_base` -> `capture_base`).
/// Before schema version 10 those `kind=` queries scanned every retained
/// `lifecycle_journals` row, so the increment grew by 104 VM steps per retained
/// conversion (603, 707, 811, ...). The version-10 `lifecycle_kind` index on
/// `(kind, format_version)` turns them into seeks; the kind-31 catalog lookup
/// (`kind=31 AND format_version IN (18,19)`) needs the second column to skip
/// the growing set of conversion proofs. Measured on 2026-11-03 the increment
/// is exactly 576 VM steps at 10 and 100 Pins for every conversion up to 28;
/// on 2026-11-04 (R-g5-3) the schedule runs 40 conversions at 10 Pins and every
/// increment must equal the first: zero growth, asserted as equality.
#[test]
fn m4_scope_mount_validation_grows_linearly_with_retained_conversions() {
    let costs = measure_scope_history(10, 40);
    let steps: Vec<u64> = costs.iter().map(|c| c.mount_validation_steps).collect();
    println!("M4_HISTORY mount_validation_steps={steps:?}");
    let first_increment = steps[1] - steps[0];
    for k in 2..steps.len() {
        let increment = steps[k] - steps[k - 1];
        assert!(
            increment == first_increment,
            "conversion {}: increment {increment} after first increment {first_increment}: {steps:?}",
            k + 1
        );
    }
}

/// Characterization of the plain local conversion format (v3) captured once at
/// `b7fa188`; no external reference exists for this Rust-owned format. Mount
/// recomputes and byte-compares these proofs, so a changed digest means old
/// histories would be reinterpreted or refused. Never update a digest to make
/// this pass: a changed proof needs a new format version.
#[test]
fn plain_scope_conversion_v3_proof_bytes_are_frozen() {
    let frozen = PLAIN_V3;
    let samples = measure_scope_costs(10);
    assert_eq!(samples.len(), frozen.len());
    for (cost, (bytes, digest)) in samples.iter().zip(frozen) {
        let hex: String = cost
            .latest_proof_sha256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            (
                cost.latest_proof_format,
                cost.latest_proof_bytes,
                hex.as_str()
            ),
            (3, bytes, digest),
            "{cost:?}"
        );
    }
}

const PLAIN_V3: [(i64, &str); 3] = [
    (
        26_538,
        "029af1fa597fd3bfa6497fbafea7720bdf632dd5b4f73781492eea6d2bfa8692",
    ),
    (
        35_862,
        "5f7c185d4ab329f66896bd4d921be8db6a8062a6e02364a1513161367321da52",
    ),
    (
        36_338,
        "72e04145f141f4cb8869e4bc4c2007ac495b3d4752ff26436aea5725b9771a67",
    ),
];

/// R-g1-3 (m4-fix-rg4): the three stored v3 records of
/// [`plain_scope_conversion_v3_proof_bytes_are_frozen`] from their fixture
/// files. The same schedule as [`measure_scope_costs`] with ten Pins, without
/// the counters; each record is accepted by mount recomputation and refused
/// with one byte changed.
#[test]
fn plain_scope_conversion_v3_stored_fixtures_mount() {
    let f = fixture(0);
    let db = f.connection();
    for i in 1..10 {
        copy(
            &db,
            &format!("measure-pin-{i}"),
            &format!("00000000-0000-0000-0000-{i:012}"),
            i as i64,
            None,
        );
    }
    drop(db);
    let mut applied = Vec::new();
    {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        for (cycle, target) in [Scope::Profile, Scope::App, Scope::Profile]
            .into_iter()
            .enumerate()
        {
            let (choice, result) = choose(&mut store, target, 200 + cycle as u8 * 2);
            let apply = application(&choice, &result, 201 + cycle as u8 * 2);
            let done = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(done, Outcome::Changed(_)), "{cycle}: {done:?}");
            applied.push(apply);
        }
    }
    for (n, (apply, expected)) in applied.iter().zip(PLAIN_V3).enumerate() {
        let name = format!(
            "plain_scope_conversion_v3_proof_bytes_are_frozen.kind31.format3.conversion{}.bin",
            n + 1
        );
        crate::data::tests::golden_fixtures::mounts(
            &f,
            &name,
            (usize::try_from(expected.0).unwrap(), expected.1),
            (
                "kind=31 AND target_identity=?",
                Some(apply.operation.as_bytes()),
            ),
            None,
        );
    }
}

#[test]
fn oversized_scope_input_and_asset_fanout_reject_without_applying_or_reserving_a_clock() {
    for input_too_large in [false, true] {
        let f = fixture(0);
        let db = f.connection();
        let bytes = if input_too_large {
            17 * 1024 * 1024
        } else {
            3 * 1024 * 1024
        };
        db.execute(
            "UPDATE tab_assets SET bytes=zeroblob(?) WHERE tab_id='pin-a'",
            [bytes],
        )
        .unwrap();
        for i in 0..4 {
            db.execute(
                "INSERT INTO profiles VALUES(?,?,NULL,NULL,NULL,0,0,0)",
                params![format!("P{i}"), format!("profile-guid-{i}")],
            )
            .unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::Profile, 231);
        let apply = application(&choice, &result, 232);
        let before = physical(&store.db);
        let state = store.inspect_pin_scope(store.token()).unwrap();
        let high = store.control.state().unwrap().high_water;
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(
            done,
            Outcome::Rejected {
                reason: Rejection::ScopeApplicationBlocked,
                ..
            }
        ));
        assert_eq!(physical(&store.db), before);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), state);
        assert_eq!(store.control.state().unwrap().high_water, high);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT length(bytes) FROM tab_assets WHERE tab_id='pin-a'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            bytes
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=31",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            done
        );
    }
}

#[test]
fn rehashed_history_cannot_expand_retained_assets_before_image_validation() {
    let f = fixture(0);
    f.connection()
        .execute(
            "UPDATE tab_assets SET bytes=zeroblob(1048576) WHERE tab_id='pin-a'",
            [],
        )
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 233);
    let apply = application(&choice, &result, 234);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let mut raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    // The original outcome frame ends immediately before the Profile count.
    let mut at = b"phi-pin-scope-conversion-v3\0".len() + 16 + 16 + 32;
    assert_eq!(raw[at], 0);
    at += 1 + 8 + 8 + 16;
    let length = u64::from_be_bytes(raw[at..at + 8].try_into().unwrap()) as usize;
    at += 8 + length;
    assert_eq!(&raw[at..at + 8], &1u64.to_be_bytes());
    let profile_len = u64::from_be_bytes(raw[at + 8..at + 16].try_into().unwrap()) as usize;
    let insert = at + 16 + profile_len;
    let mut extra = Vec::new();
    for i in 0..1000 {
        let id = format!("P{i:04}");
        extra.extend((id.len() as u64).to_be_bytes());
        extra.extend(id.as_bytes());
    }
    raw[at..at + 8].copy_from_slice(&1001u64.to_be_bytes());
    raw.splice(insert..insert, extra);
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    store
        .db
        .execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
            params![raw, digest.as_slice()],
        )
        .unwrap();
    let before = f.scan();
    assert!(validate_local_subset(&store.db).is_err());
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan().digest(), before.digest());
}
