//! Mount witnesses of the A27 order in the explicit no-input repair path
//! (kind-35 source v7, kind-31 v22 around v10/v11, 2026-11-03). The order is
//! part of the proof: the v22 wrapper names which case version the selection
//! binds, so adding or stripping it, or relabelling the case, refuses mount.
use super::*;

const V7: &[u8] = b"phi-pin-scope-repair-source-v7\0";
const V1: &[u8] = b"phi-pin-scope-repair-source-v1\0";
const V10: &[u8] = b"phi-pin-scope-conversion-v10\0";
const V22: &[u8] = b"phi-pin-scope-conversion-v22\0";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn framed(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = magic.to_vec();
    out.extend((body.len() as u64).to_be_bytes());
    out.extend(body);
    out
}
fn record(f: &Fixture) -> (i64, Vec<u8>) {
    f.connection()
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
/// Replace the kind-31 record and keep the completed case's terminal digest
/// consistent with it, so mount reaches the order and selection checks.
fn rewrite(f: &Fixture, raw: &[u8], format: i64) {
    let db = f.connection();
    let digest: [u8; 32] = Sha256::digest(raw).into();
    db.execute(
        "UPDATE lifecycle_journals SET evidence=?,decision_digest=?,format_version=? WHERE kind=31",
        params![raw, digest.as_slice(), format],
    )
    .unwrap();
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
fn refused(f: &Fixture) -> bool {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    matches!(
        Store::open(&mut control, &f.path).err(),
        Some(Error::InvalidData | Error::UnsupportedState)
    )
}
fn replays(f: &Fixture, apply: &Request, done: &Outcome) {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), apply, date()).unwrap(),
        *done
    );
}
/// The `ambiguous` local difference decided with KeepNew and applied (v10).
fn decided_v10(f: &Fixture) -> (Request, Outcome) {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, chosen) = choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    assert!(record.inputs.is_empty());
    store
        .execute_at(store.token(), &decide(&record, 210, true), date())
        .unwrap();
    let apply = application(&choice, &chosen, 212);
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
    (apply, done)
}

/// v22 around v10 binds a source-v7 case. Stripping the wrapper (the
/// selection then names a legacy v1 case that does not exist), a trailing
/// byte inside it and a mislabelled format refuse mount; the original mounts
/// and replays.
#[test]
fn order_v22_around_v10_is_recomputed_and_stripped_order_refuses_mount() {
    let f = ambiguous();
    let (apply, done) = decided_v10(&f);
    let (format, original) = record(&f);
    assert_eq!(format, 22);
    let body = crate::data::tests::v22_body(&original).to_vec();
    assert!(body.starts_with(V10));
    let mut trailing = original.clone();
    trailing.push(0);
    for (case, raw, format) in [
        ("v22 stripped: bare v10", body.clone(), 10),
        ("trailing byte after the v22 frame", trailing, 22),
        ("v22 record labelled as format 10", original.clone(), 10),
    ] {
        rewrite(&f, &raw, format);
        assert!(refused(&f), "{case}");
    }
    rewrite(&f, &original, 22);
    replays(&f, &apply, &done);
}

/// A legacy (source-v1) case applies as bare v10 and still mounts and
/// replays; adding v22 around it refuses mount (no source-v7 case exists).
#[test]
fn order_legacy_v1_case_and_bare_v10_still_mount_and_refuse_an_added_order() {
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    let f = ambiguous();
    let (apply, done) = decided_v10(&f);
    let case: (i64, Vec<u8>) = f
        .connection()
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=35",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(case.0, 2, "terminal");
    assert!(contains(&case.1, V1));
    let (format, original) = record(&f);
    assert_eq!(format, 10);
    assert!(original.starts_with(V10));
    replays(&f, &apply, &done);
    rewrite(&f, &framed(V22, &original), 22);
    assert!(refused(&f), "v22 added around a legacy-case v10");
    rewrite(&f, &original, 10);
    replays(&f, &apply, &done);
}
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A pending source-v7 case cannot be relabelled as v1 and a pending v1 case
/// cannot be relabelled as v7: the case ID binds the exact source bytes.
#[test]
fn order_kind35_source_v7_and_v1_cannot_be_relabelled() {
    for legacy in [false, true] {
        crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(legacy));
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::App, 201);
        capture(&mut store);
        drop(store);
        let (format, raw): (i64, Vec<u8>) = f
            .connection()
            .query_row(
                "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=35",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        // v7 = magic, rule byte, previous link, source; v1 = magic, previous
        // link, source (local rules only).
        let (forged, forged_format) = if legacy {
            assert_eq!(format, 1);
            assert!(raw.starts_with(V1));
            let mut out = V7.to_vec();
            out.push(0);
            out.extend(&raw[V1.len()..]);
            (out, 8)
        } else {
            assert_eq!(format, 8);
            assert!(raw.starts_with(V7));
            assert_eq!(raw[V7.len()], 0, "local rules");
            let mut out = V1.to_vec();
            out.extend(&raw[V7.len() + 1..]);
            (out, 1)
        };
        let db = f.connection();
        db.execute(
            "UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=35",
            params![forged_format, forged, Sha256::digest(&forged).as_slice()],
        )
        .unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        assert!(
            matches!(
                Store::open(&mut control, &f.path).err(),
                Some(Error::InvalidData)
            ),
            "legacy={legacy}"
        );
    }
}

/// Rust-owned regression lock for kind-31 v22 around v10 (the `ambiguous`
/// local difference decided with KeepNew), captured once at the m4-p3b change
/// with two runs and one `--test-threads=1` run giving equal values. There is
/// no external reference. Never update these values to make the test pass.
#[test]
fn scope_repair_v22_v10_proof_bytes_are_frozen() {
    let f = ambiguous();
    let (apply, done) = decided_v10(&f);
    let (format, raw) = record(&f);
    assert_eq!(format, 22);
    assert!(crate::data::tests::v22_body(&raw).starts_with(V10));
    assert_eq!(
        (raw.len(), hex(&Sha256::digest(&raw)).as_str()),
        (V22_V10_LENGTH, V22_V10_DIGEST)
    );
    replays(&f, &apply, &done);
}

const V22_V10_LENGTH: usize = 5_749;
const V22_V10_DIGEST: &str = "cb1fec45ecde3a450ecab044d8268e33e7cf7ff421193c2d05c775db58a57969";

/// R-g1-3 (m4-fix-rg4): the stored record of
/// [`scope_repair_v22_v10_proof_bytes_are_frozen`] from its fixture file is
/// accepted by mount recomputation and refused with one byte changed.
#[test]
fn scope_repair_v22_v10_stored_fixture_mounts() {
    let f = ambiguous();
    decided_v10(&f);
    let name = "scope_repair_v22_v10_proof_bytes_are_frozen.kind31.format22.bin";
    crate::data::tests::golden_fixtures::mounts(
        &f,
        name,
        (V22_V10_LENGTH, V22_V10_DIGEST),
        ("kind=31", None),
        None,
    );
}
