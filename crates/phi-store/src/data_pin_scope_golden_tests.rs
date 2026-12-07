//! Frozen kind-31 proof bytes for the pending-scope P4 history format (v9).
//!
//! Mount recomputes a v9 proof with the current `matching::prepare`/`project`
//! and requires byte equality, so a later change to the shared matching rules
//! could reinterpret existing proofs. These digests are characterization
//! values of a Rust-owned format captured once at `b7fa188`; no external
//! reference exists for it. Never update a digest to make this test pass: a
//! changed proof needs a new format version and a compatibility review.
//!
//! G1-F3 added such a version: this positive-ordinal scenario now writes the
//! v21 name wrapper around the unchanged v9 body. The v9 digest is still
//! asserted on the framed inner body, and the bare v9 record still mounts.
//!
//! The replica-independent ordinal order (2026-11-03) added kind-31 v22. New
//! conversions write it, so this scenario forces the legacy writer
//! (`LEGACY_ORDINAL_ORDER`) to keep writing and verifying the exact legacy
//! bytes; the v22 regression lock is a separate scenario below.
use super::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn pending_scope_p4_v9_proof_bytes_are_frozen() {
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    let f = legacy_layout_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let raw = payload(&store);
    let encrypted = entry(&raw, 1);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"pending-p4", false, std::slice::from_ref(&encrypted)),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
    let (format, mut evidence): (i64, Vec<u8>) = store
        .db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(format, 21);
    let magic = b"phi-pin-scope-conversion-v21\0";
    assert!(evidence.starts_with(magic));
    let n = u64::from_be_bytes(evidence[magic.len()..magic.len() + 8].try_into().unwrap());
    let start = magic.len() + 8;
    let inner = evidence[start..start + n as usize].to_vec();
    assert!(inner.starts_with(b"phi-pin-scope-conversion-v9\0"));
    // The authenticated input envelope is stored verbatim; its AEAD nonce is
    // random, so exactly that one copy is masked before hashing.
    let at: Vec<usize> = evidence
        .windows(encrypted.len())
        .enumerate()
        .filter(|(_, w)| *w == encrypted.as_slice())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1);
    evidence[at[0]..at[0] + encrypted.len()].fill(0);
    // Unchanged v9 characterization value, on the framed inner body.
    let masked_inner = evidence[start..start + n as usize].to_vec();
    assert_eq!(
        (
            masked_inner.len(),
            hex(&Sha256::digest(&masked_inner)).as_str()
        ),
        V9
    );
    // Rust-owned regression lock for the v21 record of this scenario,
    // captured once with the G1-F3 change; same masking. Never refresh it.
    assert_eq!(evidence.len(), V21_LENGTH);
    assert_eq!(hex(&Sha256::digest(&evidence)), V21_DIGEST);
    // The v21 proof mounts and replays the exact receipt.
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
    // A legacy unwrapped v9 record of the same conversion, as written before
    // v21, still mounts and replays: its positive match stays bound by the v9
    // body alone.
    drop(store);
    let digest: [u8; 32] = Sha256::digest(&inner).into();
    let db = f.connection();
    db.execute(
        "UPDATE lifecycle_journals SET evidence=?,decision_digest=?,format_version=9 WHERE kind=31",
        params![inner, digest.as_slice()],
    )
    .unwrap();
    // An external edit advances the commit sequence so the control checkpoint
    // sees data ahead and mount validates the record itself.
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    drop(db);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
}

const V9: (usize, &str) = (
    7_271,
    "a1157a377c7ab94c6af0ce295337bfd4184d56f34769e4c133271d2de7ef3045",
);
const V21_LENGTH: usize = 7_542;
const V21_DIGEST: &str = "8366d4b406d72ac9c919ecc5133ca524eb5a86261721d5ebd40e341ecd7c9c85";

/// Rust-owned regression lock for kind-31 v22 (replica-independent ordinal
/// order, 2026-11-03). The frozen v9 scenario with the pending-scope layout
/// (`other-pin` in Space `work`, `pin-a` in `home`; one lineage), written by the
/// current writer: the v21 name wrapper around a v22 wrapper around the v9
/// body. The two orders disagree here: the legacy local order would give
/// `pin-a` (Home sorts first locally) ordinal zero, the owner-identity order
/// gives it to `other-pin` (Work's account identity sorts first). Captured once at the P3 change with two runs and one
/// `--test-threads=1` run giving equal values; there is no external
/// reference. Never update these values to make the test pass.
#[test]
fn pending_scope_p4_v22_proof_bytes_are_frozen() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let raw = payload(&store);
    let encrypted = entry(&raw, 1);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"pending-p4", false, std::slice::from_ref(&encrypted)),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
    let (format, mut evidence): (i64, Vec<u8>) = store
        .db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(format, 21);
    let magic = b"phi-pin-scope-conversion-v21\0";
    assert!(evidence.starts_with(magic));
    let start = magic.len() + 8;
    let v22 = b"phi-pin-scope-conversion-v22\0";
    assert!(evidence[start..].starts_with(v22));
    assert!(evidence[start + v22.len() + 8..].starts_with(b"phi-pin-scope-conversion-v9\0"));
    let at: Vec<usize> = evidence
        .windows(encrypted.len())
        .enumerate()
        .filter(|(_, w)| *w == encrypted.as_slice())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1);
    evidence[at[0]..at[0] + encrypted.len()].fill(0);
    assert_eq!(
        (evidence.len(), hex(&Sha256::digest(&evidence)).as_str()),
        (V22_LENGTH, V22_DIGEST)
    );
    // The v22 proof mounts and replays the exact receipt.
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
}

const V22_LENGTH: usize = 7_579;
const V22_DIGEST: &str = "748852f03fb70670e980bb8eace53b8b53cdc35b612034afff87831375a7194f";

/// The scenario of the two frozen tests above on `f`, up to the applied
/// conversion. Returns the verbatim input envelope.
fn converted(f: &Fixture) -> Vec<u8> {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let raw = payload(&store);
    let encrypted = entry(&raw, 1);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"pending-p4", false, std::slice::from_ref(&encrypted)),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
    encrypted
}

/// R-g1-3 (m4-fix-rg4): the stored v21 record and the bare legacy v9 record
/// of [`pending_scope_p4_v9_proof_bytes_are_frozen`], from their fixture
/// files (envelope slot filled with this run's envelope), are accepted by
/// mount recomputation and refused with one byte changed.
#[test]
fn pending_scope_p4_v9_stored_fixtures_mount() {
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    for (name, expected) in [
        (
            "pending_scope_p4_v9_proof_bytes_are_frozen.kind31.format21.bin",
            (V21_LENGTH, V21_DIGEST),
        ),
        (
            "pending_scope_p4_v9_proof_bytes_are_frozen.kind31.format9.bin",
            V9,
        ),
    ] {
        let f = legacy_layout_fixture();
        let encrypted = converted(&f);
        crate::data::tests::golden_fixtures::mounts(
            &f,
            name,
            expected,
            ("kind=31", None),
            Some(&encrypted),
        );
    }
}

/// R-g1-3 (m4-fix-rg4): the stored v21 record of
/// [`pending_scope_p4_v22_proof_bytes_are_frozen`] from its fixture file.
#[test]
fn pending_scope_p4_v22_stored_fixture_mounts() {
    let f = fixture();
    let encrypted = converted(&f);
    let name = "pending_scope_p4_v22_proof_bytes_are_frozen.kind31.format21.bin";
    crate::data::tests::golden_fixtures::mounts(
        &f,
        name,
        (V22_LENGTH, V22_DIGEST),
        ("kind=31", None),
        Some(&encrypted),
    );
}
