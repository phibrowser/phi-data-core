//! Frozen kind-31 proof bytes and kind-35 source bytes for the remaining
//! scope-conversion writer paths (M4, 2026-11-04).
//!
//! Each test drives an existing scenario of the test corpus through its own
//! builder, reads the stored record, asserts its wrapper nesting, and asserts
//! the exact length and SHA-256 digest after masking. It then forces mount to
//! validate the stored records itself (an external commit-sequence advance,
//! as in the frozen v9 test) and replays the exact Apply receipt, so each
//! digest is tied to a record that the current decoder and mount
//! recomputation accept.
//!
//! Deterministic seams, all on the test side:
//! - every verbatim authenticated input envelope is zeroed (its AEAD nonce is
//!   random), as in the frozen v3/v9/v22 tests;
//! - fields that are digests of such an envelope are zeroed by name: the case
//!   ID and source digest of a repair selection, the case ID and evidence
//!   digest of a decision, the completion digest of a terminal kind-35 case,
//!   and an earlier record's evidence digest;
//! - a record with several inputs orders them by kind-34 journal UUID, which
//!   is itself derived from the envelope, so the scenario is rerun until that
//!   order equals the plaintext order (`canonical`).
//!
//! Not frozen: kind-31 v12. Every v12 scenario on main closes a physical
//! repair whose arrival was sealed with a random nonce that is not stored
//! verbatim in the record, and the repair case ID, its digests and the row IDs
//! it derives (which also decide row-image order) follow that nonce. Fixing it
//! needs a deterministic sealing seam in `phi-core`, a production change.
//!
//! These are Rust-owned characterization values captured once at the
//! m4-golden change; there is no external reference. Never update a value to
//! make a test pass: a changed proof needs a new format version and a
//! compatibility review.
use super::*;
use crate::data::tests::pins::scope::conversion::{deletion_history, scope_repairs};
use crate::data::tests::sync_tests::pin_tests::publication_tests as publication;

const INPUT: &[u8] = b"phi-pin-scope-input-v1\0";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn take(raw: &[u8], at: &mut usize) -> usize {
    let n = u64::from_be_bytes(raw[*at..*at + 8].try_into().unwrap()) as usize;
    *at += 8;
    n
}
/// The framed body after `magic` (u64-BE length, body), for the documented
/// wrapper layouts; trailing fields of the wrapper are not inspected.
fn framed<'a>(raw: &'a [u8], magic: &[u8]) -> &'a [u8] {
    assert!(
        raw.starts_with(magic),
        "{}",
        String::from_utf8_lossy(&raw[..magic.len().min(raw.len())])
    );
    let mut at = magic.len();
    let n = take(raw, &mut at);
    &raw[at..at + n]
}
/// The wrapper nesting of a kind-31 record, outermost first, read from the
/// documented layout: wrappers 12–15 and 18–22 start with their magic and a
/// u64-BE-framed inner body; the innermost plain body ends the list.
fn nesting(raw: &[u8]) -> Vec<String> {
    const PREFIX: &[u8] = b"phi-pin-scope-conversion-v";
    const WRAPPERS: [&str; 9] = ["12", "13", "14", "15", "18", "19", "20", "21", "22"];
    let mut out = Vec::new();
    let mut raw = raw;
    while raw.starts_with(PREFIX) {
        let end = raw.iter().position(|b| *b == 0).unwrap();
        let version = String::from_utf8(raw[PREFIX.len()..end].to_vec()).unwrap();
        out.push(format!("v{version}"));
        if !WRAPPERS.contains(&version.as_str()) {
            break;
        }
        raw = framed(raw, &raw[..=end]);
    }
    out
}
/// The original SyncEntity bytes of every retained kind-34 input, read from
/// the documented layout: magic, Store UUID, framed birthday, epoch, revision
/// and commit sequence, framed SyncEntity, framed plaintext.
fn envelopes(db: &Connection) -> Vec<Vec<u8>> {
    let mut q = db
        .prepare("SELECT evidence FROM lifecycle_journals WHERE kind=34")
        .unwrap();
    q.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|raw| {
            let raw = raw.unwrap();
            assert!(raw.starts_with(INPUT));
            let mut at = INPUT.len() + 16;
            at += take(&raw, &mut at);
            at += 24;
            let n = take(&raw, &mut at);
            raw[at..at + n].to_vec()
        })
        .collect()
}
/// Zero every verbatim copy of `value`; returns the number of copies.
fn zero(out: &mut [u8], value: &[u8]) -> usize {
    let mut copies = 0;
    let mut at = 0;
    while at + value.len() <= out.len() {
        if out[at..at + value.len()] == *value {
            out[at..at + value.len()].fill(0);
            copies += 1;
            at += value.len();
        } else {
            at += 1;
        }
    }
    copies
}
/// A field whose bytes are a digest of the random envelope nonce (directly
/// or through a record that embeds the envelope), masked by name.
enum Derived {
    /// The 16-byte case ID and 32-byte source digest after a
    /// `phi-pin-scope-repair-selection-v3/v4/v5` magic and its rule byte.
    Selection(&'static [u8]),
    /// The 16-byte case ID and 32-byte evidence digest after
    /// `phi-pin-decision-v1\0` (the framed kind-36 decision body).
    Decision,
    /// The trailing SHA-256 of the kind-31 completion in a terminal kind-35
    /// case.
    CompletionDigest,
    /// Every copy of this exact digest (an evidence digest of an earlier
    /// kind-31 record), with the expected number of copies.
    Digest([u8; 32], usize),
}
const DECISION: &[u8] = b"phi-pin-decision-v1\0";
fn after(out: &mut [u8], magic: &[u8], skip: usize) -> usize {
    let starts: Vec<usize> = out
        .windows(magic.len())
        .enumerate()
        .filter(|(_, w)| *w == magic)
        .map(|(i, _)| i + magic.len() + skip)
        .collect();
    for at in &starts {
        out[*at..*at + 48].fill(0);
    }
    starts.len()
}
/// Mask the input envelopes and the named derived fields. Returns the masked
/// bytes and the number of masked envelope copies.
fn masked(db: &Connection, raw: &[u8], derived: &[Derived]) -> (Vec<u8>, usize) {
    let mut out = raw.to_vec();
    let copies = envelopes(db).iter().map(|e| zero(&mut out, e)).sum();
    for field in derived {
        match field {
            Derived::Selection(magic) => assert_eq!(after(&mut out, magic, 1), 1, "selection"),
            Derived::Decision => assert_eq!(after(&mut out, DECISION, 0), 1, "decision"),
            Derived::CompletionDigest => {
                let n = out.len();
                out[n - 32..].fill(0);
            }
            Derived::Digest(value, n) => assert_eq!(zero(&mut out, value), *n, "digest copies"),
        }
    }
    (out, copies)
}
/// The deterministic seam for records that embed more than one input: the
/// inputs are ordered by their kind-34 journal UUID, which is derived from the
/// sealed envelope and so from its random nonce. A scenario is used only when
/// that order equals the order of the inputs' plaintexts; otherwise the test
/// discards the store and runs the same scenario again.
fn canonical(db: &Connection) -> bool {
    let mut q = db
        .prepare("SELECT evidence FROM lifecycle_journals WHERE kind=34 ORDER BY operation_uuid")
        .unwrap();
    let plaintexts: Vec<Vec<u8>> = q
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|raw| {
            let raw = raw.unwrap();
            let mut at = INPUT.len() + 16;
            at += take(&raw, &mut at);
            at += 24;
            at += take(&raw, &mut at);
            let n = take(&raw, &mut at);
            raw[at..at + n].to_vec()
        })
        .collect();
    plaintexts.windows(2).all(|w| w[0] < w[1])
}
/// Retry bound for `canonical`: with three inputs one run in six qualifies.
const ATTEMPTS: usize = 256;
/// (format_version, evidence, decision_digest) of one lifecycle row.
fn row(db: &Connection, sql: &str, target: Option<&Request>) -> (i64, Vec<u8>, Vec<u8>) {
    let map = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?, r.get(2)?));
    let sql = format!(
        "SELECT format_version,evidence,decision_digest FROM lifecycle_journals WHERE {sql}"
    );
    match target {
        Some(apply) => db.query_row(&sql, [apply.operation.as_bytes().as_slice()], map),
        None => db.query_row(&sql, [], map),
    }
    .unwrap()
}
/// The kind-31 completion of `apply`.
fn completion(db: &Connection, apply: &Request) -> (i64, Vec<u8>) {
    let (format, raw, digest) = row(db, "kind=31 AND target_identity=?", Some(apply));
    assert_eq!(digest, Sha256::digest(&raw).as_slice(), "decision digest");
    (format, raw)
}
/// The single terminal kind-35 case (format 2, stage 2).
fn terminal_case(db: &Connection) -> Vec<u8> {
    let (format, raw, digest) = row(db, "kind=35 AND stage=2", None);
    assert_eq!(format, 2);
    assert_eq!(digest, Sha256::digest(&raw).as_slice(), "decision digest");
    raw
}
/// Assert the frozen length and digest of the masked bytes.
fn frozen(
    name: &str,
    db: &Connection,
    raw: &[u8],
    copies: usize,
    derived: &[Derived],
    expected: (usize, &str),
) {
    let (bytes, masked_copies) = masked(db, raw, derived);
    let actual = (bytes.len(), hex(&Sha256::digest(&bytes)));
    assert_eq!(masked_copies, copies, "{name}: masked input envelopes");
    assert_eq!((actual.0, actual.1.as_str()), expected, "{name}");
}
/// Force mount to validate every stored record (an external commit-sequence
/// advance makes the control checkpoint see data ahead), then replay the
/// exact Apply receipt.
fn remounts_and_replays(f: &Fixture, apply: &Request, done: &Outcome) {
    let db = f.connection();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), apply, date()).unwrap(),
        *done
    );
    assert_eq!(f.scan(), before);
}

const SELECTION_V5: &[u8] = b"phi-pin-scope-repair-selection-v5\0";
const COUPLED: [Derived; 2] = [Derived::Selection(SELECTION_V5), Derived::Decision];

/// kind-31 v20 around v22 around v16 (coupled explicit repair, Local, Archive)
/// and the kind-35 source-v6 case it applies, pending and terminal.
/// Scenario: `coupled_zero_v5_selected_sibling_keeps_rule_b_and_only_the_failing_variant_is_prompted`
/// (its Archive iteration).
#[test]
fn coupled_v20_v22_v16_and_source_v6_bytes_are_frozen() {
    for _ in 0..ATTEMPTS {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let inputs = coupled_zero::sibling_inputs(&store);
        let apply = stage(&mut store, &inputs);
        if !canonical(&store.db) {
            continue;
        }
        let record = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        let (format, pending, _) = row(&store.db, "kind=35", None);
        assert_eq!(format, 7);
        assert!(pending.starts_with(b"phi-pin-scope-repair-source-v6\0"));
        frozen(
            "source_v6_pending",
            &store.db,
            &pending,
            2,
            &[],
            SOURCE_V6_PENDING,
        );
        let choice = coupled_zero::decide(&store, &record, 210, false);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        drop(store);
        drop(control);
        drop(lock);
        let db = f.connection();
        let (format, raw) = completion(&db, &apply);
        assert_eq!(format, 20);
        assert_eq!(nesting(&raw), ["v20", "v22", "v16"]);
        frozen("v20_v22_v16", &db, &raw, 2, &COUPLED, V20_V22_V16);
        let terminal = terminal_case(&db);
        frozen(
            "source_v6_terminal",
            &db,
            &terminal,
            2,
            &[Derived::CompletionDigest],
            SOURCE_V6_TERMINAL,
        );
        drop(db);
        remounts_and_replays(&f, &apply, &done);
        return;
    }
    panic!("no canonical input order in {ATTEMPTS} runs");
}

/// kind-31 v21 around v22 around v16 (coupled explicit repair, Local, with a
/// positive-ordinal and an ordinal-zero name).
/// Scenario: `coupled_zero_v21_around_v16_names_positive_and_zero_matches_and_refuses_tampering`.
#[test]
fn coupled_v21_v22_v16_proof_bytes_are_frozen() {
    for _ in 0..ATTEMPTS {
        let f = coupled_zero::third_fixture();
        let (apply, done) = coupled_zero::third_conversion(&f);
        let db = f.connection();
        if !canonical(&db) {
            continue;
        }
        let (format, raw) = completion(&db, &apply);
        assert_eq!(format, 21);
        assert_eq!(nesting(&raw), ["v21", "v22", "v16"]);
        frozen("v21_v22_v16", &db, &raw, 3, &COUPLED, V21_V22_V16);
        drop(db);
        remounts_and_replays(&f, &apply, &done);
        return;
    }
    panic!("no canonical input order in {ATTEMPTS} runs");
}

/// kind-31 v21 around v22 around v17 (coupled explicit repair,
/// RetainedTargets) and its terminal kind-35 source-v6 case.
/// Scenario: `coupled_zero_v21_around_v17_names_both_matches_and_refuses_tampering`.
#[test]
fn coupled_v21_v22_v17_and_source_v6_bytes_are_frozen() {
    for _ in 0..ATTEMPTS {
        let f = fixture();
        let (apply, done, _) = coupled_zero::retained_conversion(&f);
        let db = f.connection();
        if !canonical(&db) {
            continue;
        }
        let (format, raw) = completion(&db, &apply);
        assert_eq!(format, 21);
        assert_eq!(nesting(&raw), ["v21", "v22", "v17"]);
        frozen("v21_v22_v17", &db, &raw, 3, &COUPLED, V21_V22_V17);
        let terminal = terminal_case(&db);
        frozen(
            "source_v6_retained_terminal",
            &db,
            &terminal,
            3,
            &[Derived::CompletionDigest],
            SOURCE_V6_RETAINED_TERMINAL,
        );
        drop(db);
        remounts_and_replays(&f, &apply, &done);
        return;
    }
    panic!("no canonical input order in {ATTEMPTS} runs");
}

/// kind-31 v22 around v11 (explicit no-input repair, retained-target
/// selection, KeepNew) and the kind-35 source-v7 case (rule byte 1), pending
/// and terminal. Scenario: `retained_target_v22_around_v11_refuses_a_stripped_order`.
#[test]
fn retained_v22_v11_and_source_v7_bytes_are_frozen() {
    let f = scope_repairs::retained_tests::forward_fixture();
    let (apply, done) = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 203);
        let record = scope_repairs::capture(&mut store);
        let (format, pending, _) = row(&store.db, "kind=35", None);
        assert_eq!(format, 8);
        let magic = b"phi-pin-scope-repair-source-v7\0";
        assert!(pending.starts_with(magic));
        assert_eq!(pending[magic.len()], 1, "retained-target rules");
        frozen(
            "source_v7_pending",
            &store.db,
            &pending,
            0,
            &[],
            SOURCE_V7_PENDING,
        );
        store
            .execute_at(
                store.token(),
                &scope_repairs::decide(&record, 210, true),
                date(),
            )
            .unwrap();
        let apply = application(&choice, &chosen, 212);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        (apply, done)
    };
    let db = f.connection();
    let (format, raw) = completion(&db, &apply);
    assert_eq!(format, 22);
    assert_eq!(nesting(&raw), ["v22", "v11"]);
    frozen("v22_v11", &db, &raw, 0, &[], V22_V11);
    let terminal = terminal_case(&db);
    frozen(
        "source_v7_terminal",
        &db,
        &terminal,
        0,
        &[],
        SOURCE_V7_TERMINAL,
    );
    drop(db);
    remounts_and_replays(&f, &apply, &done);
}

/// Run `apply` from a fresh Store and return its outcome.
fn applied(f: &Fixture, build: impl FnOnce(&mut Store<'_, '_>) -> Request) -> (Request, Outcome) {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let apply = build(&mut store);
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
    (apply, done)
}

/// kind-31 v13 (local deletion history) around the current body.
/// Scenario: `deletion_scope_history_rejects_missing_substituted_or_stripped_proof`.
#[test]
fn history_v13_proof_bytes_are_frozen() {
    let f = deletion_history::populated_fixture();
    let (apply, done) = applied(&f, deletion_history::ready);
    let db = f.connection();
    let (format, raw) = completion(&db, &apply);
    assert_eq!(format, 13);
    assert_eq!(nesting(&raw), ["v13", "v22", "v7"]);
    frozen("v13", &db, &raw, 0, &[], V13);
    drop(db);
    remounts_and_replays(&f, &apply, &done);
}

/// kind-31 v14 (retired cursor history) around the current body.
/// Scenario: `retired_pin_scope_history_rejects_stripped_substituted_and_rehashed_references`.
#[test]
fn history_v14_proof_bytes_are_frozen() {
    let f = Fixture::new();
    let (apply, done) = applied(&f, |store| {
        publication::retired_scope_tests::ready(store, 0)
    });
    let db = f.connection();
    let (format, raw) = completion(&db, &apply);
    assert_eq!(format, 14);
    assert_eq!(nesting(&raw), ["v14", "v22", "v7"]);
    frozen("v14", &db, &raw, 0, &[], V14);
    drop(db);
    remounts_and_replays(&f, &apply, &done);
}

/// kind-31 v15 (scope choice history) around the current body.
/// Scenario: `scope_choice_history_refuses_missing_sources_choices_and_rehashed_references`.
#[test]
fn history_v15_proof_bytes_are_frozen() {
    let f = scope_repairs::ambiguous();
    let (apply, done) = applied(&f, |store| {
        scope_repairs::choice_history_tests::complete_choice(store, true)
    });
    let db = f.connection();
    let (format, raw) = completion(&db, &apply);
    assert_eq!(format, 15);
    assert_eq!(nesting(&raw), ["v15", "v22", "v10"]);
    frozen("v15", &db, &raw, 0, &[], V15);
    drop(db);
    remounts_and_replays(&f, &apply, &done);
}

/// kind-31 v18 (retained terminal runtime extension) around the current body.
/// Scenario: `terminal_scope_history_rejects_missing_and_substituted_originals`.
#[test]
fn retained_terminal_v18_proof_bytes_are_frozen() {
    let f = Fixture::new();
    let (apply, done) = applied(&f, |store| {
        publication::retired_scope_tests::terminal_pending(store, false, true).0
    });
    let db = f.connection();
    let (format, raw) = completion(&db, &apply);
    assert_eq!(format, 18);
    assert_eq!(nesting(&raw), ["v18", "v13", "v22", "v7"]);
    frozen("v18", &db, &raw, 0, &[], V18);
    drop(db);
    remounts_and_replays(&f, &apply, &done);
}

/// kind-31 v19 (historical physical ownership) around the current body.
/// Scenario: `initial_reservation_scope_return_preserves_the_owner_and_resumes_publication`
/// with (pair, keep, retire_first) = (false, false, true).
#[test]
fn historical_ownership_v19_proof_bytes_are_frozen() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    use publication::retired_scope_tests::{empty_round, retire_metadata, settle_scope_setting};
    let f = Fixture::new();
    let (back, done, forward) = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, _, forward) =
            publication::scope_tests::initial::pending(&mut store, false);
        assert!(matches!(
            store.execute_at(store.token(), &forward, date()).unwrap(),
            Outcome::Changed(_)
        ));
        settle_scope_setting(&mut store, &private, &proof, 250);
        let h = empty_round(&mut store, &private, &proof);
        let (a, j) = publication::issue(&mut store, &h, &private, 220);
        publication::complete(&mut store, a, &j, 1, 1).unwrap();
        retire_metadata(&mut store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let back = publication::scope_tests::initial::scope_request(&mut store, Scope::App, 245);
        let case = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .expect("initial target is occupied by its original row");
        let decision = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([246; 16]),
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
        assert!(matches!(
            store.execute_at(store.token(), &decision, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let done = store.execute_at(store.token(), &back, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        (back, done, forward)
    };
    let db = f.connection();
    let (format, raw) = completion(&db, &back);
    assert_eq!(format, 19);
    assert_eq!(nesting(&raw), ["v19", "v14", "v22", "v11"]);
    // The forward conversion embeds the initial publication request, whose
    // payload the Store sealed with a random nonce; the two ownership
    // references carry that record's evidence digest.
    let (_, original) = completion(&db, &forward);
    let digest: [u8; 32] = Sha256::digest(&original).into();
    let derived = [
        Derived::Selection(b"phi-pin-scope-repair-selection-v3\0"),
        Derived::Decision,
        Derived::Digest(digest, 2),
    ];
    frozen("v19", &db, &raw, 0, &derived, V19);
    drop(db);
    remounts_and_replays(&f, &back, &done);
}

// Captured once at the m4-golden change; equal in three runs, one of them
// with `--test-threads=1`. Never refresh these values.
const SOURCE_V6_PENDING: (usize, &str) = (
    3_369,
    "e00a651746ba11f5f9a095dc20e88cf68c7b932ed8b7d04fcdc3abad634c5158",
);
const V20_V22_V16: (usize, &str) = (
    7_848,
    "2235a312af0906ea0cc038940853a5a2dcf48937e4613d18a02445be166c5602",
);
const SOURCE_V6_TERMINAL: (usize, &str) = (
    3_475,
    "cccad47d7489d870b67750a51ae648e6188c39d6a9b4a5f8a67c5bcf90c39e72",
);
const V21_V22_V16: (usize, &str) = (
    11_516,
    "05c71ce0307248d886f1c8343b603a04bd01a426fa1cf98f7cfd37bdc913341e",
);
const V21_V22_V17: (usize, &str) = (
    22_210,
    "7b782c8683b771fbb259b557c066694d24ce18827746ceea8c174eb97ae80372",
);
const SOURCE_V6_RETAINED_TERMINAL: (usize, &str) = (
    11_550,
    "246b0795e8a9e54cbd21308c07eeb39285cdc51b5d356d2bffa26631507f96fe",
);
const SOURCE_V7_PENDING: (usize, &str) = (
    4_523,
    "a658fbcc0d9e912ada2138c869d887856b90a55a78e2829eba78a996d70bde55",
);
const V22_V11: (usize, &str) = (
    9_859,
    "783021cd1285c388f290d5bed642913126731a2d093c9c37ba8878f321cca8ab",
);
const SOURCE_V7_TERMINAL: (usize, &str) = (
    4_629,
    "114adf32e00b19226d5efdd9f1f7a445c432700a43e7713f5bcbe344100bca1e",
);
const V13: (usize, &str) = (
    2_871,
    "949768704d3131d0367cbe2d0e6bf62352fc2ceebf5e11b78b8a32cce6b53fc8",
);
const V14: (usize, &str) = (
    686,
    "86c5cc18c5b6d7281e3573e7cd119da6b06688164b3bf0abbc91b5391a48b390",
);
const V15: (usize, &str) = (
    3_673,
    "20fcbce2312356cf88a704ef66ad135ed282313f0ed551c72c950198a9f0c95a",
);
const V18: (usize, &str) = (
    4_008,
    "a6763e78dbf638fe7e567166a4743d1a4825e7bfb01b3946d3ca58b2c97aa471",
);
const V19: (usize, &str) = (
    4_620,
    "0ca057358228bd8dd88161d3492e56ffdc28f238ac5ae0e2fe3d7c85473bd31e",
);

/// R-g1-3 (m4-fix-rg4): mount recomputation accepts the stored fixture `name`
/// as the row `row` of `f` and refuses it with one byte changed.
fn fixture_mounts(f: &Fixture, name: &str, expected: (usize, &str), row: (&str, Option<&[u8]>)) {
    crate::data::tests::golden_fixtures::mounts(f, name, expected, row, None);
}
const TARGET: &str = "kind=31 AND target_identity=?";

/// The stored record of [`history_v13_proof_bytes_are_frozen`].
#[test]
fn history_v13_stored_fixture_mounts() {
    let f = deletion_history::populated_fixture();
    let (apply, _) = applied(&f, deletion_history::ready);
    let name = "history_v13_proof_bytes_are_frozen.kind31.format13.bin";
    fixture_mounts(&f, name, V13, (TARGET, Some(apply.operation.as_bytes())));
}

/// The stored record of [`history_v14_proof_bytes_are_frozen`].
#[test]
fn history_v14_stored_fixture_mounts() {
    let f = Fixture::new();
    let (apply, _) = applied(&f, |store| {
        publication::retired_scope_tests::ready(store, 0)
    });
    let name = "history_v14_proof_bytes_are_frozen.kind31.format14.bin";
    fixture_mounts(&f, name, V14, (TARGET, Some(apply.operation.as_bytes())));
}

/// The stored record of [`history_v15_proof_bytes_are_frozen`].
#[test]
fn history_v15_stored_fixture_mounts() {
    let f = scope_repairs::ambiguous();
    let (apply, _) = applied(&f, |store| {
        scope_repairs::choice_history_tests::complete_choice(store, true)
    });
    let name = "history_v15_proof_bytes_are_frozen.kind31.format15.bin";
    fixture_mounts(&f, name, V15, (TARGET, Some(apply.operation.as_bytes())));
}

/// The stored record of [`retained_terminal_v18_proof_bytes_are_frozen`].
#[test]
fn retained_terminal_v18_stored_fixture_mounts() {
    let f = Fixture::new();
    let (apply, _) = applied(&f, |store| {
        publication::retired_scope_tests::terminal_pending(store, false, true).0
    });
    let name = "retained_terminal_v18_proof_bytes_are_frozen.kind31.format18.bin";
    fixture_mounts(&f, name, V18, (TARGET, Some(apply.operation.as_bytes())));
}

/// The pending kind-35 source-v7 case of
/// [`retained_v22_v11_and_source_v7_bytes_are_frozen`], before the decision.
#[test]
fn retained_source_v7_pending_stored_fixture_mounts() {
    let f = scope_repairs::retained_tests::forward_fixture();
    {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::App, 203);
        scope_repairs::capture(&mut store);
    }
    let name = "retained_v22_v11_and_source_v7_bytes_are_frozen.kind35.format8.bin";
    fixture_mounts(&f, name, SOURCE_V7_PENDING, ("kind=35", None));
}

/// The kind-31 v22-around-v11 record and the terminal kind-35 source-v7 case
/// of [`retained_v22_v11_and_source_v7_bytes_are_frozen`].
#[test]
fn retained_v22_v11_and_source_v7_terminal_stored_fixtures_mount() {
    let f = scope_repairs::retained_tests::forward_fixture();
    let apply = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 203);
        let record = scope_repairs::capture(&mut store);
        store
            .execute_at(
                store.token(),
                &scope_repairs::decide(&record, 210, true),
                date(),
            )
            .unwrap();
        let apply = application(&choice, &chosen, 212);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        apply
    };
    let name = "retained_v22_v11_and_source_v7_bytes_are_frozen.kind31.format22.bin";
    fixture_mounts(
        &f,
        name,
        V22_V11,
        (TARGET, Some(apply.operation.as_bytes())),
    );
    let name = "retained_v22_v11_and_source_v7_bytes_are_frozen.kind35.format2.bin";
    fixture_mounts(&f, name, SOURCE_V7_TERMINAL, ("kind=35 AND stage=2", None));
}
