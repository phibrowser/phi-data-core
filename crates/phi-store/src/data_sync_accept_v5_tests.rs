//! Kind-32 plan v5 (M5, 2026-11-25): the page owner's match of a Pin that a
//! cleanup of the sync setup kept to the account's Pin of the same identity,
//! in the first replay after the store pairs again (option B; the rule is the
//! owner's decision of 2026-11-25, the design the implementer's).
//!
//! The record is built here by the validating constructor from the v2 record
//! of the single-copy D3 run: its one ordinal-zero entry relabelled rule 3
//! with an empty disclosure, which is what the page owner writes for a kept
//! Pin (rule (a) under `OrdinalZero::Rejoin`). The planner's own path inside
//! the window (a completed cleanup, the first replay not complete) is
//! witnessed by the runtime tests of `phi-runtime/src/setup_rejoin_tests.rs`:
//! a Store-level replica cannot pair again after a cleanup, because the
//! replica harness pairs through fixed registration journals
//! (`replica::initialize` after `cleanup_from` fails with `UnsupportedState`).
use super::*;
use crate::pin_matches::Record;

const V5: &[u8] = b"phi-pin-derived-match-plan-v5\0";

/// The single-copy run (one rule-1 entry, journal format 2) and its record.
fn single() -> (Met, Record) {
    let met = run(Case {
        copies: 1,
        ..Case::new(true)
    });
    assert_eq!(met.formats, vec![2]);
    let record = completion(&met.journal[0].2).record;
    assert_eq!(record.zero.len(), 1);
    assert_eq!(record.zero[0].rule, 1);
    assert!(record.origins.is_empty() && record.awaiting.is_empty());
    (met, record)
}
/// The v5 record of the same match: rule 3, no disclosure.
fn v5_of(v2: &Record) -> Record {
    let mut zero = v2.zero.clone();
    for z in &mut zero {
        z.rule = 3;
        z.disclosure.clear();
    }
    Record::new(
        v2.plan.store(),
        v2.plan.case(),
        v2.plan.view(),
        v2.plan.component().clone(),
        v2.plan.evidence().to_vec(),
        v2.origins.clone(),
        v2.account.clone(),
        zero,
        v2.awaiting.clone(),
    )
    .unwrap()
}
/// `bytes` with its plan prefix replaced by `prefix` (same length).
fn relabelled(bytes: &[u8], prefix: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[..prefix.len()].copy_from_slice(prefix);
    out
}

/// The v5 encoding is unique and each tampered form is refused by the record
/// check at decode, not by a digest: the bytes are re-encoded from the
/// tampered record, or carry another prefix over the same fields.
#[test]
fn accept_v5_record_encodes_uniquely_and_decode_refuses_tampering() {
    let (_, v2) = single();
    let v5 = v5_of(&v2);
    assert_eq!(v5.format(), 5);
    let bytes = v5.encode();
    assert!(bytes.starts_with(V5));
    // The component recomputes under `Rejoin`: the record decodes.
    assert_eq!(Record::decode(&bytes).unwrap(), v5);

    // A rule-3 entry with a non-empty disclosure.
    let mut t = v5.clone();
    t.zero[0].disclosure = v2.zero[0].disclosure.clone();
    assert!(!t.zero[0].disclosure.is_empty());
    assert!(Record::decode(&t.encode()).is_err(), "disclosure");
    // A v5 record with awaiting entries, and one with a positive-ordinal
    // origin. The single-copy component also fails later checks of the same
    // constructor for these inputs (the awaiting map, origins equal to the
    // positive pins), so they are refusals, not isolating witnesses.
    let mut t = v5.clone();
    t.awaiting.push(crate::pin_matches::Awaiting {
        candidate: t.zero[0].candidate,
        lineage: "dead-partner".into(),
        proof: vec![1],
    });
    assert!(Record::decode(&t.encode()).is_err(), "awaiting");
    let mut t = v5.clone();
    t.origins.push(crate::pin_matches::Origin {
        row: t.zero[0].row.clone(),
        completion: OperationId::from_bytes([9; 16]),
        digest: [9; 32],
    });
    assert!(Record::decode(&t.encode()).is_err(), "origins");
    // A v5 prefix over a rule-1 entry: the record re-encodes as v2.
    let v2_bytes = v2.encode();
    assert!(Record::decode(&v2_bytes).is_ok());
    assert!(
        Record::decode(&relabelled(&v2_bytes, V5)).is_err(),
        "v5 over rule 1"
    );
    // A v2, v3 or v4 prefix over a rule-3 entry.
    for prefix in [
        b"phi-pin-derived-match-plan-v2\0",
        b"phi-pin-derived-match-plan-v3\0",
        b"phi-pin-derived-match-plan-v4\0",
    ] {
        assert!(
            Record::decode(&relabelled(&bytes, prefix)).is_err(),
            "{}",
            String::from_utf8_lossy(prefix)
        );
    }
}

/// A kind-32 journal row of format 5 passes the mount's record check; each
/// tampered form is refused by it; restored, the store mounts again.
#[test]
fn accept_v5_mount_refuses_tampered_records() {
    let (met, v2) = single();
    let v5 = v5_of(&v2);
    let (operation, format, evidence) = met.journal[0].clone();
    assert_eq!(format, 2);
    let mut lock = locking::AccountLock::acquire(&met.second.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &met.second.identity).unwrap();
    let write = |format: i64, evidence: &[u8]| {
        let db = met.second.connection();
        let digest: [u8; 32] = Sha256::digest(evidence).into();
        db.execute(
            "UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=32 AND operation_uuid=?",
            params![format, evidence, digest.as_slice(), operation],
        )
        .unwrap();
    };
    let with = |record: &Record| {
        let mut c = completion(&evidence);
        c.record = record.clone();
        c.encode()
    };
    // The mount's record check (`validate_local_subset`, as in the D3
    // tampering witness): the v5 row passes, its component recomputed under
    // `Rejoin`. `Store::open` itself refuses any write made outside the Store,
    // so only the restored original bytes mount again.
    let good = with(&v5);
    let check = |format: i64, bytes: &[u8]| {
        write(format, bytes);
        validate_local_subset(&met.second.connection())
    };
    check(5, &good).unwrap();
    assert_eq!(completion(&good).record, v5);
    let refused = |format: i64, bytes: &[u8], what: &str| {
        assert!(check(format, bytes).is_err(), "{what}");
    };
    let mut t = v5.clone();
    t.zero[0].disclosure = v2.zero[0].disclosure.clone();
    refused(5, &with(&t), "a rule-3 entry with a disclosure");
    refused(2, &good, "journal format 2 carrying v5 bytes");
    refused(5, &evidence, "journal format 5 carrying v2 bytes");
    let mut tampered = good.clone();
    assert!(replace_all(
        &mut tampered,
        V5,
        b"phi-pin-derived-match-plan-v2\0"
    ));
    refused(2, &tampered, "a v2 prefix over rule 3");
    let mut tampered = evidence.clone();
    assert!(replace_all(
        &mut tampered,
        b"phi-pin-derived-match-plan-v2\0",
        V5
    ));
    refused(5, &tampered, "a v5 prefix over rule 1");
    // Restored, the store mounts.
    check(format, &evidence).unwrap();
    Store::open(&mut control, &met.second.path).unwrap();
}
