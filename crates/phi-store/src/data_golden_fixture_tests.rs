//! Stored-byte golden fixtures (m4-fix-rg4, 2026-11-04).
//!
//! Each frozen golden that needs no masking beyond one verbatim input envelope
//! also has its exact stored record in
//! `crates/phi-store/tests/fixtures/goldens/<test>.kind<K>.format<F>[.<part>].bin`.
//! These files are Rust-owned regression locks captured once at the
//! m4-fix-rg4 commit from the golden tests' own (masked) bytes; there is no
//! external reference, and they are never regenerated to make a test pass.
//! Schema 11 (wider splits, M5) moved embedded row images to version 10 with
//! six more registered columns, so the fixtures holding row images and their
//! frozen values were recaptured once from the same scenarios; each length
//! grew by exactly 30 bytes (six NULL cells) per original image it holds;
//! the other differences are the image version and digests over images
//! (`history_v14` holds no image and kept its bytes).
//!
//! [`mounts`] ties a fixture to mount recomputation rather than to the
//! current writer: the scenario builds a fresh temporary Store, the fixture
//! bytes replace the stored record through the same external SQL path the
//! golden tests use for legacy and forged records (record, decision digest,
//! format, and the trailing completion digest of a terminal kind-35 case that
//! references the record), and an external commit-sequence advance forces
//! mount to validate the stored record itself. Mount must accept the fixture
//! and refuse it with one byte changed.
use super::*;
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The fixture's bytes, after checking that its length and SHA-256 equal the
/// golden test's frozen value.
pub(super) fn fixture(name: &str, expected: (usize, &str)) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/goldens")
        .join(name);
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        (bytes.len(), hex(&Sha256::digest(&bytes)).as_str()),
        expected,
        "{name}: the fixture digest equals the frozen golden value"
    );
    bytes
}

/// The journal format encoded in a fixture name (`.format<F>.`).
fn format(name: &str) -> i64 {
    let at = name.find(".format").unwrap() + ".format".len();
    name[at..].split(['.']).next().unwrap().parse().unwrap()
}

/// The unique slot where the golden test zeroed the verbatim input envelope:
/// the envelope is framed by its u64-BE length, so the slot is that length
/// followed by `len` zero bytes.
fn slot(bytes: &[u8], len: usize) -> std::ops::Range<usize> {
    let frame = (len as u64).to_be_bytes();
    let slots: Vec<_> = (8..=bytes.len().saturating_sub(len))
        .filter(|&at| bytes[at - 8..at] == frame && bytes[at..at + len].iter().all(|b| *b == 0))
        .map(|at| at..at + len)
        .collect();
    assert_eq!(slots.len(), 1, "one masked envelope slot: {slots:?}");
    slots[0].clone()
}

/// Replace the lifecycle row selected by `row` (an SQL condition and its
/// optional parameter) with `bytes`, keep a terminal kind-35 case that
/// references the old record by its trailing digest consistent, and advance
/// the commit sequence so mount validates the stored records.
fn store_record(f: &Fixture, row: (&str, Option<&[u8]>), bytes: &[u8], format: i64) {
    let db = f.connection();
    let sql = format!("SELECT evidence FROM lifecycle_journals WHERE {}", row.0);
    let old: Vec<u8> = match row.1 {
        Some(p) => db.query_row(&sql, [p], |r| r.get(0)),
        None => db.query_row(&sql, [], |r| r.get(0)),
    }
    .unwrap();
    let old_digest: [u8; 32] = Sha256::digest(&old).into();
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let sql = format!(
        "UPDATE lifecycle_journals SET evidence=?1,decision_digest=?2,format_version=?3 WHERE {}",
        row.0.replace('?', "?4")
    );
    let changed = match row.1 {
        Some(p) => db.execute(&sql, params![bytes, digest.as_slice(), format, p]),
        None => db.execute(&sql, params![bytes, digest.as_slice(), format]),
    }
    .unwrap();
    assert_eq!(changed, 1, "{}", row.0);
    let cases: Vec<(Vec<u8>, Vec<u8>)> = db
        .prepare("SELECT operation_uuid,evidence FROM lifecycle_journals WHERE kind=35 AND stage=2")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (operation, mut case) in cases {
        let n = case.len();
        if n >= 32 && case[n - 32..] == old_digest && old_digest != digest {
            case[n - 32..].copy_from_slice(&digest);
            let case_digest: [u8; 32] = Sha256::digest(&case).into();
            db.execute(
                "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=35 AND stage=2 AND operation_uuid=?",
                params![case, case_digest.as_slice(), operation],
            )
            .unwrap();
        }
    }
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
}

fn mount(f: &Fixture) -> Result<(), Error> {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    Store::open(&mut control, &f.path).map(drop)
}

/// Mount accepts the fixture `name` as the stored record selected by `row`
/// and refuses it with one byte changed. `envelope`, when given, is the
/// scenario's verbatim input envelope, written into the slot the golden test
/// masked. The refusal is `InvalidData`.
pub(super) fn mounts(
    f: &Fixture,
    name: &str,
    expected: (usize, &str),
    row: (&str, Option<&[u8]>),
    envelope: Option<&[u8]>,
) {
    let mut bytes = fixture(name, expected);
    let masked = envelope.map(|e| {
        let at = slot(&bytes, e.len());
        bytes[at.clone()].copy_from_slice(e);
        at
    });
    let format = format(name);
    store_record(f, row, &bytes, format);
    assert_eq!(mount(f), Ok(()), "{name}: mount accepts the stored fixture");
    // One byte outside the envelope, in the middle of the record.
    let mut at = bytes.len() / 2;
    if let Some(slot) = &masked
        && slot.contains(&at)
    {
        at = slot.end + (bytes.len() - slot.end) / 2;
    }
    let mut changed = bytes.clone();
    changed[at] ^= 0x01;
    store_record(f, row, &changed, format);
    let refusal = mount(f).expect_err(&format!("{name}: byte {at} changed"));
    eprintln!("{name}: byte {at} of {} changed: {refusal:?}", bytes.len());
    assert_eq!(refusal, Error::InvalidData, "{name}: byte {at} changed");
    // The unchanged fixture mounts again: the refusal left nothing behind.
    store_record(f, row, &bytes, format);
    assert_eq!(mount(f), Ok(()), "{name}: restored");
}
