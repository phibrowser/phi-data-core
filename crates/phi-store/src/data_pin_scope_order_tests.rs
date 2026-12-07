//! Mount witnesses of the replica-independent ordinal order (A27, kind-31 v22
//! and kind-35 source v6, 2026-11-03). The order is part of the recorded
//! proof: mount recomputes it and refuses a record whose order was added,
//! stripped or relabelled. Registered under the pending-scope P4 suite to
//! reuse its fixtures.
use super::*;

const V9: &[u8] = b"phi-pin-scope-conversion-v9\0";
const V21: &[u8] = b"phi-pin-scope-conversion-v21\0";
const V22: &[u8] = b"phi-pin-scope-conversion-v22\0";

fn framed(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = magic.to_vec();
    out.extend((body.len() as u64).to_be_bytes());
    out.extend(body);
    out
}
/// The framed body and the trailing name entries of a v21 record.
fn split_v21(raw: &[u8]) -> (&[u8], &[u8]) {
    assert!(raw.starts_with(V21));
    let n = u64::from_be_bytes(raw[V21.len()..V21.len() + 8].try_into().unwrap()) as usize;
    let start = V21.len() + 8;
    (&raw[start..start + n], &raw[start + n..])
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
/// Replace the kind-31 record; the commit sequence advances so mount
/// validates the record itself.
fn rewrite(f: &Fixture, raw: &[u8], format: i64) {
    let db = f.connection();
    let digest: [u8; 32] = Sha256::digest(raw).into();
    db.execute(
        "UPDATE lifecycle_journals SET evidence=?,decision_digest=?,format_version=? WHERE kind=31",
        params![raw, digest.as_slice(), format],
    )
    .unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
}
/// Mount refuses: the recomputation differs from the record (`InvalidData`)
/// or cannot reproduce the recorded conversion at all (`UnsupportedState`,
/// for example when another order no longer admits a recorded match).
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
/// The frozen-golden P4 scenario: one positive-ordinal match, v21 record.
fn p4_conversion(f: &Fixture) -> (Request, Outcome) {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let raw = payload(&store);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"pending-p4", false, &[entry(&raw, 1)]),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
    (apply, done)
}

/// v22 is recomputed at mount. In this layout the two orders disagree
/// (`other-pin` wins ordinal zero by account identity, `pin-a` by local ID),
/// so stripping the v22 wrapper, or adding one to a legacy record of the
/// legacy layout, changes the recomputed allocations and refuses mount. An
/// unnamed v22 body is refused too; the originals then mount and replay.
#[test]
fn order_v22_is_recomputed_and_added_or_stripped_order_refuses_mount() {
    let f = fixture();
    let (apply, done) = p4_conversion(&f);
    let (format, original) = record(&f);
    assert_eq!(format, 21);
    let (body, names) = split_v21(&original);
    let v9 = crate::data::tests::v22_body(body);
    assert!(v9.starts_with(V9));
    let mut stripped = framed(V21, v9);
    stripped.extend(names);
    // Without its v22 wrapper (bare v9, or v9 inside the v21 name) the body
    // recomputes under the legacy order, which cannot reproduce the recorded
    // positive match: `UnsupportedState`. The v22 body without its v21 name
    // misses the required names: `InvalidData`.
    for (case, raw, format, error) in [
        (
            "v22 stripped inside the v21 name",
            stripped,
            21,
            Error::UnsupportedState,
        ),
        (
            "v22 body without its v21 name",
            body.to_vec(),
            22,
            Error::InvalidData,
        ),
        ("bare v9 body", v9.to_vec(), 9, Error::UnsupportedState),
    ] {
        rewrite(&f, &raw, format);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        assert_eq!(
            Store::open(&mut control, &f.path).err(),
            Some(error),
            "{case}"
        );
    }
    rewrite(&f, &original, 21);
    replays(&f, &apply, &done);

    // A legacy record (legacy writer, legacy layout) gains a forged v22.
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    let legacy = legacy_layout_fixture();
    let (apply, done) = p4_conversion(&legacy);
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(false));
    let (format, original) = record(&legacy);
    assert_eq!(format, 21);
    let (body, names) = split_v21(&original);
    assert!(body.starts_with(V9), "legacy writer: no v22");
    let mut forged = framed(V21, &framed(V22, body));
    forged.extend(names);
    rewrite(&legacy, &forged, 21);
    assert!(refused(&legacy), "v22 added to a legacy record");
    rewrite(&legacy, &original, 21);
    replays(&legacy, &apply, &done);
}

/// A v22 wrapper around a body without bindings (below v4) is refused; the
/// bare v3 record mounts.
#[test]
fn order_v22_around_a_v3_body_refuses_mount() {
    let f = variant_fixture();
    let (apply, done) = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 201);
        let apply = application(&choice, &result, 202);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        (apply, done)
    };
    let (format, original) = record(&f);
    assert_eq!(format, 3, "no bindings: the legacy order, no wrapper");
    assert!(original.starts_with(b"phi-pin-scope-conversion-v3\0"));
    rewrite(&f, &framed(V22, &original), 22);
    assert!(refused(&f), "v22 around v3");
    rewrite(&f, &original, 3);
    replays(&f, &apply, &done);
}

/// Kind-35 source v6 cannot be relabelled as v5: the case ID binds the exact
/// source bytes, so the relabelled row refuses mount.
#[test]
fn order_kind35_source_v6_cannot_be_relabelled_as_v5() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let derived = payload(&store);
    let mismatch = change(&derived, |p| {
        p.title = Some(wire::SettingValue::string("Different signature", 84))
    });
    let _apply = stage(&mut store, std::slice::from_ref(&mismatch));
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_eq!(
        record
            .contributions
            .iter()
            .map(|c| c.source.as_str())
            .collect::<Vec<_>>(),
        ["pin-a"],
        "ordinal one (`pin-a`) fails its signature; see `fixture`"
    );
    drop(store);
    let (format, raw): (i64, Vec<u8>) = f
        .connection()
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=35",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let v6 = b"phi-pin-scope-repair-source-v6\0";
    assert_eq!(format, 7);
    assert!(raw.starts_with(v6));
    let mut forged = b"phi-pin-scope-repair-source-v5\0".to_vec();
    forged.extend(&raw[v6.len()..]);
    let db = f.connection();
    db.execute(
        "UPDATE lifecycle_journals SET format_version=6,evidence=?,decision_digest=? WHERE kind=35",
        params![forged, Sha256::digest(&forged).as_slice()],
    )
    .unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    drop(db);
    assert!(matches!(
        Store::open(&mut control, &f.path).err(),
        Some(Error::InvalidData)
    ));
}
