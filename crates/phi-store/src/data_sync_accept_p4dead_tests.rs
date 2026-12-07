//! M4 review fixes, P4 dead-partner equality (review R-g2-1b, 2026-11-04):
//! multi-replica conversions of a split survivor whose partner's remote death
//! is matched. Synthetic service and temporary Stores only.
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};

fn tag(identity: &[u8]) -> String {
    phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Pin,
        identity: identity.to_vec(),
    }
    .tag()
    .unwrap()
}
fn change_scope(store: &mut Store<'_, '_>, ops: &mut Operations, target: pins::Scope) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let out = command(
        store,
        ops,
        Command::ChangePinScope(pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
        2_000_000,
    );
    assert!(matches!(out, Outcome::PinScopeRequested { .. }), "{out:?}");
}
fn follow(store: &mut Store<'_, '_>) -> Progress {
    store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
}
/// Every service Pin still names the dead partner: no unlink is fabricated.
fn no_fabricated_unlink(server: &Service, partner: &str, ctx: &str) {
    for e in server.entities(commits::Kind::Pin) {
        let Some(EntityKind::PinTab(p)) = &e.kind else {
            panic!("{ctx}")
        };
        assert!(
            phi_core::pin_identity::local_lineages_equal(
                value(&p.split_partner_uuid).str(),
                partner
            ),
            "{ctx}: {p:?}"
        );
    }
}

/// Replicas with a claimed App split pair `ids[0]`/`ids[1]`, settled.
/// Binds the survivor's identity and the dead half's identity and lineage.
macro_rules! pair {
    ($seed:expr, [$(($f:ident, $c:ident, $st:ident, $k:ident)),+], $server:ident, $ops:ident, $survivor:ident, $dead:ident, $dead_lineage:ident) => {
        let mut n = 0u8;
        $(
            let $f = Fixture::new_replica("account", [$seed + n; 16]);
            n += 1;
        )+
        let _ = n;
        for f in [$(&$f),+] {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        $(
            let mut $c = locking::AccountLock::acquire(&$f.dir).unwrap();
        )+
        $(
            let mut $c = ControlStore::open(&mut $c, &$f.identity).unwrap();
        )+
        $(
            #[allow(unused_mut)]
            let mut $st = Store::open(&mut $c, &$f.path).unwrap();
        )+
        let mut key = $seed;
        $(
            let $k = replica::initialize(&mut $st, key);
            key += 1;
        )+
        let _ = key;
        let mut $server = Service::default();
        let first = [$(&$st),+][0];
        $server.seed_profile(first);
        $server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut $ops = Operations::default();
        let ids = {
            let first = [$(&mut $st),+].into_iter().next().unwrap();
            create_pins(first, &mut $ops, "p4dead", 1_000_020)
        };
        replica::settle_all(&mut [$(&mut $st),+], &[$(&$k),+], &(0..[$(&$k),+].len()).collect::<Vec<_>>(), &mut $server, &mut $ops, 25);
        let $survivor = identity_of([$(&$st),+][0], 4, ids[0].as_str());
        let $dead = identity_of([$(&$st),+][0], 4, ids[1].as_str());
        let $dead_lineage = phi_core::pin_identity::Key::decode(&$dead)
            .unwrap()
            .lineage()
            .to_owned();
    };
}

/// The local state compared across reopen: actual scope, stability, claimed
/// Pin identities and death-matched waits.
fn state(st: &Store<'_, '_>) -> (pins::Scope, bool, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let scope = st.inspect_pin_scope(st.token()).unwrap().unwrap();
    let claims: Vec<Vec<u8>> = st
        .db
        .prepare("SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL ORDER BY identity")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    (
        scope.actual,
        scope.pending.is_none(),
        claims,
        replica::death_matched_waits(st),
    )
}
/// No follower ever reported `PartnerInput`.
fn assert_no_partner_input(progress: &Progress, ctx: &str) {
    if let Progress::Waiting(w) = progress {
        assert!(
            !w.dependencies.contains(&Dependency::PartnerInput),
            "{ctx}: {w:?}"
        );
    }
}
/// Rounds in the given replica order, following after each, asserting that
/// no follower reports `PartnerInput`.
fn rounds(
    stores: &mut [&mut Store<'_, '_>],
    keys: &[&DevicePrivateKey],
    server: &mut Service,
    ops: &mut Operations,
    n: usize,
    ctx: &str,
) {
    for _ in 0..n {
        for (st, key) in stores.iter_mut().zip(keys) {
            replica::round(st, key, server, ops, 25);
            assert_no_partner_input(&follow(st), ctx);
        }
    }
}
/// The one kind-32 completion of a replica.
fn completions(store: &Store<'_, '_>) -> Vec<(Vec<u8>, i64, Vec<u8>)> {
    store
        .db
        .prepare("SELECT operation_uuid,format_version,evidence FROM lifecycle_journals WHERE kind=32 ORDER BY expected_revision,operation_uuid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn completion(evidence: &[u8]) -> crate::pin_matches::Completion {
    crate::pin_matches::Completion::decode(evidence).unwrap()
}
/// The Profile copy identity of `survivor` (same lineage, Profile owner).
fn copy_of(store: &Store<'_, '_>, survivor: &[u8]) -> Vec<u8> {
    let lineage = phi_core::pin_identity::Key::decode(survivor)
        .unwrap()
        .lineage()
        .to_owned();
    let claims: Vec<Vec<u8>> = store
        .db
        .prepare("SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    claims
        .into_iter()
        .find(|c| {
            let k = phi_core::pin_identity::Key::decode(c).unwrap();
            k.lineage() == lineage && matches!(k.owner(), phi_core::wire::PinOwner::Profile(_))
        })
        .unwrap()
}
/// Reopen both replicas: `ExplicitRetry` is `Stable`, the strict settle
/// holds again and the local state is unchanged.
macro_rules! reopen_stable {
    ($a:ident, $ca:ident, $fa:ident, $b:ident, $cb:ident, $fb:ident, $ka:ident, $kb:ident, $server:ident, $ops:ident, $ctx:expr) => {
        let before = (state(&$a), state(&$b));
        drop($a);
        drop($b);
        let mut $a = Store::open(&mut $ca, &$fa.path).unwrap();
        let mut $b = Store::open(&mut $cb, &$fb.path).unwrap();
        for (st, who) in [(&mut $a, "A"), (&mut $b, "B")] {
            let p = st
                .follow_pin_scope_at(st.token(), 0, Trigger::ExplicitRetry, Some(date()))
                .unwrap();
            assert_eq!(p, Progress::Stable, "{} {who}: after reopen", $ctx);
        }
        replica::settle_all(
            &mut [&mut $a, &mut $b],
            &[&$ka, &$kb],
            &[0, 1],
            &mut $server,
            &mut $ops,
            25,
        );
        assert_eq!(
            (state(&$a), state(&$b)),
            before,
            "{}: stable across reopen",
            $ctx
        );
    };
}

/// Review R-g2-1b, B converts first (kind-32 plan v4): A's choice reaches B
/// before A's Profile copy, so B applies with no held input and its own
/// converted copy stays unclaimed with its awaiting row-cell seed. A's copy
/// then meets it on B's page: the P4 dead-partner match is recorded as
/// kind-32 plan v4 with one awaiting entry naming the dead lineage and its
/// retained death proof. The death lands before the choice, or during it (held
/// by A's pending choice and landed immediately before Apply on both). Both
/// replicas reach the strict fixed point with no listed wait (both copies'
/// waits are death-matched at lineage level), no follower ever reports
/// `PartnerInput`, no unlink is fabricated, and reopen is stable.
#[test]
fn p4dead_two_replicas_b_converts_first_records_kind_32_v4() {
    for during in [false, true] {
        let ctx = format!("death during the choice={during}");
        pair!(
            151,
            [(fa, ca, a, ka), (fb, cb, b, kb)],
            server,
            ops,
            survivor,
            dead,
            dead_lineage
        );
        if !during {
            server.tombstone(&tag(&dead));
            replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        }
        change_scope(&mut a, &mut ops, pins::Scope::Profile);
        if during {
            server.tombstone(&tag(&dead));
            drop(replica::pull(&mut a, &ka, &server, 25));
        }
        let p = follow(&mut a);
        assert!(matches!(p, Progress::Applied { .. }), "{ctx}: {p:?}");
        // A publishes its choice first; B applies before A's copy publishes.
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
        replica::round(&mut b, &kb, &mut server, &mut ops, 25);
        let p = follow(&mut b);
        assert!(matches!(p, Progress::Applied { .. }), "{ctx}: B {p:?}");
        assert!(completions(&b).is_empty(), "{ctx}");
        rounds(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &mut server,
            &mut ops,
            3,
            &ctx,
        );
        replica::settle_all(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &[0, 1],
            &mut server,
            &mut ops,
            25,
        );
        assert!(completions(&a).is_empty(), "{ctx}");
        let journal = completions(&b);
        assert_eq!(
            journal.iter().map(|j| j.1).collect::<Vec<_>>(),
            vec![4],
            "{ctx}"
        );
        let record = completion(&journal[0].2).record;
        assert!(
            record
                .encode()
                .starts_with(b"phi-pin-derived-match-plan-v4\0")
        );
        assert_eq!(record.awaiting.len(), 1, "{ctx}");
        assert_eq!(
            record.awaiting[0].lineage,
            phi_core::pin_identity::local_lineage_key(&dead_lineage)
        );
        assert_eq!(record.zero.len(), 1, "{ctx}: rule (a) with disclosure");
        let copy = copy_of(&b, &survivor);
        for (st, who) in [(&a, "A"), (&b, "B")] {
            let (actual, stable, claims, matched) = state(st);
            assert_eq!(
                (actual, stable),
                (pins::Scope::Profile, true),
                "{ctx} {who}"
            );
            assert_eq!(claims, vec![survivor.clone(), copy.clone()], "{ctx} {who}");
            assert_eq!(matched, vec![survivor.clone(), copy.clone()], "{ctx} {who}");
        }
        no_fabricated_unlink(&server, &dead_lineage, &ctx);
        reopen_stable!(a, ca, fa, b, cb, fb, ka, kb, server, ops, ctx);
    }
}

/// Concurrent choice: both replicas choose Profile and convert locally before
/// either learns the other's choice. The scope register settles to one value
/// and the losing create meets the winner's copy through kind-32 plan v4. The
/// strict fixed point holds with no listed wait and no fabricated unlink.
#[test]
fn p4dead_concurrent_choice_meets_kind_32_v4() {
    pair!(
        161,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    server.tombstone(&tag(&dead));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    change_scope(&mut b, &mut ops, pins::Scope::Profile);
    for st in [&mut a, &mut b] {
        let p = follow(st);
        assert!(matches!(p, Progress::Applied { .. }), "{p:?}");
    }
    rounds(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &mut server,
        &mut ops,
        4,
        "concurrent",
    );
    replica::settle_all(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &[0, 1],
        &mut server,
        &mut ops,
        25,
    );
    let formats: Vec<i64> = [&a, &b]
        .iter()
        .flat_map(|st| completions(st).into_iter().map(|j| j.1))
        .collect();
    assert_eq!(formats, vec![4], "exactly the losing create records v4");
    let copy = copy_of(&a, &survivor);
    for st in [&a, &b] {
        assert_eq!(state(st).3, vec![survivor.clone(), copy.clone()]);
    }
    no_fabricated_unlink(&server, &dead_lineage, "concurrent");
    reopen_stable!(a, ca, fa, b, cb, fb, ka, kb, server, ops, "concurrent");
}

/// Three replicas. C is offline while A converts and B adopts.
/// * Late death: C has not landed the death when it adopts the choice. Its
///   follower lands the held source death immediately before Apply, so the
///   lineage-level death test holds deterministically at Apply and C's
///   conversion P4-matches A's copy (kind-31 path) without `PartnerInput`.
/// * C revival fallback: C edited the dead partner offline, so its edit
///   survives the death with an owed revival. C publishes that revival before
///   Apply (E2), so `L` is live again and the dead-partner rule no longer
///   applies: C converts the pair and its Profile copy of `L` satisfies A's and
///   B's copy waits by the ordinary rule. A and B keep C's App revival as the
///   documented dormant copy for the App scope, with their App backup still
///   waiting for it; the dormant envelope is exactly C's accepted revival.
#[test]
fn p4dead_three_replicas_late_death_and_c_revival_fallback() {
    for revive in [false, true] {
        let ctx = format!("C revives={revive}");
        pair!(
            181,
            [(fa, ca, a, ka), (fb, cb, b, kb), (fc, cc, c, kc)],
            server,
            ops,
            survivor,
            dead,
            dead_lineage
        );
        if revive {
            let c_dead = claim(&c, 4, &dead);
            edit_pin(&mut c, &mut ops, &c_dead, "revived by c", 2_000_050);
        }
        server.tombstone(&tag(&dead));
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        change_scope(&mut a, &mut ops, pins::Scope::Profile);
        assert!(matches!(follow(&mut a), Progress::Applied { .. }), "{ctx}");
        rounds(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &mut server,
            &mut ops,
            3,
            &ctx,
        );
        // C pulls the death, the choice and A's copy together.
        drop(replica::pull(&mut c, &kc, &server, 25));
        let held: i64 =
            c.db.query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE reason=5 AND disposition=3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(held, 1, "{ctx}: C holds the death");
        let p = follow(&mut c);
        assert_no_partner_input(&p, &ctx);
        if revive {
            let Progress::Waiting(w) = &p else {
                panic!("{ctx}: {p:?}")
            };
            assert_eq!(w.dependencies, vec![Dependency::UnsentRequest], "{ctx}");
        } else {
            assert!(matches!(p, Progress::Applied { .. }), "{ctx}: {p:?}");
        }
        rounds(
            &mut [&mut c, &mut a, &mut b],
            &[&kc, &ka, &kb],
            &mut server,
            &mut ops,
            4,
            &ctx,
        );
        let dormant: Vec<(usize, &[u8])> = if revive {
            vec![(0, &dead), (1, &dead)]
        } else {
            vec![]
        };
        replica::settle_waiting(
            &mut [&mut a, &mut b, &mut c],
            &[&ka, &kb, &kc],
            &[0, 1, 2],
            &mut server,
            &mut ops,
            25,
            replica::Waits {
                dormant_copies: &dormant,
                ..Default::default()
            },
        );
        let copy = copy_of(&a, &survivor);
        if revive {
            // C's App revival is accepted on C and dormant on A and B.
            let accepted: (String, i64) = c
                .db
                .query_row("SELECT server_id,server_version FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim IS NOT NULL", [&dead], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap();
            for st in [&a, &b] {
                let parked: (String, i64) = st
                    .db
                    .query_row("SELECT server_id,server_version FROM unreadable_arrivals WHERE tag_hash=? AND reason=3 AND disposition=0", [tag(&dead)], |r| Ok((r.get(0)?, r.get(1)?)))
                    .unwrap();
                assert_eq!(parked, accepted, "{ctx}");
                assert!(
                    state(st).3.is_empty(),
                    "{ctx}: L is live, nothing is death-matched"
                );
            }
            // Every replica pairs the Profile copies of S and L.
            for st in [&a, &b, &c] {
                let paired: i64 = st
                    .db
                    .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND split_partner IS NOT NULL", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(paired, 2, "{ctx}");
            }
        } else {
            for st in [&a, &b, &c] {
                assert_eq!(state(st).3, vec![survivor.clone(), copy.clone()], "{ctx}");
            }
            no_fabricated_unlink(&server, &dead_lineage, &ctx);
        }
    }
}

/// A chained conversion, App to Profile to Space, never reports
/// `PartnerInput`: the Profile copy's wait for `(L, Profile)` and the Space
/// copy's wait for `(L, Space)` are death-matched at lineage level by `L`'s
/// App death, so each conversion stages the survivor as a single awaiting Pin
/// and both replicas reach the strict fixed point after each step.
#[test]
fn p4dead_chained_app_profile_space_never_reports_partner_input() {
    pair!(
        171,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    server.tombstone(&tag(&dead));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    for target in [pins::Scope::Profile, pins::Scope::Space] {
        let ctx = format!("{target:?}");
        change_scope(&mut a, &mut ops, target);
        let p = follow(&mut a);
        assert!(matches!(p, Progress::Applied { .. }), "{ctx}: {p:?}");
        rounds(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &mut server,
            &mut ops,
            4,
            &ctx,
        );
        replica::settle_all(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &[0, 1],
            &mut server,
            &mut ops,
            25,
        );
        for st in [&a, &b] {
            let (actual, stable, claims, matched) = state(st);
            assert_eq!((actual, stable), (target, true), "{ctx}");
            assert_eq!(
                matched, claims,
                "{ctx}: every survivor copy is death-matched"
            );
        }
    }
    assert_eq!(
        state(&a).2.len(),
        3,
        "App, Profile and Space copies of the survivor"
    );
    no_fabricated_unlink(&server, &dead_lineage, "chained");
    let _ = survivor;
    reopen_stable!(a, ca, fa, b, cb, fb, ka, kb, server, ops, "chained");
}

/// Replace every occurrence of `needle` in `bytes` with `with` (same length).
fn replace_all(bytes: &mut [u8], needle: &[u8], with: &[u8]) -> bool {
    assert_eq!(needle.len(), with.len());
    let mut found = false;
    let mut at = 0;
    while let Some(i) = bytes[at..].windows(needle.len()).position(|w| w == needle) {
        bytes[at + i..at + i + needle.len()].copy_from_slice(with);
        at += i + needle.len();
        found = true;
    }
    found
}
/// The kind-32 v4 plan bytes with the values that differ between runs of the
/// replica harness canonicalized, as for the v3 golden: the synthetic service
/// encrypts with a random nonce, the adopting device's Apply operation and so
/// its converted row IDs and the page planning digest derive from it.
/// Incoming envelopes and the three digests are zeroed, converted row IDs are
/// replaced by fixed same-length names and candidates renumbered by pin order
/// through the validating constructor. Every other byte (format, field order,
/// rule byte, identities, signatures, payloads, disclosure snapshot, awaiting
/// entry, death proof image, account context) is locked.
fn masked_v4(record: &crate::pin_matches::Record) -> Vec<u8> {
    let mut component = record.plan.component().clone();
    let numbers: std::collections::BTreeMap<u64, u64> = component
        .pins
        .iter()
        .enumerate()
        .map(|(n, p)| (p.allocation.candidate, n as u64))
        .collect();
    for pin in &mut component.pins {
        pin.allocation.candidate = numbers[&pin.allocation.candidate];
        for member in &mut pin.allocation.members {
            member.id = numbers[&member.id];
        }
        pin.partner_candidate = pin.partner_candidate.map(|c| numbers[&c]);
    }
    for binding in &mut component.bindings {
        binding.candidate = numbers[&binding.candidate];
    }
    let mut zero = record.zero.clone();
    for z in &mut zero {
        z.candidate = numbers[&z.candidate];
    }
    zero.sort_by_key(|z| z.candidate);
    let mut awaiting = record.awaiting.clone();
    for entry in &mut awaiting {
        entry.candidate = numbers[&entry.candidate];
    }
    awaiting.sort_by_key(|e| e.candidate);
    let record = crate::pin_matches::Record::new(
        record.plan.store(),
        record.plan.case(),
        record.plan.view(),
        component,
        record.plan.evidence().to_vec(),
        record.origins.clone(),
        record.account.clone(),
        zero,
        awaiting,
    )
    .unwrap();
    let mut bytes = record.encode();
    for evidence in record.plan.evidence() {
        if evidence.kind == crate::pin_repairs::EvidenceKind::IncomingEnvelope {
            assert!(replace_all(
                &mut bytes,
                &evidence.bytes,
                &vec![0; evidence.bytes.len()]
            ));
        }
    }
    let context = record.plan.context();
    for value in [
        context.evidence_digest.as_slice(),
        context.operation.as_bytes().as_slice(),
        record.plan.case().as_bytes().as_slice(),
    ] {
        replace_all(&mut bytes, value, &vec![0; value.len()]);
    }
    for (n, pin) in record.plan.component().pins.iter().enumerate() {
        let row = pin.allocation.row.as_str().as_bytes();
        let name = format!("converted-row-{n}");
        let mut with = vec![b'-'; row.len()];
        with[..name.len()].copy_from_slice(name.as_bytes());
        assert!(replace_all(&mut bytes, row, &with));
    }
    bytes
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
/// B's kind-32 v4 record of the B-converts-first scenario (death before the
/// choice), masked.
fn v4_run() -> Vec<u8> {
    pair!(
        151,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    server.tombstone(&tag(&dead));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    assert!(matches!(follow(&mut a), Progress::Applied { .. }));
    replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    replica::round(&mut b, &kb, &mut server, &mut ops, 25);
    assert!(matches!(follow(&mut b), Progress::Applied { .. }));
    rounds(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &mut server,
        &mut ops,
        3,
        "v4",
    );
    let journal = completions(&b);
    assert_eq!(journal.len(), 1);
    let _ = (survivor, dead_lineage);
    masked_v4(&completion(&journal[0].2).record)
}

/// Rust-owned regression lock for kind-32 plan v4 (P4 dead-partner equality,
/// 2026-11-04): B's record of the B-converts-first scenario, masked as above.
/// Captured once at the m4-p4dead commit with two equal runs in separate
/// processes; there is no external reference. Never update these values to
/// make the test pass: a changed record needs a new format version.
#[test]
fn page_dead_partner_v4_proof_bytes_are_frozen() {
    let masked = v4_run();
    assert!(masked.starts_with(b"phi-pin-derived-match-plan-v4\0"));
    assert_eq!(
        (masked.len(), hex(&Sha256::digest(&masked)).as_str()),
        (V4_LENGTH, V4_DIGEST)
    );
}
const V4_LENGTH: usize = 4_682;
const V4_DIGEST: &str = "a4c5d2d663458b4c3d5e5b4a33d757d53960fa106e0372f8679d0305b6545e97";

/// Create one more unpaired App Pin on `store`; returns its local ID.
fn create_single(store: &mut Store<'_, '_>, ops: &mut Operations, title: &str) -> LocalTabId {
    let Outcome::Created { ids, .. } = command(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: gen0(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: title.into(),
                url: UrlInput::Serialized("https://p4dead.test/other".into()),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
        1_000_030,
    ) else {
        panic!("pin create")
    };
    ids[0].clone()
}
/// Write tampered kind-32 or kind-31 evidence (re-digested), check that
/// validation and mount refuse it with the database bytes unchanged, then
/// restore the original and mount again.
fn tamper_journal(
    fixture: &Fixture,
    control: &mut ControlStore<'_>,
    kind: i64,
    operation: &[u8],
    original: (i64, Vec<u8>),
    tampered: (i64, Vec<u8>),
    what: &str,
) {
    assert_ne!(tampered, original, "{what}");
    let write = |(format, evidence): &(i64, Vec<u8>)| {
        let db = fixture.connection();
        let digest: [u8; 32] = Sha256::digest(evidence).into();
        db.execute(
            "UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=? AND operation_uuid=?",
            params![format, evidence, digest.as_slice(), kind, operation],
        )
        .unwrap();
    };
    write(&tampered);
    let before = fixture.scan();
    assert!(
        Store::open(control, &fixture.path).is_err(),
        "{what}: mount must refuse"
    );
    assert_eq!(
        fixture.scan().digest(),
        before.digest(),
        "{what}: refused mount writes nothing"
    );
    write(&original);
    Store::open(control, &fixture.path).unwrap();
}

/// Mount re-validates every kind-32 v4 record. Refused (the database stays
/// byte-identical): the awaiting entry dropped (the record re-labelled v2),
/// the entry altered to another candidate, the death proof swapped for
/// another valid death image (a different lineage), the lineage changed (with
/// that lineage's own proof), and the v4 prefix stripped to v3. The
/// untampered record mounts before and after each case.
#[test]
fn p4dead_kind_32_v4_mount_refuses_tampering() {
    pair!(
        191,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    let other = create_single(&mut a, &mut ops, "other");
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let other = identity_of(&a, 4, other.as_str());
    server.tombstone(&tag(&dead));
    server.tombstone(&tag(&other));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    assert!(matches!(follow(&mut a), Progress::Applied { .. }));
    replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    replica::round(&mut b, &kb, &mut server, &mut ops, 25);
    assert!(matches!(follow(&mut b), Progress::Applied { .. }));
    rounds(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &mut server,
        &mut ops,
        3,
        "tamper",
    );
    let journal = completions(&b);
    assert_eq!(journal.iter().map(|j| j.1).collect::<Vec<_>>(), vec![4]);
    let other_key = phi_core::pin_identity::Key::decode(&other).unwrap();
    let other_proof = crate::data::pins::retained::capture(&b.db, &other_key)
        .unwrap()
        .unwrap();
    let _ = (survivor, dead_lineage);
    drop(a);
    drop(b);
    let (operation, format, evidence) = journal[0].clone();
    let original = (format, evidence.clone());
    let changed = |change: &dyn Fn(&mut crate::pin_matches::Completion)| {
        let mut c = completion(&evidence);
        change(&mut c);
        (i64::from(c.record.format()), c.encode())
    };
    let cases: Vec<(&str, (i64, Vec<u8>))> = vec![
        ("drop the entry", changed(&|c| c.record.awaiting.clear())),
        (
            "alter the entry",
            changed(&|c| c.record.awaiting[0].candidate += 1),
        ),
        (
            "swap the proof image",
            changed(&|c| c.record.awaiting[0].proof = other_proof.clone()),
        ),
        (
            "change L",
            changed(&|c| {
                c.record.awaiting[0].lineage = other_key.lineage().to_owned();
                c.record.awaiting[0].proof = other_proof.clone();
            }),
        ),
        ("strip v4 to v3", {
            let mut raw = evidence.clone();
            let v4 = b"phi-pin-derived-match-plan-v4\0";
            let at = raw.windows(v4.len()).position(|w| w == v4).unwrap();
            raw[at + v4.len() - 2] = b'3';
            (3, raw)
        }),
    ];
    assert_eq!(cases[0].1.0, 2, "without the entry the record is v2");
    // The swapped proof is a valid record; only the account owner's death
    // proof check refuses it.
    assert!(crate::pin_matches::Completion::decode(&cases[2].1.1).is_ok());
    for (what, tampered) in cases {
        tamper_journal(
            &fb,
            &mut cb,
            32,
            &operation,
            original.clone(),
            tampered,
            what,
        );
    }
    let _ = (ca, fa, ka, kb);
}

/// Kind-31 binds the recorded death proof: on the adopting replica (A
/// converts first, B P4-matches A's copy inside its conversion), altering the
/// dead partner's retained image inside B's conversion record makes the mount
/// recomputation refuse, with the database unchanged.
#[test]
fn p4dead_kind_31_mount_refuses_an_altered_retained_death_image() {
    pair!(
        201,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    server.tombstone(&tag(&dead));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    assert!(matches!(follow(&mut a), Progress::Applied { .. }));
    // A publishes its choice and its copy before B follows.
    for _ in 0..3 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    }
    drop(replica::pull(&mut b, &kb, &server, 25));
    assert!(matches!(follow(&mut b), Progress::Applied { .. }));
    assert!(
        completions(&b).is_empty(),
        "the kind-31 owner matched A's copy"
    );
    let image = crate::data::pins::retained::capture(
        &b.db,
        &phi_core::pin_identity::Key::decode(&dead).unwrap(),
    )
    .unwrap()
    .unwrap();
    let (operation, format, evidence): (Vec<u8>, i64, Vec<u8>) = b
        .db
        .query_row(
            "SELECT operation_uuid,format_version,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    // The record frames the image at its own capture view: match its body
    // from the dead identity on, then raise the recorded death version.
    let from = image
        .windows(dead.len())
        .position(|w| w == dead.as_slice())
        .unwrap();
    let body = &image[from..(from + 96).min(image.len())];
    let at = evidence
        .windows(body.len())
        .position(|w| w == body)
        .expect("the conversion record carries the death image");
    let version = [0, 0, 0, 0, 0, 0, 0, 6];
    let offset = evidence[at..at + body.len()]
        .windows(8)
        .position(|w| w == version)
        .expect("the death version");
    let mut tampered = evidence.clone();
    tampered[at + offset + 7] = 7;
    let _ = (survivor, dead_lineage);
    drop(a);
    drop(b);
    tamper_journal(
        &fb,
        &mut cb,
        31,
        &operation,
        (format, evidence),
        (format, tampered),
        "altered retained death image",
    );
    let _ = (ca, fa, ka, kb);
}

/// Failpoints across the kind-31 match apply (review R-g2-1b, A converts
/// first, B P4-matches A's copy inside its conversion). Every Apply write
/// point aborts the transaction before commit; the reopened Store is
/// byte-identical and still pending, and the next attempt replans. Once the
/// failpoint is past the last write the follower applies, and both replicas
/// reach the strict fixed point with the death-matched waits.
#[test]
fn p4dead_failpoints_across_the_kind_31_match_apply() {
    pair!(
        221,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    server.tombstone(&tag(&dead));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    let p = follow(&mut a);
    assert!(matches!(p, Progress::Applied { .. }), "{p:?}");
    for _ in 0..3 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    }
    drop(replica::pull(&mut b, &kb, &server, 25));
    drop(a);
    drop(b);
    let mut aborted = 0;
    for k in 0.. {
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        assert!(
            b.inspect_pin_scope(b.token())
                .unwrap()
                .unwrap()
                .pending
                .is_some()
        );
        let before = fb.scan();
        b.failure = Some(crate::data::tests::Failure::PinScope(k));
        let p = b
            .follow_pin_scope_at(b.token(), 0, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        assert_no_partner_input(&p, &format!("failpoint {k}"));
        if matches!(p, Progress::Applied { .. }) {
            break;
        }
        aborted += 1;
        drop(b);
        assert_eq!(fb.scan().digest(), before.digest(), "failpoint {k}");
    }
    assert!(
        aborted > 4,
        "the match apply writes were interrupted: {aborted}"
    );
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    replica::settle_all(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &[0, 1],
        &mut server,
        &mut ops,
        25,
    );
    let copy = copy_of(&b, &survivor);
    for st in [&a, &b] {
        assert_eq!(state(st).3, vec![survivor.clone(), copy.clone()]);
    }
    no_fabricated_unlink(&server, &dead_lineage, "kind-31 failpoints");
}

/// Every Pin row, Pin cursor, kind-32 journal row and Pin raw-ledger row.
fn pin_state(fixture: &Fixture) -> Vec<String> {
    let db = fixture.connection();
    let mut out = Vec::new();
    for sql in [
        "SELECT * FROM tab_rows WHERE row_kind=3 ORDER BY local_id",
        "SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity",
        "SELECT * FROM lifecycle_journals WHERE kind=32 ORDER BY operation_uuid",
        "SELECT * FROM unreadable_arrivals WHERE inferred_kind=4 OR reason=5 ORDER BY tag_hash,server_version",
    ] {
        let mut q = db.prepare(sql).unwrap();
        let n = q.column_count();
        let rows: Vec<String> = q
            .query_map([], |r| {
                Ok((0..n)
                    .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        out.extend(rows);
    }
    out
}
/// Failpoints across the kind-32 v4 page landing (B converts first). Every
/// Pin row/cursor write of the page and every match-completion write aborts
/// the page before commit; the reopened Store is byte-identical with A's copy
/// still unlanded, and a later page lands it. Once the failpoint is past the
/// last write the page records kind-32 v4, and both replicas reach the strict
/// fixed point.
#[test]
fn p4dead_failpoints_across_the_kind_32_v4_page_landing() {
    use crate::data::tests::Failure;
    let points: [&dyn Fn(usize) -> Failure; 2] = [&Failure::SyncPin, &|k| match k {
        0 => Failure::SyncPage(0),
        1 => Failure::SyncPage(1),
        k => Failure::SyncPinMatch(k - 2),
    }];
    for (family, point) in points.iter().enumerate() {
        pair!(
            231,
            [(fa, ca, a, ka), (fb, cb, b, kb)],
            server,
            ops,
            survivor,
            dead,
            dead_lineage
        );
        server.tombstone(&tag(&dead));
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        change_scope(&mut a, &mut ops, pins::Scope::Profile);
        assert!(matches!(follow(&mut a), Progress::Applied { .. }));
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
        replica::round(&mut b, &kb, &mut server, &mut ops, 25);
        assert!(matches!(follow(&mut b), Progress::Applied { .. }));
        // A publishes its copy; B has not pulled it yet.
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
        drop(a);
        drop(b);
        let mut aborted = 0;
        for k in 0.. {
            let mut b = Store::open(&mut cb, &fb.path).unwrap();
            assert!(completions(&b).is_empty());
            // The round's own bookkeeping commits before the page; the page
            // owns the Pin rows, cursors, kind-32 journal and Pin ledger.
            let before = pin_state(&fb);
            b.failure = Some(point(k));
            let result = replica::first_pull(&mut b, &kb, &server, 25);
            if result.is_ok() && !completions(&b).is_empty() {
                break;
            }
            assert!(result.is_err(), "family {family} failpoint {k}: {result:?}");
            aborted += 1;
            drop(b);
            assert_eq!(pin_state(&fb), before, "family {family} failpoint {k}");
        }
        assert!(aborted >= 2, "family {family}: {aborted}");
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        replica::settle_all(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &[0, 1],
            &mut server,
            &mut ops,
            25,
        );
        assert_eq!(
            completions(&b).iter().map(|j| j.1).collect::<Vec<_>>(),
            vec![4]
        );
        let copy = copy_of(&b, &survivor);
        for st in [&a, &b] {
            assert_eq!(state(st).3, vec![survivor.clone(), copy.clone()]);
        }
        no_fabricated_unlink(&server, &dead_lineage, "kind-32 failpoints");
    }
}

/// Kind-35 diagnose (review R-g2-1b): the dead-partner component is equal
/// state, so a scope case captured for an unrelated blocking component no
/// longer lists it. Both replicas place the App Pins in two Spaces (Default
/// and Work); the dead partner's Space copies are tombstoned, so each
/// survivor copy is death-matched. B edits its Default copy of an unrelated
/// Pin offline (a positive-ordinal signature mismatch, as in the P1 witness).
/// A converts Space to Profile and publishes; B holds A's copies and its
/// follower requests a case that lists only the edited variant. After the
/// decision B applies, and both replicas reach the strict fixed point.
#[test]
fn p4dead_kind_35_case_does_not_list_the_dead_partner_component() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    pair!(
        241,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    let Outcome::SpaceCreated { .. } = command(
        &mut a,
        &mut ops,
        Command::CreateSpace(phi_core::commands::CreateSpace {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            name: "Work".into(),
            color_hex: "#456".into(),
            icon_name: "work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
        1_000_040,
    ) else {
        panic!("space")
    };
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    create_single(&mut a, &mut ops, "unrelated");
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Space);
    assert!(matches!(follow(&mut a), Progress::Applied { .. }));
    rounds(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &mut server,
        &mut ops,
        3,
        "space",
    );
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    // Equal copies under two owners never collapse silently (P1 witness), so
    // A edits the Default copy of the survivor and of the unrelated Pin: each
    // lineage has two variants, ordinal zero (Work) and a positive ordinal.
    let generation = a.inspect_pin_scope(a.token()).unwrap().unwrap().generation;
    let survivor_lineage = phi_core::pin_identity::Key::decode(&survivor)
        .unwrap()
        .lineage()
        .to_owned();
    for (lineage, title) in [
        (Some(survivor_lineage.as_str()), "survivor default"),
        (None, "unrelated default"),
    ] {
        let row: String = match lineage {
            Some(lineage) => a.db.query_row(
                "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=2 AND space_ref_kind=0 AND pin_dormant=0 AND pin_lineage=?",
                [lineage.as_bytes()],
                |r| r.get(0),
            ),
            None => a.db.query_row(
                "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=2 AND space_ref_kind=0 AND pin_dormant=0 AND title='unrelated'",
                [],
                |r| r.get(0),
            ),
        }
        .unwrap();
        let edited = command(
            &mut a,
            &mut ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(row).unwrap(),
                owner: pins::Owner::Space {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                scope_generation: generation,
                title: Some(title.into()),
                url: None,
            }),
            1_500_000,
        );
        assert!(matches!(edited, Outcome::Changed(_)), "{edited:?}");
    }
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    // Tombstone every Space copy of the dead partner.
    let lineage = dead_lineage.clone();
    let copies: Vec<Vec<u8>> = a
        .db
        .prepare("SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL")
        .unwrap()
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(Result::unwrap)
        .filter(|identity| {
            let k = phi_core::pin_identity::Key::decode(identity).unwrap();
            k.lineage() == lineage && matches!(k.owner(), phi_core::wire::PinOwner::Space(_))
        })
        .collect();
    assert_eq!(copies.len(), 2, "one dead-partner copy per Space");
    for identity in &copies {
        server.tombstone(&tag(identity));
    }
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    // Only the survivor's two Space copies wait: its App backup keeps its
    // physical App partner, a claimed backup that is the App scope's state
    // and no live carrier for the Space scope.
    for st in [&a, &b] {
        assert_eq!(state(st).3.len(), 2, "the survivor's two Space copies");
    }
    // B edits its Default Space copy of the unrelated Pin offline.
    let (row, title): (String, String) = b
        .db
        .query_row(
            "SELECT local_id,title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=2 AND space_ref_kind=0 AND pin_dormant=0 AND title='unrelated default'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(title, "unrelated default");
    let generation = b.inspect_pin_scope(b.token()).unwrap().unwrap().generation;
    let edited = command(
        &mut b,
        &mut ops,
        Command::EditPin(pins::Edit {
            id: LocalTabId::new(row.clone()).unwrap(),
            owner: pins::Owner::Space {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
            scope_generation: generation,
            title: Some("offline edit".into()),
            url: None,
        }),
        2_000_060,
    );
    assert!(matches!(edited, Outcome::Changed(_)), "{edited:?}");
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    let p = follow(&mut a);
    if !matches!(p, Progress::Applied { .. }) {
        let record = a.capture_pin_scope_repair(a.token()).unwrap().unwrap();
        let rows: Vec<String> = a.db.prepare("SELECT local_id,pin_owner_kind,pin_dormant,title,hex(pin_lineage),split_partner FROM tab_rows WHERE row_kind=3").unwrap().query_map([], |r| Ok(format!("{:?}", (r.get::<_,String>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,String>(3)?, r.get::<_,Option<String>>(5)?)))).unwrap().map(Result::unwrap).collect();
        panic!(
            "K35A {:?}\n sources {:?}\n rows {rows:?}",
            record.contributions, record.sources
        );
    }
    for _ in 0..3 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    }
    drop(replica::pull(&mut b, &kb, &server, 25));
    let progress = follow(&mut b);
    let Progress::RepairRequired { case, .. } = progress else {
        panic!("{progress:?}")
    };
    let record = b.capture_pin_scope_repair(b.token()).unwrap().unwrap();
    assert_eq!(record.case, case);
    let listed: Vec<String> = record
        .contributions
        .iter()
        .map(|c| c.source.as_str().to_owned())
        .collect();
    assert_eq!(
        listed,
        vec![row],
        "only the edited variant, not the dead-partner component"
    );
    let decision = Request {
        store: b.token.store,
        operation: ops.next(),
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
                    action: Action::KeepNew { partner: None },
                })
                .collect(),
        }),
    };
    assert!(matches!(
        b.execute_at(b.token(), &decision, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let p = b
        .follow_pin_scope_at(b.token(), 0, Trigger::ExplicitRetry, Some(date()))
        .unwrap();
    assert!(matches!(p, Progress::Applied { .. }), "{p:?}");
    replica::settle_all(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &[0, 1],
        &mut server,
        &mut ops,
        25,
    );
    no_fabricated_unlink_of(&server, &survivor, &dead_lineage);
}
/// Every service Pin of `survivor`'s lineage still names the dead partner.
fn no_fabricated_unlink_of(server: &Service, survivor: &[u8], partner: &str) {
    let lineage = phi_core::pin_identity::Key::decode(survivor)
        .unwrap()
        .lineage()
        .to_owned();
    for e in server.entities(commits::Kind::Pin) {
        let Some(EntityKind::PinTab(p)) = &e.kind else {
            panic!()
        };
        if p.pin_uuid == lineage {
            assert!(
                phi_core::pin_identity::local_lineages_equal(
                    value(&p.split_partner_uuid).str(),
                    partner
                ),
                "{p:?}"
            );
        }
    }
}

/// Follow; a scope case (a scope return of a claimed Pin onto its own claimed
/// backup always asks one, with or without a death) is decided `Archive` for
/// every contribution and the follower retried.
fn follow_archiving(store: &mut Store<'_, '_>, ops: &mut Operations) -> Progress {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    let p = follow(store);
    let Progress::RepairRequired { .. } = p else {
        return p;
    };
    let record = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let decision = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case: record.case,
            evidence_digest: record.digest,
            generation: record.pending.intent.generation,
            sources: record.sources.clone(),
            choices: record
                .contributions
                .iter()
                .map(|c| Choice {
                    contribution: c.clone(),
                    action: Action::Archive,
                })
                .collect(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &decision, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    store
        .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
        .unwrap()
}

/// Scope return (acceptor's ruling 2026-11-04 on the scope-aware live-carrier
/// test). App to Space; for the dead variant, the Space copy of `L` is then
/// tombstoned while `L`'s App backup stays a claimed other-scope row. The
/// Space survivor is death-matched (the App backup is no live carrier) and
/// converts Space to Profile on both replicas with no case and no
/// `PartnerInput`. The return to App asks the same kind of case as the live
/// pair control (a converting Pin meeting its own claimed backup); decided
/// `Archive` on each replica, the App backups of both halves revive as an
/// ordinary live physical pair. Every service App Pin of the pair keeps its
/// original split reference (no fabricated unlink or link); strict settle
/// holds after each step and after reopen.
#[test]
fn p4dead_scope_return_revives_the_app_backups_as_a_live_pair() {
    for die in [false, true] {
        let ctx = format!("dead Space partner={die}");
        pair!(
            245,
            [(fa, ca, a, ka), (fb, cb, b, kb)],
            server,
            ops,
            survivor,
            dead,
            dead_lineage
        );
        let app_pair = |server: &Service| -> Vec<(String, String)> {
            let mut all: Vec<_> = server
                .entities(commits::Kind::Pin)
                .into_iter()
                .filter_map(|e| match e.kind {
                    Some(EntityKind::PinTab(p)) if p.owner == phi_core::wire::PinOwner::App => {
                        Some((
                            p.pin_uuid.clone(),
                            value(&p.split_partner_uuid).str().to_owned(),
                        ))
                    }
                    _ => None,
                })
                .collect();
            all.sort();
            all
        };
        let original = app_pair(&server);
        assert_eq!(original.len(), 2, "{ctx}");
        for target in [pins::Scope::Space, pins::Scope::Profile, pins::Scope::App] {
            if die && target == pins::Scope::Profile {
                let space_dead: Vec<u8> = a
                    .db
                    .query_row(
                        "SELECT c.identity FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4 AND t.pin_owner_kind=2 AND t.pin_lineage=?",
                        [dead_lineage.as_bytes()],
                        |r| r.get(0),
                    )
                    .unwrap();
                server.tombstone(&tag(&space_dead));
                replica::settle_all(
                    &mut [&mut a, &mut b],
                    &[&ka, &kb],
                    &[0, 1],
                    &mut server,
                    &mut ops,
                    25,
                );
                for st in [&a, &b] {
                    let matched = state(st).3;
                    assert_eq!(
                        matched.len(),
                        1,
                        "{ctx}: the Space survivor is death-matched"
                    );
                    assert!(matches!(
                        phi_core::pin_identity::Key::decode(&matched[0])
                            .unwrap()
                            .owner(),
                        phi_core::wire::PinOwner::Space(_)
                    ));
                }
            }
            change_scope(&mut a, &mut ops, target);
            for _ in 0..4 {
                for (st, key) in [(&mut a, &ka), (&mut b, &kb)] {
                    replica::round(st, key, &mut server, &mut ops, 25);
                    let p = follow_archiving(st, &mut ops);
                    assert_no_partner_input(&p, &ctx);
                    if target != pins::Scope::App {
                        assert!(
                            !matches!(p, Progress::RepairRequired { .. }),
                            "{ctx} {target:?}: {p:?}"
                        );
                    }
                }
            }
            replica::settle_all(
                &mut [&mut a, &mut b],
                &[&ka, &kb],
                &[0, 1],
                &mut server,
                &mut ops,
                25,
            );
            for st in [&a, &b] {
                assert_eq!(state(st).0, target, "{ctx}");
            }
            if die && target == pins::Scope::Profile {
                let copy = copy_of(&a, &survivor);
                for st in [&a, &b] {
                    assert!(state(st).3.contains(&copy), "{ctx}: equal state on both");
                }
            }
        }
        for st in [&a, &b] {
            let paired: i64 = st
                .db
                .query_row(
                    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_dormant=0 AND split_partner IS NOT NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(paired, 2, "{ctx}: the App backups are a live physical pair");
        }
        assert_eq!(
            app_pair(&server),
            original,
            "{ctx}: no fabricated unlink or link"
        );
        reopen_stable!(a, ca, fa, b, cb, fb, ka, kb, server, ops, ctx);
    }
}

/// One more replica with the same fixture as [`three_replicas`].
macro_rules! fourth_replica {
    ($fd:ident, $ld:ident, $cd:ident, $base:expr) => {
        let $fd = Fixture::new_replica("account", [$base; 16]);
        {
            let db = $fd.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            let v = phi_core::wire::SettingValue {
                value: Some(Scalar::Bool(false)),
                ..Default::default()
            };
            db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)", [phi_core::merge::value_signature(&v)]).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut $ld = locking::AccountLock::acquire(&$fd.dir).unwrap();
        let mut $cd = ControlStore::open(&mut $ld, &$fd.identity).unwrap();
    };
}

/// Review R-g3-5 (2026-11-04): a late joiner holds the partner's death in
/// LJ-1 form until its survivor names the partner; the page pass then
/// identifies it into the ordinary deleted cursor (m4-fix-lj3). A, B and C settle a claimed App split pair; C edits one half
/// offline; A deletes that half; D joins after the death, so it learns the
/// death only as an LJ-1 tag-only record. C returns and its edit revives the
/// dead half; the survivor's partner wait on D is death-matched by the tag
/// record (form (b)) exactly as A, B and C match it with their deleted
/// cursors (form (a)). All four reach the strict fixed point at limits 25 and
/// 1; D remounts and publishes nothing; then D receives the dead half's
/// older live version (its marker rewound) and refuses it (disposition 2),
/// landing nothing, and the four settle strictly again.
#[test]
fn p4dead_late_joiner_matches_the_partner_death_by_its_tag_record() {
    use base64::Engine;
    for limit in [25usize, 1] {
        let ctx = format!("limit={limit}");
        three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, 131);
        fourth_replica!(fd, ld, cd, 134);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let mut c = Store::open(&mut cc, &fc.path).unwrap();
        let mut d = Store::open(&mut cd, &fd.path).unwrap();
        let ka = replica::initialize(&mut a, 135);
        let kb = replica::initialize(&mut b, 136);
        let kc = replica::initialize(&mut c, 137);
        let kd = replica::initialize(&mut d, 138);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let pins_a = create_pins(&mut a, &mut ops, "lj", 1_000_020);
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &[&ka, &kb, &kc],
            &[0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        let dead = identity_of(&a, 4, pins_a[0].as_str());
        let rows_before_death = server.rows.clone();
        let c_dead = claim(&c, 4, &dead);
        edit_pin(&mut c, &mut ops, &c_dead, "pin revived by C", 3_000_501);
        let out = command(
            &mut a,
            &mut ops,
            Command::DeletePin(pins::Delete {
                only_this_pane: false,
                id: pins_a[0].clone(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
            }),
            3_000_101,
        );
        assert!(matches!(out, Outcome::Changed(_)), "{ctx}");
        replica::settle_all(
            &mut [&mut a, &mut b, &mut d],
            &[&ka, &kb, &kd],
            &[0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        // Deleting one half of the pair deletes both; C's edit later
        // revives its half, whose partner stays dead.
        assert!(
            !replica::late_joiner_records(&d).is_empty(),
            "{ctx}: D holds the deaths as LJ-1 tag records"
        );
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c, &mut d],
            &[&ka, &kb, &kc, &kd],
            &[2, 0, 1, 3],
            &mut server,
            &mut ops,
            limit,
        );
        let waits: Vec<usize> = [&a, &b, &c, &d]
            .iter()
            .map(|s| replica::death_matched_waits(s).len())
            .collect();
        assert_eq!(
            waits,
            vec![1, 1, 1, 1],
            "{ctx}: every survivor wait is death-matched"
        );
        // The revived half's dead partner. Expectation change (LJ-1
        // identification by a local split reference, m4-fix-lj3): once D's
        // survivor names the partner, the page pass identifies its tag-only
        // death into the ordinary deleted, unclaimed cursor, so form (b) is
        // transient (D held it right after joining, asserted above) and the
        // end state is form (a) on all four replicas.
        let (survivor, lineage): (Vec<u8>, Vec<u8>) = d
            .db
            .query_row(
                "SELECT identity,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let survivor = phi_core::pin_identity::Key::decode(&survivor).unwrap();
        assert_eq!(
            survivor.lineage(),
            phi_core::pin_identity::Key::decode(&dead)
                .unwrap()
                .lineage()
        );
        let partner = phi_core::pin_identity::Key::new(
            String::from_utf8(lineage).unwrap(),
            survivor.owner().clone(),
        )
        .unwrap()
        .encode();
        let dead_tag = tag(&partner);
        let record = server.rows[&dead_tag].clone();
        assert!(record.deleted);
        for st in [&a, &b, &c, &d] {
            assert!(
                !replica::late_joiner_records(st).contains_key(&dead_tag),
                "{ctx}: no tag-only record remains"
            );
            let cursor: (String, i64, bool, bool) = st
                .db
                .query_row(
                    "SELECT server_id,server_version,local_claim IS NULL AND server_payload IS NULL AND deleted_at_ms IS NOT NULL,owner_uuid IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",
                    [&partner],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert_eq!(
                cursor,
                (record.id.clone(), record.version as i64, true, true),
                "{ctx}: the ordinary deleted, unclaimed cursor"
            );
        }
        let consumed: i64 = d
            .db
            .query_row(
                "SELECT disposition FROM unreadable_arrivals WHERE tag_hash=? AND server_version=? AND reason=5",
                params![&dead_tag, record.version as i64],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(consumed, 7, "{ctx}: the tag record's arrival is consumed");
        assert_eq!(
            count(
                &d.db,
                &format!("SELECT count(*) FROM unmatched_tombstones WHERE tag_hash='{dead_tag}'")
            ),
            0,
            "{ctx}"
        );
        let live_before = rows_before_death[&dead_tag].clone();
        // D remounts and publishes nothing; the strict fixed point holds.
        drop(d);
        let mut d = Store::open(&mut cd, &fd.path).unwrap();
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c, &mut d],
            &[&ka, &kb, &kc, &kd],
            &[3, 0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        // The service re-delivers the dead half's older live version to D.
        assert!(!live_before.deleted);
        let oldest = live_before.version as i64;
        server
            .rows
            .insert(format!("{dead_tag}#stale"), live_before.clone());
        let rows_before = count(&d.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3");
        drop(d);
        {
            let db = fd.connection();
            let marker = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!("v1|2000|{}", oldest - 1));
            db.execute(
                "UPDATE sync_state SET marker=? WHERE singleton=1",
                [marker.into_bytes()],
            )
            .unwrap();
        }
        let mut d = Store::open(&mut cd, &fd.path).unwrap();
        replica::round(&mut d, &kd, &mut server, &mut ops, limit);
        replica::round(&mut d, &kd, &mut server, &mut ops, limit);
        let refused: Vec<(i64, i64)> = d
            .db
            .prepare("SELECT reason,disposition FROM unreadable_arrivals WHERE tag_hash=?1 AND server_version=?2")
            .unwrap()
            .query_map(params![&dead_tag, oldest], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            refused,
            vec![(3, 2)],
            "{ctx}: D refuses the older live version"
        );
        assert_eq!(
            count(&d.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
            rows_before,
            "{ctx}: nothing lands"
        );
        server.rows.retain(|key, _| !key.ends_with("#stale"));
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c, &mut d],
            &[&ka, &kb, &kc, &kd],
            &[3, 0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        assert_eq!(replica::death_matched_waits(&d).len(), 1, "{ctx}");
        let _ = (la, lb, lc, ld);
    }
}

/// Kind-32 v4 form-(b) death proof (review R-g3-5): an embedded LJ-1 tag
/// record decodes canonically; any other bytes are form (a); malformed,
/// trailing, empty and non-positive records are refused.
#[test]
fn p4dead_kind_32_tag_record_proof_is_canonical() {
    use crate::pin_matches::{decode_tag_proof, tag_proof};
    let raw = tag_proof("tag-hash", "service-7", 7);
    assert_eq!(
        decode_tag_proof(&raw).unwrap(),
        Some(("tag-hash".into(), "service-7".into(), 7))
    );
    assert_eq!(
        decode_tag_proof(b"phi-pin-retained-terminal-v1\0").unwrap(),
        None
    );
    let mut trailing = raw.clone();
    trailing.push(0);
    for bad in [
        trailing,
        raw[..raw.len() - 1].to_vec(),
        tag_proof("", "service-7", 7),
        tag_proof("tag-hash", "", 7),
        tag_proof("tag-hash", "service-7", 0),
    ] {
        assert!(decode_tag_proof(&bad).is_err());
    }
}

/// Review R-g4-4 (2026-11-10): a kind-32 v4 form-(b) death proof is bound to
/// stored state. Its tag is the partner's client tag under the entry source's
/// owner: for B's converted copy that is `Key(L, Profile)`, which B holds
/// nothing for (B holds the App death). In B's v4 record the form-(a) proof is
/// replaced by hand-built form-(b) proofs, each followed by a mount with the
/// original restored afterwards:
/// * refused, store byte-identical: the computed tag with forged server ID and
///   version (`service-forged`, 999999) and with the real App death's values
///   (no stored evidence for that key); the App-owner tag (wrong owner); an
///   altered tag; an altered version;
/// * mounts: the computed tag with the server ID and version of a deleted,
///   unclaimed cursor of `Key(L, Profile)` once the store holds one, and with
///   those of an LJ-1 tag record of that tag once the store holds one; a
///   forged version against either is refused.
#[test]
fn p4dead_kind_32_form_b_proof_is_bound_to_stored_state() {
    pair!(
        211,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    server.tombstone(&tag(&dead));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    assert!(matches!(follow(&mut a), Progress::Applied { .. }));
    replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    replica::round(&mut b, &kb, &mut server, &mut ops, 25);
    assert!(matches!(follow(&mut b), Progress::Applied { .. }));
    rounds(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &mut server,
        &mut ops,
        3,
        "rg44",
    );
    let journal = completions(&b);
    assert_eq!(journal.iter().map(|j| j.1).collect::<Vec<_>>(), vec![4]);
    let (operation, _, evidence) = journal[0].clone();
    let dead_tag = tag(&dead);
    let (sid, ver): (String, i64) = b
        .db
        .query_row(
            "SELECT server_id,server_version FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim IS NULL AND deleted_at_ms IS NOT NULL",
            [&dead],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let birthday: String =
        b.db.query_row(
            "SELECT birthday FROM sync_state WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let _ = (survivor, &dead_lineage);
    drop(a);
    drop(b);
    // The entry's awaited lineage and its source's owner (the copy's Profile).
    let (lineage, owner) = {
        let c = completion(&evidence);
        let entry = &c.record.awaiting[0];
        let pin = c
            .record
            .plan
            .component()
            .pins
            .iter()
            .find(|p| p.allocation.candidate == entry.candidate)
            .unwrap();
        (
            entry.lineage.clone(),
            pin.allocation.source_identity.owner().clone(),
        )
    };
    assert!(matches!(owner, phi_core::wire::PinOwner::Profile(_)));
    let partner = phi_core::pin_identity::Key::new(lineage.clone(), owner.clone()).unwrap();
    let computed = tag(&partner.encode());
    assert_eq!(
        crate::data::pins::partner_tags(&lineage, &owner)[0],
        computed
    );
    assert_ne!(computed, dead_tag);
    let with = |t: &str, s: &str, v: i64| {
        let mut c = completion(&evidence);
        c.record.awaiting[0].proof = crate::pin_matches::tag_proof(t, s, v);
        c.encode()
    };
    let bump = |db: &Connection| {
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
    };
    let write = |raw: &[u8]| {
        let db = fb.connection();
        let digest: [u8; 32] = Sha256::digest(raw).into();
        db.execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=32 AND operation_uuid=?",
            params![raw, digest.as_slice(), &operation],
        )
        .unwrap();
        bump(&db);
    };
    let mount = |cb: &mut ControlStore<'_>, raw: &[u8], accepted: bool, what: &str| {
        write(raw);
        let before = fb.scan();
        let result = Store::open(cb, &fb.path).map(|_| ());
        assert_eq!(result.is_ok(), accepted, "{what}: {result:?}");
        if !accepted {
            assert!(
                matches!(result, Err(Error::InvalidData)),
                "{what}: {result:?}"
            );
            assert_eq!(
                fb.scan().digest(),
                before.digest(),
                "{what}: store unchanged"
            );
        }
        write(&evidence);
    };
    let mut alt = computed.clone().into_bytes();
    alt[0] = if alt[0] == b'A' { b'B' } else { b'A' };
    let alt = String::from_utf8(alt).unwrap();
    mount(&mut cb, &evidence, true, "original form (a)");
    mount(
        &mut cb,
        &with(&computed, "service-forged", 999_999),
        false,
        "forged ID and version",
    );
    mount(
        &mut cb,
        &with(&computed, &sid, ver),
        false,
        "no stored evidence for the key",
    );
    mount(&mut cb, &with(&dead_tag, &sid, ver), false, "wrong owner");
    mount(&mut cb, &with(&alt, &sid, ver), false, "altered tag");
    // A genuine tombstone of the computed tag, filed in the raw ledger as B's
    // App death is (copied row, this tag, server ID and version, envelope).
    let file_death = |db: &Connection, disposition: i64| {
        let entity = [
            bytes(1, b"service-copy"),
            int(4, 9),
            bytes(7, commits::Kind::Pin.name().as_bytes()),
            int(18, 1),
            bytes(21, &bytes(2000, &[])),
            bytes(23, computed.as_bytes()),
        ]
        .concat();
        let mut envelope = b"phi-sync-arrival-v1\0".to_vec();
        envelope.extend(1u32.to_be_bytes());
        envelope.extend((entity.len() as u32).to_be_bytes());
        envelope.extend(&entity);
        let mut q = db
            .prepare("SELECT * FROM unreadable_arrivals WHERE tag_hash=? AND reason=5")
            .unwrap();
        let names: Vec<String> = q.column_names().iter().map(|c| c.to_string()).collect();
        let mut row: Vec<rusqlite::types::Value> = q
            .query_row([&dead_tag], |r| {
                (0..names.len()).map(|i| r.get(i)).collect()
            })
            .unwrap();
        drop(q);
        use rusqlite::types::Value;
        for (i, name) in names.iter().enumerate() {
            match name.as_str() {
                "tag_hash" => row[i] = Value::Text(computed.clone()),
                "server_id" => row[i] = Value::Text("service-copy".into()),
                "server_version" => row[i] = Value::Integer(9),
                "envelope" => row[i] = Value::Blob(envelope.clone()),
                "disposition" => row[i] = Value::Integer(disposition),
                "resolved_by_version" => row[i] = Value::Null,
                _ => {}
            }
        }
        let marks = vec!["?"; names.len()].join(",");
        db.execute(
            &format!("INSERT INTO unreadable_arrivals VALUES({marks})"),
            rusqlite::params_from_iter(row.iter()),
        )
        .unwrap();
    };
    // The identified deleted, unclaimed cursor of Key(L, Profile), its death
    // consumed (disposition 7).
    {
        let db = fb.connection();
        file_death(&db, 7);
        db.execute(
            "INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,deleted_at_ms,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,'service-copy',9,1,?,0,0,0,0,1000,0,0,0,0,0)",
            params![partner.encode(), partner.owner_key().as_bytes()],
        )
        .unwrap();
        bump(&db);
    }
    mount(
        &mut cb,
        &evidence,
        true,
        "original with the identified cursor",
    );
    mount(
        &mut cb,
        &with(&computed, "service-copy", 9),
        true,
        "matches the identified cursor",
    );
    mount(
        &mut cb,
        &with(&computed, "service-copy", 10),
        false,
        "altered version against the cursor",
    );
    mount(
        &mut cb,
        &with(&computed, "service-forged", 999_999),
        false,
        "forged against the cursor",
    );
    // The LJ-1 tag record of the computed tag instead (no cursor).
    {
        let db = fb.connection();
        db.execute(
            "DELETE FROM entity_cursors WHERE kind=4 AND identity=?",
            [partner.encode()],
        )
        .unwrap();
        db.execute(
            "UPDATE unreadable_arrivals SET disposition=3 WHERE tag_hash=? AND reason=5",
            [&computed],
        )
        .unwrap();
        db.execute(
            "INSERT INTO unmatched_tombstones VALUES(?,?,'service-copy',9,1000,1000,0)",
            params![birthday, computed],
        )
        .unwrap();
        bump(&db);
    }
    mount(&mut cb, &evidence, true, "original with the tag record");
    mount(
        &mut cb,
        &with(&computed, "service-copy", 9),
        true,
        "matches the tag record",
    );
    mount(
        &mut cb,
        &with(&computed, "service-copy", 10),
        false,
        "altered version against the tag record",
    );
    mount(
        &mut cb,
        &with(&computed, "service-forged", 999_999),
        false,
        "forged against the tag record",
    );
    let _ = (ca, fa, ka, kb);
}

/// File a genuine tombstone of `tag` (server ID and version) in the raw
/// ledger at `disposition`, as a copy of the reason-5 row of `from_tag` with a
/// fresh envelope; with `record`, also its `unmatched_tombstones` row (an
/// LJ-1 tag-only record).
fn file_tombstone(
    db: &Connection,
    from_tag: &str,
    tag: &str,
    server: &str,
    version: i64,
    disposition: i64,
    record: bool,
) {
    use rusqlite::types::Value;
    let entity = [
        bytes(1, server.as_bytes()),
        int(4, version as u64),
        bytes(7, commits::Kind::Pin.name().as_bytes()),
        int(18, 1),
        bytes(21, &bytes(2000, &[])),
        bytes(23, tag.as_bytes()),
    ]
    .concat();
    let mut envelope = b"phi-sync-arrival-v1\0".to_vec();
    envelope.extend(1u32.to_be_bytes());
    envelope.extend((entity.len() as u32).to_be_bytes());
    envelope.extend(&entity);
    let mut q = db
        .prepare("SELECT * FROM unreadable_arrivals WHERE tag_hash=? AND reason=5")
        .unwrap();
    let names: Vec<String> = q.column_names().iter().map(|c| c.to_string()).collect();
    let mut row: Vec<Value> = q
        .query_row([from_tag], |r| (0..names.len()).map(|i| r.get(i)).collect())
        .unwrap();
    drop(q);
    for (i, name) in names.iter().enumerate() {
        match name.as_str() {
            "tag_hash" => row[i] = Value::Text(tag.into()),
            "server_id" => row[i] = Value::Text(server.into()),
            "server_version" => row[i] = Value::Integer(version),
            "envelope" => row[i] = Value::Blob(envelope.clone()),
            "disposition" => row[i] = Value::Integer(disposition),
            "resolved_by_version" => row[i] = Value::Null,
            _ => {}
        }
    }
    let marks = vec!["?"; names.len()].join(",");
    db.execute(
        &format!("INSERT INTO unreadable_arrivals VALUES({marks})"),
        rusqlite::params_from_iter(row.iter()),
    )
    .unwrap();
    if record {
        let birthday: String = db
            .query_row(
                "SELECT birthday FROM sync_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        db.execute(
            "INSERT INTO unmatched_tombstones VALUES(?,?,?,?,1000,1000,0)",
            params![birthday, tag, server, version],
        )
        .unwrap();
    }
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
}

/// Review R-g4-5 (2026-11-10), part 2: Pin cursor retention never expires a
/// deleted cursor that a stored kind-32 v4 form-(b) proof binds. On B (the
/// B-converts-first scenario) the v4 record's proof is replaced by a genuine
/// form-(b) proof bound to an identified deleted cursor of `Key(L, Profile)`
/// (legacy and test-only: no writer emits form (b)). The real retention sweep,
/// far past the tombstone retention, keeps that cursor and the store mounts.
/// With the original form-(a) record restored (no binding), the next sweep
/// expires the cursor and the store still mounts.
#[test]
fn p4dead_retention_keeps_a_cursor_bound_by_a_form_b_proof() {
    pair!(
        221,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    server.tombstone(&tag(&dead));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    assert!(matches!(follow(&mut a), Progress::Applied { .. }));
    replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    replica::round(&mut b, &kb, &mut server, &mut ops, 25);
    assert!(matches!(follow(&mut b), Progress::Applied { .. }));
    rounds(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &mut server,
        &mut ops,
        3,
        "rg45",
    );
    let journal = completions(&b);
    assert_eq!(journal.iter().map(|j| j.1).collect::<Vec<_>>(), vec![4]);
    let (operation, _, evidence) = journal[0].clone();
    let dead_tag = tag(&dead);
    let _ = (survivor, &dead_lineage);
    drop(a);
    drop(b);
    let (lineage, owner) = {
        let c = completion(&evidence);
        let entry = &c.record.awaiting[0];
        let pin = c
            .record
            .plan
            .component()
            .pins
            .iter()
            .find(|p| p.allocation.candidate == entry.candidate)
            .unwrap();
        (
            entry.lineage.clone(),
            pin.allocation.source_identity.owner().clone(),
        )
    };
    let partner = phi_core::pin_identity::Key::new(lineage, owner).unwrap();
    let computed = tag(&partner.encode());
    let write = |raw: &[u8]| {
        let db = fb.connection();
        let digest: [u8; 32] = Sha256::digest(raw).into();
        db.execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=32 AND operation_uuid=?",
            params![raw, digest.as_slice(), &operation],
        )
        .unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
    };
    {
        let db = fb.connection();
        file_tombstone(&db, &dead_tag, &computed, "service-copy", 9, 7, false);
        db.execute(
            "INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,deleted_at_ms,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,'service-copy',9,1,?,0,0,0,0,1000,0,0,0,0,0)",
            params![partner.encode(), partner.owner_key().as_bytes()],
        )
        .unwrap();
    }
    let bound = {
        let mut c = completion(&evidence);
        c.record.awaiting[0].proof = crate::pin_matches::tag_proof(&computed, "service-copy", 9);
        c.encode()
    };
    write(&bound);
    let cursor = |cb: &mut ControlStore<'_>| -> bool {
        let b = Store::open(cb, &fb.path).unwrap();
        b.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
            [partner.encode()],
            |r| r.get(0),
        )
        .unwrap()
    };
    let sweep = |cb: &mut ControlStore<'_>, server: &Service| {
        let mut b = Store::open(cb, &fb.path).unwrap();
        let h = replica::pull(&mut b, &kb, server, 25);
        while b
            .sweep_sync_pin_cursor_retention(b.token(), &h, 4_000_000_000_000)
            .unwrap()
            .more
        {}
        b.end_sync_round(b.token(), &h, 0).unwrap();
    };
    assert!(cursor(&mut cb), "the bound cursor exists");
    sweep(&mut cb, &server);
    assert!(
        cursor(&mut cb),
        "the sweep keeps the bound cursor; the store mounts"
    );
    write(&evidence);
    sweep(&mut cb, &server);
    assert!(
        !cursor(&mut cb),
        "unbound, the cursor expires; the store mounts"
    );
    let _ = (ca, fa, ka);
}

/// Review R-g4-5 (2026-11-10), part 1: the kind-32 writer never emits form
/// (b). B is put in the shape where a converted copy's partner death exists
/// only as LJ-1 tag-only records (no cursor of lineage `L` in any owner): the
/// App death re-filed as its tag record (the pre-identification late-joiner
/// shape) and a tag record of `Key(L, Profile)`. When A's copy arrives, the
/// page planner finds no form-(a) proof, records no v4 match and holds the
/// copy (the source keeps its ordinary wait for that page); the same page's
/// identification by a local split reference turns the App record into the
/// ordinary deleted cursor, and a later page records the v4 match with a
/// form-(a) proof. No kind-32 record ever carries form (b); strict settle.
#[test]
fn p4dead_kind_32_writer_never_emits_form_b() {
    pair!(
        231,
        [(fa, ca, a, ka), (fb, cb, b, kb)],
        server,
        ops,
        survivor,
        dead,
        dead_lineage
    );
    server.tombstone(&tag(&dead));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops, pins::Scope::Profile);
    assert!(matches!(follow(&mut a), Progress::Applied { .. }));
    replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    replica::round(&mut b, &kb, &mut server, &mut ops, 25);
    assert!(matches!(follow(&mut b), Progress::Applied { .. }));
    assert!(completions(&b).is_empty());
    let dead_tag = tag(&dead);
    let partner = phi_core::pin_identity::Key::new(
        phi_core::pin_identity::Key::decode(&dead)
            .unwrap()
            .lineage()
            .to_owned(),
        phi_core::wire::PinOwner::Profile("account-default".into()),
    )
    .unwrap();
    let profile_tag = tag(&partner.encode());
    drop(a);
    drop(b);
    {
        let db = fb.connection();
        let (server_id, version): (String, i64) = db
            .query_row(
                "SELECT server_id,server_version FROM entity_cursors WHERE kind=4 AND identity=?",
                [&dead],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        // The App death as the pre-identification tag-only record.
        db.execute(
            "DELETE FROM entity_cursors WHERE kind=4 AND identity=?",
            [&dead],
        )
        .unwrap();
        db.execute(
            "UPDATE unreadable_arrivals SET disposition=3 WHERE tag_hash=? AND reason=5",
            [&dead_tag],
        )
        .unwrap();
        let birthday: String = db
            .query_row(
                "SELECT birthday FROM sync_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        db.execute(
            "INSERT INTO unmatched_tombstones VALUES(?,?,?,?,1000,1000,0)",
            params![birthday, dead_tag, server_id, version],
        )
        .unwrap();
        file_tombstone(&db, &dead_tag, &profile_tag, "service-copy", 9, 3, true);
    }
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    // A publishes its copy; B's next page has only tag-only evidence.
    replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    replica::round(&mut b, &kb, &mut server, &mut ops, 25);
    assert!(
        completions(&b).is_empty(),
        "no form-(b) proof: no v4 record on this page"
    );
    rounds(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &mut server,
        &mut ops,
        4,
        "rg45 writer",
    );
    // The injected Profile tag record is a death the service never served,
    // so B identifies it into a cursor A never holds: cross-replica equality
    // is not asserted; each replica is strictly quiescent.
    replica::assert_durably_quiescent(&a, "A", &[]);
    replica::assert_durably_quiescent(&b, "B", &[]);
    let journal = completions(&b);
    assert_eq!(journal.iter().map(|j| j.1).collect::<Vec<_>>(), vec![4]);
    for (_, _, evidence) in &journal {
        for entry in &completion(evidence).record.awaiting {
            assert_eq!(
                crate::pin_matches::decode_tag_proof(&entry.proof).unwrap(),
                None,
                "every proof is form (a)"
            );
        }
    }
    assert!(
        b.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim IS NULL AND deleted_at_ms IS NOT NULL)",
            [&dead],
            |r| r.get::<_, bool>(0),
        )
        .unwrap(),
        "identified into the ordinary deleted cursor"
    );
    no_fabricated_unlink(&server, &dead_lineage, "rg45 writer");
    let _ = survivor;
}
