//! M4 D3 (2026-11-03): the page owner's fan-in rule for concurrent
//! whole-scope Pin conversions, recorded as kind-32 plan v3.
//!
//! Every scenario here starts like G1.13: one Pin lineage under several mapped
//! Profiles (published by A, received by B) with different titles, converted
//! Profile -> App. Conversion allocates ordinal zero to one copy (the base
//! identity) and derived positive ordinals to the others, on each replica,
//! with equal ordinals and content (replica-independent order, A27). In the
//! concurrent schedule the second device converts without input and meets the
//! first device's App Pins only at the stable-scope page owner:
//!
//! * the ordinal-zero arrival is admitted by rule (b) under `PageFanIn`: the
//!   base has several candidates on the page (the ordinal-zero row and the
//!   continuations of its lineage), the pin's final signature equals the
//!   arrival's, and the lineage is disclosed (the retained Profile backups
//!   hold accepted associations of the same lineage). It is named as a rule-2
//!   entry in a kind-32 v3 record (journal format 3);
//! * each positive-ordinal arrival is admitted by the unchanged kind-32 v1
//!   continuation rule (validated origin, equal final signature) and recorded
//!   without named ordinal-zero entries (journal format 1);
//! * a single copy (group of one) keeps rule (a) and kind-32 v2 (format 2).
//!
//! Whatever fails one of those predicates stays a kind-29 case (prompted) or
//! held raw input, and no kind-32 record is written for it.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
use crate::data::tests::Failure;
use phi_core::{
    pins::{
        self, Scope,
        scope::{ApplyScope, ChangeScope},
    },
    wire::{EntityKind, PhiEntity, PinOwner},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// (local Profile ID, guid, wire UUID, name, Pin title) of each copy.
const PROFILES: [(&str, &str, &str, &str, &str); 3] = [
    ("Default", "", "", "", "variant one"),
    (
        "Ordinary",
        "ordinary-guid",
        "ordinary",
        "Work",
        "variant two",
    ),
    ("Third", "third-guid", "third", "Home", "variant three"),
];
const OFFLINE_TITLE: &str = "offline edit";

fn command(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    store.execute_at(store.token(), &request, date()).unwrap()
}
fn repairs(store: &Store<'_, '_>) -> (i64, i64) {
    store
        .db
        .query_row(
            "SELECT (SELECT count(*) FROM pin_identity_repairs),(SELECT count(*) FROM lifecycle_journals WHERE kind=35)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
/// Raw Pin input still held (ledger disposition 0).
fn held(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE disposition=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn live(store: &Store<'_, '_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    store
        .db
        .prepare("SELECT identity,server_payload FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL ORDER BY identity")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn decoded(raw: &[u8]) -> wire::PinTabEntity {
    let Some(EntityKind::PinTab(pin)) = PhiEntity::decode(raw).unwrap().kind else {
        panic!("Pin")
    };
    pin
}
/// Kind-32 rows (operation, format, evidence) in operation order.
fn journal(store: &Store<'_, '_>) -> Vec<(Vec<u8>, i64, Vec<u8>)> {
    store
        .db
        .prepare("SELECT operation_uuid,format_version,evidence FROM lifecycle_journals WHERE kind=32 ORDER BY operation_uuid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn formats(store: &Store<'_, '_>) -> Vec<i64> {
    let mut all: Vec<_> = journal(store).into_iter().map(|j| j.1).collect();
    all.sort();
    all
}
fn scope_formats(store: &Store<'_, '_>) -> Vec<i64> {
    store
        .db
        .prepare(
            "SELECT format_version FROM lifecycle_journals WHERE kind=31 ORDER BY format_version",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn app_rows(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_dormant=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn pins_on_server(server: &Service) -> usize {
    server
        .rows
        .values()
        .filter(|r| r.kind == phi_core::wire::commits::Kind::Pin)
        .count()
}
/// The extra mapped Profiles of the first `copies` copies, as at rest.
fn seed_profiles(store: &mut Store<'_, '_>, copies: usize) {
    for (local, guid, uuid, name, _) in &PROFILES[1..copies.max(1)] {
        store
            .commit_lifecycle(|db| {
                let rev = header(db)?.0 + 1;
                db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES(?1,?2,?3,0,?4,0)", rusqlite::params![local, guid, name, rev])?;
                db.execute(
                    "INSERT INTO profile_mappings VALUES(?1,CAST(?2 AS BLOB),?3,0)",
                    rusqlite::params![local, uuid, rev],
                )?;
                Ok(())
            })
            .unwrap();
    }
}
fn convert_to_app(store: &mut Store<'_, '_>, ops: &mut Operations) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: state.actual,
            target: Scope::App,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(matches!(requested, Outcome::PinScopeRequested { .. }));
    let apply = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: choice.operation,
            desired_revision: requested.revision(),
        }),
    };
    let applied = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(applied, Outcome::Changed(_)), "{applied:?}");
}
fn fixtures(seed: u8) -> (Fixture, Fixture) {
    let fa = Fixture::new_replica("account", [seed; 16]);
    let fb = Fixture::new_replica("account", [seed + 1; 16]);
    for f in [&fa, &fb] {
        prepare_fixture(f);
    }
    (fa, fb)
}
fn prepare_fixture(f: &Fixture) {
    let db = f.connection();
    db.execute_batch(
        "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
    )
    .unwrap();
    fixture_pin_scope(&db, 1).unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
}
/// The shared lineage, fixed so that a run's records are reproducible.
const LINEAGE: &str = "d3d3d3d3-0000-8000-8000-000000000001";
/// Creates one Pin per copy on `store` (one per Profile) and gives them all
/// [`LINEAGE`], before the first publication. Returns that lineage.
fn create_copies(store: &mut Store<'_, '_>, ops: &mut Operations, copies: usize) -> String {
    let mut created = Vec::new();
    for (profile, _, _, _, title) in &PROFILES[..copies] {
        let Outcome::Created { ids, .. } = command(
            store,
            ops,
            Command::CreatePins(pins::Create {
                owner: pins::Owner::Profile(LocalProfileId::new((*profile).into()).unwrap()),
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: (*title).into(),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(
                        "https://fan-in.test/d3".into(),
                    ),
                    partner: None,
                    layout: None,
                }],
                index: Some(0),
            }),
        ) else {
            panic!("create")
        };
        created.push(ids[0].clone());
    }
    store
        .commit_lifecycle(|db| {
            for (n, id) in created.iter().enumerate() {
                db.execute(
                    "UPDATE tab_rows SET pin_lineage=CAST(?1 AS BLOB),sync_uuid=CASE WHEN sync_uuid IS NULL THEN NULL ELSE CAST(?3 AS BLOB) END WHERE local_id=?2",
                    params![LINEAGE, id.as_str(), format!("D3D3D3D3-0000-8000-8000-00000000001{n}")],
                )?;
            }
            Ok(())
        })
        .unwrap();
    store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [created[0].as_str()],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .map(|l| String::from_utf8(l).unwrap())
        .unwrap()
}
/// App identities (lineages) of ordinal zero and every derived ordinal.
fn app_identities(base: &str, copies: usize) -> BTreeSet<String> {
    let local = phi_core::pin_identity::local_lineage_key(base);
    (0..copies as u64)
        .map(|k| {
            if k == 0 {
                base.to_owned()
            } else {
                phi_core::pin_identity::derived_lineage(&local, k)
                    .as_str()
                    .to_owned()
            }
        })
        .collect()
}

/// Which copy the second device edits offline before it converts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Edit {
    /// The copy that receives ordinal zero: rule (b) signature mismatch.
    Zero,
    /// A copy that receives a positive ordinal: positive signature mismatch.
    Positive,
}
#[derive(Clone, Copy, Debug)]
struct Case {
    first_is_a: bool,
    /// Copies of the one lineage (one per Profile).
    copies: usize,
    edit: Option<Edit>,
    /// Page size of the second device's meeting pull.
    limit: usize,
    /// Injected into the second device's first meeting page.
    failure: Option<Failure>,
    /// Exclude every origin by generation at the second device's page owner.
    hide_origins: bool,
    /// Finish with the strict two-replica fixed point.
    settle: bool,
    /// Child process only: run the second device's meeting pull under commit
    /// hooks and exit the process (see [`meet_and_exit`]).
    exit: Option<Exit>,
}
/// Where a child process exits during the second device's meeting pull.
/// Commits are counted from the first meeting page on.
#[derive(Clone, Copy, Debug)]
enum Exit {
    /// Run to the end, record which commit wrote the kind-32 v3 row.
    Probe,
    /// Exit inside the commit hook of this commit: it never becomes durable.
    Uncommitted(u32),
    /// Exit as soon as the page that made this commit returns: the page's
    /// only commit, so this is the earliest point after it is durable.
    Committed(u32),
}
impl Case {
    fn new(first_is_a: bool) -> Self {
        Self {
            first_is_a,
            copies: 2,
            edit: None,
            limit: 25,
            failure: None,
            hide_origins: false,
            settle: true,
            exit: None,
        }
    }
}
struct Met {
    /// Second device, right after the meeting pull.
    formats: Vec<i64>,
    repairs: (i64, i64),
    held: i64,
    /// Second device, at the end of the scenario.
    journal: Vec<(Vec<u8>, i64, Vec<u8>)>,
    second: Fixture,
}

/// The concurrent G1.13 schedule with the options of `case`.
fn run(case: Case) -> Met {
    let ctx = format!("{case:?}");
    let (fa, fb) = fixtures(171);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 181);
    let kb = replica::initialize(&mut b, 182);
    for store in [&mut a, &mut b] {
        seed_profiles(store, case.copies);
    }
    let mut server = Service::default();
    server.seed_profile(&a);
    for (_, _, uuid, name, _) in &PROFILES[1..case.copies.max(1)] {
        server.seed(
            phi_core::wire::commits::Kind::Profile,
            &metadata_tests::profile(uuid, name, 100),
        );
    }
    let mut ops = Operations::default();
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let base = create_copies(&mut a, &mut ops, case.copies);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    assert_eq!(live(&a).len(), case.copies, "{ctx}");
    assert_eq!(live(&a), live(&b), "{ctx}");
    {
        let (first, kf, second, ks) = if case.first_is_a {
            (&mut a, &ka, &mut b, &kb)
        } else {
            (&mut b, &kb, &mut a, &ka)
        };
        convert_to_app(first, &mut ops);
        // Only the scope register crosses; the App Pins wait for its ACK.
        replica::round(first, kf, &mut server, &mut ops, 25);
        assert_eq!(
            pins_on_server(&server),
            case.copies,
            "{ctx}: no App Pin yet"
        );
        if let Some(edit) = case.edit {
            // The title that the first device's conversion gave ordinal zero.
            let zero: String = first
                .db
                .query_row(
                    "SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_lineage=?",
                    [base.as_bytes()],
                    |r| r.get(0),
                )
                .unwrap();
            let (profile, _, _, _, _) = PROFILES[..case.copies]
                .iter()
                .find(|p| (p.4 == zero) == (edit == Edit::Zero))
                .unwrap();
            let row: String = second
                .db
                .query_row(
                    "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND profile_id=? AND pin_dormant=0",
                    [profile],
                    |r| r.get(0),
                )
                .unwrap();
            let generation = second
                .inspect_pin_scope(second.token())
                .unwrap()
                .unwrap()
                .generation;
            let outcome = command(
                second,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id: LocalTabId::new(row).unwrap(),
                    owner: pins::Owner::Profile(LocalProfileId::new((*profile).into()).unwrap()),
                    scope_generation: generation,
                    title: Some(OFFLINE_TITLE.into()),
                    url: None,
                }),
            );
            assert!(matches!(outcome, Outcome::Changed(_)), "{ctx}: {outcome:?}");
        }
        // The second device learns the decision and converts without input.
        drop(replica::pull(second, ks, &server, 25));
        let progress = second
            .follow_pin_scope_at(second.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "{ctx}: {progress:?}"
        );
        assert_eq!(
            scope_formats(second),
            vec![22],
            "{ctx}: converted without input"
        );
        for _ in 0..3 {
            replica::round(first, kf, &mut server, &mut ops, 25);
        }
        assert_eq!(
            pins_on_server(&server),
            2 * case.copies,
            "{ctx}: the first device's App Pins are published"
        );
    }
    crate::data::tests::HIDE_PAGE_ORIGINS.with(|h| h.set(case.hide_origins));
    if let Some(exit) = case.exit {
        let (second, ks, fs, other) = if case.first_is_a {
            (&mut b, &kb, &fb, &fa)
        } else {
            (&mut a, &ka, &fa, &fb)
        };
        meet_and_exit(second, ks, &server, case.limit, [fs, other], exit);
    }
    let mut before = None;
    if let Some(failure) = case.failure {
        let (second, ks, fs) = if case.first_is_a {
            (&mut b, &kb, &fb)
        } else {
            (&mut a, &ka, &fa)
        };
        let proof = fresh(second, ks);
        let h = replica::begin_observed(second, ks, &proof);
        let attempt = second.issue_sync_pull(second.token(), &h).unwrap();
        let body = server.pull(attempt.body(), case.limit);
        before = Some((fs.scan(), journal(second)));
        second.failure = Some(failure);
        let result = second.finish_sync_pull(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 1000,
                    monotonic_ms: second.sync_session.observed_time(),
                },
                status: 200,
                body: &body,
            },
            ks,
        );
        assert_eq!(result, Err(Error::Storage(None)), "{ctx}");
    }
    // Process exit (both devices restart; only the second one failed).
    drop((a, b));
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    if let Some((scan, kind32)) = before {
        let (second, fs) = if case.first_is_a {
            (&b, &fb)
        } else {
            (&a, &fa)
        };
        assert_eq!(fs.scan().digest(), scan.digest(), "{ctx}: old state");
        assert_eq!(journal(second), kind32, "{ctx}: no partial kind-32 row");
        assert_eq!(app_rows(second), case.copies as i64, "{ctx}");
    }
    let met = {
        let (second, ks) = if case.first_is_a {
            (&mut b, &kb)
        } else {
            (&mut a, &ka)
        };
        drop(replica::pull(second, ks, &server, case.limit));
        (formats(second), repairs(second), held(second))
    };
    crate::data::tests::HIDE_PAGE_ORIGINS.with(|h| h.set(false));
    let mut settled = None;
    if case.settle {
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        for store in [&a, &b] {
            assert_eq!(repairs(store), (0, 0), "{ctx}");
            assert_eq!(held(store), 0, "{ctx}");
            assert_eq!(app_rows(store), case.copies as i64, "{ctx}: no duplicate");
        }
        let actual = live(&a);
        assert_eq!(actual, live(&b), "{ctx}");
        let app: BTreeSet<_> = actual
            .iter()
            .map(|(_, raw)| decoded(raw))
            .filter(|pin| matches!(pin.owner, PinOwner::App))
            .map(|pin| pin.pin_uuid)
            .collect();
        assert_eq!(app, app_identities(&base, case.copies), "{ctx}");
        settled = Some(actual);
    }
    drop((a, b));
    let a = Store::open(&mut ca, &fa.path).unwrap();
    let b = Store::open(&mut cb, &fb.path).unwrap();
    if let Some(actual) = settled {
        assert_eq!(live(&a), actual, "{ctx}: mounts");
        assert_eq!(live(&b), actual, "{ctx}: mounts");
    }
    let journal = journal(if case.first_is_a { &b } else { &a });
    drop((a, b));
    drop((ca, cb));
    drop((la, lb));
    let second = if case.first_is_a { fb } else { fa };
    Met {
        formats: met.0,
        repairs: met.1,
        held: met.2,
        journal,
        second,
    }
}

fn completion(evidence: &[u8]) -> crate::pin_matches::Completion {
    crate::pin_matches::Completion::decode(evidence).unwrap()
}
/// Replace every occurrence of `needle` in `bytes` with `with` (same length).
/// Returns whether there was one.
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
/// The kind-32 plan bytes with the values that differ between runs of the
/// replica harness canonicalized. The synthetic service encrypts with a random
/// nonce; the second device's remote scope operation hashes that envelope, and
/// the follower's Apply operation, the converted rows' local IDs and so the
/// page planning digest (case ID, context operation and evidence digest)
/// derive from it. Envelopes and those three digests are zeroed; each
/// converted row ID is replaced by a fixed same-length name. Every other byte
/// (format, field order, rule byte, identities, signatures, payloads,
/// disclosure cursor snapshot, generation, account context) is locked.
fn masked_plan(record: &crate::pin_matches::Record) -> Vec<u8> {
    // Candidate numbers are the page's row positions, ordered by local ID, so
    // they follow the converted row IDs. Renumber them by pin order through
    // the validating constructor (the record must still validate).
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
    let record = crate::pin_matches::Record::new(
        record.plan.store(),
        record.plan.case(),
        record.plan.view(),
        component,
        record.plan.evidence().to_vec(),
        record.origins.clone(),
        record.account.clone(),
        zero,
        record.awaiting.clone(),
    )
    .unwrap();
    let record = &record;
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
    // The context operation is the digest's prefix: zero the digest first.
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
/// The one v3 record of a run: its named rule-2 entry is ordinal zero.
fn v3(met: &Met) -> crate::pin_matches::Record {
    let rows: Vec<_> = met.journal.iter().filter(|j| j.1 == 3).collect();
    assert_eq!(rows.len(), 1, "{:?}", met.formats);
    completion(&rows[0].2).record
}

/// The G1.13 witness in both orders: rule (b) admits ordinal zero (v3,
/// format 3) and the v1 continuation rule admits ordinal one (format 1).
/// The v1 record names no ordinal-zero entry; the v3 record names exactly
/// one rule-2 entry, for the ordinal-zero row, and no positive pin.
#[test]
fn accept_d3_rule_b_and_positive_match_side_by_side() {
    for first_is_a in [true, false] {
        let met = run(Case::new(first_is_a));
        assert_eq!(met.formats, vec![1, 3], "{first_is_a}");
        assert_eq!((met.repairs, met.held), ((0, 0), 0), "{first_is_a}");
        for (_, format, evidence) in &met.journal {
            let record = completion(evidence).record;
            assert_eq!(i64::from(record.format()), *format);
            let pins = &record.plan.component().pins;
            if *format == 1 {
                // Positive-ordinal-only match: a validated origin, no named zero.
                assert!(record.zero.is_empty());
                assert_eq!(record.origins.len(), 1);
                assert!(pins.iter().all(|p| p.allocation.ordinal > 0));
            } else {
                assert_eq!(record.zero.len(), 1);
                assert_eq!(record.zero[0].rule, 2, "several candidates: rule (b)");
                assert!(record.origins.is_empty());
                let pin = pins
                    .iter()
                    .find(|p| p.allocation.candidate == record.zero[0].candidate)
                    .unwrap();
                assert_eq!(pin.allocation.ordinal, 0);
                let arrival = pin.match_arrival.as_ref().unwrap();
                assert!(pin.final_signature.equivalent(&arrival.signature));
            }
        }
    }
}

/// Rule (b) variants. Three copies (ordinals 0, 1, 2): ordinal zero has a
/// group of three, rule (b); both positive ordinals match by v1. A meeting
/// pull of one entry per page: the ordinal-zero arrival may meet the page
/// owner alone, and the group still counts every local candidate of the base
/// (not the arrivals), so rule (b) still applies.
#[test]
fn accept_d3_rule_b_variants_three_copies_and_one_arrival_per_page() {
    for (copies, limit) in [(3, 25), (2, 1), (3, 1)] {
        for first_is_a in [true, false] {
            let met = run(Case {
                copies,
                limit,
                ..Case::new(first_is_a)
            });
            let ctx = format!("copies={copies} limit={limit} first_is_a={first_is_a}");
            assert_eq!((met.repairs, met.held), ((0, 0), 0), "{ctx}");
            assert_eq!(met.formats.iter().filter(|f| **f == 3).count(), 1, "{ctx}");
            assert!(met.formats.iter().all(|f| [1, 3].contains(f)), "{ctx}");
            let positive: usize = met
                .journal
                .iter()
                .map(|j| completion(&j.2).record)
                .map(|r| r.origins.len())
                .sum();
            assert_eq!(positive, copies - 1, "{ctx}: every positive ordinal by v1");
            let record = v3(&met);
            assert!(record.zero.iter().all(|z| z.rule == 2), "{ctx}");
        }
    }
}

/// A single copy is a group of one: rule (a) with disclosure, kind-32 v2
/// exactly as before D3 (the writer never emits v3 for rule-1-only records).
#[test]
fn accept_d3_single_copy_keeps_rule_a_and_v2() {
    for first_is_a in [true, false] {
        let met = run(Case {
            copies: 1,
            ..Case::new(first_is_a)
        });
        assert_eq!(met.formats, vec![2], "{first_is_a}");
        let record = completion(&met.journal[0].2).record;
        assert_eq!(record.zero.len(), 1);
        assert_eq!(record.zero[0].rule, 1);
        assert!(
            record
                .encode()
                .starts_with(b"phi-pin-derived-match-plan-v2\0")
        );
    }
}

/// Negatives that keep the refusal analysis: no kind-32 record is written and
/// the arrivals stay in a kind-29 case (prompted) or held.
/// * Rule (b) signature mismatch: the second device retitled its ordinal-zero
///   copy offline; the final signature differs from the arrival's.
/// * Ordinal-one signature mismatch: the positive continuation rule fails;
///   its case's footprint includes the base, so ordinal zero stays held with it.
/// * Hidden sibling: every origin is excluded by generation, so the ordinal-one
///   row is no continuation of the base and the base looks like a group of
///   one. The sibling guard refuses rule (a) for that base.
#[test]
fn accept_d3_mismatch_and_hidden_sibling_stay_cased_without_kind_32() {
    for (edit, hide) in [
        (Some(Edit::Zero), false),
        (Some(Edit::Positive), false),
        (None, true),
    ] {
        for first_is_a in [true, false] {
            let met = run(Case {
                edit,
                hide_origins: hide,
                settle: false,
                ..Case::new(first_is_a)
            });
            let ctx = format!("edit={edit:?} hide={hide} first_is_a={first_is_a}");
            // No kind-32 record at all, and both arrivals stay held raw.
            assert!(met.formats.is_empty(), "{ctx}: {:?}", met.formats);
            assert_eq!(met.held, 2, "{ctx}");
            // A mismatch: one kind-29 case for the failing component (its
            // base footprint also holds the other ordinal's arrival). Hidden
            // sibling: two cases. The ordinal-one row is a group of one at
            // its own key without a disclosed lineage (UnexpectedArrival),
            // and the sibling guard keeps the base arrival under the refusal
            // (without the guard it would be planned as a rule (a) match).
            assert_eq!(met.repairs.0, if hide { 2 } else { 1 }, "{ctx}");
            assert_eq!(met.repairs.1, 0, "{ctx}: no scope case");
        }
    }
}

/// In-process injected fault before the v3 commit, then drop and reopen of
/// both Stores (no child process exits; see
/// [`accept_d3_v3_commit_survives_a_real_process_exit`] for that). The
/// injected failure before COMMIT leaves the old state byte-identical
/// (checked inside `run`). The replayed page writes the same v3 record as an
/// uninterrupted run (canonical plan bytes equal, see [`masked_plan`]) except
/// its store view, which is the later round's; the journal survives reopen
/// byte-identically and no Pin is duplicated.
#[test]
fn accept_d3_v3_commit_survives_an_injected_fault_and_reopen() {
    let reference = masked_plan(&v3(&run(Case::new(true))));
    // Prefix, row-image version, store UUID, case ID, then the u64 view.
    let view = 30 + 4 + 16 + 16..30 + 4 + 16 + 16 + 8;
    for failure in [
        Failure::SyncPinMatch(0),
        Failure::SyncPage(0),
        Failure::SyncPage(1),
    ] {
        let met = run(Case {
            failure: Some(failure),
            ..Case::new(true)
        });
        assert_eq!(met.formats, vec![1, 3], "{failure:?}");
        let record = v3(&met);
        let mut masked = masked_plan(&record);
        assert_eq!(
            masked[view.clone()],
            record.plan.view().get().to_be_bytes(),
            "{failure:?}"
        );
        assert!(
            masked[view.clone()] >= reference[view.clone()],
            "{failure:?}"
        );
        masked[view.clone()].copy_from_slice(&reference[view.clone()]);
        assert_eq!(masked, reference, "{failure:?}");
        let mut lock = locking::AccountLock::acquire(&met.second.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &met.second.identity).unwrap();
        let store = Store::open(&mut control, &met.second.path).unwrap();
        assert_eq!(journal(&store), met.journal, "{failure:?}");
        assert_eq!(app_rows(&store), 2, "{failure:?}");
    }
}

/// Child process only. The second device's meeting pull under a commit hook
/// that counts commits. A pull page is one IMMEDIATE transaction
/// (`commit_lifecycle_observed`), so the page that wrote the kind-32 v3 row
/// commits exactly once. Before each page is processed, its request, the
/// service response and the Store digest are saved to `PHI_D3_EXIT_DIR`, so
/// the parent can compare the old state and replay the exact answers.
fn meet_and_exit(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &Service,
    limit: usize,
    fixtures: [&Fixture; 2],
    exit: Exit,
) -> ! {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    let out = PathBuf::from(std::env::var("PHI_D3_EXIT_DIR").unwrap());
    for (name, f) in ["second", "first"].into_iter().zip(fixtures) {
        fs::write(out.join(name), f.dir.to_str().unwrap()).unwrap();
    }
    let commits = Arc::new(AtomicU32::new(0));
    let c = commits.clone();
    store
        .db
        .commit_hook(Some(move || {
            let n = c.fetch_add(1, Ordering::SeqCst) + 1;
            match exit {
                Exit::Uncommitted(k) if n == k => std::process::exit(91),
                _ => false,
            }
        }))
        .unwrap();
    let v3 = |store: &Store<'_, '_>| -> i64 {
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=32 AND format_version=3",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    let mut v3_commit = None;
    let proof = fresh(store, private);
    let h = replica::begin_observed(store, private, &proof);
    for page in 0..32 {
        let a = store.issue_sync_pull(store.token(), &h).unwrap();
        let body = server.pull(a.body(), limit);
        fs::write(out.join(format!("pull-{page}.request")), a.body()).unwrap();
        fs::write(out.join(format!("pull-{page}.response")), &body).unwrap();
        fs::write(
            out.join(format!("pull-{page}.digest")),
            fixtures[0].scan().digest(),
        )
        .unwrap();
        let before = (commits.load(Ordering::SeqCst), v3(store));
        let progress = store
            .finish_sync_pull(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 1000,
                        monotonic_ms: store.sync_session.observed_time(),
                    },
                    status: 200,
                    body: &body,
                },
                private,
            )
            .unwrap();
        let after = (commits.load(Ordering::SeqCst), v3(store));
        if before.1 == 0 && after.1 == 1 {
            assert_eq!(after.0, before.0 + 1, "one transaction per page");
            v3_commit = Some(after.0);
        }
        let more = matches!(progress, sync::Progress::More);
        if let Exit::Committed(k) = exit
            && after.0 >= k
        {
            assert_eq!(after.0, k, "the exit page is the committed page");
            if !more {
                fs::write(out.join("drained"), b"").unwrap();
            }
            std::process::exit(92);
        }
        if !more {
            break;
        }
    }
    if let Exit::Probe = exit {
        fs::write(out.join("commit"), v3_commit.unwrap().to_string()).unwrap();
        std::process::exit(92);
    }
    // The counted commit never happened.
    std::process::exit(93);
}

#[test]
fn accept_d3_exit_child() {
    let Ok(phase) = std::env::var("PHI_D3_EXIT_PHASE") else {
        return;
    };
    let commit = || {
        std::env::var("PHI_D3_EXIT_COMMIT")
            .unwrap()
            .parse()
            .unwrap()
    };
    let exit = match phase.as_str() {
        "probe" => Exit::Probe,
        "uncommitted" => Exit::Uncommitted(commit()),
        "committed" => Exit::Committed(commit()),
        other => panic!("{other}"),
    };
    run(Case {
        exit: Some(exit),
        ..Case::new(true)
    });
    unreachable!("the child exits inside the meeting pull");
}

/// Runs [`accept_d3_exit_child`] in a child process; returns the exit code and
/// the child's two fixtures (removed on drop).
fn exit_child(phase: &str, commit: u32) -> (Option<i32>, PathBuf, Fixture, Fixture) {
    let out = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "phi-d3-exit-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&out).unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "data::tests::sync_tests::accept_d3::accept_d3_exit_child",
            "--nocapture",
        ])
        .env("PHI_D3_EXIT_DIR", &out)
        .env("PHI_D3_EXIT_PHASE", phase)
        .env("PHI_D3_EXIT_COMMIT", commit.to_string())
        .output()
        .unwrap();
    let fixture = |name: &str| {
        let dir = PathBuf::from(fs::read_to_string(out.join(name)).unwrap_or_else(|_| {
            panic!(
                "{phase}: no {name} fixture\n{}\n{}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            )
        }));
        Fixture {
            path: dir.join("data.sqlite"),
            dir,
            identity: control::Identity::new("backend".into(), "account".into()).unwrap(),
        }
    };
    let (second, first) = (fixture("second"), fixture("first"));
    if child.status.code() != Some(92) && child.status.code() != Some(91) {
        panic!(
            "{phase}: {:?}\n{}\n{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
    }
    (child.status.code(), out, second, first)
}

/// G4.3 / G1.12 (m4-fix-rg4): a real child-process exit before and after
/// COMMIT of the transaction that writes the second device's kind-32 v3
/// record during the meeting pull (G1.13 schedule, first device A). A probe
/// child finds that commit; each exit child then exits inside its commit hook
/// (never durable) or at the earliest point after it is durable. The parent
/// reopens the second device's Store, which mounts; an uncommitted exit left
/// no v3 row. The parent then pulls again, answering each request with the
/// service response the child recorded for the byte-identical request, until
/// drained. The journal then holds formats 1 and 3, its v3 record is the
/// in-process run's canonical form (except the store view, as in the
/// injected-fault variant), it survives another reopen byte-identically, and
/// no App Pin is duplicated.
#[test]
fn accept_d3_v3_commit_survives_a_real_process_exit() {
    let in_process = run(Case::new(true));
    let reference = masked_plan(&v3(&in_process));
    drop(in_process);
    let view = 30 + 4 + 16 + 16..30 + 4 + 16 + 16 + 8;
    let (code, out, _second, _first) = exit_child("probe", 0);
    assert_eq!(code, Some(92));
    let commit: u32 = fs::read_to_string(out.join("commit"))
        .unwrap()
        .parse()
        .unwrap();
    let _ = fs::remove_dir_all(&out);
    for (phase, expected) in [("uncommitted", 91), ("committed", 92)] {
        let (code, out, second, _first) = exit_child(phase, commit);
        assert_eq!(code, Some(expected), "{phase}");
        let mut recorded = Vec::new();
        for page in 0.. {
            let Ok(request) = fs::read(out.join(format!("pull-{page}.request"))) else {
                break;
            };
            let response = fs::read(out.join(format!("pull-{page}.response"))).unwrap();
            recorded.push((request, response));
        }
        let mut lock = locking::AccountLock::acquire(&second.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &second.identity).unwrap();
        let mut store = Store::open(&mut control, &second.path).unwrap();
        if phase == "uncommitted" {
            // The exit page's transaction never committed: the Store is
            // byte-identical to its state before that page.
            let page = recorded.len() - 1;
            assert_eq!(
                second.scan().digest().as_slice(),
                fs::read(out.join(format!("pull-{page}.digest"))).unwrap(),
                "{phase}"
            );
            assert!(
                !formats(&store).contains(&3),
                "{phase}: {:?}",
                formats(&store)
            );
        } else {
            assert!(
                formats(&store).contains(&3),
                "{phase}: {:?}",
                formats(&store)
            );
        }
        let private = DevicePrivateKey::from_bytes(&[182; 32]).unwrap();
        // A committed exit after the last page has nothing left to pull.
        let mut drained = out.join("drained").exists();
        eprintln!("{phase}: v3 commit {commit}, drained at exit: {drained}");
        let proof = fresh(&mut store, &private);
        let h = replica::begin_observed(&mut store, &private, &proof);
        for _ in 0..if drained { 0 } else { 32 } {
            let a = store.issue_sync_pull(store.token(), &h).unwrap();
            let response = &recorded
                .iter()
                .find(|(request, _)| request.as_slice() == a.body())
                .unwrap_or_else(|| panic!("{phase}: the retried request was never answered"))
                .1;
            let progress = store
                .finish_sync_pull(
                    a,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt {
                            wall_ms: 1000,
                            monotonic_ms: store.sync_session.observed_time(),
                        },
                        status: 200,
                        body: response,
                    },
                    &private,
                )
                .unwrap();
            if !matches!(progress, sync::Progress::More) {
                drained = true;
                break;
            }
        }
        assert!(drained, "{phase}");
        assert_eq!(formats(&store), vec![1, 3], "{phase}");
        let rows: Vec<_> = journal(&store).into_iter().filter(|j| j.1 == 3).collect();
        assert_eq!(rows.len(), 1, "{phase}");
        let record = completion(&rows[0].2).record;
        let mut masked = masked_plan(&record);
        assert_eq!(
            masked[view.clone()],
            record.plan.view().get().to_be_bytes(),
            "{phase}"
        );
        masked[view.clone()].copy_from_slice(&reference[view.clone()]);
        assert_eq!(masked, reference, "{phase}");
        assert_eq!(app_rows(&store), 2, "{phase}: no duplicate Pin");
        let journal_before = journal(&store);
        drop(store);
        let store = Store::open(&mut control, &second.path).unwrap();
        assert_eq!(journal(&store), journal_before, "{phase}");
        assert_eq!(app_rows(&store), 2, "{phase}");
        drop(store);
        let _ = fs::remove_dir_all(&out);
    }
}

/// Rust-owned regression lock for kind-32 plan v3 (D3, 2026-11-03): the
/// second device's v3 record of the G1.13 scenario (first device A), with the
/// incoming envelopes zeroed. Captured once at the m4-d3 commit with two
/// equal runs; there is no external reference. Never update these values to
/// make the test pass: a changed record needs a new format version.
#[test]
fn page_fan_in_v3_plan_bytes_are_frozen() {
    let met = run(Case::new(true));
    let record = v3(&met);
    let masked = masked_plan(&record);
    assert!(masked.starts_with(b"phi-pin-derived-match-plan-v3\0"));
    assert_eq!(
        (masked.len(), hex(&Sha256::digest(&masked)).as_str()),
        (V3_LENGTH, V3_DIGEST)
    );
}
const V3_LENGTH: usize = 3_501;
const V3_DIGEST: &str = "fa46bc9dfcb1785327c209e9bf19512d65762941bd479de6211918fd0e802999";

/// Mount re-validates every kind-32 record. Refused (the database stays
/// byte-identical): a rule-2 entry whose final signature differs from its
/// arrival's (a rule-(a) v2 record relabelled), a v3 record with only rule-1
/// entries (its unique encoding is v2), and journal format 2 carrying v3
/// bytes. The untampered v1, v2 and v3 records mount.
#[test]
fn accept_d3_mount_refuses_v3_tampering_and_keeps_legacy_records() {
    // A rule-(a) v2 record whose signature differs: one copy, retitled
    // offline by the second device before it converted.
    let single = run(Case {
        copies: 1,
        edit: Some(Edit::Zero),
        ..Case::new(true)
    });
    assert_eq!(single.formats, vec![2]);
    let pair = run(Case::new(true));
    assert_eq!(pair.formats, vec![1, 3]);
    let tamper = |met: &Met, change: &dyn Fn(&mut Vec<u8>, &mut i64)| {
        let mut lock = locking::AccountLock::acquire(&met.second.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &met.second.identity).unwrap();
        // The untampered records mount.
        let store = Store::open(&mut control, &met.second.path).unwrap();
        let (operation, mut format, mut evidence) =
            met.journal.iter().find(|j| j.1 != 1).cloned().unwrap();
        let original = (format, evidence.clone());
        change(&mut evidence, &mut format);
        assert_ne!((format, evidence.clone()), original);
        let digest: [u8; 32] = Sha256::digest(&evidence).into();
        store
            .db
            .execute(
                "UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=32 AND operation_uuid=?",
                params![format, evidence, digest.as_slice(), operation],
            )
            .unwrap();
        let before = met.second.scan();
        assert!(validate_local_subset(&store.db).is_err());
        drop(store);
        assert!(Store::open(&mut control, &met.second.path).is_err());
        assert_eq!(met.second.scan().digest(), before.digest());
        // Restore and mount again.
        let db = met.second.connection();
        let digest: [u8; 32] = Sha256::digest(&original.1).into();
        db.execute(
            "UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=32 AND operation_uuid=?",
            params![original.0, original.1, digest.as_slice(), operation],
        )
        .unwrap();
        drop(db);
        Store::open(&mut control, &met.second.path).unwrap();
    };
    // Rule byte 2 with an unequal signature: the encoder writes v3.
    tamper(&single, &|evidence, format| {
        let mut c = completion(evidence);
        assert_eq!(c.record.zero[0].rule, 1);
        let pin = c
            .record
            .plan
            .component()
            .pins
            .iter()
            .find(|p| p.allocation.ordinal == 0)
            .unwrap();
        assert!(
            !pin.final_signature
                .equivalent(&pin.match_arrival.as_ref().unwrap().signature),
            "rule (a) waived the signature"
        );
        c.record.zero[0].rule = 2;
        *evidence = c.encode();
        *format = 3;
    });
    // A v3 prefix on a record with only rule-1 entries.
    tamper(&single, &|evidence, format| {
        let v2 = b"phi-pin-derived-match-plan-v2\0";
        let at = evidence.windows(v2.len()).position(|w| w == v2).unwrap();
        evidence[at + v2.len() - 2] = b'3';
        *format = 3;
    });
    // Journal format 2 carrying v3 bytes.
    tamper(&pair, &|_, format| {
        assert_eq!(*format, 3);
        *format = 2;
    });
    // The codec itself refuses the non-canonical v3 prefix.
    let raw = completion(&single.journal[0].2).record.encode();
    let mut relabelled = raw.clone();
    relabelled[b"phi-pin-derived-match-plan-v".len()] = b'3';
    assert!(crate::pin_matches::Record::decode(&raw).is_ok());
    assert!(crate::pin_matches::Record::decode(&relabelled).is_err());
}

/// Three replicas. A converts and publishes; B converts without input before
/// it sees A's App Pins (concurrent), and C either does the same or follows
/// after A's Pins are published (`c_follows`: the follower path names its
/// automatic matches in kind-31 v21 instead). B and every concurrent
/// converter meet the other App Pins at their page owner and admit ordinal
/// zero by rule (b) (v3) and ordinal one by v1; a later replica merges the
/// same identities as ordinary updates. All three reach the strict fixed
/// point with one identity per Pin.
fn three(c_follows: bool) {
    let ctx = format!("c_follows={c_follows}");
    let fa = Fixture::new_replica("account", [191; 16]);
    let fb = Fixture::new_replica("account", [192; 16]);
    let fc = Fixture::new_replica("account", [193; 16]);
    for f in [&fa, &fb, &fc] {
        prepare_fixture(f);
    }
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 201);
    let kb = replica::initialize(&mut b, 202);
    let kc = replica::initialize(&mut c, 203);
    for store in [&mut a, &mut b, &mut c] {
        seed_profiles(store, 2);
    }
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(
        phi_core::wire::commits::Kind::Profile,
        &metadata_tests::profile(PROFILES[1].2, PROFILES[1].3, 100),
    );
    let mut ops = Operations::default();
    let keys = [&ka, &kb, &kc];
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &keys,
        &[0, 1, 2],
        &mut server,
        &mut ops,
        25,
    );
    let base = create_copies(&mut a, &mut ops, 2);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &keys,
        &[0, 1, 2],
        &mut server,
        &mut ops,
        25,
    );
    convert_to_app(&mut a, &mut ops);
    replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    assert_eq!(pins_on_server(&server), 2, "{ctx}: register only");
    let mut concurrent = vec![(&mut b, &kb)];
    if !c_follows {
        concurrent.push((&mut c, &kc));
    }
    for (store, key) in concurrent {
        drop(replica::pull(store, key, &server, 25));
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(matches!(progress, Progress::Applied { .. }), "{ctx}");
        assert_eq!(scope_formats(store), vec![22], "{ctx}: without input");
    }
    for _ in 0..3 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    }
    assert_eq!(pins_on_server(&server), 4, "{ctx}");
    if c_follows {
        drop(replica::pull(&mut c, &kc, &server, 25));
        let progress = c
            .follow_pin_scope_at(c.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(matches!(progress, Progress::Applied { .. }), "{ctx}");
        assert_eq!(scope_formats(&c), vec![21], "{ctx}: v21 named matches");
    }
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &keys,
        &[0, 1, 2],
        &mut server,
        &mut ops,
        25,
    );
    for store in [&a, &b, &c] {
        assert_eq!(repairs(store), (0, 0), "{ctx}");
        assert_eq!(held(store), 0, "{ctx}");
        assert_eq!(app_rows(store), 2, "{ctx}: no duplicate");
    }
    assert!(formats(&a).is_empty(), "{ctx}: A only receives updates");
    assert_eq!(
        formats(&b),
        vec![1, 3],
        "{ctx}: B meets A at its page owner"
    );
    if c_follows {
        assert!(formats(&c).is_empty(), "{ctx}: C used v21");
    } else {
        assert_eq!(
            formats(&c),
            vec![1, 3],
            "{ctx}: C meets A at its page owner"
        );
    }
    let actual = live(&a);
    assert_eq!(actual, live(&b), "{ctx}");
    assert_eq!(actual, live(&c), "{ctx}");
    let app: BTreeSet<_> = actual
        .iter()
        .map(|(_, raw)| decoded(raw))
        .filter(|pin| matches!(pin.owner, PinOwner::App))
        .map(|pin| pin.pin_uuid)
        .collect();
    assert_eq!(app, app_identities(&base, 2), "{ctx}");
    drop((a, b, c));
    for (control, f) in [(&mut ca, &fa), (&mut cb, &fb), (&mut cc, &fc)] {
        let store = Store::open(control, &f.path).unwrap();
        assert_eq!(live(&store), actual, "{ctx}: mounts");
    }
}

#[test]
fn accept_d3_three_replicas_converting_offline_settle_strictly() {
    three(false);
}

#[test]
fn accept_d3_three_replicas_with_a_follower_settle_strictly() {
    three(true);
}

/// Never-published source: B created its own copies of the lineage and never
/// published them, so no row on B holds an accepted association of that
/// lineage. Rule (b) needs that disclosure at the page owner (D3-a): the
/// ordinal-zero arrival keeps the refusal (kind-29 case or held), and no
/// kind-32 record names it.
#[test]
fn accept_d3_never_published_source_keeps_the_refusal() {
    let (fa, fb) = fixtures(211);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 221);
    let kb = replica::initialize(&mut b, 222);
    for store in [&mut a, &mut b] {
        seed_profiles(store, 2);
    }
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(
        phi_core::wire::commits::Kind::Profile,
        &metadata_tests::profile(PROFILES[1].2, PROFILES[1].3, 100),
    );
    let mut ops = Operations::default();
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    // Neither device publishes its Profile copies before converting.
    create_copies(&mut a, &mut ops, 2);
    create_copies(&mut b, &mut ops, 2);
    convert_to_app(&mut a, &mut ops);
    replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    drop(replica::pull(&mut b, &kb, &server, 25));
    let progress = b
        .follow_pin_scope_at(b.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
    for _ in 0..3 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    }
    let established: i64 =
        b.db.query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(established, 0, "B never published or matched a Pin");
    drop(replica::pull(&mut b, &kb, &server, 25));
    let formats = formats(&b);
    assert!(
        !formats.contains(&3) && !formats.contains(&2),
        "ordinal zero is not admitted: {formats:?}"
    );
    assert!(
        repairs(&b).0 > 0 || held(&b) > 0,
        "cased or held: {:?} {}",
        repairs(&b),
        held(&b)
    );
}

/// An open kind-35 case keeps the scope pending: the page owner only refreshes
/// cases, so no automatic page match (and no v3) is written while it is open.
/// Here B retitled its ordinal-one copy offline and learns A's decision
/// together with A's App Pins; the follower's coupled analysis admits
/// ordinal zero but prompts for the ordinal-one mismatch. After B archives
/// that copy and the scope is applied, the held input is consumed by the
/// application and both replicas settle strictly without kind-32 records.
#[test]
fn accept_d3_open_scope_case_blocks_page_matches_until_applied() {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    let (fa, fb) = fixtures(231);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 241);
    let kb = replica::initialize(&mut b, 242);
    for store in [&mut a, &mut b] {
        seed_profiles(store, 2);
    }
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(
        phi_core::wire::commits::Kind::Profile,
        &metadata_tests::profile(PROFILES[1].2, PROFILES[1].3, 100),
    );
    let mut ops = Operations::default();
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    create_copies(&mut a, &mut ops, 2);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    convert_to_app(&mut a, &mut ops);
    for _ in 0..3 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    }
    assert_eq!(pins_on_server(&server), 4);
    // B retitles the copy that A gave ordinal one.
    let zero: String =
        a.db.query_row(
            "SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_lineage=?",
            [LINEAGE.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    let profile = PROFILES[..2].iter().find(|p| p.4 != zero).unwrap().0;
    let row: String = b
        .db
        .query_row(
            "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND profile_id=? AND pin_dormant=0",
            [profile],
            |r| r.get(0),
        )
        .unwrap();
    let generation = b.inspect_pin_scope(b.token()).unwrap().unwrap().generation;
    let outcome = command(
        &mut b,
        &mut ops,
        Command::EditPin(pins::Edit {
            id: LocalTabId::new(row).unwrap(),
            owner: pins::Owner::Profile(LocalProfileId::new(profile.into()).unwrap()),
            scope_generation: generation,
            title: Some(OFFLINE_TITLE.into()),
            url: None,
        }),
    );
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    drop(replica::pull(&mut b, &kb, &server, 25));
    let progress = b
        .follow_pin_scope_at(b.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(
        matches!(progress, Progress::RepairRequired { .. }),
        "{progress:?}"
    );
    assert_eq!(repairs(&b).1, 1, "one open kind-35 case");
    // While the case is open, repeated pulls write no page match.
    drop(replica::pull(&mut b, &kb, &server, 25));
    assert!(
        formats(&b).is_empty(),
        "no kind-32 while the scope is pending"
    );
    assert!(
        b.inspect_pin_scope(b.token())
            .unwrap()
            .unwrap()
            .pending
            .is_some()
    );
    let record = b
        .capture_pin_scope_repair(b.token())
        .unwrap()
        .expect("open case");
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
                    action: Action::Archive,
                })
                .collect(),
        }),
    };
    b.execute_at(b.token(), &decision, date()).unwrap();
    let progress = b
        .follow_pin_scope_at(b.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
    assert_eq!(held(&b), 0, "the application consumed the held input");
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    for store in [&a, &b] {
        assert_eq!(held(store), 0);
        assert_eq!(app_rows(store), 2, "no duplicate");
        assert!(formats(store).is_empty(), "{:?}", formats(store));
    }
    assert_eq!(live(&a), live(&b));
}

#[path = "data_sync_accept_v5_tests.rs"]
mod v5;
