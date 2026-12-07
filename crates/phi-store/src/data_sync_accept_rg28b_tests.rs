//! M4 review fix R-g2-8b and the R-g2-14 shape (2026-11-11, branch
//! `m4-fix-rg2-8b`): a peer's edit of its converted copy wins over a late death
//! of the copy's App source, and a replica that meets the copy after the death
//! adopts the conversion with the copy's fields. Synthetic service and
//! temporary Stores only.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum CopyEdit {
    Title,
    Url,
}

const EDITED_TITLE: &str = "B edit of the copy";
const EDITED_URL: &str = "https://rv.test/edited";

fn scope_state(store: &Store<'_, '_>) -> (phi_core::pins::Scope, bool) {
    let s = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    (s.actual, s.pending.is_some())
}
/// The live Profile Pins (an initiator keeps its App rows as backups).
/// The live Profile Pins (an initiator keeps its App rows as backups).
fn live_pins(store: &Store<'_, '_>) -> Vec<(i64, String, String)> {
    store
        .db
        .prepare("SELECT pin_owner_kind,title,url FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=1 ORDER BY 1,2,3")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn edit_copy(store: &mut Store<'_, '_>, ops: &mut Operations, edit: CopyEdit) {
    let (id, profile): (String, String) = store
        .db
        .query_row(
            "SELECT local_id,pin_owner_id FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=1 AND title='rv pin 1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let (title, url) = match edit {
        CopyEdit::Title => (Some(EDITED_TITLE.to_string()), None),
        CopyEdit::Url => (
            None,
            Some(phi_core::bookmarks::creation::UrlInput::Serialized(
                EDITED_URL.into(),
            )),
        ),
    };
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let out = command(
        store,
        ops,
        Command::EditPin(pins::Edit {
            id: LocalTabId::new(id).unwrap(),
            owner: pins::Owner::Profile(LocalProfileId::new(profile).unwrap()),
            scope_generation: generation,
            title,
            url,
        }),
        4_000_000,
    );
    assert!(matches!(out, Outcome::Changed(_)), "{out:?}");
}

/// A creates the App split pair; A converts to Profile and publishes both
/// copies; B adopts, edits its copy of pin 1 and publishes; A merges the edit.
/// A device still on App then tombstones the App half of pin 1. C adopts
/// afterwards: either a device that synced the App pair before the conversion
/// (`c_fresh` false) or a late joiner that never synced (`c_fresh` true).
fn run(edit: CopyEdit, c_fresh: bool, limit: usize) {
    let ctx = format!("{edit:?} c_fresh={c_fresh} limit={limit}");
    let fixtures = [
        Fixture::new_replica("account", [171; 16]),
        Fixture::new_replica("account", [172; 16]),
        Fixture::new_replica("account", [173; 16]),
    ];
    for f in &fixtures {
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
    let [fa, fb, fc] = &fixtures;
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 181);
    let kb = replica::initialize(&mut b, 182);
    let kc = replica::initialize(&mut c, 183);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = create_pins(&mut a, &mut ops, "rv", 1_000_020);
    if c_fresh {
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    } else {
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &[&ka, &kb, &kc],
            &[0, 1, 2],
            &mut server,
            &mut ops,
            25,
        );
    }
    let app1 = identity_of(&a, 4, ids[1].as_str());
    change_scope(&mut a, &mut ops);
    assert!(
        matches!(wake(&mut a, Trigger::Wake), Progress::Applied { .. }),
        "{ctx}"
    );
    for _ in 0..6 {
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
    }
    for _ in 0..4 {
        replica::round(&mut b, &kb, &mut server, &mut ops, limit);
        wake(&mut b, Trigger::Wake);
    }
    assert_eq!(
        scope_state(&b),
        (phi_core::pins::Scope::Profile, false),
        "{ctx}: B adopted before its edit"
    );
    edit_copy(&mut b, &mut ops, edit);
    for _ in 0..3 {
        replica::round(&mut b, &kb, &mut server, &mut ops, limit);
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
    }
    let (title1, url1) = match edit {
        CopyEdit::Title => (EDITED_TITLE, "https://rv.test/1"),
        CopyEdit::Url => ("rv pin 1", EDITED_URL),
    };
    let mut expected = vec![
        (1, "rv pin 0".to_string(), "https://rv.test/0".to_string()),
        (1, title1.to_string(), url1.to_string()),
    ];
    expected.sort();
    assert_eq!(live_pins(&a), expected, "{ctx}: A merged B's edit");
    let copy1: Vec<u8> = a
        .db
        .query_row(
            "SELECT c.identity FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4 AND t.row_kind=3 AND t.pin_owner_kind=1 AND t.title=? AND t.url=?",
            [title1, url1],
            |r| r.get(0),
        )
        .unwrap();
    // A device still on App deletes the App half of pin 1.
    server.tombstone(&tag(&app1));
    for _ in 0..4 {
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
    }
    // C meets the edited copy and the App death; its held live copy of the
    // dead partner is the converted Pin, not a live carrier of the source.
    let mut last = Progress::Stable;
    for _ in 0..6 {
        replica::round(&mut c, &kc, &mut server, &mut ops, limit);
        last = wake(&mut c, Trigger::Wake);
        if let Progress::Waiting(w) = &last {
            assert!(
                !w.dependencies.contains(&Dependency::PartnerInput),
                "{ctx}: {w:?}"
            );
        }
    }
    assert!(
        !matches!(last, Progress::Waiting(_)),
        "{ctx}: C must not wait: {last:?}"
    );
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        limit,
    );
    // The peer's edit wins on the initiator: nothing is deleted.
    assert_eq!(deletion_decisions(&a, &copy1), 0, "{ctx}");
    assert_eq!(tombstones_sent(&server, &copy1), 0, "{ctx}");
    assert!(
        !server.rows.get(&tag(&copy1)).is_some_and(|r| r.deleted),
        "{ctx}"
    );
    for (st, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
        assert_eq!(
            scope_state(st),
            (phi_core::pins::Scope::Profile, false),
            "{ctx} {who}: Applied"
        );
        assert_eq!(live_pins(st), expected, "{ctx} {who}: the copy's fields");
        assert!(
            !replica::death_matched_waits(st).contains(&copy1),
            "{ctx} {who}: the edited copy is not a waiter"
        );
    }
    for st in [&mut a, &mut b, &mut c] {
        assert_eq!(wake(st, Trigger::ExplicitRetry), Progress::Stable, "{ctx}");
    }
}

/// The schedules: C still on App and C as a fresh late joiner, each at limits
/// 25 and 1.
const SCHEDULES: [(usize, bool); 4] = [(25, false), (1, false), (25, true), (1, true)];

/// Review R-g2-14: B renames its converted copy and publishes, A merges, a
/// device still on App deletes the App half, then C adopts with the copy's
/// title.
#[test]
fn rg28b_peer_copy_rename_then_late_death_adopts_with_the_copy() {
    for (limit, c_fresh) in SCHEDULES {
        run(CopyEdit::Title, c_fresh, limit);
    }
}
/// The URL-change variant of R-g2-14.
#[test]
fn rg28b_peer_copy_url_change_then_late_death_adopts_with_the_copy() {
    for (limit, c_fresh) in SCHEDULES {
        run(CopyEdit::Url, c_fresh, limit);
    }
}

/// Every kind-31 record of `store`: (format, SHA-256 of the evidence, length).
fn kind_31_records(store: &Store<'_, '_>) -> Vec<(i64, String, usize)> {
    use sha2::Digest as _;
    store
        .db
        .prepare("SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .map(|(f, e)| {
            let d: [u8; 32] = sha2::Sha256::digest(&e).into();
            (f, d.iter().map(|b| format!("{b:02x}")).collect(), e.len())
        })
        .collect()
}

/// A's kind-31 record of [`rg28b_legacy_dead_partner_records_mount_under_both_rules`]
/// (death before the conversion): (format, length, SHA-256 of the evidence).
/// Frozen from the pre-R-g2-8b code at `b02cf87`; both page limits record the
/// same bytes.
const LEGACY_INITIATOR: (i64, usize, &str) = (
    18,
    3934,
    "7d74a6cb36b1867c6822a449fdf6c65788d86cf2a9ee1918509319ab7b381eec",
);

fn pre_rg2_8b(on: bool) {
    crate::data::tests::PRE_RG2_8B_CARRIERS.with(|c| c.set(on));
}

/// Legacy-record witness (no format bump): P4 dead-partner records without
/// the R-g2-8b shape, recorded under one carrier rule and mounted under the
/// other. Mount recomputes every kind-31 record from its recorded plan and
/// refuses on any byte difference, so each reopen proves both rules recompute
/// the same bytes. Schedules: the App half dies before A converts (A's
/// survivor wait is death-matched and B matches A's copy as dead-partner equal
/// state; A's record is also checked against the bytes frozen at `b02cf87`),
/// and the App half dies after A published both copies with no edit (the
/// propagated deletion of the copy, rg212). Limits 25 and 1.
#[test]
fn rg28b_legacy_dead_partner_records_mount_under_both_rules() {
    for limit in [25, 1] {
        for late in [false, true] {
            for record_old in [true, false] {
                legacy(limit, late, record_old);
            }
        }
    }
}

fn legacy(limit: usize, late: bool, record_old: bool) {
    let ctx = format!("limit={limit} late={late} record_old={record_old}");
    let fixtures = [
        Fixture::new_replica("account", [174; 16]),
        Fixture::new_replica("account", [175; 16]),
    ];
    for f in &fixtures {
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
    let [fa, fb] = &fixtures;
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    pre_rg2_8b(record_old);
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 184);
    let kb = replica::initialize(&mut b, 185);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = create_pins(&mut a, &mut ops, "rv", 1_000_020);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let app1 = identity_of(&a, 4, ids[1].as_str());
    if !late {
        server.tombstone(&tag(&app1));
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    }
    change_scope(&mut a, &mut ops);
    assert!(
        matches!(wake(&mut a, Trigger::Wake), Progress::Applied { .. }),
        "{ctx}"
    );
    for _ in 0..6 {
        replica::round(&mut a, &ka, &mut server, &mut ops, limit);
    }
    if late {
        server.tombstone(&tag(&app1));
        for _ in 0..4 {
            replica::round(&mut a, &ka, &mut server, &mut ops, limit);
        }
    }
    for _ in 0..4 {
        replica::round(&mut b, &kb, &mut server, &mut ops, limit);
        wake(&mut b, Trigger::Wake);
    }
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    let recorded = [kind_31_records(&a), kind_31_records(&b)];
    for (records, who) in [(&recorded[0], "A"), (&recorded[1], "B")] {
        assert_eq!(records.len(), 1, "{ctx} {who}: one conversion record");
    }
    for st in [&a, &b] {
        assert_eq!(
            scope_state(st),
            (phi_core::pins::Scope::Profile, false),
            "{ctx}"
        );
        assert!(
            !replica::death_matched_waits(st).is_empty(),
            "{ctx}: the records carry a death-matched wait"
        );
    }
    if !late {
        let (format, length, digest) = LEGACY_INITIATOR;
        assert_eq!(
            recorded[0],
            vec![(format, digest.to_string(), length)],
            "{ctx}: A's record matches the pre-R-g2-8b bytes"
        );
    }
    // Mount under the other rule recomputes every record to the same bytes.
    drop(a);
    drop(b);
    pre_rg2_8b(!record_old);
    let a = Store::open(&mut ca, &fa.path).unwrap();
    let b = Store::open(&mut cb, &fb.path).unwrap();
    assert_eq!(
        [kind_31_records(&a), kind_31_records(&b)],
        recorded,
        "{ctx}"
    );
    pre_rg2_8b(false);
}
