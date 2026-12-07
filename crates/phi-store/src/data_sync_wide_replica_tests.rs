//! Wider splits (slice 4): replica witnesses for splits of three or four
//! panes under the local-only wire (target A). A unit is local state: its
//! members publish as solo Pins (`split_partner_uuid ""`). Convergence is
//! therefore stated on the wire-visible state (`replica::settle` asserts it
//! strictly), and each replica's local unit must stay legal (it remounts) and
//! take the shape its rules give it. Synthetic service and temporary Stores
//! only.
use super::*;

/// Two replicas in App scope with nothing synced yet.
fn replicas(seed: u8) -> [Fixture; 2] {
    let fixtures = [
        Fixture::new_replica("account", [seed; 16]),
        Fixture::new_replica("account", [seed + 1; 16]),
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
    fixtures
}
/// `count` App solos titled `<name> <n>`, in order.
fn solos(store: &mut Store<'_, '_>, ops: &mut Operations, name: &str, count: usize) -> Vec<String> {
    let Outcome::Created { ids, .. } = command(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: gen0(),
            entries: (0..count)
                .map(|n| pins::NewPin {
                    panes: Vec::new(),
                    title: format!("{name} {n}"),
                    url: UrlInput::Serialized(format!("https://{name}.test/{n}")),
                    partner: None,
                    layout: None,
                })
                .collect(),
            index: Some(0),
        }),
        1_000_020,
    ) else {
        panic!("pin create")
    };
    ids.iter().map(|id| id.as_str().to_owned()).collect()
}
/// The local row that claims the identity `a` publishes for its row `local`.
fn local_of(a: &Store<'_, '_>, b: &Store<'_, '_>, local: &str) -> String {
    let identity = identity_of(a, 4, local);
    b.db.query_row(
        "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
        [identity],
        |r| r.get(0),
    )
    .unwrap()
}
fn generation(store: &Store<'_, '_>) -> phi_core::ids::Generation {
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation
}
/// `SetPinSplit` of App Pins: `panes` (three or four) or a `partner` pair.
fn split(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    id: &str,
    partner: Option<&str>,
    panes: &[&str],
) {
    let generation = generation(store);
    let out = command(
        store,
        ops,
        Command::SetPinSplit(pins::SetPinSplit {
            id: LocalTabId::new(id.into()).unwrap(),
            owner: pins::Owner::App,
            scope_generation: generation,
            partner: partner.map(|p| LocalTabId::new(p.into()).unwrap()),
            layout: if panes.is_empty() {
                phi_core::bookmarks::editing::Patch::Keep
            } else {
                phi_core::bookmarks::editing::Patch::Set("horizontal".into())
            },
            panes: panes
                .iter()
                .map(|p| LocalTabId::new((*p).into()).unwrap())
                .collect(),
        }),
        3_000_000,
    );
    assert!(matches!(out, Outcome::Changed(_)), "{out:?}");
}
type Member = (String, String, i64, Option<String>);
/// Every member of every unit of one owner kind: (title, anchor's title,
/// slot, layout), by anchor title then slot.
fn units(store: &Store<'_, '_>, owner_kind: i64) -> Vec<Member> {
    store
        .db
        .prepare("SELECT t.title,a.title,t.split_slot,t.layout FROM tab_rows t JOIN tab_rows a ON a.local_id=t.split_anchor WHERE t.row_kind=3 AND t.pin_owner_kind=? AND t.pin_dormant=0 ORDER BY a.title,t.split_slot")
        .unwrap()
        .query_map([owner_kind], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// (title, partner's title, layout) of every live row of one owner kind
/// outside any unit.
fn others(store: &Store<'_, '_>, owner_kind: i64) -> Vec<(String, Option<String>, Option<String>)> {
    store
        .db
        .prepare("SELECT t.title,p.title,t.layout FROM tab_rows t LEFT JOIN tab_rows p ON p.local_id=t.split_partner WHERE t.row_kind=3 AND t.pin_owner_kind=? AND t.pin_dormant=0 AND t.split_anchor IS NULL ORDER BY t.title")
        .unwrap()
        .query_map([owner_kind], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn member(title: &str, anchor: &str, slot: i64, layout: Option<&str>) -> Member {
    (title.into(), anchor.into(), slot, layout.map(str::to_owned))
}
fn wake(store: &mut Store<'_, '_>) -> Progress {
    store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
}

/// B forms a unit of four. Wider splits slice 6 part 2 (was: "B holds a local
/// unit of four that A cannot see", nothing published, A deleting its solo
/// `w 1`): the unit is published and A holds it too. A closes the unit's
/// second pane (`only_this_pane`): four become three on both replicas (slots
/// compacted in pane order, the layout kept). A then pairs `w 2` with the solo
/// `w 4`: the rest of the unit and the pair are the same on both replicas.
/// Both remount.
#[test]
fn a_local_unit_lands_a_remote_member_deletion_and_partner_set() {
    let fixtures = replicas(171);
    let [fa, fb] = &fixtures;
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 181);
    let kb = replica::initialize(&mut b, 182);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = solos(&mut a, &mut ops, "w", 5);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let on_b: Vec<_> = ids.iter().map(|id| local_of(&a, &b, id)).collect();
    let panes: Vec<_> = on_b[..4].iter().map(String::as_str).collect();
    split(&mut b, &mut ops, &on_b[0], None, &panes);
    let published = server.deliveries.len();
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    assert!(server.deliveries.len() > published, "a unit is published");
    let four: Vec<_> = (0..4)
        .map(|n| member(&format!("w {n}"), "w 0", n, Some("horizontal")))
        .collect();
    assert_eq!(units(&b, 0), four);
    assert_eq!(units(&a, 0), four);
    // A closes `w 1`, the unit's second pane.
    let generation_a = generation(&a);
    let out = command(
        &mut a,
        &mut ops,
        Command::DeletePin(pins::Delete {
            only_this_pane: true,
            id: LocalTabId::new(ids[1].clone()).unwrap(),
            owner: pins::Owner::App,
            scope_generation: generation_a,
        }),
        3_100_000,
    );
    assert!(matches!(out, Outcome::Changed(_)), "{out:?}");
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let three = vec![
        member("w 0", "w 0", 0, Some("horizontal")),
        member("w 2", "w 0", 1, Some("horizontal")),
        member("w 3", "w 0", 2, Some("horizontal")),
    ];
    assert_eq!(units(&a, 0), three);
    assert_eq!(units(&b, 0), three);
    // A pairs `w 2` (a member) with the solo `w 4`.
    split(&mut a, &mut ops, &ids[2], Some(&ids[4]), &[]);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    assert_eq!(units(&b, 0), units(&a, 0));
    assert_eq!(
        others(&a, 0)
            .into_iter()
            .map(|(t, p, _)| (t, p))
            .collect::<Vec<_>>(),
        others(&b, 0)
            .into_iter()
            .map(|(t, p, _)| (t, p))
            .collect::<Vec<_>>()
    );
    assert!(
        others(&b, 0)
            .iter()
            .any(|(t, p, _)| t == "w 2" && p.as_deref() == Some("w 4")),
        "{:?}",
        others(&b, 0)
    );
    // The solos' layouts are cleared on both; the pair's orientation is its
    // anchor's (`w 2`, the member A paired), the same on both. A keeps the
    // other member's own layout locally, as the Mac keeps a non-anchor
    // member's (coordinator's decision 2).
    for store in [&a, &b] {
        let rows = others(store, 0);
        for (title, partner, layout) in &rows {
            if partner.is_none() {
                assert_eq!(layout, &None, "{title}");
            }
        }
        assert_eq!(
            rows.iter().find(|r| r.0 == "w 2").unwrap().2.as_deref(),
            Some("horizontal")
        );
    }
    drop(a);
    drop(b);
    Store::open(&mut ca, &fa.path).unwrap();
    Store::open(&mut cb, &fb.path).unwrap();
}

/// Both replicas hold the same unit of three (each formed it locally). A
/// changes the scope to Profile; B adopts the choice. Each converts its unit
/// whole into the Profile (B's copies match A's published identities inside
/// its conversion), the App backups keep theirs, and the replicas converge.
#[test]
fn a_whole_scope_conversion_of_units_converges_on_two_replicas() {
    let fixtures = replicas(173);
    let [fa, fb] = &fixtures;
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 183);
    let kb = replica::initialize(&mut b, 184);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = solos(&mut a, &mut ops, "c", 3);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let on_b: Vec<_> = ids.iter().map(|id| local_of(&a, &b, id)).collect();
    let panes_a: Vec<_> = ids.iter().map(String::as_str).collect();
    let panes_b: Vec<_> = on_b.iter().map(String::as_str).collect();
    split(&mut a, &mut ops, &ids[0], None, &panes_a);
    split(&mut b, &mut ops, &on_b[0], None, &panes_b);
    change_scope(&mut a, &mut ops);
    let Progress::Applied { operation, .. } = wake(&mut a) else {
        panic!("A applies its choice")
    };
    // The follower lane: its derived Apply operation names the ID changes.
    let changes = a
        .pin_scope_id_changes(a.token(), operation)
        .unwrap()
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0]
            .changes
            .iter()
            .map(|(old, _)| old.as_str().to_owned())
            .collect::<Vec<_>>(),
        {
            let mut old = ids.clone();
            old.sort();
            old
        }
    );
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let unit = vec![
        member("c 0", "c 0", 0, Some("horizontal")),
        member("c 1", "c 0", 1, Some("horizontal")),
        member("c 2", "c 0", 2, Some("horizontal")),
    ];
    for (store, who) in [(&a, "A"), (&b, "B")] {
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(
            (state.actual, state.pending.is_some()),
            (pins::Scope::Profile, false),
            "{who}"
        );
        assert_eq!(units(store, 1), unit, "{who}: the converted unit");
        assert_eq!(units(store, 0), unit, "{who}: the App backup unit");
    }
    assert_eq!(server.entities(commits::Kind::Pin).len(), 6);
    drop(a);
    drop(b);
    Store::open(&mut ca, &fa.path).unwrap();
    Store::open(&mut cb, &fb.path).unwrap();
}

/// Late death of a converted member (R-g2-8 with a unit): A converts an App
/// unit of four to Profile and publishes the copies; a peer tombstones the App
/// anchor. The death lands on A's backup and the propagation deletes that
/// member's converted copy with a stamped local deletion; the other three
/// stay a unit under the next pane as anchor. B converges on the same state.
///
/// Wider splits slice 6 part 2: the unit is synced, so A settles it before
/// the conversion (before part 2 the unit was local and nothing was pending).
/// The survivors keep the published list of four, which names the dead
/// member; every core replica re-forms the rest by its normalization (landing
/// manufactures no edit). Left as it was, an edit still unpublished when its
/// row becomes a backup makes a later death of that backup yield (edit beats
/// death) on a row that never publishes: a pending outbound at the fixed
/// point. That is the M4 rule, reproduced with a title edit; recorded in the
/// slice-6 part-2 testing record, not changed here.
#[test]
fn a_late_death_of_a_converted_member_reforms_the_rest_of_its_unit() {
    let fixtures = replicas(175);
    let [fa, fb] = &fixtures;
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 185);
    let kb = replica::initialize(&mut b, 186);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = solos(&mut a, &mut ops, "d", 4);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let app0 = identity_of(&a, 4, &ids[0]);
    let panes: Vec<_> = ids.iter().map(String::as_str).collect();
    split(&mut a, &mut ops, &ids[0], None, &panes);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    change_scope(&mut a, &mut ops);
    assert!(matches!(wake(&mut a), Progress::Applied { .. }));
    for _ in 0..6 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    }
    assert_eq!(server.entities(commits::Kind::Pin).len(), 8);
    let copy0: Vec<u8> = a
        .db
        .query_row(
            "SELECT c.identity FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4 AND t.pin_owner_kind=1 AND t.title='d 0'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    server.tombstone(&tag(&app0));
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    assert!(server.rows.get(&tag(&copy0)).is_some_and(|r| r.deleted));
    assert_eq!(
        units(&a, 1),
        vec![
            member("d 1", "d 1", 0, Some("horizontal")),
            member("d 2", "d 1", 1, Some("horizontal")),
            member("d 3", "d 1", 2, Some("horizontal")),
        ]
    );
    for (store, who) in [(&a, "A"), (&b, "B")] {
        let titles: Vec<String> = store
            .db
            .prepare("SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_dormant=0 ORDER BY title")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(titles, vec!["d 1", "d 2", "d 3"], "{who}");
    }
    // Slice 6: B holds the same unit of three.
    assert_eq!(units(&b, 1), units(&a, 1));
    drop(a);
    drop(b);
    Store::open(&mut ca, &fa.path).unwrap();
    Store::open(&mut cb, &fb.path).unwrap();
}

/// Page repair with a member (G1-F2 concurrent conversions): both replicas
/// hold the same unit; each changes the scope to Profile and converts on its
/// own before seeing the other. B then meets A's Profile Pins at the
/// stable-scope page owner, where its own converted members are the
/// colliding local rows: the page fan-in match is staged although B holds
/// unit members (slice 2 held every page repair then), and the replicas
/// converge with B's unit whole and no repair case.
#[test]
fn a_page_repair_matches_converted_members_of_a_unit() {
    let fixtures = replicas(177);
    let [fa, fb] = &fixtures;
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 187);
    let kb = replica::initialize(&mut b, 188);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let ids = solos(&mut a, &mut ops, "p", 3);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let on_b: Vec<_> = ids.iter().map(|id| local_of(&a, &b, id)).collect();
    let panes_a: Vec<_> = ids.iter().map(String::as_str).collect();
    let panes_b: Vec<_> = on_b.iter().map(String::as_str).collect();
    split(&mut a, &mut ops, &ids[0], None, &panes_a);
    split(&mut b, &mut ops, &on_b[0], None, &panes_b);
    change_scope(&mut a, &mut ops);
    change_scope(&mut b, &mut ops);
    assert!(matches!(wake(&mut a), Progress::Applied { .. }));
    assert!(matches!(wake(&mut b), Progress::Applied { .. }));
    for _ in 0..4 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
    }
    replica::settle(&mut b, &kb, &mut a, &ka, &mut server, &mut ops, 25);
    let unit = vec![
        member("p 0", "p 0", 0, Some("horizontal")),
        member("p 1", "p 0", 1, Some("horizontal")),
        member("p 2", "p 0", 2, Some("horizontal")),
    ];
    for (store, who) in [(&a, "A"), (&b, "B")] {
        assert_eq!(units(store, 1), unit, "{who}");
        let cases: i64 = store
            .db
            .query_row("SELECT count(*) FROM pin_identity_repairs", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(cases, 0, "{who}: no repair case");
    }
    assert_eq!(server.entities(commits::Kind::Pin).len(), 6);
    drop(a);
    drop(b);
    Store::open(&mut ca, &fa.path).unwrap();
    Store::open(&mut cb, &fb.path).unwrap();
}
