//! M4 acceptance witnesses (2026-11-03) that need the replica harness or a
//! replace-ready store: inventory consistency across an edit (G7.7), a real
//! process exit around an ordinary six-kind page landing (G4.3) and the strict
//! fixed-point predicate's self-test (G7.15). Synthetic stores and the
//! synthetic service only.
use super::super::bookmark_tests;
use super::super::replica_harness::{assert_converged, assert_durably_quiescent, tag_of};
use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// G7.7: the inventory is a read-only snapshot, not an admission token. Edits
/// made after it are reflected in the receipt the replace writes: the receipt
/// equals a fresh inventory per kind and names the new and not the deleted
/// identities.
#[test]
fn accept_g7_7_inventory_then_edit_then_replace_receipt_reflects_the_edit() {
    let fx = store_fixture(223, true);
    let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
    let mut store = Store::open(&mut control, &fx.path).unwrap();
    let mut ops = Operations::default();
    populate(&mut store, &mut ops, true);
    let counts = store.local_replace_inventory(store.token()).unwrap();
    let old_pin: String = store
        .db
        .query_row(
            "SELECT local_id FROM tab_rows WHERE row_kind=3 AND title='old local pin'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    // Edits after the inventory: a new Pin, the old Pin deleted, a new rule.
    let Outcome::Created { ids, .. } = command(
        &mut store,
        &mut ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "pin after inventory".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://after-inventory.test/pin".into(),
                ),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
    ) else {
        panic!()
    };
    assert!(matches!(
        command(
            &mut store,
            &mut ops,
            Command::DeletePin(pins::Delete {
                only_this_pane: false,
                id: LocalTabId::new(old_pin.clone()).unwrap(),
                owner: pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            }),
        ),
        Outcome::Changed(_)
    ));
    command(
        &mut store,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "after-inventory.test".into(),
                    path: None,
                    ask: false,
                },
                target: phi_core::rules::Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
    );
    let after = store.local_replace_inventory(store.token()).unwrap();
    assert_eq!(after.rules, counts.rules + 1);
    assert_eq!(after.pins, counts.pins);
    let receipt = store
        .replace_local_data(store.token(), replace_op(), &deleting())
        .unwrap();
    let p = &receipt.purged;
    assert!(p.pins.contains(&ids[0].as_str().to_owned()), "{:?}", p.pins);
    assert!(!p.pins.contains(&old_pin), "{:?}", p.pins);
    assert_eq!(after.pins, p.pins.len());
    assert_eq!(after.spaces, p.spaces.len());
    assert_eq!(after.rules + after.deleted_rules, p.rules.len());
    assert_ne!(counts.rules + counts.deleted_rules, p.rules.len());
    assert_eq!(
        after.bookmarks + after.folders + after.spaces + 1,
        p.bookmarks.len()
    );
    // Exact retry returns the same receipt, also after reopen.
    drop(store);
    let mut store = Store::open(&mut control, &fx.path).unwrap();
    assert_eq!(
        store
            .replace_local_data(store.token(), replace_op(), &deleting())
            .unwrap(),
        receipt
    );
    assert!(
        store
            .local_replace_inventory(store.token())
            .unwrap()
            .is_empty()
    );
}

fn six_kind_fixture(seed: u8) -> Fixture {
    let f = Fixture::new_replica("account", [seed; 16]);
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
    f
}
/// Replica A holds all six kinds and has settled them to the service.
fn six_kind_source(
    a: &mut Store<'_, '_>,
    server: &mut Service,
    ops: &mut Operations,
) -> DevicePrivateKey {
    let ka = replica::initialize(a, 121);
    server.seed_profile(a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    tree(a, ops);
    command(
        a,
        ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "six-kind.test".into(),
                    path: None,
                    ask: false,
                },
                target: phi_core::rules::Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
    );
    command(
        a,
        ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: (0..2)
                .map(|n| pins::NewPin {
                    panes: Vec::new(),
                    title: format!("six-kind pin {n}"),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                        "https://six-kind.test/{n}"
                    )),
                    partner: Some(1 - n),
                    layout: Some("horizontal".into()),
                })
                .collect(),
            index: Some(0),
        }),
    );
    replica::settle_all(&mut [a], &[&ka], &[0], server, ops, 25);
    let kinds: BTreeSet<_> = server.rows.values().map(|r| r.kind as u8).collect();
    assert_eq!(kinds.len(), 6, "all six kinds on the service");
    ka
}
fn n(store: &Store<'_, '_>, sql: &str) -> i64 {
    store.db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn landed_kinds(store: &Store<'_, '_>) -> i64 {
    n(
        store,
        "SELECT count(DISTINCT kind) FROM entity_cursors WHERE server_id IS NOT NULL",
    )
}
fn row_counts(store: &Store<'_, '_>) -> Vec<i64> {
    [
        "SELECT count(*) FROM tab_rows WHERE row_kind=3",
        "SELECT count(*) FROM tab_rows WHERE row_kind IN(1,2) AND sync_uuid IS NOT NULL",
        "SELECT count(*) FROM url_rules WHERE deleted_at IS NULL",
        "SELECT count(*) FROM spaces",
        "SELECT count(*) FROM entity_cursors",
    ]
    .into_iter()
    .map(|sql| n(store, sql))
    .collect()
}

#[test]
fn g4_3_six_kind_landing_exit_child() {
    let Ok(dir) = std::env::var("PHI_G7_SIX_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_G7_SIX_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    let body = fs::read(dir.join("g7-page")).unwrap();
    let private = DevicePrivateKey::from_bytes(&[122; 32]).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let digest = |path: &Path| {
        verification::scan(path, &snapshot::Control::default(), |_| {})
            .unwrap()
            .digest()
            .to_vec()
    };
    fs::write(dir.join("g7-before.digest"), digest(&path)).unwrap();
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(83) }))
            .unwrap();
    }
    let progress = finish(&mut store, &h, &private, &body).unwrap();
    assert!(
        matches!(progress, sync::Progress::Drained { .. }),
        "{progress:?}"
    );
    drop(store);
    fs::write(dir.join("g7-after.digest"), digest(&path)).unwrap();
    std::process::exit(84);
}

/// G4.3: a real child-process exit around an ordinary (non-scope) page that
/// lands all six kinds, before and after its COMMIT. Uncommitted leaves the
/// store byte-identical; committed leaves exactly the landed state. After
/// reopen the replica settles strictly with the source and both runs end in
/// the same rows: nothing is lost or landed twice.
#[test]
fn accept_g4_3_process_exit_around_an_ordinary_six_kind_page_landing() {
    let mut finals = Vec::new();
    for phase in ["uncommitted", "committed"] {
        let fa = six_kind_fixture(91);
        let fb = six_kind_fixture(92);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut server = Service::default();
        let mut ops = Operations::default();
        let ka = six_kind_source(&mut a, &mut server, &mut ops);
        let kb;
        {
            let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
            let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
            let mut b = Store::open(&mut cb, &fb.path).unwrap();
            kb = replica::initialize(&mut b, 122);
            let proof = fresh(&mut b, &kb);
            let h = begin(&mut b, &kb, &proof);
            let pull = b.issue_sync_pull(b.token(), &h).unwrap();
            fs::write(fb.dir.join("g7-page"), server.pull(pull.body(), 500)).unwrap();
            b.fail_sync_pull(pull).unwrap();
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::sync_tests::local_replace_tests::accept_g7_replica::g4_3_six_kind_landing_exit_child",
                "--nocapture",
            ])
            .env("PHI_G7_SIX_DIR", &fb.dir)
            .env("PHI_G7_SIX_PHASE", phase)
            .output()
            .unwrap();
        let committed = phase == "committed";
        assert_eq!(
            child.status.code(),
            Some(if committed { 84 } else { 83 }),
            "{phase}\n{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let expected = fs::read(fb.dir.join(if committed {
            "g7-after.digest"
        } else {
            "g7-before.digest"
        }))
        .unwrap();
        assert_eq!(fb.scan().digest().as_slice(), expected, "{phase}");
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(fb.scan().digest().as_slice(), expected, "{phase}: mount");
        assert_eq!(
            landed_kinds(&b),
            if committed { 6 } else { 0 },
            "{phase}: kinds landed before reopen"
        );
        replica::settle_all(
            &mut [&mut a, &mut b],
            &[&ka, &kb],
            &[1, 0],
            &mut server,
            &mut ops,
            25,
        );
        assert_eq!(landed_kinds(&b), 6, "{phase}");
        assert_eq!(row_counts(&a), row_counts(&b), "{phase}: duplicate landing");
        finals.push((row_counts(&b), server.rows.len()));
        drop(b);
        Store::open(&mut cb, &fb.path).unwrap();
    }
    assert_eq!(finals[0], finals[1], "exit before and after COMMIT diverge");
}

fn message(e: Box<dyn std::any::Any + Send>) -> String {
    e.downcast_ref::<String>()
        .cloned()
        .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default()
}
/// `f` must panic with a message naming `what`: the predicate refused for the
/// seeded reason, not for another one.
fn refuses(what: &str, f: impl FnOnce()) {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(()) => panic!("the strict fixed point accepted a seeded violation: {what}"),
        Err(e) => {
            let m = message(e);
            assert!(m.contains(what), "refused for another reason ({what}): {m}");
        }
    }
}
/// Two replicas at a strict fixed point over all six kinds.
macro_rules! settled {
    ($a:ident, $ka:ident, $b:ident, $kb:ident, $server:ident, $ops:ident) => {
        let fa = six_kind_fixture(93);
        let fb = six_kind_fixture(94);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut $a = Store::open(&mut ca, &fa.path).unwrap();
        let mut $b = Store::open(&mut cb, &fb.path).unwrap();
        let mut $server = Service::default();
        let mut $ops = Operations::default();
        let $ka = six_kind_source(&mut $a, &mut $server, &mut $ops);
        let $kb = replica::initialize(&mut $b, 122);
        replica::settle(&mut $a, &$ka, &mut $b, &$kb, &mut $server, &mut $ops, 25);
    };
}
const PIN: &str = "kind=4 AND identity=(SELECT min(identity) FROM entity_cursors WHERE kind=4)";
const BOOKMARK: &str = "local_id=(SELECT local_id FROM tab_rows WHERE row_kind=1 AND sync_uuid IS NOT NULL ORDER BY sync_uuid LIMIT 1)";
const SPACE: &str = "kind=2 AND identity=(SELECT min(identity) FROM entity_cursors WHERE kind=2 AND server_id IS NOT NULL)";

/// G7.15: every check of the strict fixed point (re-acceptance condition 1)
/// refuses its seeded violation: raw dispositions 0/3/8, unmatched tombstones,
/// prepared/unknown/oversized batches, each pending cursor flag, pending scope
/// state and cross-replica equality. Removing any check fails this test.
#[test]
fn accept_g7_15_strict_fixed_point_refuses_each_seeded_violation() {
    settled!(a, _ka, b, _kb, _server, _ops);
    {
        let (a, b) = (&a, &b);
        assert_durably_quiescent(b, "baseline", &[]);
        assert_converged(&[a, b], "baseline");
        let raw = "held, unmatched or contradictory raw arrivals";
        let batches = "prepared, outcome-unknown or oversized batches";
        let flags = "pending cursor work";
        let mut seeds: Vec<(String, String, &str)> = Vec::new();
        for d in [0, 3, 8] {
            seeds.push((
                format!("INSERT INTO unreadable_arrivals VALUES('g7','g7-tag',1,'g7-server',x'00',4,3,NULL,'g7',0,0,{d},NULL)"),
                "DELETE FROM unreadable_arrivals WHERE tag_hash='g7-tag'".into(),
                raw,
            ));
        }
        // LJ-1 (R-g3-1): tombstone evidence is refused only when its tag maps
        // to local state; here the tag of a live Pin cursor.
        let (pin_kind, pin_identity): (i64, Vec<u8>) =
            b.db.query_row(
                &format!("SELECT kind,identity FROM entity_cursors WHERE {PIN}"),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let pin_tag = tag_of(pin_kind, &pin_identity);
        seeds.push((
            format!(
                "INSERT INTO unmatched_tombstones VALUES('g7','{pin_tag}','g7-server',1,0,0,0)"
            ),
            format!("DELETE FROM unmatched_tombstones WHERE tag_hash='{pin_tag}'"),
            "unmatched tombstones",
        ));
        seeds.push((
            format!("INSERT INTO unreadable_arrivals VALUES('g7','{pin_tag}',1,'g7-server',x'00',NULL,5,NULL,'g7',0,0,3,NULL)"),
            format!("DELETE FROM unreadable_arrivals WHERE tag_hash='{pin_tag}' AND birthday='g7'"),
            raw,
        ));
        for s in [0, 1, 3] {
            seeds.push((
                format!("INSERT INTO prepared_batches VALUES(zeroblob(16),zeroblob(16),'g7',x'00',zeroblob(32),{s},{},0,1,NULL,NULL,NULL)", i64::from(s != 0)),
                "DELETE FROM prepared_batches WHERE birthday='g7'".into(),
                batches,
            ));
        }
        for (set, undo) in [
            ("pending_outbound=x'00'", "pending_outbound=NULL"),
            ("pending_inbound=x'00'", "pending_inbound=NULL"),
            ("pending_delete=1", "pending_delete=0"),
            ("pending_owner_uuid=x'6737'", "pending_owner_uuid=NULL"),
            ("pending_tombstone=1", "pending_tombstone=0"),
            (
                "pending_partner_lineage=x'6737'",
                "pending_partner_lineage=NULL",
            ),
        ] {
            seeds.push((
                format!("UPDATE entity_cursors SET {set} WHERE {PIN}"),
                format!("UPDATE entity_cursors SET {undo} WHERE {PIN}"),
                flags,
            ));
        }
        seeds.push((
            "UPDATE data_settings SET desired_pin_scope=CASE actual_pin_scope WHEN 0 THEN 1 ELSE 0 END".into(),
            "UPDATE data_settings SET desired_pin_scope=actual_pin_scope".into(),
            "pending Pin scope operation",
        ));
        for (seed, undo, what) in &seeds {
            b.db.execute_batch(seed).unwrap();
            refuses(what, || assert_durably_quiescent(b, "seeded", &[]));
            b.db.execute_batch(undo).unwrap();
            assert_durably_quiescent(b, "undone", &[]);
        }
        // LJ-1 accepts a tag-only record whose tag maps to nothing local, on
        // its own and against a replica holding nothing of that tag (a matched
        // cursor expired by retention).
        b.db.execute_batch("INSERT INTO unmatched_tombstones VALUES('g7','g7-tag','g7-server',1,0,0,0); INSERT INTO unreadable_arrivals VALUES('g7','g7-tag',1,'g7-server',x'00',NULL,5,NULL,'g7',0,0,3,NULL)").unwrap();
        assert_durably_quiescent(b, "LJ-1 record", &[]);
        assert_converged(&[a, b], "LJ-1 record");
        b.db.execute_batch("DELETE FROM unmatched_tombstones WHERE tag_hash='g7-tag'; DELETE FROM unreadable_arrivals WHERE tag_hash='g7-tag'").unwrap();
        // Cross-replica equality: a local-only bookmark title on one replica.
        let name: String =
            b.db.query_row(
                &format!("SELECT title FROM tab_rows WHERE {BOOKMARK}"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        b.db.execute_batch(&format!(
            "UPDATE tab_rows SET title='g7-diverged' WHERE {BOOKMARK}"
        ))
        .unwrap();
        refuses("diverges from replica 0", || {
            assert_converged(&[a, b], "seeded")
        });
        b.db.execute(
            &format!("UPDATE tab_rows SET title=? WHERE {BOOKMARK}"),
            [name],
        )
        .unwrap();
        assert_converged(&[a, b], "undone");
        // The deleted-cursor baseline rule ignores only the reconciled
        // baseline of deleted, unclaimed cursors: a differing baseline on a
        // live cursor is still divergence.
        let live = "kind=3 AND identity=(SELECT min(identity) FROM entity_cursors WHERE kind=3 AND deleted_at_ms IS NULL AND reconciled_payload IS NOT NULL)";
        let baseline: Vec<u8> =
            b.db.query_row(
                &format!("SELECT reconciled_payload FROM entity_cursors WHERE {live}"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        b.db.execute_batch(&format!(
            "UPDATE entity_cursors SET reconciled_payload=x'00' WHERE {live}"
        ))
        .unwrap();
        refuses("diverges from replica 0", || {
            assert_converged(&[a, b], "seeded live baseline")
        });
        b.db.execute(
            "UPDATE entity_cursors SET reconciled_payload=? WHERE kind=3 AND reconciled_payload=x'00'",
            [baseline],
        )
        .unwrap();
        assert_converged(&[a, b], "undone");
    }
}

fn pin_with_partner(id: &str, partner: &str) -> Vec<u8> {
    use phi_core::wire::{EntityKind, PhiEntity, PinOwner, PinTabEntity, SettingValue};
    PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: id.into(),
            owner: PinOwner::App,
            title: Some(SettingValue::string(id, 100)),
            url: Some(SettingValue::string("https://pin.test/orphan", 100)),
            split_partner_uuid: Some(SettingValue::string(partner, 100)),
            rank: Some(SettingValue::string("Z", 100)),
            created_at_ms: 12,
            source: 3,
            split_pane_uuids: None,
            split_layout: None,
            unknown: Vec::new(),
        })),
        unknown: Vec::new(),
    }
    .encode()
}

/// G7.15: `settle_all` itself runs the per-replica predicate. A Pin whose
/// split partner the service never had settles only when the test lists the
/// wait (`settle_expecting`); the same state without the listing is refused.
#[test]
fn accept_g7_15_settle_all_refuses_an_unlisted_partner_wait() {
    settled!(a, ka, b, kb, server, ops);
    server.seed(
        commits::Kind::Pin,
        &pin_with_partner("g7-orphan", "g7-ghost"),
    );
    let wait = phi_core::pin_identity::Key::new("g7-orphan".into(), phi_core::wire::PinOwner::App)
        .unwrap()
        .encode();
    replica::settle_expecting(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &[0, 1],
        &mut server,
        &mut ops,
        25,
        &[wait.as_slice()],
    );
    refuses("pending cursor work", || {
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25)
    });
}

/// G7.15: `settle_all` itself requires cross-replica equality. A bookmark
/// cursor owner that differs on one replica carries no pending flag and no
/// round touches it, so only the equality check can refuse it.
#[test]
fn accept_g7_15_settle_all_refuses_a_seeded_divergence() {
    settled!(a, ka, b, kb, server, ops);
    b.db.execute_batch(
        "UPDATE entity_cursors SET owner_uuid=x'6737' WHERE kind=3 AND identity=(SELECT min(identity) FROM entity_cursors WHERE kind=3)",
    )
    .unwrap();
    refuses("diverges from replica 0", || {
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25)
    });
}

/// G7.15: a Space binding hold (`held_global_profile`, `held_local_profile`)
/// is retained work (storage-types "Space materialization"). The strict
/// predicate refuses it unless the test lists that Space, and a listed hold
/// must exist.
#[test]
fn accept_g7_15_strict_fixed_point_refuses_a_held_space_binding() {
    settled!(_a, _ka, b, _kb, _server, _ops);
    let space: Vec<u8> =
        b.db.query_row(
            &format!("SELECT identity FROM entity_cursors WHERE {SPACE}"),
            [],
            |r| r.get(0),
        )
        .unwrap();
    let listed = replica::Waits {
        dormant_copies: &[],
        partner_waits: &[],
        space_holds: &[space.as_slice()],
    };
    refuses("expected Space binding hold", || {
        replica::assert_durably_waiting(&b, "listed but absent", listed)
    });
    for set in [
        "held_global_profile=x'6737',held_local_profile='Default'",
        "held_global_profile=x'6737'",
        "held_local_profile='Default'",
    ] {
        b.db.execute_batch(&format!("UPDATE entity_cursors SET {set} WHERE {SPACE}"))
            .unwrap();
        refuses("held Space bindings", || {
            assert_durably_quiescent(&b, "seeded", &[])
        });
        replica::assert_durably_waiting(&b, "listed", listed);
        b.db.execute_batch(&format!(
            "UPDATE entity_cursors SET held_global_profile=NULL,held_local_profile=NULL WHERE {SPACE}"
        ))
        .unwrap();
        assert_durably_quiescent(&b, "undone", &[]);
    }
}

#[path = "data_held_input_tests.rs"]
mod held_input;
