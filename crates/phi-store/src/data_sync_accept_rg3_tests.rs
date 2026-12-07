//! M4 review fixes for G3 (2026-11-04): Pin landing while Settings is
//! unreadable (R-g3-3) and the late-joiner tombstone representation (R-g3-1).
//! Child of the G3 protocol witnesses; reuses their fixtures and helpers.
use super::*;
use base64::Engine;
use phi_core::bookmarks::movement::Selection;
use replica::tag_of;

/// A wall clock past every deletion here plus the 30-day retention.
const RETENTION_WALL_MS: i64 = 10_000_000_000_000;

/// Held Pin arrivals: (reason, disposition, inferred kind) rows of kind 4.
fn held_pins(store: &Store<'_, '_>) -> Vec<(i64, i64, Option<i64>)> {
    store
        .db
        .prepare("SELECT reason,disposition,inferred_kind FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0 ORDER BY tag_hash")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// One round that tolerates a non-ready end: drain, then prepare and publish
/// until preparation is not ready. Returns how the round ended.
fn open_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) -> String {
    let h = replica::pull(store, private, server, 25);
    for _ in 0..64 {
        match store
            .prepare_sync_next(store.token(), &h, ops.next(), private)
            .unwrap()
        {
            Preparation::Ready(p) => {
                let a = store.issue_sync_commit(store.token(), p, private).unwrap();
                let body = server.commit(a.device_id(), a.body());
                match replica::accept(store, a, &body) {
                    publish::Progress::Accepted => {}
                    publish::Progress::PullRequired => {
                        replica::pull_remaining(store, &h, private, server, 25)
                    }
                    other => return format!("{other:?}"),
                }
            }
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => return format!("{other:?}"),
        }
    }
    panic!("round did not end")
}

/// R-g3-3: a held (unreadable) Settings envelope may carry a newer Pin scope
/// register, so Pin landing waits for it (`pins::landing::page_scope`;
/// sync-design.md "Stable-scope Pin landing policy"). Every Pin arrival stays
/// held raw (reason 3, disposition 0) while Bookmarks and Rules land and an
/// unrelated Bookmark edit still publishes. A readable newer Settings version
/// releases the Pins, and three replicas settle strictly.
#[test]
fn rg3_pins_stay_held_while_settings_are_unreadable_and_land_after_a_readable_version() {
    three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, 131);
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 132);
    let kb = replica::initialize(&mut b, 133);
    let kc = replica::initialize(&mut c, 134);
    let keys = [&ka, &kb, &kc];
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let (folder, _) = bookmark_replica_tests::tree(&mut a, &mut ops);
    let pins_a = create_pins(&mut a, &mut ops, "held", 1_000_020);
    edit_setting(&mut a, &mut ops, true, 1_000_030);
    replica::settle_all(&mut [&mut a], &[&ka], &[0], &mut server, &mut ops, 25);
    // A newer Settings version whose ciphertext does not authenticate.
    let row = server
        .rows
        .values()
        .find(|r| r.kind == commits::Kind::Settings)
        .unwrap()
        .clone();
    server.seed(row.kind, &decrypt(&row.specifics).encode());
    {
        let r = server.rows.get_mut(&row.tag).unwrap();
        r.id = row.id.clone();
        let n = r.specifics.len();
        r.specifics[n - 1] ^= 0xff;
    }
    let end = open_round(&mut b, &kb, &mut server, &mut ops);
    assert_eq!(
        count(
            &b.db,
            "SELECT count(*) FROM tab_rows WHERE row_kind IN(1,2) AND sync_uuid IS NOT NULL"
        ),
        2,
        "Bookmarks land beside the unreadable Settings"
    );
    assert_eq!(
        count(&b.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
        0,
        "no Pin lands: {end}"
    );
    assert_eq!(
        held_pins(&b),
        vec![(3, 0, Some(4)); pins_a.len()],
        "every Pin arrival is held raw"
    );
    assert!(
        end.contains("HeldArrival"),
        "the round reports held input: {end}"
    );
    // Unrelated kinds still publish while the Pins wait.
    let fb_local = claim(&b, 3, &identity_of(&a, 3, folder.as_str()));
    rename(
        &mut b,
        &mut ops,
        &fb_local,
        "renamed while Pins wait",
        4_000_000,
    );
    let mut published = false;
    for _ in 0..4 {
        open_round(&mut b, &kb, &mut server, &mut ops);
        if live_titles(&server, commits::Kind::Bookmark).contains("renamed while Pins wait") {
            published = true;
            break;
        }
    }
    assert!(published, "a Bookmark edit publishes while Pins are held");
    assert_eq!(
        held_pins(&b).len(),
        pins_a.len(),
        "Pins stay held across rounds"
    );
    // A key-holding peer supplies a newer readable Settings version.
    let mut fixed = decrypt(&row.specifics);
    if let Some(EntityKind::Setting(x)) = fixed.kind.as_mut() {
        let v = x.values.get_mut("PhiSelectionTintEnabled").unwrap();
        v.value = Some(Scalar::Bool(false));
        v.updated_at_ms = 5_000_000;
    }
    server.seed(row.kind, &fixed.encode());
    server.rows.get_mut(&row.tag).unwrap().id = row.id.clone();
    open_round(&mut b, &kb, &mut server, &mut ops);
    assert!(
        held_pins(&b).is_empty(),
        "readable Settings releases the held Pins"
    );
    assert_eq!(
        count(&b.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
        pins_a.len() as i64
    );
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &keys,
        &[0, 1, 2],
        &mut server,
        &mut ops,
        25,
    );
    for (st, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
        assert_eq!(tint(st), 0, "{who}: readable newer Settings landed");
        assert_eq!(
            count(&st.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
            pins_a.len() as i64,
            "{who}: every Pin landed"
        );
    }
}

/// Opens a fourth replica fixture (D) prepared like `three_replicas!`.
fn fourth(base: u8) -> Fixture {
    let fd = Fixture::new_replica("account", [base; 16]);
    let db = fd.connection();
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
    drop(db);
    fd
}

/// Deleted, unclaimed cursors as (kind, identity, server ID, version).
fn deleted_cursors(store: &Store<'_, '_>) -> Vec<(i64, Vec<u8>, Option<String>, i64)> {
    store
        .db
        .prepare("SELECT kind,identity,server_id,server_version FROM entity_cursors WHERE deleted_at_ms IS NOT NULL AND local_claim IS NULL ORDER BY kind,identity")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// R-g3-1 witness body. A, B and C create a Pin pair, a Bookmark and a Rule and
/// settle; D either joined and settled with them first (`joined_before`) or is
/// paired but offline. A deletes the Pin pair, the Bookmark and the Rule; A, B
/// and C settle strictly. D then joins and all four settle strictly at `limit`
/// with cross-replica equality. For a late joiner, the older live versions of
/// the deaths of `stale_kinds` are then re-delivered to D (resurrection guard):
/// D refuses them, the four settle strictly (LJ-1, LJ-2), and A, B, C and D run
/// the Bookmark, Pin, Space and Rule retention sweeps before another strict
/// settle. D then remounts and publishes a new Pin pair, and the four settle
/// strictly again.
fn four_replica_deaths(
    limit: usize,
    joined_before: bool,
    stale_kinds: &[i64],
    cleanup: bool,
    base: u8,
) {
    three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, base);
    let fd = fourth(base + 3);
    let mut ld = locking::AccountLock::acquire(&fd.dir).unwrap();
    let mut cd = ControlStore::open(&mut ld, &fd.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let mut d = Store::open(&mut cd, &fd.path).unwrap();
    let ka = replica::initialize(&mut a, base.wrapping_add(40));
    let kb = replica::initialize(&mut b, base.wrapping_add(41));
    let kc = replica::initialize(&mut c, base.wrapping_add(42));
    let kd = replica::initialize(&mut d, base.wrapping_add(43));
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let (_folder, child) = bookmark_replica_tests::tree(&mut a, &mut ops);
    command(
        &mut a,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "gone.test".into(),
                    path: None,
                    ask: false,
                },
                target: phi_core::rules::Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
        1_000_010,
    );
    let pins_a = create_pins(&mut a, &mut ops, "gone", 1_000_020);
    if joined_before {
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c, &mut d],
            &[&ka, &kb, &kc, &kd],
            &[0, 1, 2, 3],
            &mut server,
            &mut ops,
            limit,
        );
    } else {
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c],
            &[&ka, &kb, &kc],
            &[0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
    }
    let before: Vec<_> = deleted_cursors(&a);
    let live_before = server.rows.clone();
    let ra = rule_local(&a);
    let out = command(
        &mut a,
        &mut ops,
        Command::DeletePin(pins::Delete {
            only_this_pane: false,
            id: pins_a[0].clone(),
            owner: pins::Owner::App,
            scope_generation: gen0(),
        }),
        3_000_100,
    );
    assert!(matches!(out, Outcome::Changed(_)), "{out:?}");
    command(
        &mut a,
        &mut ops,
        Command::DeleteBookmarks(phi_core::bookmarks::deletion::DeleteRequest {
            selection: Selection::new(vec![child.clone()]).unwrap(),
            owner: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
        }),
        3_000_101,
    );
    command(
        &mut a,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            deletes: vec![LocalRuleId::new(ra).unwrap()],
            ..Default::default()
        }),
        3_000_102,
    );
    let ctx = format!("limit={limit} joined_before={joined_before}");
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        limit,
    );
    // A's deleted cursors for the deaths are the reference representation.
    let dead: Vec<_> = deleted_cursors(&a)
        .into_iter()
        .filter(|x| !before.contains(x))
        .collect();
    for kind in [3, 4, 5] {
        assert!(
            dead.iter().any(|x| x.0 == kind),
            "{ctx}: A holds a deleted cursor of kind {kind}: {dead:?}"
        );
    }
    // D joins (again); all four settle strictly, cross-replica equality included.
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c, &mut d],
        &[&ka, &kb, &kc, &kd],
        &[3, 0, 1, 2],
        &mut server,
        &mut ops,
        limit,
    );
    death_checks(&a, &d, &dead, joined_before, false, &ctx);
    if !joined_before {
        // Resurrection guard: the service re-delivers each dead tag's older
        // live version to D (its marker rewound below them). D refuses every
        // one (disposition 2), lands nothing and publishes nothing.
        let mut oldest = i64::MAX;
        let stale: Vec<_> = dead
            .iter()
            .filter(|x| stale_kinds.contains(&x.0))
            .cloned()
            .collect();
        for (k, id, ..) in &stale {
            let tag = tag_of(*k, id);
            let old = live_before
                .get(&tag)
                .unwrap_or_else(|| panic!("{ctx}: live row of {tag}"))
                .clone();
            assert!(!old.deleted);
            oldest = oldest.min(old.version as i64);
            server.rows.insert(format!("{tag}#stale"), old);
        }
        let rows_before = count(&d.db, "SELECT count(*) FROM tab_rows")
            + count(&d.db, "SELECT count(*) FROM url_rules");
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
        d = Store::open(&mut cd, &fd.path).unwrap();
        replica::round(&mut d, &kd, &mut server, &mut ops, limit);
        replica::round(&mut d, &kd, &mut server, &mut ops, limit);
        for (k, id, ..) in &stale {
            let tag = tag_of(*k, id);
            let refused: Vec<(i64, i64)> = d
                .db
                .prepare("SELECT reason,disposition FROM unreadable_arrivals WHERE tag_hash=? AND server_version<(SELECT max(server_version) FROM unreadable_arrivals WHERE tag_hash=?1 AND reason=5)")
                .unwrap()
                .query_map([&tag], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(
                refused,
                vec![(3, 2)],
                "{ctx}: D refuses the older live version of {tag}"
            );
            assert!(
                server.rows[&tag].deleted,
                "{ctx}: D did not republish {tag}"
            );
        }
        assert_eq!(
            count(&d.db, "SELECT count(*) FROM tab_rows")
                + count(&d.db, "SELECT count(*) FROM url_rules"),
            rows_before,
            "{ctx}: no row resurrected on D"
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
        // The refused older bytes may identify a tag; D then matches the death
        // into a deleted cursor (sync-design.md "older readable payloads can
        // identify an unknown deletion hash"). Either form is LJ-1-valid.
        death_checks(&a, &d, &dead, joined_before, true, &ctx);
        let identified: Vec<i64> = dead
            .iter()
            .filter(|(k, id, ..)| !replica::late_joiner_records(&d).contains_key(&tag_of(*k, id)))
            .map(|x| x.0)
            .collect();
        eprintln!("RG3 {ctx}: kinds identified from refused older bytes {identified:?}");
        // LJ-2: a death matched from superseded bytes has no owner on D, while
        // A keeps the last live owner; strict equality ignores that owner.
        assert!(
            !identified.is_empty(),
            "{ctx}: refused older bytes identified a death"
        );
        for (k, id, ..) in dead
            .iter()
            .filter(|(k, id, ..)| !replica::late_joiner_records(&d).contains_key(&tag_of(*k, id)))
        {
            let owner = |st: &Store<'_, '_>| -> Option<Vec<u8>> {
                st.db
                    .query_row(
                        "SELECT owner_uuid FROM entity_cursors WHERE kind=? AND identity=?",
                        rusqlite::params![k, id],
                        |r| r.get(0),
                    )
                    .unwrap()
            };
            assert!(
                owner(&d).is_none() && owner(&a).is_some(),
                "{ctx}: kind {k}: owner-less on D only"
            );
        }
        // LJ-2: D remounts with its owner-less deleted cursors.
        drop(d);
        d = Store::open(&mut cd, &fd.path).unwrap();
        death_checks(&a, &d, &dead, joined_before, true, &ctx);
        if cleanup {
            // Sync cleanup retires D's sync metadata, owner-less deleted
            // cursors included, like any deleted cursor; D then remounts.
            crate::data::tests::cleanup_tests::completion_tests::cleanup_from(
                &mut d,
                OperationId::from_bytes([201; 16]),
                // The registration journal every synthetic replica pairs through.
                OperationId::from_bytes([191; 16]),
                crate::data::cleanup::Mode::Reconfigure,
            );
            for (k, id, ..) in &dead {
                assert_eq!(
                    count(
                        &d.db,
                        &format!(
                            "SELECT count(*) FROM entity_cursors WHERE kind={k} AND identity=x'{}'",
                            id.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        )
                    ),
                    0,
                    "{ctx}: cleanup retired the cursor of kind {k}"
                );
            }
            assert_eq!(
                count(&d.db, "SELECT count(*) FROM unmatched_tombstones"),
                0,
                "{ctx}: cleanup retired the tag records"
            );
            drop(d);
            Store::open(&mut cd, &fd.path).unwrap();
            return;
        }
        let records = replica::late_joiner_records(&d);
        // Retention: A, B and C expire their matched deleted cursors; D's
        // never-matched tag records stay, and the four still settle strictly.
        expire_deleted_cursors(&mut a, &ka, &server, limit);
        expire_deleted_cursors(&mut b, &kb, &server, limit);
        expire_deleted_cursors(&mut c, &kc, &server, limit);
        expire_deleted_cursors(&mut d, &kd, &server, limit);
        let (left, left_d) = (deleted_cursors(&a), deleted_cursors(&d));
        for x in &dead {
            assert!(!left.contains(x), "{ctx}: A's matched cursor {x:?} expired");
            assert!(
                !left_d.iter().any(|y| y.0 == x.0 && y.1 == x.1),
                "{ctx}: D's owner-less matched cursor {x:?} expired like any deleted cursor"
            );
        }
        replica::settle_all(
            &mut [&mut a, &mut b, &mut c, &mut d],
            &[&ka, &kb, &kc, &kd],
            &[3, 0, 1, 2],
            &mut server,
            &mut ops,
            limit,
        );
        assert!(
            !records.is_empty(),
            "{ctx}: D still holds never-matched tag records"
        );
        assert_eq!(
            replica::late_joiner_records(&d),
            records,
            "{ctx}: D's tag records never expire"
        );
    }
    // D remounts and publishes.
    drop(d);
    let mut d = Store::open(&mut cd, &fd.path).unwrap();
    create_pins(&mut d, &mut ops, "fromd", 5_000_000);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c, &mut d],
        &[&ka, &kb, &kc, &kd],
        &[3, 0, 1, 2],
        &mut server,
        &mut ops,
        limit,
    );
    assert!(
        server
            .entities(commits::Kind::Pin)
            .iter()
            .any(|e| matches!(&e.kind, Some(EntityKind::PinTab(p)) if value(&p.title).str() == "fromd pin 0")),
        "{ctx}: D publishes after remount"
    );
    if joined_before {
        death_checks(&a, &d, &dead, joined_before, false, &ctx);
    }
}

/// Runs the Bookmark, Pin and Rule cursor retention sweeps past retention in
/// one drained round.
fn expire_deleted_cursors(
    store: &mut Store<'_, '_>,
    key: &DevicePrivateKey,
    server: &Service,
    limit: usize,
) {
    let h = replica::pull(store, key, server, limit);
    while store
        .sweep_sync_bookmark_cursor_retention(store.token(), &h, RETENTION_WALL_MS)
        .unwrap()
        .more
    {}
    while store
        .sweep_sync_pin_cursor_retention(store.token(), &h, RETENTION_WALL_MS)
        .unwrap()
        .more
    {}
    // LJ-2: the Space purge sweep tolerates owner-less deleted cursors.
    while store
        .sweep_sync_space_retention(store.token(), &h, RETENTION_WALL_MS)
        .unwrap()
        .more
    {}
    while store
        .sweep_sync_rule_cursor_retention(store.token(), &h, RETENTION_WALL_MS)
        .unwrap()
        .more
    {}
    store.end_sync_round(store.token(), &h, 0).unwrap();
}

/// D's representation of the deaths. Having held the rows (`joined_before`),
/// D ends with exactly A's deleted cursors and no tombstone evidence. Never
/// having held them, D holds exactly one LJ-1 tag-only record per death, at
/// A's server ID and version, and no cursor for those identities; A holds no
/// tag record. With `identified_ok` (after older readable bytes were
/// re-delivered), a death may instead be a deleted cursor at A's server ID and
/// version, never both forms. Neither holds held, unmatched or contradictory evidence beyond
/// those records.
fn death_checks(
    a: &Store<'_, '_>,
    d: &Store<'_, '_>,
    dead: &[(i64, Vec<u8>, Option<String>, i64)],
    joined_before: bool,
    identified_ok: bool,
    ctx: &str,
) {
    let on_d = deleted_cursors(d);
    assert!(
        replica::late_joiner_records(a).is_empty(),
        "{ctx}: A holds no tag record"
    );
    if joined_before {
        for x in dead {
            assert!(
                on_d.contains(x),
                "{ctx}: D holds A's deleted cursor {x:?}; D has {on_d:?}"
            );
        }
        assert_eq!(
            deleted_cursors(a),
            on_d,
            "{ctx}: deleted cursors equal on A and D"
        );
        assert_eq!(
            count(&d.db, "SELECT count(*) FROM unmatched_tombstones"),
            0,
            "{ctx}"
        );
        assert_eq!(
            count(
                &d.db,
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,3,8)"
            ),
            0,
            "{ctx}"
        );
    } else {
        let records = replica::late_joiner_records(d);
        for (k, id, sid, v) in dead {
            let record = records.get(&tag_of(*k, id)) == Some(&(sid.clone(), *v));
            let cursor = on_d.contains(&(*k, id.clone(), sid.clone(), *v));
            let any_cursor = on_d.iter().any(|x| x.0 == *k && x.1 == *id);
            assert!(
                record != any_cursor,
                "{ctx}: exactly one form per death on D (record={record}, cursor={any_cursor})"
            );
            assert!(
                record || (identified_ok && cursor),
                "{ctx}: D's form of {k}/{} (record={record}, cursor={cursor})",
                String::from_utf8_lossy(id)
            );
        }
        assert_eq!(
            records.len(),
            dead.iter()
                .filter(|(k, id, ..)| records.contains_key(&tag_of(*k, id)))
                .count(),
            "{ctx}: no other tag record"
        );
        assert_eq!(
            count(&d.db, "SELECT count(*) FROM unmatched_tombstones"),
            records.len() as i64,
            "{ctx}"
        );
        assert_eq!(
            count(
                &d.db,
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,3,8)"
            ),
            count(
                &d.db,
                "SELECT count(*) FROM unreadable_arrivals WHERE reason=5 AND disposition=3"
            ),
            "{ctx}: only tag records remain"
        );
    }
}

/// R-g3-1 late joiner: D is paired but offline while A deletes a Pin pair, a
/// Bookmark and a Rule. D adopts one LJ-1 tag-only record per death and the
/// four settle strictly at limits 25 and 1. The older live Pin, Bookmark and
/// Rule versions re-delivered to D are refused; deaths their bytes identify
/// become owner-less deleted cursors (LJ-2). Matched cursors expire by retention
/// while D's records stay, and the four still settle strictly; D remounts and
/// publishes.
#[test]
fn rg3_late_joiner_adopts_tag_records_for_deaths_it_never_saw() {
    for (limit, base) in [(25, 161), (1, 171)] {
        four_replica_deaths(limit, false, &[3, 4, 5], false, base);
    }
}

/// LJ-2: sync cleanup on a late joiner holding owner-less deleted Bookmark and
/// Rule cursors (matched from refused older bytes) and Pin tag records retires
/// them like any deleted cursor or unmatched record, and D remounts.
#[test]
fn rg3_cleanup_retires_owner_less_deleted_cursors_and_tag_records() {
    four_replica_deaths(25, false, &[3, 4, 5], true, 181);
}

/// R-g3-1 reverse case (unchanged behaviour): D held the identities live,
/// went offline, and then receives the deaths of a Pin pair, a Bookmark and a
/// Rule. It ends in the same deleted cursors as its peers and settles strictly.
#[test]
fn rg3_replica_that_held_the_rows_lands_their_deaths_like_its_peers() {
    for (limit, base) in [(25, 141), (1, 151)] {
        four_replica_deaths(limit, true, &[], false, base);
    }
}
