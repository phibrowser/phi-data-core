//! M4 G3 ordering and protocol witnesses through the replica harness: a typed
//! size rejection and a service entry cap below 25 on a replica holding
//! tombstones and live entries (G3.7), a six-kind page with an injected landing
//! fault and a missing owner (G3.10), and a Bookmark created at index 0 in a
//! synced folder (G3.18). Synthetic service and temporary stores only.
use super::*;
use crate::data::sync::publish::{self, Preparation};
use phi_core::wire::{SettingValue, SpaceEntity, UrlRuleEntity};

fn create_bookmark(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    folder: &str,
    title: &str,
    url: &str,
    wall: i64,
) -> LocalTabId {
    let Outcome::Created { ids, .. } = command(
        store,
        ops,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            title: Some(title.into()),
            url: UrlInput::Serialized(url.into()),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::Explicit(LocalTabId::new(folder.into()).unwrap()),
            },
            index: Some(0),
            empty_title: EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
        }),
        wall,
    ) else {
        panic!("bookmark create")
    };
    ids[0].clone()
}
fn rule_locals(store: &Store<'_, '_>) -> Vec<String> {
    store
        .db
        .prepare("SELECT local_id FROM url_rules WHERE deleted_at IS NULL ORDER BY local_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn live_titles(server: &Service, kind: commits::Kind) -> std::collections::BTreeSet<String> {
    server
        .entities(kind)
        .iter()
        .map(|e| match &e.kind {
            Some(EntityKind::Bookmark(b)) => value(&b.title).str().to_string(),
            Some(EntityKind::PinTab(p)) => value(&p.title).str().to_string(),
            Some(EntityKind::UrlRule(r)) => value(&r.host).str().to_string(),
            other => panic!("unexpected entity {other:?}"),
        })
        .collect()
}

/// One commit attempt as the service received it.
struct Sent {
    status: u16,
    entries: Vec<commits::RetainedEntry>,
    /// Per-entry result codes of a processed (200) request; empty for 413.
    codes: Vec<u64>,
}
/// A replica round against a service that may answer 413 or cap entries:
/// drain the pull, then publish until the replica reports no change or asks
/// to retry later (a host retries on scheduled demand, here the next round).
/// After every response it checks that no cursor gained a server association
/// or version the service did not accept for that entry (no false ACK).
fn faulty_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    sent: &mut Vec<Sent>,
) -> usize {
    let h = replica::pull(store, private, server, 25);
    let mut n = 0;
    loop {
        let attempt = match store
            .prepare_sync_next(store.token(), &h, ops.next(), private)
            .unwrap()
        {
            Preparation::Ready(p) => store.issue_sync_commit(store.token(), p, private).unwrap(),
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            Preparation::Blocked(publish::Block::Dependency | publish::Block::PinScope)
            | Preparation::NoChange => return n,
            other => panic!("unexpected replica preparation: {other:?}"),
        };
        n += 1;
        let entries = commits::Request::restore(attempt.body())
            .unwrap()
            .entries()
            .to_vec();
        let before = cursors(store);
        let (status, body) = server.commit_http(attempt.device_id(), attempt.body());
        let (codes, accepted): (Vec<u64>, Vec<(String, i64)>) = if status == 200 {
            let replies = &server.deliveries.last().unwrap().replies;
            (
                replies.iter().map(|r| r.code).collect(),
                replies
                    .iter()
                    .filter(|r| r.code == 1)
                    .map(|r| (r.id.clone(), r.version as i64))
                    .collect(),
            )
        } else {
            (vec![], vec![])
        };
        let progress = finish_status(store, attempt, status, &body).unwrap();
        for row in cursors(store) {
            if before.contains(&row) {
                continue;
            }
            if let Some(id) = &row.2
                && row.3 > 0
            {
                assert!(
                    accepted.contains(&(id.clone(), row.3)),
                    "false ACK: cursor {} {} moved to {id}@{} after status {status} codes {codes:?}",
                    kind_name(row.0),
                    String::from_utf8_lossy(&row.1),
                    row.3
                );
            }
        }
        sent.push(Sent {
            status,
            entries,
            codes,
        });
        match progress {
            publish::Progress::Accepted => {}
            publish::Progress::PullRequired => {
                replica::pull_remaining(store, &h, private, server, 25)
            }
            publish::Progress::RetryLater => return n,
            other => panic!("unexpected replica commit result: {other:?}"),
        }
    }
}

/// G3.7 (A19 "HTTP 413 ... cap below 25 with tombstones-first slice") on a
/// replica. A holds Bookmark, Pin and Rule tombstones plus live edits and a
/// create. The service answers the first three multi-entry commits with the
/// frozen typed size rejection (nothing applied) and enforces a deployment
/// entry cap of 2 (`max_commit_entries`; overflow entries get TRANSIENT_ERROR
/// while earlier ones apply). The replica splits each rejected request into
/// exact halves and sends the left half next, retries every size-rejected
/// entry with exact bytes and re-prepares every overflowed entry with the same
/// identity, association, base version and plaintext until accepted, never
/// records an unaccepted association or version, sends each kind's tombstones
/// before its live entries, and the three replicas then reach the strict fixed
/// point with the cap still enforced and the expected live and deleted content.
#[test]
fn g3_replica_size_rejection_and_entry_cap_below_25_rebatch_tombstones_first_without_loss() {
    three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, 191);
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let ka = replica::initialize(&mut a, 211);
    let kb = replica::initialize(&mut b, 212);
    let kc = replica::initialize(&mut c, 213);
    let keys = [&ka, &kb, &kc];
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let (folder, _) = bookmark_replica_tests::tree(&mut a, &mut ops);
    let marks: Vec<LocalTabId> = (0..8)
        .map(|n| {
            create_bookmark(
                &mut a,
                &mut ops,
                folder.as_str(),
                &format!("cap {n}"),
                &format!("https://cap.test/{n}"),
                1_000_100 + n,
            )
        })
        .collect();
    command(
        &mut a,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            creates: (0..5)
                .map(|n| phi_core::rules::Create {
                    content: phi_core::rules::Content {
                        host: format!("r{n}.cap.test"),
                        path: None,
                        ask: false,
                    },
                    target: phi_core::rules::Target::Incognito,
                    index: None,
                })
                .collect(),
            ..Default::default()
        }),
        1_000_200,
    );
    let dead_pins = create_pins(&mut a, &mut ops, "capdead", 1_000_300);
    let live_pins = create_pins(&mut a, &mut ops, "caplive", 1_000_301);
    {
        let mut s = [&mut a, &mut b, &mut c];
        settle3(&mut s, &keys, [0, 1, 2], &mut server, &mut ops, 25);
    }

    // Offline on A: tombstones and live entries of three kinds.
    command(
        &mut a,
        &mut ops,
        Command::DeleteBookmarks(phi_core::bookmarks::deletion::DeleteRequest {
            selection: phi_core::bookmarks::movement::Selection::new(marks[..5].to_vec()).unwrap(),
            owner: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
        }),
        3_000_000,
    );
    for (n, id) in marks[5..].iter().enumerate() {
        rename(
            &mut a,
            &mut ops,
            id.as_str(),
            &format!("kept {n}"),
            3_000_010 + n as i64,
        );
    }
    let rules = rule_locals(&a);
    assert_eq!(rules.len(), 5);
    command(
        &mut a,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            deletes: rules[..2]
                .iter()
                .map(|r| LocalRuleId::new(r.clone()).unwrap())
                .collect(),
            ..Default::default()
        }),
        3_000_100,
    );
    for (n, r) in rules[2..].iter().enumerate() {
        edit_rule(
            &mut a,
            &mut ops,
            r,
            &format!("edited-{n}.cap.test"),
            3_000_110 + n as i64,
        );
    }
    command(
        &mut a,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "new.cap.test".into(),
                    path: None,
                    ask: false,
                },
                target: phi_core::rules::Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
        3_000_120,
    );
    let out = command(
        &mut a,
        &mut ops,
        Command::DeletePin(pins::Delete {
            only_this_pane: false,
            id: dead_pins[0].clone(),
            owner: pins::Owner::App,
            scope_generation: gen0(),
        }),
        3_000_200,
    );
    assert!(matches!(out, Outcome::Changed(_)), "pin delete {out:?}");
    for (n, id) in live_pins.iter().enumerate() {
        edit_pin(
            &mut a,
            &mut ops,
            id.as_str(),
            &format!("live pin {n} edited"),
            3_000_210 + n as i64,
        );
    }

    const CAP: usize = 2;
    server.entry_cap = Some(CAP);
    server.size_rejections = 3;
    let mut sent = vec![];
    let mut quiet = 0;
    for _ in 0..64 {
        let n = faulty_round(&mut a, &ka, &mut server, &mut ops, &mut sent);
        quiet = if n == 0 { quiet + 1 } else { 0 };
        if quiet == 2 {
            break;
        }
    }
    assert_eq!(quiet, 2, "A's publication did not drain under the faults");

    // Three typed size rejections, each split into two exact halves whose left
    // half is the very next request (the rejected request applied nothing).
    let rejected: Vec<usize> = (0..sent.len()).filter(|&i| sent[i].status == 413).collect();
    assert_eq!(rejected.len(), 3, "three typed size rejections");
    assert_eq!(
        count(
            &a.db,
            "SELECT count(*) FROM prepared_batches WHERE status=5"
        ),
        3,
        "each rejected request is a Rebatched parent"
    );
    for &i in &rejected {
        let parent = &sent[i].entries;
        assert!(parent.len() > 1);
        assert_eq!(
            sent[i + 1].entries,
            parent[..parent.len() / 2],
            "request {i}: the left half follows with exact entries"
        );
    }
    // The cap is below the request size at least once; overflow entries get
    // TRANSIENT_ERROR and the earlier ones are applied.
    let capped: Vec<&Sent> = sent
        .iter()
        .filter(|s| s.status == 200 && s.entries.len() > CAP)
        .collect();
    assert!(!capped.is_empty(), "a request exceeded the entry cap");
    for s in &capped {
        assert!(s.codes[..CAP].iter().all(|&c| c != 6), "{:?}", s.codes);
        assert!(s.codes[CAP..].iter().all(|&c| c == 6), "{:?}", s.codes);
    }
    // A size-rejected request was never applied (typed 413 before the
    // command handler): its entries are retried with exact bytes (tag,
    // association, base version, ciphertext, deletion) and later accepted.
    // An overflow entry's TRANSIENT_ERROR is a definitive per-entry result of
    // a processed request, so after the next pull it is newly prepared:
    // sync-design.md "Re-encrypt only a newly prepared request after
    // reconciliation, keeping entity identity". It keeps tag, association,
    // base version, deletion and plaintext, and is later accepted.
    let same_intent = |x: &commits::RetainedEntry, e: &commits::RetainedEntry| {
        x.kind == e.kind
            && x.tag == e.tag
            && x.server_id == e.server_id
            && x.base_version == e.base_version
            && x.deleted == e.deleted
            && x.specifics.as_deref().map(|p| decrypt(p).encode())
                == e.specifics.as_deref().map(|p| decrypt(p).encode())
    };
    let mut overflowed = 0;
    for (i, s) in sent.iter().enumerate() {
        for (j, e) in s.entries.iter().enumerate() {
            let exact = s.status == 413;
            if !exact && s.codes[j] == 1 {
                continue;
            }
            overflowed += usize::from(!exact);
            let accepted_later = sent[i + 1..].iter().any(|s| {
                s.status == 200
                    && s.entries.iter().zip(&s.codes).any(|(x, &code)| {
                        code == 1 && if exact { x == e } else { same_intent(x, e) }
                    })
            });
            assert!(
                accepted_later,
                "{:?} {} (deleted={}, exact={exact}) was not resent and accepted",
                e.kind, e.tag, e.deleted
            );
        }
    }
    assert!(overflowed > 0, "an entry overflowed the cap");
    // Tombstones first: per kind, the first request carrying a tombstone
    // precedes the first request carrying a live entry.
    for kind in [
        commits::Kind::Bookmark,
        commits::Kind::Pin,
        commits::Kind::UrlRule,
    ] {
        let first = |deleted: bool| {
            sent.iter()
                .position(|s| {
                    s.entries
                        .iter()
                        .any(|e| e.kind == kind && e.deleted == deleted)
                })
                .unwrap_or_else(|| panic!("{kind:?}: no request with deleted={deleted}"))
        };
        assert!(
            first(true) < first(false),
            "{kind:?}: tombstones first ({} vs {})",
            first(true),
            first(false)
        );
    }
    assert_quiescent(&a, "A after the faulty rounds");

    // Nothing lost: strict three-replica fixed point with the cap still on.
    {
        let mut s = [&mut a, &mut b, &mut c];
        settle3(&mut s, &keys, [1, 2, 0], &mut server, &mut ops, 25);
    }
    let expect = |items: &[&str]| -> std::collections::BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    };
    let bookmarks = live_titles(&server, commits::Kind::Bookmark);
    for n in 0..5 {
        assert!(!bookmarks.contains(&format!("cap {n}")), "{bookmarks:?}");
    }
    for n in 0..3 {
        assert!(bookmarks.contains(&format!("kept {n}")), "{bookmarks:?}");
    }
    assert_eq!(
        live_titles(&server, commits::Kind::UrlRule),
        expect(&[
            "edited-0.cap.test",
            "edited-1.cap.test",
            "edited-2.cap.test",
            "new.cap.test"
        ])
    );
    assert_eq!(
        live_titles(&server, commits::Kind::Pin),
        expect(&["live pin 0 edited", "live pin 1 edited"])
    );
    for (st, who) in [(&b, "B"), (&c, "C")] {
        assert_eq!(rule_locals(st).len(), 4, "{who}: live rules");
        assert_eq!(
            count(&st.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
            2,
            "{who}: live pins"
        );
    }
}

fn late_rule() -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::UrlRule(UrlRuleEntity {
            rule_uuid: "late-rule".into(),
            host: Some(SettingValue::string("late.test", 5_000_000)),
            path_prefix: Some(SettingValue::string("/", 5_000_000)),
            ask: Some(SettingValue {
                value: Some(Scalar::Bool(false)),
                updated_at_ms: 5_000_000,
                ..Default::default()
            }),
            target_space_uuid: Some(SettingValue::string("late-space", 5_000_000)),
            rank: Some(SettingValue::string("F", 5_000_000)),
            created_at_ms: 100,
            source: 3,
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn late_space(profile: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: "late-space".into(),
            profile_uuid: Some(SettingValue::string(profile, 5_000_100)),
            name: Some(SettingValue::string("Late", 5_000_100)),
            rank: Some(SettingValue::string("F", 5_000_100)),
            color_hex: Some(SettingValue::string("#123456", 5_000_100)),
            icon_name: Some(SettingValue::string("circle", 5_000_100)),
            created_at_ms: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
/// (pending inbound, owner bytes) of the parked late Rule, if its cursor exists.
fn parked_rule(store: &Store<'_, '_>) -> Option<(bool, Option<Vec<u8>>)> {
    store
        .db
        .query_row(
            "SELECT pending_inbound IS NOT NULL,pending_owner_uuid FROM entity_cursors WHERE kind=5 AND identity=CAST('late-rule' AS BLOB)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
}
fn late_rule_landed(store: &Store<'_, '_>) -> bool {
    store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM url_rules r JOIN space_mappings m ON m.local_ref_id=r.space_id WHERE r.sync_uuid=CAST('late-rule' AS BLOB) AND r.target_kind=1 AND r.deleted_at IS NULL AND m.global_uuid=CAST('late-space' AS BLOB))",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn tint(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT bool_value FROM setting_values WHERE key='PhiSelectionTintEnabled'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// G3.10 (A4 "page contains all six kinds, missing owner ... and injected
/// failure"). B's first page carries Settings, Space, Bookmark, Pin, Rule and
/// Profile entries, one of them a Rule whose target Space the service does not
/// have. A storage fault injected at four points of the page transaction
/// (Bookmark landing, Rule landing, Pin landing, after the marker write)
/// leaves B's store byte-identical. A fresh round then lands every landable
/// entry, the Rule parks with `pending_inbound` and its owner Space in
/// `pending_owner_uuid`, and nothing else is held. After the Space arrives,
/// three replicas reach the strict fixed point with the Rule landed in it.
#[test]
fn g3_six_kind_page_with_a_landing_fault_and_a_missing_owner_lands_atomically_then_converges() {
    use crate::data::tests::Failure;
    for fault in [
        Failure::SyncBookmark(0),
        Failure::SyncRule(0),
        Failure::SyncPin(0),
        Failure::SyncPage(1),
    ] {
        let ctx = format!("{fault:?}");
        three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, 194);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let mut c = Store::open(&mut cc, &fc.path).unwrap();
        let ka = replica::initialize(&mut a, 221);
        let kb = replica::initialize(&mut b, 222);
        let kc = replica::initialize(&mut c, 223);
        let keys = [&ka, &kb, &kc];
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        bookmark_replica_tests::tree(&mut a, &mut ops);
        command(
            &mut a,
            &mut ops,
            Command::EditRules(phi_core::rules::Request {
                creates: vec![phi_core::rules::Create {
                    content: phi_core::rules::Content {
                        host: "page.test".into(),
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
        create_pins(&mut a, &mut ops, "page", 1_000_020);
        edit_setting(&mut a, &mut ops, true, 1_000_030);
        replica::settle_all(&mut [&mut a], &[&ka], &[0], &mut server, &mut ops, 25);
        let (profile, _) = metadata_tests::mapped(&a);
        server.seed(commits::Kind::UrlRule, &late_rule());
        let kinds: std::collections::BTreeSet<_> =
            server.rows.values().map(|r| r.kind as u8).collect();
        assert_eq!(kinds.len(), 6, "{ctx}: six kinds on the service");
        assert!(server.rows.len() <= 25, "{ctx}: one page at limit 25");

        // B's first page, with the fault injected inside its transaction.
        let proof = fresh(&mut b, &kb);
        let h = replica::begin_observed(&mut b, &kb, &proof);
        let attempt = b.issue_sync_pull(b.token(), &h).unwrap();
        let body = server.pull(attempt.body(), 25);
        let before = fb.scan();
        b.failure = Some(fault);
        let result = b.finish_sync_pull(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 1000,
                    monotonic_ms: b.sync_session.observed_time(),
                },
                status: 200,
                body: &body,
            },
            &kb,
        );
        b.failure = None;
        assert!(
            result.is_err(),
            "{ctx}: the fault aborts the page: {result:?}"
        );
        assert_eq!(fb.scan(), before, "{ctx}: nothing of the page is visible");
        drop(h);

        // Retry: rounds on B and A land everything landable; the Rule parks.
        let mut quiet = 0;
        for _ in 0..12 {
            let n = replica::round(&mut b, &kb, &mut server, &mut ops, 25)
                + replica::round(&mut a, &ka, &mut server, &mut ops, 25);
            quiet = if n == 0 { quiet + 1 } else { 0 };
            if quiet == 2 {
                break;
            }
        }
        assert_eq!(quiet, 2, "{ctx}: A and B stop publishing");
        for (st, who) in [(&a, "A"), (&b, "B")] {
            let ctx = format!("{ctx} {who}");
            assert_eq!(
                parked_rule(st),
                Some((true, Some(b"late-space".to_vec()))),
                "{ctx}: the Rule waits for its owner Space"
            );
            assert!(!late_rule_landed(st), "{ctx}: the parked Rule has no row");
            assert_eq!(
                count(
                    &st.db,
                    "SELECT count(*) FROM entity_cursors WHERE pending_outbound IS NOT NULL OR pending_inbound IS NOT NULL OR pending_delete<>0 OR pending_owner_uuid IS NOT NULL OR pending_tombstone<>0 OR pending_partner_lineage IS NOT NULL"
                ),
                1,
                "{ctx}: the parked Rule is the only pending cursor"
            );
            assert_eq!(
                count(
                    &st.db,
                    "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,3,8)"
                ),
                0,
                "{ctx}: no held raw input"
            );
            assert_eq!(
                count(
                    &st.db,
                    "SELECT count(*) FROM prepared_batches WHERE status IN(0,1,3)"
                ),
                0,
                "{ctx}: no uncertain request"
            );
        }
        assert_eq!(tint(&b), 1, "{ctx}: B landed A's Setting");
        assert_eq!(rule_locals(&b).len(), 1, "{ctx}: B landed A's Rule");
        assert_eq!(
            count(&b.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3"),
            2,
            "{ctx}: B landed A's Pins"
        );
        assert_eq!(
            count(
                &b.db,
                "SELECT count(*) FROM tab_rows WHERE row_kind IN(1,2) AND sync_uuid IS NOT NULL"
            ),
            2,
            "{ctx}: B landed A's folder and child"
        );
        replica::assert_converged(&[&a, &b], &format!("{ctx} before the owner"));

        // The owner arrives: strict fixed point, Rule landed in the Space.
        server.seed(commits::Kind::Space, &late_space(&profile));
        {
            let mut s = [&mut a, &mut b, &mut c];
            settle3(&mut s, &keys, [2, 0, 1], &mut server, &mut ops, 25);
        }
        for (st, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
            assert!(
                late_rule_landed(st),
                "{ctx} {who}: Rule landed in its Space"
            );
            assert_eq!(parked_rule(st), Some((false, None)), "{ctx} {who}");
        }
    }
}

/// G3.18 (G3-F3): B creates a Bookmark at index 0 in a synced folder. The
/// existing sibling gets no `pending_outbound` (neither right after the
/// command nor at the fixed point) and is not republished; every replica
/// orders the new Bookmark before the sibling; strict settle needs no
/// exemption. Two page limits and two round orders.
#[test]
fn g3_bookmark_created_at_index_zero_leaves_no_stale_sibling_outbound_and_converges() {
    for (limit, order) in [(25, [1, 0, 2]), (1, [0, 2, 1])] {
        let ctx = format!("limit={limit} order={order:?}");
        three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, 197);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let mut c = Store::open(&mut cc, &fc.path).unwrap();
        let ka = replica::initialize(&mut a, 231);
        let kb = replica::initialize(&mut b, 232);
        let kc = replica::initialize(&mut c, 233);
        let keys = [&ka, &kb, &kc];
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let (folder, child) = bookmark_replica_tests::tree(&mut a, &mut ops);
        {
            let mut s = [&mut a, &mut b, &mut c];
            settle3(&mut s, &keys, order, &mut server, &mut ops, limit);
        }
        let folder_id = identity_of(&a, 3, folder.as_str());
        let child_id = identity_of(&a, 3, child.as_str());
        let sibling = |st: &Store<'_, '_>| -> (Option<String>, i64, bool) {
            st.db
                .query_row(
                    "SELECT server_id,server_version,pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=?",
                    [&child_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap()
        };
        let (server_id, version, _) = sibling(&b);
        let fb_local = claim(&b, 3, &folder_id);
        let new = create_bookmark(
            &mut b,
            &mut ops,
            &fb_local,
            "first",
            "https://first.test/",
            2_000_000,
        );
        assert!(
            !sibling(&b).2,
            "{ctx}: no sibling pending_outbound after the create"
        );
        let before = server.deliveries.len();
        {
            let mut s = [&mut a, &mut b, &mut c];
            settle3(&mut s, &keys, order, &mut server, &mut ops, limit);
        }
        let republished = server.deliveries[before..].iter().any(|d| {
            commits::Request::restore(&d.body)
                .unwrap()
                .entries()
                .iter()
                .any(|e| e.server_id == server_id)
        });
        assert!(!republished, "{ctx}: the sibling is not republished");
        let new_id = identity_of(&b, 3, new.as_str());
        for (st, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
            assert_eq!(
                sibling(st),
                (server_id.clone(), version, false),
                "{ctx} {who}: sibling unchanged and not pending"
            );
            let order: Vec<Vec<u8>> = st
                .db
                .prepare("SELECT c.sync_uuid FROM tab_rows c JOIN tab_rows p ON p.local_id=c.parent_id WHERE p.sync_uuid=? ORDER BY c.rank")
                .unwrap()
                .query_map([&folder_id], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(
                order,
                vec![new_id.clone(), child_id.clone()],
                "{ctx} {who}: index 0 orders the new Bookmark first"
            );
        }
    }
}

#[path = "data_sync_accept_rg3_tests.rs"]
mod rg3;
