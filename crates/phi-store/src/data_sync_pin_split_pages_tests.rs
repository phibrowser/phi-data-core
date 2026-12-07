//! A split whose copies arrive on different pages (M5 slice S5b; the
//! coordinator's rulings, the design is the implementer's). The service's
//! page can end between the copies of one unit or pair; the later copies get
//! their case (a unit's member) or refresh the open case (a pair's half), so
//! the settle pass after the last page decides the split whole.
use super::*;
use phi_core::pin_identity::resolution as r;

/// A paired App-scope store with one unpublished pair `Left`/`Right` of the
/// default layout (`"vertical"` here, no value on the wire): its rows, their
/// keys and the key material.
fn pair_store(
    store: &mut Store<'_, '_>,
) -> (
    Vec<LocalTabId>,
    Vec<Key>,
    DevicePrivateKey,
    DeviceAuthorization,
) {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(store, &private, &proof, &[]);
    claim_tests::settle_empty(store, &h, &private);
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([230; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: ["Left", "Right"]
                .iter()
                .enumerate()
                .map(|(n, title)| phi_core::pins::NewPin {
                    panes: Vec::new(),
                    title: (*title).into(),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(url(n)),
                    partner: Some(1 - n),
                    layout: Some("vertical".into()),
                })
                .collect(),
            index: Some(0),
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let keys = ids.iter().map(|id| key(store, id)).collect();
    (ids, keys, private, proof)
}

/// The account's copies of the unit `["A", "B", "C"]` of `unit_store`, the
/// first member titled `first`.
fn unit_copies(u: &Unit, first: &str) -> Vec<Vec<u8>> {
    ["A", "B", "C"]
        .iter()
        .enumerate()
        .map(|(n, t)| {
            let title = if n == 0 { first } else { t };
            member_copy(
                &u.lineages[n],
                &u.lineages,
                title,
                &url(n),
                300,
                Some("grid"),
            )
        })
        .collect()
}
fn open_cases(store: &Store<'_, '_>) -> usize {
    store.pin_repair_cases(store.token()).unwrap().cases.len()
}
fn held(store: &Store<'_, '_>) -> usize {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as usize
}

/// A unit of three whose copies arrive on two pages (two, then one): the
/// first page's cases wait; the last member's copy stages its own case on
/// the second page and the group settles. Equal content → one unit; a
/// changed member → the account's unit and this device's unit kept apart.
#[test]
fn a_unit_whose_copies_arrive_on_two_pages_settles_after_the_last() {
    for changed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let u = unit_store(&mut store, &["A", "B", "C"], "grid");
        let copies = unit_copies(&u, if changed { "A2" } else { "A" });
        drain(
            &mut store,
            &u.private,
            &u.proof,
            &[arrival(1, &copies[0]), arrival(1, &copies[1])],
        );
        assert_eq!(statuses(&store), [0, 0], "{changed}");
        drain(&mut store, &u.private, &u.proof, &[arrival(1, &copies[2])]);
        assert_eq!(statuses(&store), [5, 5, 5], "{changed}");
        assert_eq!(open_cases(&store), 0);
        assert_eq!(held(&store), 0, "{changed}");
        let mut expected = vec![(strings(&["A", "B", "C"]), Some("grid".to_owned()))];
        if changed {
            expected.push((strings(&["A2", "B", "C"]), Some("grid".to_owned())));
            expected.sort();
        }
        assert_eq!(units(&store), expected, "{changed}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// A pair whose halves arrive on two pages. The first page's case holds both
/// halves as sources and one arrival. Equal content settles already then (the
/// arrived half is archived and associated); the other half's copy later
/// meets its row as a case whose only other evidence is the settled half's
/// cursor, context only since S5b, and settles too: one pair. A renamed half cannot be kept
/// apart before its pair's other copy is there, so the case waits; the second
/// half's first copy refreshes it (status 3 and a successor holding both
/// arrivals), and the successor settles: two pairs.
#[test]
fn a_pair_whose_halves_arrive_on_two_pages_settles_after_the_second() {
    for changed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_ids, keys, private, proof) = pair_store(&mut store);
        let left = copy_in_pair(
            keys[0].lineage(),
            keys[1].lineage(),
            if changed { "L2" } else { "Left" },
            &url(0),
            300,
        );
        let right = copy_in_pair(keys[1].lineage(), keys[0].lineage(), "Right", &url(1), 300);
        drain(&mut store, &private, &proof, &[arrival(1, &left)]);
        assert_eq!(statuses(&store), [if changed { 0 } else { 5 }], "{changed}");
        drain(&mut store, &private, &proof, &[arrival(1, &right)]);
        let mut found = statuses(&store);
        found.sort();
        let expected_statuses: &[i64] = if changed { &[3, 5] } else { &[5, 5] };
        assert_eq!(found, expected_statuses, "{changed}");
        assert_eq!(open_cases(&store), 0);
        assert_eq!(held(&store), 0, "{changed}");
        let expected: &[&str] = if changed {
            &["L2", "Left", "Right", "Right"]
        } else {
            &["Left", "Right"]
        };
        assert_eq!(titles(&store), expected, "{changed}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// A member's copy that a build before S5b held (reason 3, no case) is
/// picked up by the next pull page, which replays held Pin input: its case is
/// staged and the group settles. The earlier behaviour is the test switch
/// `HOLD_SPLIT_MEMBERS`.
#[test]
fn a_member_copy_held_by_an_earlier_build_is_picked_up_by_the_next_page() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let u = unit_store(&mut store, &["A", "B", "C"], "grid");
    let copies = unit_copies(&u, "A");
    drain(
        &mut store,
        &u.private,
        &u.proof,
        &[arrival(1, &copies[0]), arrival(1, &copies[1])],
    );
    crate::data::tests::HOLD_SPLIT_MEMBERS.with(|h| h.set(true));
    drain(&mut store, &u.private, &u.proof, &[arrival(1, &copies[2])]);
    crate::data::tests::HOLD_SPLIT_MEMBERS.with(|h| h.set(false));
    assert_eq!(statuses(&store), [0, 0], "held as before S5b");
    assert_eq!(held(&store), 3);
    // The settle pass alone (as after a mount) does not stage it: staging
    // belongs to a page.
    store.settle_pin_repairs().unwrap();
    assert_eq!(statuses(&store), [0, 0]);
    drain(&mut store, &u.private, &u.proof, &[]);
    assert_eq!(statuses(&store), [5, 5, 5], "picked up and settled");
    assert_eq!(held(&store), 0);
    assert_eq!(
        units(&store),
        [(strings(&["A", "B", "C"]), Some("grid".to_owned()))]
    );
}

/// A member's copy that a sibling's case gates for another reason stays
/// held: here a host recorded a decision on the first member's case.
#[test]
fn a_member_copy_gated_by_a_decided_case_stays_held() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let u = unit_store(&mut store, &["A", "B", "C"], "grid");
    let copies = unit_copies(&u, "A2");
    drain(
        &mut store,
        &u.private,
        &u.proof,
        &[arrival(1, &copies[0]), arrival(1, &copies[1])],
    );
    let pending = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    let record = &pending[0].record;
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([231; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(r::Decision {
            case: record.case(),
            evidence_digest: record.digest(),
            generation: record.context().generation,
            sources: record
                .component()
                .sources
                .iter()
                .map(|s| (s.row.clone(), s.revision))
                .collect(),
            choices: record
                .component()
                .bindings
                .iter()
                .flat_map(|b| {
                    b.sources.iter().map(move |s| r::Choice {
                        contribution: r::Contribution {
                            candidate: b.candidate,
                            source: s.clone(),
                        },
                        action: r::Action::Archive,
                    })
                })
                .collect(),
        }),
    };
    let recorded = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(
        matches!(recorded, Outcome::PinRepairDecisionRecorded { .. }),
        "{recorded:?}"
    );
    drain(&mut store, &u.private, &u.proof, &[arrival(1, &copies[2])]);
    let mut found = statuses(&store);
    found.sort();
    assert_eq!(found, [0, 1], "no case for the third member");
    assert_eq!(held(&store), 3, "its copy stays held");
}

/// M5 slice S6j6: the other order of the pages above. The unchanged half
/// `Right` arrives alone first and settles (associated); the other half's
/// copy then differs (`L2`), and the case holds `Right` without an arrival,
/// its cursor as context. That cursor is settled and current, so the pair is
/// kept apart whole: the account's pair and this device's pair, also after a
/// mount. Before S6j6 the case stayed open for good, since `Right`'s copy
/// never arrives again. (A peer in any other state leaves the case open:
/// the M4 witnesses of `data_sync_pin_runtime_repair_tests.rs`.)
#[test]
fn a_pair_whose_matched_half_came_first_is_kept_apart_whole() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_ids, keys, private, proof) = pair_store(&mut store);
    let left = copy_in_pair(keys[0].lineage(), keys[1].lineage(), "L2", &url(0), 300);
    let right = copy_in_pair(keys[1].lineage(), keys[0].lineage(), "Right", &url(1), 300);
    drain(&mut store, &private, &proof, &[arrival(1, &right)]);
    assert_eq!(statuses(&store), [5]);
    drain(&mut store, &private, &proof, &[arrival(1, &left)]);
    assert_eq!(open_cases(&store), 0);
    assert_eq!(held(&store), 0);
    assert_eq!(titles(&store), ["L2", "Left", "Right", "Right"]);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(open_cases(&store), 0);
    assert_eq!(titles(&store), ["L2", "Left", "Right", "Right"]);
}

/// How the account's copies of the two halves arrive (slice S6j8).
#[derive(Clone, Copy, Debug)]
enum Order {
    /// Both on one page: one case holds both arrivals.
    OnePage,
    /// The right half's copy alone first, then the left half's.
    RightFirst,
    /// The left half's copy alone first, then the right half's.
    LeftFirst,
}
const ORDERS: [Order; 3] = [Order::OnePage, Order::RightFirst, Order::LeftFirst];

/// The account's copy of a half of a pair with `layout` as the wire carries
/// it (`None`: no value, the default).
fn half_copy(
    lineage: &str,
    partner: &str,
    title: &str,
    url: &str,
    layout: Option<&str>,
) -> Vec<u8> {
    use phi_core::wire::{EntityKind, PhiEntity, SettingValue};
    let mut entity = PhiEntity::decode(&copy_in_pair(lineage, partner, title, url, 300)).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.split_layout = layout.map(|l| SettingValue::string(l, 300));
    entity.encode()
}

/// Every Pin row: title, URL, layout in the wire's form, the partner's title
/// and the lineage, sorted.
type PairRows = Vec<(String, String, Option<String>, Option<String>, String)>;
fn pair_rows(store: &Store<'_, '_>) -> PairRows {
    let mut rows: PairRows = store
        .db
        .prepare("SELECT t.title,t.url,t.layout,(SELECT p.title FROM tab_rows p WHERE p.local_id=t.split_partner),t.pin_lineage FROM tab_rows t WHERE t.row_kind=3")
        .unwrap()
        .query_map([], |r| {
            let layout: Option<String> = r.get(2)?;
            let lineage: Vec<u8> = r.get(4)?;
            Ok((
                r.get(0)?,
                r.get(1)?,
                phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(
                    layout.as_deref(),
                ))
                .map(str::to_owned),
                r.get(3)?,
                String::from_utf8(lineage).unwrap(),
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    rows.sort();
    rows
}

/// What `kept_pair` ends with: the rows, the pair's identities and the
/// identities that the next publication carries.
type KeptPair = (PairRows, Vec<Key>, BTreeSet<Vec<u8>>);

/// One kept pair met by the account's pair (slice S6j8). The rows `Left`
/// and `Right` (layout `rows_layout` here) hold seeds titled `Base` and
/// `right_base` of the default layout, the versions both sides last held;
/// the account's copies are `OnC` and `right_account` with `account_layout`.
/// So `Left` changed on both sides, and `Right` as the titles say. The
/// copies arrive in `order`; a mount then checks the settlement.
fn kept_pair(
    order: Order,
    right_base: &str,
    right_account: &str,
    rows_layout: &str,
    account_layout: Option<&str>,
) -> KeptPair {
    kept_pair_mounting(
        order,
        right_base,
        right_account,
        rows_layout,
        account_layout,
        false,
    )
}

/// `kept_pair`, with `remount` also mounting the store between the pages
/// (slice S6j9): the settlement of the later page is then decided by a
/// mount's store from what the earlier page left.
fn kept_pair_mounting(
    order: Order,
    right_base: &str,
    right_account: &str,
    rows_layout: &str,
    account_layout: Option<&str>,
    remount: bool,
) -> KeptPair {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (ids, keys, private, mut proof) = pair_store(&mut store);
    for (n, base) in ["Base", right_base].iter().enumerate() {
        let seed = phi_core::pin_identity::Seed::new(copy_in_pair(
            keys[n].lineage(),
            keys[1 - n].lineage(),
            base,
            &url(n),
            1,
        ))
        .unwrap();
        store
            .db
            .execute(
                "UPDATE tab_rows SET pin_projection_seed=?,layout=? WHERE local_id=?",
                params![
                    crate::values::PinSeedValue(seed),
                    rows_layout,
                    ids[n].as_str()
                ],
            )
            .unwrap();
    }
    let left = half_copy(
        keys[0].lineage(),
        keys[1].lineage(),
        "OnC",
        &url(0),
        account_layout,
    );
    let right = half_copy(
        keys[1].lineage(),
        keys[0].lineage(),
        right_account,
        &url(1),
        account_layout,
    );
    let pages: Vec<Vec<&[u8]>> = match order {
        Order::OnePage => vec![vec![&left, &right]],
        Order::RightFirst => vec![vec![&right], vec![&left]],
        Order::LeftFirst => vec![vec![&left], vec![&right]],
    };
    let mut h = None;
    for (n, page) in pages.into_iter().enumerate() {
        if remount && n > 0 {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            proof = fresh(&mut store, &private);
        }
        let input: Vec<_> = page.iter().map(|raw| arrival(1, raw)).collect();
        h = Some(drain(&mut store, &private, &proof, &input));
    }
    assert_eq!(open_cases(&store), 0, "{order:?}");
    assert_eq!(held(&store), 0, "{order:?}");
    let found = pair_rows(&store);
    let (attempt, j) = issue(&mut store, h.as_ref().unwrap(), &private, 210);
    let published = j
        .artifact
        .record()
        .entries
        .iter()
        .map(|e| e.snapshot.key.identity.clone())
        .collect();
    drop((attempt, store));
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(pair_rows(&store), found, "{order:?}: after a mount");
    (found, keys, published)
}

/// The kept copies' identities: each half's lineage derived from its
/// identity and the content that the copy holds (`titles`, the layout).
fn kept_keys(keys: &[Key], titles: [&str; 2], layout: Option<&str>) -> [Key; 2] {
    [0, 1].map(|n| {
        let signature = crate::data::pin_settlement::copy_signature(
            (titles[n], &url(n)),
            Some((titles[1 - n], &url(1 - n))),
            layout,
        );
        let lineage = r::kept_copy_lineage(&keys[n], &signature);
        Key::new(lineage.as_str().into(), keys[n].owner().clone()).unwrap()
    })
}

/// Asserts a kept pair's outcome: the identity rows hold `account` with
/// `layouts[0]`, the kept rows `kept` with `layouts[1]` at the identities
/// that `kept_keys` derives (each pair linked to itself), and the next
/// publication carries the kept copies and the identities `edited` (this
/// device's version published there as an edit).
fn assert_pair(
    order: Order,
    (rows, keys, published): &KeptPair,
    account: [&str; 2],
    kept: [&str; 2],
    layouts: [Option<&str>; 2],
    edited: &[usize],
) {
    let kept_at = kept_keys(keys, kept, layouts[1]);
    let mut expected: PairRows = Vec::new();
    for (pair, at, layout) in [
        (account, [&keys[0], &keys[1]], layouts[0]),
        (kept, [&kept_at[0], &kept_at[1]], layouts[1]),
    ] {
        for n in 0..2 {
            expected.push((
                pair[n].into(),
                url(n),
                layout.map(str::to_owned),
                Some(pair[1 - n].into()),
                at[n].lineage().into(),
            ));
        }
    }
    expected.sort();
    assert_eq!(rows, &expected, "{order:?}");
    let mut publication: BTreeSet<Vec<u8>> = kept_at.iter().map(Key::encode).collect();
    publication.extend(edited.iter().map(|n| keys[*n].encode()));
    assert_eq!(published, &publication, "{order:?}");
}

/// M5 slice S6j8 (the coordinator's ruling; the owner's rule "合成一个" read
/// per Pin): `Left` changed on both sides, `Right` only on the account's
/// side. In every order of arrival the account's pair stands at its
/// identities and the kept pair is (`Left`, `RightOnC`): the half that only
/// the account changed holds the account's version in the kept pair too,
/// with the same kept identities and the same publication. Before S6j8 one
/// page kept (`Left`, `Right`) while the right half's copy arriving first
/// gave (`Left`, `RightOnC`) (S4 settled it alone, S6j6 copied its row): two
/// contents and two pairs of identities, so devices did not converge.
#[test]
fn a_kept_pair_whose_half_only_the_account_changed_is_the_same_in_every_order() {
    for order in ORDERS {
        let outcome = kept_pair(order, "Right", "RightOnC", "vertical", None);
        assert_pair(
            order,
            &outcome,
            ["OnC", "RightOnC"],
            ["Left", "RightOnC"],
            [None, None],
            &[],
        );
    }
}

/// The half that only this device changed (`Right`; the account kept
/// `RightBase`): it is this device's version in the kept pair and, by S4,
/// at its identity too, published there as an edit. Before S6j8 the
/// account's version stood at its identity when both copies came in one
/// case. Slice S6j9: with the right half's copy first, S4 settles it alone
/// and its row then holds this device's version, not published; the left
/// half's case copies it with the pair all the same (`peer_settled`), so the
/// three orders end alike, also with a mount between the pages. Before S6j9
/// that order left the case open for good: the case waited for the
/// publication of the right half, which an open case's footprint refuses.
#[test]
fn a_kept_pair_whose_half_only_this_device_changed_is_this_devices_at_its_identity() {
    for order in ORDERS {
        for remount in [false, true] {
            let outcome =
                kept_pair_mounting(order, "RightBase", "RightBase", "vertical", None, remount);
            assert_pair(
                order,
                &outcome,
                ["OnC", "Right"],
                ["Left", "Right"],
                [None, None],
                &[1],
            );
        }
    }
}

/// Slice S6j9, the same for the layout: this device gave its pair the
/// layout `horizontal` and renamed `Left`; the account renamed `Left`
/// (`OnC`) and left `Right` as it was. So `Right` changed only here, in its
/// layout. In every order, also with a mount between the pages, the kept
/// pair (`Left`, `Right`) has this device's layout, `Right` keeps it at its
/// identity (published there as an edit) and the account's `OnC` lands as it
/// arrived.
#[test]
fn a_kept_pair_whose_layout_only_this_device_changed_ends_alike_in_every_order() {
    for order in ORDERS {
        for remount in [false, true] {
            let (rows, keys, published) =
                kept_pair_mounting(order, "Right", "Right", "horizontal", None, remount);
            let kept_at = kept_keys(&keys, ["Left", "Right"], Some("horizontal"));
            let horizontal = Some("horizontal".to_owned());
            let mut expected: PairRows = vec![
                (
                    "OnC".into(),
                    url(0),
                    None,
                    Some("Right".into()),
                    keys[0].lineage().into(),
                ),
                (
                    "Right".into(),
                    url(1),
                    horizontal.clone(),
                    Some("OnC".into()),
                    keys[1].lineage().into(),
                ),
                (
                    "Left".into(),
                    url(0),
                    horizontal.clone(),
                    Some("Right".into()),
                    kept_at[0].lineage().into(),
                ),
                (
                    "Right".into(),
                    url(1),
                    horizontal.clone(),
                    Some("Left".into()),
                    kept_at[1].lineage().into(),
                ),
            ];
            expected.sort();
            assert_eq!(rows, expected, "{order:?} {remount}");
            let mut publication: BTreeSet<Vec<u8>> = kept_at.iter().map(Key::encode).collect();
            publication.insert(keys[1].encode());
            assert_eq!(published, publication, "{order:?} {remount}");
        }
    }
}

/// A kept pair whose right half is already associated: the rows `Left` and
/// `Right` hold seeds titled `Base` and `Right`, and the account's copy of
/// the right half (`Right`) has arrived alone and was matched.
struct Associated {
    ids: Vec<LocalTabId>,
    keys: Vec<Key>,
    private: DevicePrivateKey,
    proof: DeviceAuthorization,
    /// The round of the right half's page, still open.
    round: sync::Handle,
}
fn associated_right(store: &mut Store<'_, '_>) -> Associated {
    let (ids, keys, private, proof) = pair_store(store);
    for (n, base) in ["Base", "Right"].iter().enumerate() {
        let seed = phi_core::pin_identity::Seed::new(copy_in_pair(
            keys[n].lineage(),
            keys[1 - n].lineage(),
            base,
            &url(n),
            1,
        ))
        .unwrap();
        store
            .db
            .execute(
                "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
                params![crate::values::PinSeedValue(seed), ids[n].as_str()],
            )
            .unwrap();
    }
    let right = half_copy(keys[1].lineage(), keys[0].lineage(), "Right", &url(1), None);
    let round = drain(store, &private, &proof, &[arrival(1, &right)]);
    assert_eq!(statuses(store), [5]);
    Associated {
        ids,
        keys,
        private,
        proof,
        round,
    }
}
fn renames(store: &mut Store<'_, '_>, row: &LocalTabId, title: &str, operation: u8) {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: row.clone(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            title: Some(title.into()),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}
fn identities(j: &journal::Journal) -> BTreeSet<Vec<u8>> {
    j.artifact
        .record()
        .entries
        .iter()
        .map(|e| e.snapshot.key.identity.clone())
        .collect()
}

/// Slice S6j9, a peer whose cursor owes a publication (its pending
/// outbound payload is set): the right half is associated and the user
/// renamed it (`Right3`). The left half's copy then arrives renamed by the
/// account (`OnC`) while this device renamed it too. The case settles: the
/// kept pair is (`Left`, `Right3`), the account's `OnC` lands, `Right3`
/// stays at the right identity, and the next publication carries the kept
/// copies and the owed edit at that identity. Before S6j9 a cursor that
/// owed left the case open. The owed payload is written by the test: an
/// acknowledgement sets it when it finds a later local change, and no flow
/// was found that leaves the other half unclaimed then (the publication
/// that carries the peer's edit also carries the other half's first
/// publication, which claims it).
#[test]
fn a_peer_that_owes_an_edit_is_copied_with_its_pair_and_published_after() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let a = associated_right(&mut store);
    renames(&mut store, &a.ids[1], "Right3", 233);
    let owed = copy_in_pair(
        a.keys[1].lineage(),
        a.keys[0].lineage(),
        "Right3",
        &url(1),
        400,
    );
    assert_eq!(
        store
            .db
            .execute(
                "UPDATE entity_cursors SET pending_outbound=? WHERE kind=4 AND identity=?",
                params![owed, a.keys[1].encode()],
            )
            .unwrap(),
        1
    );
    let left = half_copy(
        a.keys[0].lineage(),
        a.keys[1].lineage(),
        "OnC",
        &url(0),
        None,
    );
    let h = drain(&mut store, &a.private, &a.proof, &[arrival(1, &left)]);
    assert_eq!(open_cases(&store), 0);
    assert_eq!(held(&store), 0);
    assert_eq!(titles(&store), ["Left", "OnC", "Right3", "Right3"]);
    let (attempt, j) = issue(&mut store, &h, &a.private, 220);
    let kept_at = kept_keys(&a.keys, ["Left", "Right3"], None);
    let mut publication: BTreeSet<Vec<u8>> = kept_at.iter().map(Key::encode).collect();
    publication.insert(a.keys[1].encode());
    assert_eq!(identities(&j), publication);
    drop((attempt, store));
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(titles(&store), ["Left", "OnC", "Right3", "Right3"]);
    assert_eq!(open_cases(&store), 0);
}

/// Slice S6j9, a peer whose request is in flight with no answer known: the
/// right half's edit (`Right2`) was sent and the answer was lost. The left
/// half's copy then stages no case and stays held (the cursor of a Pin with
/// an uncertain request is no settled image and is not captured, as M4
/// accepted), so nothing is decided, also after another mount. S6j9 does
/// not change that. (What follows the answer is M4's witness
/// `pin_cursor_dependency_waits_for_an_actual_uncertain_request_to_settle`:
/// the next page stages the case with the cursor of the answer. Here the
/// request that carries the right half's edit also carries the left half's
/// first publication, which claims it, so the left half's copy is no longer
/// the case of this slice after the answer.)
#[test]
fn a_peer_with_an_uncertain_request_stages_no_case() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let a = associated_right(&mut store);
    renames(&mut store, &a.ids[1], "Right2", 232);
    let (_, sent) = issue(&mut store, &a.round, &a.private, 210);
    assert!(identities(&sent).contains(&a.keys[1].encode()));
    let left = half_copy(
        a.keys[0].lineage(),
        a.keys[1].lineage(),
        "OnC",
        &url(0),
        None,
    );
    for page in [vec![arrival(1, &left)], Vec::new()] {
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &a.private);
        drain(&mut store, &a.private, &proof, &page);
        assert_eq!(titles(&store), ["Left", "Right2"], "nothing decided");
        assert_eq!(open_cases(&store), 0, "no case while uncertain");
        assert_eq!(held(&store), 1, "the copy is held");
    }
}

/// The layout of a kept pair follows the same reading. Changed by this
/// device only (`horizontal` here; the seeds and the account have the
/// default): the kept pair has this device's layout, and its right half
/// (the layout changed here, the title there) changed on both sides, so it
/// is this device's. Changed by the account only (`horizontal` there): the
/// kept pair takes the account's layout, as the account's pair does.
#[test]
fn the_layout_of_a_kept_pair_is_the_side_that_changed_it() {
    for order in ORDERS {
        let outcome = kept_pair(order, "Right", "RightOnC", "horizontal", None);
        assert_pair(
            order,
            &outcome,
            ["OnC", "RightOnC"],
            ["Left", "Right"],
            [None, Some("horizontal")],
            &[],
        );
        let outcome = kept_pair(order, "Right", "RightOnC", "vertical", Some("horizontal"));
        assert_pair(
            order,
            &outcome,
            ["OnC", "RightOnC"],
            ["Left", "RightOnC"],
            [Some("horizontal"), Some("horizontal")],
            &[],
        );
    }
}

/// A settlement that a build before S6j8 recorded (`Rule::OneSide`: the kept
/// pair with this device's content in both halves) is an honest record of
/// that build: `kept_pair` mounts it under the current rule, which retries
/// the check under the former one, and its rows stay as that build made
/// them.
#[test]
fn a_kept_pair_recorded_before_s6j8_still_mounts() {
    crate::data::tests::FORMER_KEPT_CONTENT.with(|c| c.set(true));
    let outcome = std::panic::catch_unwind(|| {
        kept_pair(Order::OnePage, "Right", "RightOnC", "vertical", None)
    });
    crate::data::tests::FORMER_KEPT_CONTENT.with(|c| c.set(false));
    assert_pair(
        Order::OnePage,
        &outcome.unwrap(),
        ["OnC", "RightOnC"],
        ["Left", "Right"],
        [None, None],
        &[],
    );
}

/// M5 slice S6j10 (the coordinator's ruling on the implementer's design): a
/// second device meets the copies of a pair that another device already kept
/// apart. This device kept the pair (`Left`, `Right`) with seeds `Base` and
/// `RightBase`; the account holds `OnC` at the left identity, `Right` at the
/// right one (the other device's edit, equal to this device's row), and the
/// other device's kept pair (`Left`, `Right`) at the identities that
/// `kept_keys` derives, which are this device's kept identities too. Its
/// copies come after the account's Pins (ranks `x` and `y`, as a
/// settlement's copies are placed at the end), so their landing moves no row
/// here.
struct SecondDevice {
    keys: Vec<Key>,
    kept: [Key; 2],
    /// `OnC` at L, `Right` at R, the kept copies at L' and R'.
    copies: [Vec<u8>; 4],
}
const COPY_NAMES: [&str; 4] = ["L", "R", "L'", "R'"];

/// `raw` with the synced rank `rank` (stamp 0).
fn with_rank(raw: Vec<u8>, rank: &str) -> Vec<u8> {
    use phi_core::wire::{EntityKind, PhiEntity, SettingValue};
    let mut entity = PhiEntity::decode(&raw).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.rank = Some(SettingValue::string(rank, 0));
    entity.encode()
}

/// `raw` with `change` applied.
fn changed(raw: &[u8], change: impl FnOnce(&mut phi_core::wire::PinTabEntity)) -> Vec<u8> {
    use phi_core::wire::{EntityKind, PhiEntity};
    let mut entity = PhiEntity::decode(raw).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    change(pin);
    entity.encode()
}

/// The account's death of `key` at `version`.
fn death_of(key: &Key, version: u64) -> Vec<u8> {
    let pin = phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Pin,
        identity: key.encode(),
    };
    entity(&pin.tag().unwrap(), version, true, &[])
}

fn second_device(
    store: &mut Store<'_, '_>,
    kept_layout: Option<&str>,
) -> (SecondDevice, DevicePrivateKey, DeviceAuthorization) {
    let (ids, keys, private, proof) = pair_store(store);
    for (n, base) in ["Base", "RightBase"].iter().enumerate() {
        let seed = phi_core::pin_identity::Seed::new(copy_in_pair(
            keys[n].lineage(),
            keys[1 - n].lineage(),
            base,
            &url(n),
            1,
        ))
        .unwrap();
        store
            .db
            .execute(
                "UPDATE tab_rows SET pin_projection_seed=?,layout=? WHERE local_id=?",
                params![
                    crate::values::PinSeedValue(seed),
                    "vertical",
                    ids[n].as_str()
                ],
            )
            .unwrap();
    }
    let kept = kept_keys(&keys, ["Left", "Right"], None);
    let rank_of = |id: &LocalTabId| -> Vec<u8> {
        store
            .db
            .query_row(
                "SELECT rank FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| r.get(0),
            )
            .unwrap()
    };
    // The fixture's rows hold the ranks `V` and `k` (stamp 0 here).
    assert_eq!(rank_of(&ids[1]), [1, 26, 1, b'k']);
    let copies = [
        half_copy(keys[0].lineage(), keys[1].lineage(), "OnC", &url(0), None),
        with_rank(
            half_copy(keys[1].lineage(), keys[0].lineage(), "Right", &url(1), None),
            "k",
        ),
        with_rank(
            half_copy(
                kept[0].lineage(),
                kept[1].lineage(),
                "Left",
                &url(0),
                kept_layout,
            ),
            "x",
        ),
        with_rank(
            half_copy(
                kept[1].lineage(),
                kept[0].lineage(),
                "Right",
                &url(1),
                kept_layout,
            ),
            "y",
        ),
    ];
    (SecondDevice { keys, kept, copies }, private, proof)
}

/// Every order of `n` items.
fn orders(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for shorter in orders(n - 1) {
        for at in 0..=shorter.len() {
            let mut order = shorter.clone();
            order.insert(at, n - 1);
            out.push(order);
        }
    }
    out
}

/// The account's pair (`OnC`, `Right`) at its identities and one kept pair
/// (`Left`, `Right`) at `kept`.
fn two_pairs(d: &SecondDevice) -> PairRows {
    let mut expected: PairRows = Vec::new();
    for (pair, at) in [
        (["OnC", "Right"], [&d.keys[0], &d.keys[1]]),
        (["Left", "Right"], [&d.kept[0], &d.kept[1]]),
    ] {
        for n in 0..2 {
            expected.push((
                pair[n].into(),
                url(n),
                None,
                Some(pair[1 - n].into()),
                at[n].lineage().into(),
            ));
        }
    }
    expected.sort();
    expected
}

/// Slice S6j10: in every order of the four copies on pages of one, also with
/// a mount between the pages and with the other device's copies stating an
/// empty layout, this device ends with the account's pair and one kept pair
/// at the identities both devices derive: nothing doubled, no open case,
/// nothing held. Before S6j10 the orders in which exactly one of the other
/// device's kept copies landed before the page that settles this device's
/// case and the other after it (8 of the 24) minted the half whose identity
/// was taken at a lineage of this store (`plan_minting`'s fallback), and the
/// later copy met this device's copy as a case of three contributions that
/// stayed open; now the case waits for the partner's copy
/// (`kept_partner_pending`).
#[test]
fn a_pair_that_another_device_kept_apart_too_ends_alike_in_every_order() {
    for (kept_layout, remounts) in [(None, &[false, true][..]), (Some(""), &[false][..])] {
        for remount in remounts {
            for order in orders(4) {
                let ctx = format!(
                    "{:?} layout {kept_layout:?} remount {remount}",
                    order.iter().map(|i| COPY_NAMES[*i]).collect::<Vec<_>>()
                );
                let f = Fixture::new();
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let (d, private, mut proof) = second_device(&mut store, kept_layout);
                for (n, i) in order.iter().enumerate() {
                    if *remount && n > 0 {
                        drop(store);
                        store = Store::open(&mut control, &f.path).unwrap();
                        proof = fresh(&mut store, &private);
                    }
                    drain(&mut store, &private, &proof, &[arrival(1, &d.copies[*i])]);
                }
                assert_eq!(open_cases(&store), 0, "{ctx}");
                assert_eq!(held(&store), 0, "{ctx}");
                assert_eq!(pair_rows(&store), two_pairs(&d), "{ctx}");
                drop(store);
                let store = Store::open(&mut control, &f.path).unwrap();
                assert_eq!(pair_rows(&store), two_pairs(&d), "{ctx}: after a mount");
            }
        }
    }
}

/// Runs `pages` on a second device's store and returns the end state: open
/// cases, held copies and rows, after a mount.
fn second_device_pages(
    pages: impl FnOnce(&SecondDevice) -> Vec<Vec<Vec<u8>>>,
) -> (SecondDevice, usize, usize, PairRows) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (d, private, proof) = second_device(&mut store, None);
    for page in pages(&d) {
        drain(&mut store, &private, &proof, &page);
    }
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    let end = (open_cases(&store), held(&store), pair_rows(&store));
    (d, end.0, end.1, end.2)
}

/// The rows' titles with their partners' titles and whether each stands at
/// one of `keys` (the account's identities or the kept ones derived by
/// both devices) or at a lineage of this store.
fn shape(rows: &PairRows, keys: &[&Key]) -> Vec<(String, Option<String>, bool)> {
    let mut out: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.0.clone(),
                r.3.clone(),
                keys.iter().any(|k| k.lineage() == r.4),
            )
        })
        .collect();
    out.sort();
    out
}

/// Slice S6j10, where the wait ends without the partner's copy (witnessed
/// residuals; the coordinator's ruling asked for them, nothing is corrected
/// here). The other device's `R'` lands alone, then `R` makes this device's
/// case wait for `L'`.
///
/// - The other device unpinned `L'`: `R'` arrives again with no partner and
///   `L'` dies. The wait of `R'` ends, the case settles by the fallback: this
///   device's kept pair stands at lineages of this store (`L'` is the
///   identity of a death, `R'` is taken), beside the account's pair and the
///   other device's `R'`, now a solo: five Pins, nothing lost, the kept
///   content twice.
/// - A death of `L'` alone (`R'` still names it): `L'` never landed here, so
///   its death leaves nothing that ends the wait of `R'`, and the case stays
///   open, holding this device's pair and the account's copies of it, until
///   a cleanup. Without the wait the case settled first and the page of the
///   death then failed (`UnsupportedState`).
#[test]
fn a_wait_for_a_kept_copy_that_ends_without_it() {
    let unpinned = second_device_pages(|d| {
        vec![
            vec![arrival(1, &d.copies[0])],
            vec![arrival(1, &d.copies[3])],
            vec![arrival(1, &d.copies[1])],
            vec![
                arrival(
                    2,
                    &changed(&d.copies[3], |p| {
                        p.split_partner_uuid = Some(phi_core::wire::SettingValue::string("", 500));
                    }),
                ),
                death_of(&d.kept[0], 2),
            ],
        ]
    });
    let (d, cases, held, rows) = &unpinned;
    assert_eq!((*cases, *held), (0, 0));
    let s = |t: &str| t.to_owned();
    assert_eq!(
        shape(rows, &[&d.keys[0], &d.keys[1], &d.kept[1]]),
        [
            (s("Left"), Some(s("Right")), false),
            (s("OnC"), Some(s("Right")), true),
            (s("Right"), None, true),
            (s("Right"), Some(s("Left")), false),
            (s("Right"), Some(s("OnC")), true),
        ]
    );
    let alone = second_device_pages(|d| {
        vec![
            vec![arrival(1, &d.copies[0])],
            vec![arrival(1, &d.copies[3])],
            vec![arrival(1, &d.copies[1])],
            vec![death_of(&d.kept[0], 2)],
        ]
    });
    let (d, cases, held, rows) = &alone;
    assert_eq!((*cases, *held), (1, 2), "the case waits on");
    assert_eq!(
        shape(rows, &[&d.keys[0], &d.keys[1], &d.kept[1]]),
        [
            (s("Left"), Some(s("Right")), true),
            (s("Right"), None, true),
            (s("Right"), Some(s("Left")), true),
        ]
    );
}

/// Slice S6j13 (the coordinator's ruling on the implementer's reading): the
/// other device's landed copy no longer holds the copy's content: its `R'`
/// was renamed on the account (`Other`) before this device's case waits, while
/// it waits, or with every copy on one page. The kept copy's identity was
/// derived from the content it was made with, so the row there began as this
/// device's kept content and `Other` is a later change of that Pin on the
/// account: the case waits for `L'` by identity (`kept_partner_pending`), the
/// copies count as present when they are linked (`kept_copies_present`), and
/// this device ends with the account's pair and the kept pair (`Left`,
/// `Other`) at the identities both devices derive, as the other device has
/// them: four Pins, no case. Before S6j13 (slice S6j10's residual) the case
/// settled by the fallback and `L'` later staged a case of three
/// contributions that stayed open until a cleanup.
#[test]
fn a_landed_copy_renamed_on_the_account_is_the_kept_pair() {
    let s = |t: &str| t.to_owned();
    for variant in ["before", "while", "one page"] {
        let renamed = |d: &SecondDevice| {
            arrival(
                2,
                &changed(&d.copies[3], |p| {
                    p.title = Some(phi_core::wire::SettingValue::string("Other", 500));
                }),
            )
        };
        let (d, cases, held, rows) = second_device_pages(|d| match variant {
            "before" => vec![
                vec![arrival(1, &d.copies[0])],
                vec![renamed(d)],
                vec![arrival(1, &d.copies[1])],
                vec![arrival(1, &d.copies[2])],
            ],
            "while" => vec![
                vec![arrival(1, &d.copies[0])],
                vec![arrival(1, &d.copies[3])],
                vec![arrival(1, &d.copies[1])],
                vec![renamed(d)],
                vec![arrival(1, &d.copies[2])],
            ],
            _ => vec![vec![
                arrival(1, &d.copies[0]),
                arrival(1, &d.copies[1]),
                arrival(1, &d.copies[2]),
                renamed(d),
            ]],
        });
        assert_eq!((cases, held), (0, 0), "{variant}");
        assert_eq!(
            shape(&rows, &[&d.keys[0], &d.keys[1], &d.kept[0], &d.kept[1]]),
            [
                (s("Left"), Some(s("Other")), true),
                (s("OnC"), Some(s("Right")), true),
                (s("Other"), Some(s("Left")), true),
                (s("Right"), Some(s("OnC")), true),
            ],
            "{variant}"
        );
    }
}

/// Slice S6j13: the other device's kept pair got the layout `horizontal` on
/// the account after it was kept. The copies count as present by identity:
/// one page and pages of one, this device ends with the account's pair and the
/// kept pair with the account's layout at the derived identities.
#[test]
fn a_kept_pair_relaid_out_on_the_account_is_the_kept_pair() {
    for one_page in [false, true] {
        let laid = |raw: &[u8]| {
            arrival(
                2,
                &changed(raw, |p| {
                    p.split_layout = Some(phi_core::wire::SettingValue::string("horizontal", 500));
                }),
            )
        };
        let (d, cases, held, rows) = second_device_pages(|d| {
            let all = vec![
                arrival(1, &d.copies[0]),
                laid(&d.copies[3]),
                arrival(1, &d.copies[1]),
                laid(&d.copies[2]),
            ];
            if one_page {
                vec![all]
            } else {
                all.into_iter().map(|a| vec![a]).collect()
            }
        });
        assert_eq!((cases, held), (0, 0), "{one_page}");
        let mut expected = two_pairs(&d);
        for row in expected.iter_mut() {
            if row.4 == d.kept[0].lineage() || row.4 == d.kept[1].lineage() {
                row.2 = Some("horizontal".into());
            }
        }
        expected.sort();
        assert_eq!(rows, expected, "{one_page}");
    }
}

/// Slices S6j13 and S6j14: the other device's kept copy `R'` was re-paired on
/// the account with a new Pin `Z` (`Zed`), so `L'` is a solo there. `L'` is
/// not linked as a half, so the kept copies are not present, nothing is
/// archived and nothing waits. Since S6j14 the fallback is whole: when either
/// kept identity is taken as this device settles, both copies are minted at
/// lineages of this store. One page and every order of the five copies on
/// pages of one (120):
///
/// - 100 orders (and one page): the account's pair, `L'` alone, (`Right`,
///   `Zed`) and this device's kept pair at lineages of its own; no case.
///   Before S6j14 only 60: in 40 the settlement minted one half at a free kept
///   identity whose copy arrived later, a case open until a cleanup.
/// - 12 orders (residual, unchanged by S6j14): `R'` arrives after `Zed` with
///   this device's case already settled; `Zed`'s copy stays held and `R'` a
///   solo.
/// - 8 orders (residual, unchanged): this device settles before any kept
///   identity is taken and mints both copies at them; the other device's
///   copies then meet them as a case that stays open (the family of the
///   deferred seed residual, slice S6j13).
#[test]
fn a_kept_copy_re_paired_on_the_account_leaves_the_fallback() {
    let s = |t: &str| t.to_owned();
    let z = "5e1f0000-0000-4000-8000-0000000000ed";
    let good = [
        (s("Left"), None, true),
        (s("Left"), Some(s("Right")), false),
        (s("OnC"), Some(s("Right")), true),
        (s("Right"), Some(s("Left")), false),
        (s("Right"), Some(s("OnC")), true),
        (s("Right"), Some(s("Zed")), true),
        (s("Zed"), Some(s("Right")), false),
    ];
    let mut runs: Vec<Option<Vec<usize>>> = vec![None];
    runs.extend(orders(5).into_iter().map(Some));
    let mut counts = [0usize; 3];
    for order in runs {
        let (d, cases, held, rows) = second_device_pages(|d| {
            let solo = changed(&d.copies[2], |p| {
                p.split_partner_uuid = Some(phi_core::wire::SettingValue::string("", 500));
            });
            let re_paired = changed(&d.copies[3], |p| {
                p.split_partner_uuid = Some(phi_core::wire::SettingValue::string(z, 500));
            });
            let zed = with_rank(
                copy_in_pair(z, d.kept[1].lineage(), "Zed", &url(9), 500),
                "z",
            );
            let all = [
                arrival(1, &d.copies[0]),
                arrival(2, &re_paired),
                arrival(1, &zed),
                arrival(1, &d.copies[1]),
                arrival(2, &solo),
            ];
            match &order {
                None => vec![all.to_vec()],
                Some(order) => order.iter().map(|i| vec![all[*i].clone()]).collect(),
            }
        });
        let found = shape(&rows, &[&d.keys[0], &d.keys[1], &d.kept[0], &d.kept[1]]);
        match (cases, held) {
            (0, 0) => {
                assert_eq!(found, good, "{order:?}");
                counts[0] += 1;
            }
            (0, 1) => counts[1] += 1,
            (1, 2) => counts[2] += 1,
            other => panic!("{order:?}: {other:?} {found:?}"),
        }
        assert!(order.is_some() || (cases, held) == (0, 0), "one page");
    }
    assert_eq!(counts, [101, 12, 8]);
}

/// M5 slice S6j11 (the coordinator's ruling on the implementer's finding): a
/// Pin of the account that lands between the halves of a pair whose case is
/// open moves the second half (its place and revision). The kept pair
/// (`Left`, `Right`, seeds `Base` and `Right`) meets the account's `OnC` on
/// the first page (a case that waits for the right half's copy), then a new
/// Pin `Mid` ranked between the halves, then the right half's copy
/// `RightOnC`, which refreshes the case: the account's pair, the kept pair and
/// `Mid`, no case, nothing held, also with a mount between the pages. Before
/// S6j11 the refresh was refused (`complete_successor` compared the moved
/// source exactly) and `RightOnC` stayed held for good. The other order of
/// the halves' copies does not refresh a case (the right half's copy settles
/// alone first, slice S6j6).
#[test]
fn a_pin_that_lands_between_the_halves_of_a_pair_with_an_open_case_moves_it_and_the_case_settles() {
    for remount in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (ids, keys, private, mut proof) = pair_store(&mut store);
        for (n, base) in ["Base", "Right"].iter().enumerate() {
            let seed = phi_core::pin_identity::Seed::new(copy_in_pair(
                keys[n].lineage(),
                keys[1 - n].lineage(),
                base,
                &url(n),
                1,
            ))
            .unwrap();
            store
                .db
                .execute(
                    "UPDATE tab_rows SET pin_projection_seed=?,layout=? WHERE local_id=?",
                    params![
                        crate::values::PinSeedValue(seed),
                        "vertical",
                        ids[n].as_str()
                    ],
                )
                .unwrap();
        }
        let place = |store: &Store<'_, '_>| -> (i64, i64) {
            store
                .db
                .query_row(
                    "SELECT local_index,revision FROM tab_rows WHERE local_id=?",
                    [ids[1].as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap()
        };
        // The rows hold the ranks `V` and `k`; `c` sorts between them.
        let mid = with_rank(
            copy_in_pair(
                "5e1f0000-0000-4000-8000-00000000c0de",
                "",
                "Mid",
                &url(7),
                300,
            ),
            "c",
        );
        let pages = [
            half_copy(keys[0].lineage(), keys[1].lineage(), "OnC", &url(0), None),
            mid,
            with_rank(
                half_copy(
                    keys[1].lineage(),
                    keys[0].lineage(),
                    "RightOnC",
                    &url(1),
                    None,
                ),
                "k",
            ),
        ];
        let mut moved = None;
        for (n, raw) in pages.iter().enumerate() {
            if remount && n > 0 {
                drop(store);
                store = Store::open(&mut control, &f.path).unwrap();
                proof = fresh(&mut store, &private);
            }
            let before = place(&store);
            drain(&mut store, &private, &proof, &[arrival(1, raw)]);
            if n == 1 {
                moved = Some((before, place(&store)));
            }
        }
        let (before, after) = moved.unwrap();
        assert!(
            after.0 > before.0 && after.1 > before.1,
            "{remount}: Mid moved the right half: {before:?} -> {after:?}"
        );
        assert_eq!(open_cases(&store), 0, "{remount}");
        assert_eq!(held(&store), 0, "{remount}");
        let kept = kept_keys(&keys, ["Left", "RightOnC"], None);
        let mut expected: PairRows = vec![(
            "Mid".into(),
            url(7),
            None,
            None,
            "5e1f0000-0000-4000-8000-00000000c0de".into(),
        )];
        for (pair, at) in [
            (["OnC", "RightOnC"], [&keys[0], &keys[1]]),
            (["Left", "RightOnC"], [&kept[0], &kept[1]]),
        ] {
            for n in 0..2 {
                expected.push((
                    pair[n].into(),
                    url(n),
                    None,
                    Some(pair[1 - n].into()),
                    at[n].lineage().into(),
                ));
            }
        }
        expected.sort();
        assert_eq!(pair_rows(&store), expected, "{remount}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(pair_rows(&store), expected, "{remount}: after a mount");
    }
}

/// A kept unit of `titles` (layout `grid`) whose first member changed on both
/// sides (seed `Base`, the account's `Account`), met by the account's unit
/// (copies `a0..`) and by another device's copies of the same kept unit
/// (`k0..`, at the identities that every device derives,
/// `unit_copy_signature`), on pages of one in `order` (indices into the
/// account's copies, then the kept ones). Returns the open cases, the units
/// and the solos, after a mount.
type UnitEnd = (usize, Vec<(Vec<String>, Option<String>)>, Vec<String>);
fn kept_unit_pages(titles: &[&str], order: &[usize], remount: bool) -> UnitEnd {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let u = unit_store(&mut store, titles, "grid");
    let mut proof = u.proof.clone();
    for (n, title) in titles.iter().enumerate() {
        let was = if n == 0 { "Base" } else { title };
        let base = phi_core::pin_identity::Seed::new(member_copy(
            &u.lineages[n],
            &u.lineages,
            was,
            &url(n),
            1,
            Some("grid"),
        ))
        .unwrap();
        store
            .db
            .execute(
                "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
                params![crate::values::PinSeedValue(base), u.ids[n].as_str()],
            )
            .unwrap();
    }
    let contents: Vec<(String, String)> = titles
        .iter()
        .enumerate()
        .map(|(n, t)| ((*t).to_owned(), url(n)))
        .collect();
    let contents: Vec<(&str, &str)> = contents
        .iter()
        .map(|(t, u)| (t.as_str(), u.as_str()))
        .collect();
    let kept: Vec<String> = u
        .keys
        .iter()
        .enumerate()
        .map(|(n, key)| {
            let signature =
                crate::data::pin_settlement::unit_copy_signature(n as u8, &contents, Some("grid"));
            r::kept_copy_lineage(key, &signature).as_str().to_owned()
        })
        .collect();
    let mut raws: Vec<Vec<u8>> = titles
        .iter()
        .enumerate()
        .map(|(n, t)| {
            let arrived = if n == 0 { "Account" } else { t };
            member_copy(
                &u.lineages[n],
                &u.lineages,
                arrived,
                &url(n),
                300,
                Some("grid"),
            )
        })
        .collect();
    for (n, t) in titles.iter().enumerate() {
        raws.push(member_copy(&kept[n], &kept, t, &url(n), 300, Some("grid")));
    }
    for (n, i) in order.iter().enumerate() {
        if remount && n > 0 {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            proof = fresh(&mut store, &u.private);
        }
        drain(&mut store, &u.private, &proof, &[arrival(1, &raws[*i])]);
    }
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    (open_cases(&store), units(&store), solos(&store))
}

/// Every interleaving of `a` items in order with `b` items in order: the
/// positions of the second kind.
fn interleavings(a: usize, b: usize) -> Vec<Vec<bool>> {
    if a == 0 || b == 0 {
        return vec![vec![b > 0; a + b]];
    }
    let mut out = Vec::new();
    for mut rest in interleavings(a - 1, b) {
        rest.insert(0, false);
        out.push(rest);
    }
    for mut rest in interleavings(a, b - 1) {
        rest.insert(0, true);
        out.push(rest);
    }
    out
}

/// M5 slice S6j12 (the coordinator's ruling on the implementer's design): the
/// wait of slice S6j10 on the group path. Another device kept the same unit
/// apart; its member copies land as solos whose stated entity lists the
/// unit's members (`listed_units` forms the unit when the last one is there).
/// In every interleaving of the account's copies and the kept copies on
/// pages of one, for units of three and four panes (the kept copies in their
/// order and reversed), and with a mount between the pages, this device ends
/// with the account's unit and one kept unit, no case and no single Pin.
/// Before S6j12 the orders with a kept copy landed before the group settled
/// and another after it minted the landed members at lineages of this store
/// and left the later copies' cases open (4 of 6 orders probed).
#[test]
fn a_unit_that_another_device_kept_apart_too_ends_alike_in_every_order() {
    for titles in [&["A", "B", "C"][..], &["A", "B", "C", "D"][..]] {
        let n = titles.len();
        let mut account = vec!["Account".to_owned()];
        account.extend(titles[1..].iter().map(|t| (*t).to_owned()));
        let mut expected = vec![
            (strings(titles), Some("grid".to_owned())),
            (account, Some("grid".to_owned())),
        ];
        expected.sort();
        let mut runs = 0;
        for shape in interleavings(n, n) {
            let kept_orders: Vec<Vec<usize>> =
                vec![(n..2 * n).collect(), (n..2 * n).rev().collect()];
            for (k, kept_order) in kept_orders.iter().enumerate() {
                for remount in [false, true] {
                    if remount && k > 0 {
                        continue;
                    }
                    let (mut a, mut b) = (0..n, kept_order.iter());
                    let order: Vec<usize> = shape
                        .iter()
                        .map(|kept| {
                            if *kept {
                                *b.next().unwrap()
                            } else {
                                a.next().unwrap()
                            }
                        })
                        .collect();
                    let ctx = format!("{n} panes {order:?} remount {remount}");
                    let (cases, found, solo) = kept_unit_pages(titles, &order, remount);
                    assert_eq!(cases, 0, "{ctx}");
                    assert_eq!(found, expected, "{ctx}");
                    assert!(solo.is_empty(), "{ctx}: {solo:?}");
                    runs += 1;
                }
            }
        }
        assert_eq!(runs, [60, 210][n - 3]);
    }
}
