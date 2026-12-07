//! M5 slice S6j3 (the implementer's design under the coordinator's rulings,
//! after the owner's decisions of 2026-11-19 and 2026-11-25): while this
//! device was removed, another device paired a Pin that this device kept (a
//! half of its pair, or a solo) with a new Pin `Third`. Before S6j3 the page
//! staged no case (the kept Pin's copy names `Third`, which has no row,
//! cursor or history here), and the copies stayed held for good. Now `Third`
//! closes the component when its own copy is on the page and names back; the
//! case settles: only the account changed since the kept seeds → the account's
//! version, nothing published; this device changed too, or no seed → the
//! account's Pins stand and this device's pair (or solo) is kept apart whole.
//! The kept Pin waits for `Third`, whose held copy lands on the next page.
use super::*;

/// The stored partner wait of `key`'s cursor.
fn wait(store: &Store<'_, '_>, key: &Key) -> Option<Vec<u8>> {
    store
        .db
        .query_row(
            "SELECT pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| r.get(0),
        )
        .unwrap()
}

/// The split partner of the row `id` (its local ID).
fn partner_of(store: &Store<'_, '_>, id: &LocalTabId) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT split_partner FROM tab_rows WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}

/// The title of the row that `id`'s split partner is.
fn partner_title(store: &Store<'_, '_>, id: &LocalTabId) -> Option<String> {
    partner_of(store, id).map(|other| {
        store
            .db
            .query_row(
                "SELECT title FROM tab_rows WHERE local_id=?",
                [other],
                |r| r.get(0),
            )
            .unwrap()
    })
}

fn titles(store: &Store<'_, '_>) -> Vec<String> {
    let mut found: Vec<String> = store
        .db
        .prepare("SELECT title FROM tab_rows WHERE row_kind=3")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    found.sort();
    found
}

/// A paired App-scope store with unpublished Pins made in `batches`: a batch
/// of two titles is a pair of the layout `grid`, one title a solo. URLs are
/// `url(n)` in the order of the titles.
fn kept_store(store: &mut Store<'_, '_>, batches: &[&[&str]]) -> Pair {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(store, &private, &proof, &[]);
    claim_tests::settle_empty(store, &h, &private);
    let mut ids = Vec::new();
    for (b, titles) in batches.iter().enumerate() {
        let first = ids.len();
        let pair = titles.len() == 2;
        let request = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([231 + b as u8; 16]),
            expected_revision: None,
            command: Command::CreatePins(phi_core::pins::Create {
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                entries: titles
                    .iter()
                    .enumerate()
                    .map(|(n, title)| phi_core::pins::NewPin {
                        panes: Vec::new(),
                        title: (*title).into(),
                        url: phi_core::bookmarks::creation::UrlInput::Serialized(url(first + n)),
                        partner: pair.then_some(1 - n),
                        layout: pair.then(|| "grid".into()),
                    })
                    .collect(),
                index: None,
            }),
        };
        let Outcome::Created { ids: made, .. } =
            store.execute_at(store.token(), &request, date()).unwrap()
        else {
            panic!()
        };
        ids.extend(made);
    }
    let keys: Vec<Key> = ids.iter().map(|id| key(store, id)).collect();
    let lineages = keys.iter().map(|k| k.lineage().to_owned()).collect();
    Pair {
        ids,
        keys,
        lineages,
        private,
        proof,
    }
}

/// Seeds the row `n` with the copy both sides last held: `title`, `url(n)`,
/// in the pair with `partner` (`""`: a solo).
fn seed(store: &Store<'_, '_>, p: &Pair, n: usize, partner: &str, title: &str) {
    let base =
        phi_core::pin_identity::Seed::new(pair_copy(&p.lineages[n], partner, title, &url(n), 1))
            .unwrap();
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
            params![crate::values::PinSeedValue(base), p.ids[n].as_str()],
        )
        .unwrap();
}

/// The account's copy of the new Pin `Third`, paired with `partner`; it sorts
/// after the kept rows.
fn third(partner: &str) -> Vec<u8> {
    with_rank(&pair_copy(THIRD, partner, "Third", &url(9), 300), AFTER)
}

/// The order in which the account's copies come: all on one page, the new
/// Pin's copy on a later page than the kept Pins' copies, or on an earlier one.
#[derive(Clone, Copy, Debug)]
enum Order {
    OnePage,
    NewLater,
    NewEarlier,
}

/// Delivers `kept` (the kept Pins' copies) and `new` (the new Pin's) in
/// `order`, then one empty page; returns the last handle.
fn deliver(
    store: &mut Store<'_, '_>,
    p: &Pair,
    kept: &[Vec<u8>],
    new: &[u8],
    order: Order,
) -> sync::Handle {
    let mut all = kept.to_vec();
    all.push(new.to_vec());
    match order {
        Order::OnePage => {
            one_page(store, p, &all);
        }
        Order::NewLater => {
            one_page(store, p, kept);
            assert!(statuses(store).is_empty(), "no case without the new Pin");
            assert_eq!(held(store), kept.len());
            one_page(store, p, &[new.to_vec()]);
        }
        Order::NewEarlier => {
            one_page(store, p, &[new.to_vec()]);
            assert!(statuses(store).is_empty());
            assert_eq!(held(store), 1, "the new Pin's copy waits alone");
            one_page(store, p, kept);
        }
    }
    drain(store, &p.private, &p.proof, &[])
}

/// The flow of the slice: the account paired the kept pair's left half with
/// the new Pin `Third` and left the right half alone. Only the account changed
/// (the halves equal their seeds): the halves take the account's copies, the
/// left half waits for `Third` and is paired with it once `Third`'s held copy
/// lands on the next page; nothing is published. This device changed a half
/// too (the left half's seed differs), or never published its pair (no seed):
/// the same, and this device's pair is kept apart as a whole pair, which alone
/// is published. In every order of the copies; the settled case mounts.
#[test]
fn a_pair_whose_half_the_account_paired_with_a_new_pin_settles() {
    for variant in ["only the account changed", "changed here too", "no seed"] {
        for order in [Order::OnePage, Order::NewLater, Order::NewEarlier] {
            let ctx = format!("{variant}, {order:?}");
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let p = pair_store(&mut store);
            match variant {
                "only the account changed" => seeded(&store, &p, "Left"),
                "changed here too" => seeded(&store, &p, "Base"),
                _ => {}
            }
            let mut copies = repaired(&p);
            let new = copies.pop().unwrap();
            if let Order::OnePage = order {
                // Between the settling page and the next: the left half
                // waits for `Third`, whose copy is held alone.
                let mut all = copies.clone();
                all.push(new.clone());
                one_page(&mut store, &p, &all);
                assert_eq!(statuses(&store), [5], "{ctx}");
                assert_eq!(wait(&store, &p.keys[0]), Some(THIRD.into()), "{ctx}");
                assert_eq!(wait(&store, &p.keys[1]), None, "{ctx}");
                assert_eq!(partner_of(&store, &p.ids[0]), None, "{ctx}");
                assert_eq!(partner_of(&store, &p.ids[1]), None, "{ctx}");
                assert_eq!(held(&store), 1, "{ctx}: Third's copy");
            }
            let h = match order {
                Order::OnePage => drain(&mut store, &p.private, &p.proof, &[]),
                _ => deliver(&mut store, &p, &copies, &new, order),
            };
            assert_eq!(statuses(&store), [5], "{ctx}");
            assert_eq!(held(&store), 0, "{ctx}");
            for (n, key) in p.keys.iter().enumerate() {
                let (claim, server, reconciled, outbound) = cursor(&store, key);
                assert_eq!(claim.as_deref(), Some(p.ids[n].as_str()), "{ctx}");
                assert_eq!(server, copies[n], "{ctx}");
                assert_eq!(reconciled.as_deref(), Some(copies[n].as_slice()), "{ctx}");
                assert_eq!(outbound, None, "{ctx}");
                assert_eq!(wait(&store, key), None, "{ctx}: the wait completed");
            }
            assert_eq!(
                partner_title(&store, &p.ids[0]).as_deref(),
                Some("Third"),
                "{ctx}"
            );
            assert_eq!(partner_of(&store, &p.ids[1]), None, "{ctx}: Right solo");
            let only = variant == "only the account changed";
            if only {
                assert_eq!(titles(&store), ["Left", "Right", "Third"], "{ctx}");
                assert_eq!(
                    pairs(&store),
                    [("Left".to_owned(), "Third".to_owned())],
                    "{ctx}"
                );
            } else {
                assert_eq!(
                    titles(&store),
                    ["Left", "Left", "Right", "Right", "Third"],
                    "{ctx}"
                );
                assert_eq!(
                    pairs(&store),
                    [
                        ("Left".to_owned(), "Right".to_owned()),
                        ("Left".to_owned(), "Third".to_owned())
                    ],
                    "{ctx}: the kept pair beside the account's"
                );
            }
            let sent = published(&mut store, &h, &p, !only);
            if !only {
                let sent = sent.expect("the kept pair is published");
                assert_eq!(sent.len(), 2, "{ctx}: only the kept pair");
                assert!(
                    sent.iter().all(|k| !p.keys.iter().any(|m| &m.encode() == k)
                        && !k.windows(THIRD.len()).any(|w| w == THIRD.as_bytes())),
                    "{ctx}"
                );
            }
            let before = header(&store.db).unwrap();
            store.settle_pin_repairs().unwrap();
            assert_eq!(header(&store.db).unwrap(), before, "{ctx}: settled once");
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(statuses(&store), [5], "{ctx}");
        }
    }
}

/// A kept solo that the account paired with a new Pin: unchanged here → it
/// takes the account's copy and is paired with `Third`, nothing published;
/// renamed here → the account's pair stands and this device's solo is kept
/// apart as a Pin of its own, which alone is published.
#[test]
fn a_kept_solo_that_the_account_paired_with_a_new_pin_settles() {
    for changed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let p = kept_store(&mut store, &[&["Solo"]]);
        seed(&store, &p, 0, "", if changed { "Base" } else { "Solo" });
        let copy = pair_copy(&p.lineages[0], THIRD, "Solo", &url(0), 300);
        one_page(&mut store, &p, &[copy.clone(), third(&p.lineages[0])]);
        assert_eq!(statuses(&store), [5], "{changed}");
        assert_eq!(wait(&store, &p.keys[0]), Some(THIRD.into()), "{changed}");
        let h = drain(&mut store, &p.private, &p.proof, &[]);
        assert_eq!(held(&store), 0, "{changed}");
        assert_eq!(
            cursor(&store, &p.keys[0]).2.as_deref(),
            Some(copy.as_slice())
        );
        assert_eq!(
            partner_title(&store, &p.ids[0]).as_deref(),
            Some("Third"),
            "{changed}"
        );
        if changed {
            assert_eq!(titles(&store), ["Solo", "Solo", "Third"]);
            let sent = published(&mut store, &h, &p, true).unwrap();
            assert_eq!(sent.len(), 1, "the kept solo alone");
            assert_ne!(sent[0], p.keys[0].encode());
        } else {
            assert_eq!(titles(&store), ["Solo", "Third"]);
            assert_eq!(published(&mut store, &h, &p, false), None);
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(statuses(&store), [5], "{changed}");
    }
}

/// The account paired the kept pair's left half with a Pin that this device
/// kept as well: a solo (`Other`), or a half of another kept pair (`X/Y`, a
/// swap: the left half with `Y`, the right half and `X` alone). Every copy has
/// a kept row, so the component was closed before S6j3 too; it settles by the
/// same rules: unchanged → the account's pairs, nothing published; the right
/// half renamed here → this device's pair `Left/Right` kept apart whole.
#[test]
fn a_re_pair_with_another_kept_pin_settles() {
    for swap in [false, true] {
        for changed in [false, true] {
            let ctx = format!("swap {swap}, changed {changed}");
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let batches: &[&[&str]] = if swap {
                &[&["Left", "Right"], &["X", "Y"]]
            } else {
                &[&["Left", "Right"], &["Other"]]
            };
            let p = kept_store(&mut store, batches);
            let l = &p.lineages;
            seed(&store, &p, 0, &l[1], "Left");
            seed(&store, &p, 1, &l[0], if changed { "Base" } else { "Right" });
            let (partner, copies) = if swap {
                seed(&store, &p, 2, &l[3], "X");
                seed(&store, &p, 3, &l[2], "Y");
                (
                    3,
                    vec![
                        pair_copy(&l[0], &l[3], "Left", &url(0), 300),
                        pair_copy(&l[1], "", "Right", &url(1), 300),
                        pair_copy(&l[2], "", "X", &url(2), 300),
                        pair_copy(&l[3], &l[0], "Y", &url(3), 300),
                    ],
                )
            } else {
                seed(&store, &p, 2, "", "Other");
                (
                    2,
                    vec![
                        pair_copy(&l[0], &l[2], "Left", &url(0), 300),
                        pair_copy(&l[1], "", "Right", &url(1), 300),
                        pair_copy(&l[2], &l[0], "Other", &url(2), 300),
                    ],
                )
            };
            let h = one_page(&mut store, &p, &copies);
            assert_eq!(statuses(&store), [5], "{ctx}");
            assert_eq!(held(&store), 0, "{ctx}");
            for (n, key) in p.keys.iter().enumerate() {
                assert_eq!(
                    cursor(&store, key).2.as_deref(),
                    Some(copies[n].as_slice()),
                    "{ctx}"
                );
            }
            assert_eq!(
                partner_of(&store, &p.ids[0]).as_deref(),
                Some(p.ids[partner].as_str()),
                "{ctx}"
            );
            assert_eq!(partner_of(&store, &p.ids[1]), None, "{ctx}");
            if swap {
                assert_eq!(partner_of(&store, &p.ids[2]), None, "{ctx}: X solo");
            }
            let account = if swap { "Y" } else { "Other" };
            let mut expected = vec![("Left".to_owned(), account.to_owned())];
            if changed {
                expected.push(("Left".to_owned(), "Right".to_owned()));
                expected.sort();
            }
            assert_eq!(pairs(&store), expected, "{ctx}");
            let sent = published(&mut store, &h, &p, changed);
            if changed {
                assert_eq!(sent.unwrap().len(), 2, "{ctx}: the kept pair");
            }
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(statuses(&store), [5], "{ctx}");
        }
    }
}

/// The new Pin's copy never arrives: no case is staged, the kept pair stays
/// exactly as it was (linked, no identity, no wait), the halves' copies stay
/// held, and nothing is published. The store mounts.
#[test]
fn a_new_pin_that_never_arrives_leaves_the_kept_pair_as_it_was() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = pair_store(&mut store);
    seeded(&store, &p, "Left");
    let mut copies = repaired(&p);
    copies.pop();
    one_page(&mut store, &p, &copies);
    let mut h = None;
    for _ in 0..2 {
        h = Some(drain(&mut store, &p.private, &p.proof, &[]));
        assert!(statuses(&store).is_empty());
        assert_eq!(held(&store), 2);
        assert_eq!(pairs(&store), [("Left".to_owned(), "Right".to_owned())]);
        assert_eq!(titles(&store), ["Left", "Right"]);
        let cursors: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cursors, 0, "no identity, no wait");
    }
    assert_eq!(published(&mut store, &h.unwrap(), &p, false), None);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// A store that holds the copies as an earlier build left them (the build
/// before S6j3, `FRESH_UNCLOSED`; with `WHOLE_PAGE_REFUSED` also the build
/// before S6j2, which held the whole page) settles on its next page, and the
/// new Pin lands on the page after; a case staged but left open (a build
/// without the settle pass, or a crash after the page) settles at the next
/// mount.
#[test]
fn a_store_left_by_an_earlier_build_settles() {
    for variant in ["before S6j3", "before S6j2", "open at mount"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let p = pair_store(&mut store);
        seeded(&store, &p, "Left");
        let copies = repaired(&p);
        match variant {
            "open at mount" => crate::data::tests::keep_pin_repair_cases(),
            "before S6j2" => {
                tests::FRESH_UNCLOSED.with(|c| c.set(true));
                tests::WHOLE_PAGE_REFUSED.with(|c| c.set(true));
            }
            _ => tests::FRESH_UNCLOSED.with(|c| c.set(true)),
        }
        one_page(&mut store, &p, &copies);
        tests::FRESH_UNCLOSED.with(|c| c.set(false));
        tests::WHOLE_PAGE_REFUSED.with(|c| c.set(false));
        crate::data::tests::KEEP_PIN_REPAIR_CASES.with(|k| k.set(false));
        if variant == "open at mount" {
            assert_eq!(statuses(&store), [0], "{variant}");
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
        } else {
            assert!(statuses(&store).is_empty(), "{variant}");
            assert_eq!(held(&store), 3, "{variant}");
            drain(&mut store, &p.private, &p.proof, &[]);
        }
        assert_eq!(statuses(&store), [5], "{variant}");
        assert_eq!(wait(&store, &p.keys[0]), Some(THIRD.into()), "{variant}");
        if variant == "open at mount" {
            // The harness's sync session does not survive the reopen; the
            // new Pin's landing on the next page is shown by the others.
            assert_eq!(held(&store), 1, "{variant}: Third's copy");
            continue;
        }
        drain(&mut store, &p.private, &p.proof, &[]);
        assert_eq!(held(&store), 0, "{variant}");
        assert_eq!(
            pairs(&store),
            [("Left".to_owned(), "Third".to_owned())],
            "{variant}"
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// The settled case's record holds only the kept halves' copies (the new
/// Pin's copy is no part of it): the mount recomputes the settlement from it
/// (`validate_plan`), and a store whose record names another partner in the
/// left half's copy does not mount.
#[test]
fn a_settled_case_is_recomputed_from_its_record_and_a_tampered_one_refused() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = pair_store(&mut store);
    seeded(&store, &p, "Left");
    one_page(&mut store, &p, &repaired(&p));
    let (operation, bytes): (Vec<u8>, Vec<u8>) = store
        .db
        .query_row(
            "SELECT operation_uuid,case_record FROM pin_identity_repairs WHERE status=5",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let (record, decision, _) = crate::pin_repairs::codec::decode_settlement(&bytes).unwrap();
    assert_eq!(record.component().pins.len(), 2);
    assert!(record.evidence().iter().all(|e| matches!(
        e.kind,
        crate::pin_repairs::EvidenceKind::IncomingPayload
            | crate::pin_repairs::EvidenceKind::IncomingEnvelope
    )));
    assert!(
        !record
            .component()
            .pins
            .iter()
            .any(|pin| pin.allocation.target.lineage() == THIRD)
    );
    crate::data::pin_settlement::validate_plan(&record, &decision.plan, |_, _| Ok(())).unwrap();
    let mut forged = bytes.clone();
    let at = forged
        .windows(THIRD.len())
        .position(|w| w == THIRD.as_bytes())
        .unwrap();
    forged[at] = if forged[at] == b'4' { b'5' } else { b'4' };
    store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![forged,Sha256::digest(&forged).as_slice(),operation]).unwrap();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}

/// `raw` with its split layout field set to `layout` (`None`: absent).
fn with_layout(raw: &[u8], layout: Option<&str>) -> Vec<u8> {
    let mut entity = PhiEntity::decode(raw).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.split_layout = layout.map(|l| SettingValue::string(l, 300));
    entity.encode()
}

/// The stored layout of the row `id`.
fn layout_of(store: &Store<'_, '_>, id: &LocalTabId) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT layout FROM tab_rows WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}

/// M5 slice S6j4: the account paired the kept pair's left half with a kept
/// solo `Other`, and the two copies state different layouts (a half that
/// never had a layout publishes none). The settlement gives both halves the
/// layout that the pair's anchor (the smaller lineage) states, as the
/// ordinary landing does; when only the other half states one, the anchor
/// decides nothing and each half keeps its own copy's. Before S6j4 each half
/// kept its own copy's layout in both cases, and a later page that brought
/// the anchor's copy alone rewrote the other half under a rejoin match,
/// whose completion then refused the page (`InvalidData`).
#[test]
fn a_settled_pair_takes_the_layout_that_its_anchor_states() {
    for on_anchor in [true, false] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let p = kept_store(&mut store, &[&["Left", "Right"], &["Other"]]);
        let l = p.lineages.clone();
        seed(&store, &p, 0, &l[1], "Left");
        seed(&store, &p, 1, &l[0], "Right");
        seed(&store, &p, 2, "", "Other");
        let left_anchors = phi_core::pin_identity::local_lineage_key(&l[0])
            < phi_core::pin_identity::local_lineage_key(&l[2]);
        // The copy that states `horizontal`: the anchor's, or the other's.
        let left_states = left_anchors == on_anchor;
        let left = pair_copy(&l[0], &l[2], "Left", &url(0), 300);
        let other = pair_copy(&l[2], &l[0], "Other", &url(2), 300);
        let copies = vec![
            with_layout(&left, left_states.then_some("horizontal")),
            pair_copy(&l[1], "", "Right", &url(1), 300),
            with_layout(&other, (!left_states).then_some("horizontal")),
        ];
        one_page(&mut store, &p, &copies);
        assert_eq!(statuses(&store), [5], "{on_anchor}");
        let (left_layout, other_layout) =
            (layout_of(&store, &p.ids[0]), layout_of(&store, &p.ids[2]));
        if on_anchor {
            assert_eq!(left_layout.as_deref(), Some("horizontal"), "{left_anchors}");
            assert_eq!(
                other_layout.as_deref(),
                Some("horizontal"),
                "{left_anchors}"
            );
        } else {
            let (stating, silent) = if left_states {
                (left_layout, other_layout)
            } else {
                (other_layout, left_layout)
            };
            assert_eq!(stating.as_deref(), Some("horizontal"), "{left_anchors}");
            assert_eq!(silent, None, "{left_anchors}: the anchor decides nothing");
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// M5 slice S6j5: the core's `SetPinSplit` forms a pair of `Left` (layout
/// `grid`, from its old pair) and the solo `Other` (no layout). With
/// `Patch::Keep` both halves take the layout of the pair's anchor (the
/// smaller lineage), in both lineage orders (set on the unpublished rows) and
/// whichever half the command names; with a stated layout both take it. Each
/// half states the layout as an intent, the default included, so its
/// publication carries the field and the anchor's copy decides on receipt.
#[test]
fn a_new_pair_holds_one_layout_and_each_half_states_it() {
    const LOW: &str = "00000000-0000-4000-8000-000000000001";
    const HIGH: &str = "ffffffff-ffff-4fff-8fff-fffffffffff1";
    for (left_low, named_left, stated) in [
        (true, true, None),
        (false, true, None),
        (true, false, None),
        (false, false, None),
        (true, true, Some("vertical")),
    ] {
        let ctx = format!("left_low {left_low} named_left {named_left} stated {stated:?}");
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let p = kept_store(&mut store, &[&["Left", "Right"], &["Other"]]);
        let (left, other) = (&p.ids[0], &p.ids[2]);
        for (id, lineage) in [
            (left, if left_low { LOW } else { HIGH }),
            (other, if left_low { HIGH } else { LOW }),
        ] {
            store
                .db
                .execute(
                    "UPDATE tab_rows SET pin_lineage=? WHERE local_id=?",
                    params![lineage.as_bytes(), id.as_str()],
                )
                .unwrap();
        }
        let (id, partner) = if named_left {
            (left.clone(), other.clone())
        } else {
            (other.clone(), left.clone())
        };
        let request = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([240; 16]),
            expected_revision: None,
            command: Command::SetPinSplit(phi_core::pins::SetPinSplit {
                id,
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                partner: Some(partner),
                layout: match stated {
                    None => phi_core::bookmarks::editing::Patch::Keep,
                    Some(l) => phi_core::bookmarks::editing::Patch::Set(l.into()),
                },
                panes: Vec::new(),
            }),
        };
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            !matches!(outcome, Outcome::Rejected { .. }),
            "{ctx}: {outcome:?}"
        );
        let expected = match stated {
            Some(l) => Some(l.to_owned()),
            // The anchor is `Left` (layout `grid`) when its lineage is low.
            None => left_low.then(|| "grid".to_owned()),
        };
        assert_eq!(layout_of(&store, left), expected, "{ctx}");
        assert_eq!(layout_of(&store, other), expected, "{ctx}");
        assert_eq!(
            partner_of(&store, left).as_deref(),
            Some(other.as_str()),
            "{ctx}"
        );
        for id in [left, other] {
            let intent: Vec<u8> = store
                .db
                .query_row(
                    "SELECT content_intent FROM tab_rows WHERE local_id=?",
                    [id.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            let intent = phi_core::local_intent::Intents::decode(&intent).unwrap();
            let layout = intent
                .get(phi_core::local_intent::Field::SplitLayout)
                .unwrap_or_else(|| panic!("{ctx}: no layout intent"));
            assert_eq!(
                layout.str(),
                phi_core::split_wire::wire_layout(expected.as_deref()),
                "{ctx}"
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
