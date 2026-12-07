//! A split of the account that names a Pin that landed here as an ordinary
//! Pin (M5 slice S6g; the coordinator's rulings under the owner's decisions of
//! 2026-11-19 and 2026-11-25, the design is the implementer's). Another device
//! added a fourth pane `D` to this device's unit of three while this device
//! was not syncing: the members' copies state the unit of four and stage a
//! case each, and `D` is a new Pin of the account that lands as an ordinary
//! Pin. The group takes `D` as context and settles: one unit of four when only
//! the account changed the unit since the members' seeds, else the account's
//! unit of four and this device's unit kept apart as a whole copy.
//!
//! Slice S6g2 (correction of S6g's witnesses): every copy comes on one page,
//! as a merge after a removal replays a small account. `D` lands on that page
//! when its rank sorts after the members' rows here (`AFTER`); when it sorts
//! before or among them (`AMONG`), its landing would move rows that the
//! page's new cases hold, so the landing keeps it raw with them and the group
//! stays open until a cleanup (a residual).
use super::*;

const FOURTH: &str = "0b8a3c1e-6f2d-4a5b-9c7d-1e2f3a4b5c6d";

/// A rank of `D` that sorts after the local ranks of `unit_store`'s rows,
/// and one that sorts among them.
const AFTER: &str = "x";
const AMONG: &str = "V";

/// The account's copies of the unit of four: `unit_store`'s three members
/// (titles as here) and `D` at `rank`, each stating the four in that order.
fn grown(u: &Unit, rank: &str) -> Vec<Vec<u8>> {
    let mut list = u.lineages.clone();
    list.push(FOURTH.into());
    let mut copies: Vec<Vec<u8>> = ["A", "B", "C", "D"]
        .iter()
        .enumerate()
        .map(|(n, t)| member_copy(&list[n], &list, t, &url(n), 300, Some("grid")))
        .collect();
    let mut entity = PhiEntity::decode(copies[3].as_slice()).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.rank = Some(SettingValue::string(rank, 300));
    copies[3] = entity.encode();
    copies
}

/// The seeds of the unit both sides last held: the three members as here,
/// the second titled `second`.
fn seeded(store: &Store<'_, '_>, u: &Unit, second: &str) {
    for (n, title) in ["A", second, "C"].iter().enumerate() {
        let base = phi_core::pin_identity::Seed::new(member_copy(
            &u.lineages[n],
            &u.lineages,
            title,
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
}

/// Every copy on one page, as a merge replays a small account: `D` lands as
/// an ordinary Pin (a solo here: its split names rows without an identity)
/// when its rank sorts after the members, and the members' copies stage a
/// case each.
fn one_page(store: &mut Store<'_, '_>, u: &Unit, copies: &[Vec<u8>]) -> sync::Handle {
    let input: Vec<_> = copies.iter().map(|raw| arrival(1, raw)).collect();
    drain(store, &u.private, &u.proof, &input)
}

/// `D` on a page of its own before the members' copies (the order of S6g's
/// first witnesses): it lands whatever its rank, since no case holds a row
/// yet.
fn paged_first(store: &mut Store<'_, '_>, u: &Unit, copies: &[Vec<u8>]) -> sync::Handle {
    drain(store, &u.private, &u.proof, &[arrival(1, &copies[3])]);
    assert_eq!(statuses(store), Vec::<i64>::new(), "D lands alone");
    let members: Vec<_> = copies[..3].iter().map(|raw| arrival(1, raw)).collect();
    drain(store, &u.private, &u.proof, &members)
}

fn sorted_statuses(store: &Store<'_, '_>) -> Vec<i64> {
    let mut found = statuses(store);
    found.sort();
    found
}

fn row_of(store: &Store<'_, '_>, title: &str) -> LocalTabId {
    LocalTabId::new(
        store
            .db
            .query_row(
                "SELECT local_id FROM tab_rows WHERE row_kind=3 AND title=? AND split_anchor IS NULL",
                [title],
                |r| r.get::<_, String>(0),
            )
            .unwrap(),
    )
    .unwrap()
}

fn grid(titles: &[&str]) -> (Vec<String>, Option<String>) {
    (strings(titles), Some("grid".into()))
}

/// Only the account changed the unit (this device's members equal their
/// seeds): one unit of four, the account's, and nothing is published. This
/// device changed a member too (its seed differs), or never published its
/// unit (no seed): the account's unit of four stands at its identities and
/// this device's unit is kept apart as a whole copy, which alone is
/// published. Every settled group mounts.
#[test]
fn a_unit_that_grew_on_the_account_settles_with_its_landed_pin() {
    for variant in [
        "only the account changed",
        "changed here too",
        "no seed",
        "paged first",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let u = unit_store(&mut store, &["A", "B", "C"], "grid");
        match variant {
            "only the account changed" | "paged first" => seeded(&store, &u, "B"),
            "changed here too" => seeded(&store, &u, "Base"),
            _ => {}
        }
        let (copies, h) = if variant == "paged first" {
            let copies = grown(&u, AMONG);
            let h = paged_first(&mut store, &u, &copies);
            (copies, h)
        } else {
            let copies = grown(&u, AFTER);
            let h = one_page(&mut store, &u, &copies);
            (copies, h)
        };
        assert_eq!(sorted_statuses(&store), [3, 5, 5, 5], "{variant}");
        for (n, key) in u.keys.iter().enumerate() {
            let (claim, server, reconciled, outbound) = cursor(&store, key);
            assert_eq!(claim.as_deref(), Some(u.ids[n].as_str()), "{variant}");
            assert_eq!(server, copies[n], "{variant}");
            assert_eq!(
                reconciled.as_deref(),
                Some(copies[n].as_slice()),
                "{variant}"
            );
            assert_eq!(outbound, None, "{variant}");
        }
        if matches!(variant, "only the account changed" | "paged first") {
            assert_eq!(units(&store), [grid(&["A", "B", "C", "D"])], "{variant}");
            let next = store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([210; 16]),
                    &u.private,
                )
                .unwrap();
            assert!(matches!(next, Preparation::NoChange), "{variant}: {next:?}");
        } else {
            assert_eq!(
                units(&store),
                [grid(&["A", "B", "C"]), grid(&["A", "B", "C", "D"])],
                "{variant}"
            );
            let (_, j) = issue(&mut store, &h, &u.private, 210);
            let published: Vec<_> = j
                .artifact
                .record()
                .entries
                .iter()
                .map(|e| e.snapshot.key.identity.clone())
                .collect();
            assert_eq!(published.len(), 3, "{variant}: only the kept unit");
            assert!(
                published
                    .iter()
                    .all(|k| !u.keys.iter().any(|m| &m.encode() == k)
                        && !k.windows(FOURTH.len()).any(|w| w == FOURTH.as_bytes())),
                "{variant}"
            );
        }
        let before = header(&store.db).unwrap();
        store.settle_pin_repairs().unwrap();
        assert_eq!(
            header(&store.db).unwrap(),
            before,
            "{variant}: settled once"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(sorted_statuses(&store), [3, 5, 5, 5], "{variant}");
    }
}

/// The open cases of an earlier build (the settle pass did not take a landed
/// Pin): the next pull page or the next mount settles them. A landed Pin that
/// the user changed here since it landed is not taken: the group stays open
/// (a residual of slice S6g; a cleanup ends it).
#[test]
fn an_earlier_builds_group_settles_and_one_whose_landed_pin_changed_here_stays_open() {
    for variant in ["next page", "next mount", "changed here"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let u = unit_store(&mut store, &["A", "B", "C"], "grid");
        seeded(&store, &u, "B");
        crate::data::tests::keep_pin_repair_cases();
        one_page(&mut store, &u, &grown(&u, AFTER));
        crate::data::tests::KEEP_PIN_REPAIR_CASES.with(|k| k.set(false));
        assert_eq!(statuses(&store), [0, 0, 0], "{variant}");
        assert_eq!(units(&store), [grid(&["A", "B", "C"])], "{variant}");
        let fourth = row_of(&store, "D");
        match variant {
            "next page" => {
                drain(&mut store, &u.private, &u.proof, &[]);
            }
            "next mount" => {
                drop(store);
                store = Store::open(&mut control, &f.path).unwrap();
            }
            _ => {
                let generation = store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .generation;
                let edit = Request {
                    store: store.token.store,
                    operation: OperationId::from_bytes([212; 16]),
                    expected_revision: None,
                    command: Command::EditPin(phi_core::pins::Edit {
                        id: fourth.clone(),
                        owner: phi_core::pins::Owner::App,
                        scope_generation: generation,
                        title: Some("D here".into()),
                        url: None,
                    }),
                };
                assert!(matches!(
                    store.execute_at(store.token(), &edit, date()).unwrap(),
                    Outcome::Changed(_)
                ));
                store.settle_pin_repairs().unwrap();
                drain(&mut store, &u.private, &u.proof, &[]);
            }
        }
        if variant == "changed here" {
            assert_eq!(statuses(&store), [0, 0, 0], "{variant}");
            assert_eq!(units(&store), [grid(&["A", "B", "C"])], "{variant}");
            assert_eq!(row_of(&store, "D here"), fourth);
        } else {
            assert_eq!(sorted_statuses(&store), [3, 5, 5, 5], "{variant}");
            assert_eq!(units(&store), [grid(&["A", "B", "C", "D"])], "{variant}");
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// The successor that takes a landed Pin is the old record plus that Pin's
/// row image and cursor, nothing else: a record that adds anything more is
/// not a successor of it.
#[test]
fn a_successor_adds_only_its_landed_context() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let u = unit_store(&mut store, &["A", "B", "C"], "grid");
    seeded(&store, &u, "B");
    one_page(&mut store, &u, &grown(&u, AFTER));
    let pending = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    let old = pending.iter().find(|p| p.superseded.is_some()).unwrap();
    let successor = old.superseded.as_ref().unwrap().successor;
    let next = &pending
        .iter()
        .find(|p| p.record.case() == successor)
        .unwrap()
        .record;
    assert!(crate::pin_repairs::complete_successor(&old.record, next));
    let mut evidence = next.evidence().to_vec();
    evidence.push(crate::pin_repairs::Evidence {
        kind: crate::pin_repairs::EvidenceKind::Page,
        key: b"more".to_vec(),
        bytes: b"than its context".to_vec(),
    });
    let more = crate::pin_repairs::Record::new(
        next.store(),
        next.case(),
        next.view(),
        next.component().clone(),
        evidence,
    )
    .unwrap();
    assert!(!crate::pin_repairs::complete_successor(&old.record, &more));
}

/// The mount recomputes a settled group with its landed context: the group's
/// records without the context do not validate, and a store whose successor
/// record was removed or whose context bytes were altered does not mount.
#[test]
fn a_settled_group_without_its_landed_context_is_refused() {
    for tamper in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let u = unit_store(&mut store, &["A", "B", "C"], "grid");
        seeded(&store, &u, "B");
        one_page(&mut store, &u, &grown(&u, AFTER));
        assert_eq!(sorted_statuses(&store), [3, 5, 5, 5]);
        let all: Vec<(Vec<u8>, Vec<u8>)> = store
            .db
            .prepare("SELECT operation_uuid,case_record FROM pin_identity_repairs WHERE status=5 ORDER BY operation_uuid")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let envelopes: Vec<Vec<u8>> = all.iter().map(|r| r.1.clone()).collect();
        let decoded: Vec<_> = envelopes
            .iter()
            .map(|bytes| {
                crate::pin_repairs::codec::decode_settlement_with(bytes, || Ok(envelopes.clone()))
                    .unwrap()
            })
            .collect();
        let holder = decoded
            .iter()
            .position(|d| {
                d.0.evidence()
                    .iter()
                    .any(|e| e.kind == crate::pin_repairs::EvidenceKind::Cursor)
            })
            .expect("one record holds the landed context");
        match tamper {
            0 => {
                let members: Vec<_> = decoded.iter().map(|d| (&d.0, &d.1.plan, &d.2)).collect();
                crate::data::pin_settlement::validate_unit(&members).unwrap();
                let record = &decoded[holder].0;
                let mut component = record.component().clone();
                let bound: Vec<_> = component
                    .bindings
                    .iter()
                    .flat_map(|b| b.sources.clone())
                    .collect();
                component.sources.retain(|s| bound.contains(&s.row));
                let stripped = crate::pin_repairs::Record::new(
                    record.store(),
                    record.case(),
                    record.view(),
                    component,
                    record
                        .evidence()
                        .iter()
                        .filter(|e| e.kind != crate::pin_repairs::EvidenceKind::Cursor)
                        .cloned()
                        .collect(),
                )
                .unwrap();
                let members: Vec<_> = decoded
                    .iter()
                    .enumerate()
                    .map(|(n, d)| (if n == holder { &stripped } else { &d.0 }, &d.1.plan, &d.2))
                    .collect();
                assert!(crate::data::pin_settlement::validate_unit(&members).is_err());
                // Recomputed without the context, the group does not agree:
                // a lineage that the arrivals name is no member's.
                let records: Vec<_> = members.iter().map(|m| m.0).collect();
                assert!(
                    crate::data::pin_settlement::derive_unit(&records)
                        .unwrap()
                        .is_none()
                );
                continue;
            }
            1 => {
                store
                    .db
                    .execute(
                        "DELETE FROM pin_identity_repairs WHERE operation_uuid=?",
                        [&all[holder].0],
                    )
                    .unwrap();
            }
            _ => {
                let cursor = decoded[holder]
                    .0
                    .evidence()
                    .iter()
                    .find(|e| e.kind == crate::pin_repairs::EvidenceKind::Cursor)
                    .unwrap()
                    .bytes
                    .clone();
                let mut forged = all[holder].1.clone();
                let at = forged
                    .windows(cursor.len())
                    .position(|w| w == cursor.as_slice())
                    .unwrap()
                    + cursor.len()
                    - 8;
                forged[at] ^= 1;
                store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![forged,Sha256::digest(&forged).as_slice(),all[holder].0]).unwrap();
            }
        }
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "tamper {tamper} must refuse the mount"
        );
    }
}

/// The shape of slice S6g2 since slice S6i: `D`'s rank sorts among the
/// members' rows, and its copy comes on the members' page. On that page the
/// members' cases are staged, so their rows are protected whole and the
/// page's Pin input stays held (as S6g2 recorded). From the next page on the
/// cases are stored, and `D`'s landing only moves their rows, which no longer
/// counts against them: `D` lands and the settle pass takes it, one unit of
/// four when only the account changed the unit, the account's unit of four
/// and this device's unit kept apart when it changed here too. A store of the
/// build before S6i whose pages stayed frozen (`PLACE_HOLDS`) thaws on its
/// next page the same way. Each store mounts.
#[test]
fn an_added_pin_ranked_among_the_members_lands_on_the_next_page_and_the_group_settles() {
    let held = |store: &Store<'_, '_>| -> i64 {
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    for variant in [
        "only the account changed",
        "changed here too",
        "build before",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let u = unit_store(&mut store, &["A", "B", "C"], "grid");
        let changed = variant == "changed here too";
        seeded(&store, &u, if changed { "Base" } else { "B" });
        let frozen = variant == "build before";
        crate::data::tests::PLACE_HOLDS.with(|k| k.set(frozen));
        one_page(&mut store, &u, &grown(&u, AMONG));
        assert_eq!(statuses(&store), [0, 0, 0], "{variant}");
        assert_eq!(held(&store), 4, "{variant}: held on the members' page");
        if frozen {
            drain(&mut store, &u.private, &u.proof, &[]);
            assert_eq!(held(&store), 4, "{variant}: still frozen");
            crate::data::tests::PLACE_HOLDS.with(|k| k.set(false));
        }
        drain(&mut store, &u.private, &u.proof, &[]);
        assert_eq!(sorted_statuses(&store), [3, 5, 5, 5], "{variant}");
        assert_eq!(held(&store), 0, "{variant}");
        let mut expected = vec![grid(&["A", "B", "C", "D"])];
        if changed {
            expected.insert(0, grid(&["A", "B", "C"]));
        }
        assert_eq!(units(&store), expected, "{variant}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
