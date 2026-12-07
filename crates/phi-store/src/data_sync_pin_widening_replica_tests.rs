//! Slice 4b (owner decisions of 2026-11-19): a widening of the Pin scope
//! merges copies of one Pin by itself (kind-31 plan version 23). Two enrolled
//! replicas with two mapped Profiles (`Default`, `Ordinary`) narrow an App Pin
//! into Profile copies, change the copies, and widen back; each witness says
//! what is published and ends with the strict two-replica fixed point.
use super::*;
use crate::data::{
    pin_scope::follower::{Progress, Trigger},
    read::{Content, Family},
};
use phi_core::{
    bookmarks::creation::UrlInput,
    pins::{self, Owner, Scope, scope::ChangeScope},
};

fn run(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) -> Outcome {
    store
        .execute_at(
            store.token(),
            &Request {
                store: store.token.store,
                operation: ops.next(),
                expected_revision: None,
                command,
            },
            date(),
        )
        .unwrap()
}
fn change(store: &mut Store<'_, '_>, ops: &mut Operations, target: Scope) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let outcome = run(
        store,
        ops,
        Command::ChangePinScope(ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    );
    assert!(
        matches!(outcome, Outcome::PinScopeRequested { .. }),
        "{outcome:?}"
    );
}
fn follow(store: &mut Store<'_, '_>) -> Progress {
    store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
}
/// The live Pins of the actual scope: (owner, title).
fn pins_of(store: &Store<'_, '_>) -> Vec<(String, String)> {
    match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => pins
            .into_iter()
            .map(|p| (format!("{:?}", p.owner), p.title))
            .collect(),
        other => panic!("{other:?}"),
    }
}
/// The Pin rows of `owner_kind` (0 App, 1 Profile): their local IDs.
fn rows_of(store: &Store<'_, '_>, owner_kind: i64) -> Vec<String> {
    store
        .db
        .prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? ORDER BY pin_owner_id,local_index,local_id")
        .unwrap()
        .query_map([owner_kind], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// The Pin cursors that claim the two Profile copies: their wire identities.
fn claimed(store: &Store<'_, '_>) -> Vec<Vec<u8>> {
    store
        .db
        .prepare("SELECT c.identity FROM tab_rows t JOIN entity_cursors c ON c.kind=4 AND c.local_claim=t.local_id WHERE t.row_kind=3 AND t.pin_owner_kind=1 ORDER BY t.local_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// The Pin entities of the service: (tag, version, deleted).
fn served_pins(server: &Service) -> Vec<(String, u64, bool)> {
    server
        .rows
        .values()
        .filter(|r| r.kind == phi_core::wire::commits::Kind::Pin)
        .map(|r| (r.tag.clone(), r.version, r.deleted))
        .collect()
}
/// Format and inner body version of each completed scope conversion.
fn conversions(store: &Store<'_, '_>) -> Vec<(i64, u8)> {
    store
        .db
        .prepare("SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision")
        .unwrap()
        .query_map([], |r| {
            let raw: Vec<u8> = r.get(1)?;
            let body = (1..=23)
                .rev()
                .find(|v| {
                    let magic = format!("phi-pin-scope-conversion-v{v}\0");
                    raw.windows(magic.len()).any(|w| w == magic.as_bytes())
                        && !matches!(v, 12..=15 | 18..=22)
                })
                .unwrap_or(0);
            Ok((r.get(0)?, body))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn repairs(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn create_app_pin(store: &mut Store<'_, '_>, ops: &mut Operations, title: &str) -> String {
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let Outcome::Created { ids, .. } = run(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner: Owner::App,
            scope_generation: generation,
            entries: vec![pins::NewPin {
                title: title.into(),
                url: UrlInput::Serialized(format!("https://{}.test/", title.to_lowercase())),
                partner: None,
                layout: None,
                panes: Vec::new(),
            }],
            index: None,
        }),
    ) else {
        panic!()
    };
    ids[0].as_str().to_owned()
}
/// The App Pins of A (an App Pin "Shared" when A has none) synced to both
/// replicas, then A narrows to Profile scope: one copy of each in each mapped
/// Profile, one lineage per Pin. The copies publish and B adopts the choice.
/// Returns the first App Pin's ID on A.
fn narrowed(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) -> String {
    if rows_of(a, 0).is_empty() {
        create_app_pin(a, ops, "Shared");
    }
    let app = rows_of(a, 0);
    replica::settle(a, ka, b, kb, server, ops, 25);
    change(a, ops, Scope::Profile);
    assert!(matches!(follow(a), Progress::Applied { .. }));
    replica::settle(a, ka, b, kb, server, ops, 25);
    let copies = pins_of(a);
    assert_eq!(copies.len(), 2 * app.len(), "{copies:?}");
    assert_eq!(pins_of(b), copies);
    app[0].clone()
}

/// Witness 1 (the question Q3 of the design note): a narrowing and a widening
/// with untouched copies. The two copies' rows differ only in their IDs and
/// owners; each is claimed by its own Profile identity. Under M4 the widening
/// stayed pending (`RepairRequired`): the claimed copies' seeds differ by
/// owner, and the App identity is the established backup of the round trip.
/// Under v23 the copies merge into the App backup's row and live claim: the
/// App Pin gets its old ID back and nothing but the scope register is
/// published (the merged projection equals the App entity).
#[test]
fn a_round_trip_with_untouched_copies_merges_into_the_app_identity() {
    with_pair(|a, ka, b, kb, server, ops| {
        let app = narrowed(a, ka, b, kb, server, ops);
        let mut q =
            a.db.prepare(
                "SELECT * FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 ORDER BY local_id",
            )
            .unwrap();
        let names: Vec<String> = q.column_names().into_iter().map(str::to_owned).collect();
        let rows: Vec<Vec<rusqlite::types::Value>> = q
            .query_map([], |r| (0..names.len()).map(|i| r.get(i)).collect())
            .unwrap()
            .map(Result::unwrap)
            .collect();
        drop(q);
        let differ: Vec<_> = names
            .iter()
            .enumerate()
            .filter(|(i, _)| rows[0][*i] != rows[1][*i])
            .map(|(_, n)| n.as_str())
            .collect();
        assert_eq!(differ, ["local_id", "profile_id", "pin_owner_id"]);
        let identities = claimed(a);
        assert_eq!(identities.len(), 2);
        assert_ne!(identities[0], identities[1]);
        let before = served_pins(server);
        change(a, ops, Scope::App);
        let progress = follow(a);
        assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
        assert_eq!(pins_of(a), [("App".to_owned(), "Shared".to_owned())]);
        assert_eq!(
            rows_of(a, 0),
            std::slice::from_ref(&app),
            "the App Pin's ID is back"
        );
        assert_eq!(conversions(a).last(), Some(&(22, 23)));
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(pins_of(b), pins_of(a));
        assert_eq!(conversions(b).last(), Some(&(22, 23)));
        assert_eq!((repairs(a), repairs(b)), (0, 0));
        // Nothing was published for the Pins: the App entity and the two
        // Profile copies' entities keep their versions.
        assert_eq!(served_pins(server), before);
        // Mount validation recomputes the takeover from the recorded live
        // claim: a rehashed record whose cursor claims another row refuses.
        crate::data::scope_conversion::validate(&a.db).unwrap();
        let (operation, mut raw): (Vec<u8>, Vec<u8>) = a
            .db
            .query_row(
                "SELECT operation_uuid,evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let at = raw
            .windows(app.len())
            .rposition(|w| w == app.as_bytes())
            .unwrap();
        raw[at] = if raw[at] == b'0' { b'1' } else { b'0' };
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        a.db.execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE operation_uuid=?",
            params![raw, digest.as_slice(), operation],
        )
        .unwrap();
        assert!(crate::data::scope_conversion::validate(&a.db).is_err());
    })
}

fn generation(store: &Store<'_, '_>) -> phi_core::ids::Generation {
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation
}
fn profile(id: &str) -> Owner {
    Owner::Profile(LocalProfileId::new(id.into()).unwrap())
}
/// The local ID of the Pin titled `title` in `owner` (0 App, 1 Profile).
fn id_of(store: &Store<'_, '_>, kind: i64, owner: &str, title: &str) -> LocalTabId {
    LocalTabId::new(
        store
            .db
            .query_row(
                "SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? AND pin_owner_id=? AND title=?",
                params![kind, owner, title],
                |r| r.get(0),
            )
            .unwrap(),
    )
    .unwrap()
}
/// One device-local column of the Pin titled `title` in `owner`.
fn column(
    store: &Store<'_, '_>,
    kind: i64,
    owner: &str,
    title: &str,
    name: &str,
) -> rusqlite::types::Value {
    store
        .db
        .query_row(
            &format!("SELECT {name} FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? AND pin_owner_id=? AND title=?"),
            params![kind, owner, title],
            |r| r.get(0),
        )
        .unwrap()
}
fn widen(a: &mut Store<'_, '_>, ops: &mut Operations) {
    change(a, ops, Scope::App);
    let progress = follow(a);
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
    assert_eq!(conversions(a).last(), Some(&(22, 23)));
}

/// Witness 2: the copies are reordered in one Profile (place is device data).
/// The Default copy is the representative (no preferred Profile: the owner
/// order), so the App Pins take Default's order; its ranks were stamped by the
/// reorder, so A publishes the two App entities' new ranks as updates. B,
/// adopting the choice, holds those updates, converts by the same rule and
/// lands them after Apply. Both end with Default's order.
#[test]
fn copies_reordered_in_one_profile_merge_in_the_representatives_order() {
    with_pair(|a, ka, b, kb, server, ops| {
        create_app_pin(a, ops, "Shared");
        create_app_pin(a, ops, "Other");
        narrowed(a, ka, b, kb, server, ops);
        let shared = id_of(a, 1, "Default", "Shared");
        let outcome = run(
            a,
            ops,
            Command::TransferPin(pins::TransferRequest {
                transfer: pins::Transfer {
                    id: shared,
                    source: profile("Default"),
                    target: profile("Default"),
                    partner_hint: None,
                    index: 1,
                    index_includes_source: false,
                },
                scope_generation: generation(a),
            }),
        );
        assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let order = |s: &Store<'_, '_>, owner: &str| -> Vec<String> {
            s.db.prepare("SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_id=? ORDER BY local_index")
                .unwrap()
                .query_map([owner], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(order(a, "Default"), ["Other", "Shared"]);
        assert_eq!(order(a, ORDINARY), ["Shared", "Other"]);
        let before = served_pins(server);
        widen(a, ops);
        let app = || {
            vec![
                ("App".to_owned(), "Other".to_owned()),
                ("App".to_owned(), "Shared".to_owned()),
            ]
        };
        assert_eq!(pins_of(a), app());
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(pins_of(a), app());
        assert_eq!(pins_of(b), app());
        assert_eq!(conversions(b).last(), Some(&(22, 23)));
        assert_eq!((repairs(a), repairs(b)), (0, 0));
        // Published: the App entities' ranks (both App versions moved); the
        // four Profile copies' entities are unchanged.
        let after = served_pins(server);
        let moved: Vec<_> = before.iter().zip(&after).filter(|(x, y)| x != y).collect();
        assert_eq!(after.len(), before.len());
        assert!(!moved.is_empty() && moved.len() <= 2, "{moved:?}");
    })
}

/// Witness 3: an override title on the representative copy (written by an
/// import, the only writer of the column), an icon on the other copy and a
/// later last-seen mark on the other copy. The merged App Pin keeps the
/// representative's override title and icon (the other copy's icon is lost,
/// as in the legacy client) and the later last seen. All three are local:
/// nothing is published for the Pins, and B converts its own copies.
#[test]
fn device_data_of_the_copies_follows_the_representative_and_the_later_last_seen() {
    with_pair(|a, ka, b, kb, server, ops| {
        narrowed(a, ka, b, kb, server, ops);
        let default = id_of(a, 1, "Default", "Shared");
        let ordinary = id_of(a, 1, ORDINARY, "Shared");
        a.commit_lifecycle(|db| {
            db.execute(
                "UPDATE tab_rows SET override_title='Mine' WHERE local_id=?",
                [default.as_str()],
            )?;
            Ok(())
        })
        .unwrap();
        assert!(matches!(
            a.set_pin_icon(a.token(), &ordinary, Some("emoji:1F680"))
                .unwrap(),
            crate::data::pin_icon::PinIcon::Set(_)
        ));
        a.mark_seen(a.token(), &default, 1_763_337_600_000).unwrap();
        a.mark_seen(a.token(), &ordinary, 1_763_337_700_000)
            .unwrap();
        replica::settle(a, ka, b, kb, server, ops, 25);
        let seen = column(a, 1, ORDINARY, "Shared", "last_seen");
        let before = served_pins(server);
        widen(a, ops);
        assert_eq!(
            column(a, 0, "", "Shared", "override_title"),
            rusqlite::types::Value::Text("Mine".into())
        );
        assert_eq!(
            column(a, 0, "", "Shared", "icon"),
            rusqlite::types::Value::Text("default".into())
        );
        assert_eq!(column(a, 0, "", "Shared", "last_seen"), seen);
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(pins_of(b), pins_of(a));
        assert_eq!(conversions(b).last(), Some(&(22, 23)));
        assert_eq!(served_pins(server), before);
    })
}

/// Witness 4: A narrowed, and B, which stayed behind (it had not pulled the
/// narrowing), renamed the App Pin and published the rename. A pulls the
/// rename while at Profile scope: it lands on A's App backup and, by the M4
/// rule for late updates of converted Pins, on both copies too. B then adopts
/// the narrowing, and A widens: the merged App Pin takes over the backup's
/// claim with the later title per field. Nothing that a later edit wrote is
/// lost, and both replicas end with the renamed App Pin. (The late-update rule
/// reaches the copies first, so the per-field choice here is between equal
/// values; a copy's later title against an older backup is witnessed by the
/// first widening of `an_occupied_derived_identity_stays_an_explicit_case_that_a_cancel_ends`.)
#[test]
fn a_later_edit_of_the_app_pin_by_a_device_that_stayed_behind_survives_the_merge() {
    with_pair(|a, ka, b, kb, server, ops| {
        let pin_on_a = create_app_pin(a, ops, "Shared");
        replica::settle(a, ka, b, kb, server, ops, 25);
        change(a, ops, Scope::Profile);
        assert!(matches!(follow(a), Progress::Applied { .. }));
        // B has not pulled; it renames the App Pin and publishes the rename
        // before A publishes its choice.
        let pin = id_of(b, 0, "", "Shared");
        let outcome = run(
            b,
            ops,
            Command::EditPin(pins::Edit {
                id: pin,
                owner: Owner::App,
                scope_generation: generation(b),
                title: Some("Renamed".into()),
                url: None,
            }),
        );
        assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
        replica::round(b, kb, server, ops, 25);
        for _ in 0..3 {
            replica::round(a, ka, server, ops, 25);
        }
        assert_eq!(
            column(a, 0, "", "Renamed", "local_id"),
            rusqlite::types::Value::Text(pin_on_a.clone()),
            "the rename landed on A's App backup"
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        let copies: Vec<_> = pins_of(a).into_iter().map(|(_, t)| t).collect();
        assert_eq!(copies, ["Renamed", "Renamed"], "the late-update rule");
        widen(a, ops);
        assert_eq!(rows_of(a, 0), std::slice::from_ref(&pin_on_a));
        replica::settle(a, ka, b, kb, server, ops, 25);
        let app = [("App".to_owned(), "Renamed".to_owned())];
        assert_eq!(pins_of(a), app);
        assert_eq!(pins_of(b), app);
        assert_eq!((repairs(a), repairs(b)), (0, 0));
    })
}

fn split(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    owner: Owner,
    id: LocalTabId,
    partner: Option<LocalTabId>,
    panes: Vec<LocalTabId>,
    layout: &str,
) {
    let outcome = run(
        store,
        ops,
        Command::SetPinSplit(pins::SetPinSplit {
            id,
            owner,
            scope_generation: generation(store),
            partner,
            layout: phi_core::bookmarks::editing::Patch::Set(layout.into()),
            panes,
        }),
    );
    assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
}
/// The App Pins of a replica: (title, layout, split member count) in order.
fn app_shape(store: &Store<'_, '_>) -> Vec<(String, Option<String>, i64)> {
    store
        .db
        .prepare("SELECT t.title,t.layout,CASE WHEN t.split_partner IS NOT NULL THEN 2 WHEN t.split_anchor IS NOT NULL THEN (SELECT count(*) FROM tab_rows u WHERE u.split_anchor=t.split_anchor) ELSE 1 END FROM tab_rows t WHERE t.row_kind=3 AND t.pin_owner_kind=0 ORDER BY t.local_index")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn app_lineages(store: &Store<'_, '_>) -> std::collections::BTreeSet<Vec<u8>> {
    store
        .db
        .prepare("SELECT pin_lineage FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Witness 5a: a pair's layout changed in one Profile. The legacy client keeps
/// such copies apart (owner decision "和旧版完全一致：各自保留"), so the
/// widening keeps two pairs: Default's (the representative order puts it
/// first: ordinal zero, taking over the App pair's identities) and Ordinary's
/// with derived lineages, published as two new App entities. The layout is
/// local, so B's copies are equal: B merges them into one pair and receives
/// A's derived pair. Both replicas hold the same four App identities.
#[test]
fn a_pair_whose_layout_changed_in_one_profile_stays_two_pairs() {
    with_pair(|a, ka, b, kb, server, ops| {
        let left = LocalTabId::new(create_app_pin(a, ops, "Left")).unwrap();
        let right = LocalTabId::new(create_app_pin(a, ops, "Right")).unwrap();
        split(a, ops, Owner::App, left, Some(right), vec![], "horizontal");
        narrowed(a, ka, b, kb, server, ops);
        let (l, r) = (
            id_of(a, 1, "Default", "Left"),
            id_of(a, 1, "Default", "Right"),
        );
        split(a, ops, profile("Default"), l, Some(r), vec![], "vertical");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let before = served_pins(server).len();
        widen(a, ops);
        assert_eq!(
            app_shape(a),
            [
                ("Left".into(), Some("vertical".into()), 2),
                ("Right".into(), Some("vertical".into()), 2),
                ("Left".into(), Some("horizontal".into()), 2),
                ("Right".into(), Some("horizontal".into()), 2),
            ]
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(app_lineages(a).len(), 4);
        assert_eq!(app_lineages(b), app_lineages(a));
        assert_eq!(pins_of(b).len(), 4);
        assert_eq!(
            served_pins(server).len(),
            before + 2,
            "two new App entities"
        );
        assert_eq!((repairs(a), repairs(b)), (0, 0));
    })
}

/// Witness 5b: a unit's members changed in one Profile (Default's unit drops
/// "Three" and takes "Four"). The variants stay apart: Default's unit of
/// three (ordinal zero) and its solo "Three", Ordinary's unit with derived
/// lineages and its solo "Four" with a derived lineage. Both replicas hold the
/// same eight App identities.
#[test]
fn a_unit_whose_members_changed_in_one_profile_stays_two_units() {
    with_pair(|a, ka, b, kb, server, ops| {
        let ids: Vec<_> = ["One", "Two", "Three", "Four"]
            .into_iter()
            .map(|t| LocalTabId::new(create_app_pin(a, ops, t)).unwrap())
            .collect();
        split(
            a,
            ops,
            Owner::App,
            ids[0].clone(),
            None,
            ids[..3].to_vec(),
            "grid",
        );
        narrowed(a, ka, b, kb, server, ops);
        let member = |t| id_of(a, 1, "Default", t);
        let panes = vec![member("One"), member("Two"), member("Four")];
        split(
            a,
            ops,
            profile("Default"),
            panes[0].clone(),
            None,
            panes,
            "grid",
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        widen(a, ops);
        let shape = app_shape(a);
        assert_eq!(shape.len(), 8, "{shape:?}");
        assert_eq!(shape.iter().filter(|s| s.2 == 3).count(), 6, "{shape:?}");
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(app_lineages(a).len(), 8);
        assert_eq!(app_lineages(b), app_lineages(a));
        assert_eq!((repairs(a), repairs(b)), (0, 0));
    })
}

/// Witness 6: B adopts A's widening while B's own copies differ in device
/// data (an icon and a last-seen mark on B's Ordinary copy only). B's
/// follower applies the choice by itself under v23 (M4 blocked it), keeps the
/// representative's icon and the later last seen.
#[test]
fn a_widening_adopted_from_another_device_merges_its_own_differing_copies() {
    with_pair(|a, ka, b, kb, server, ops| {
        narrowed(a, ka, b, kb, server, ops);
        let ordinary = id_of(b, 1, ORDINARY, "Shared");
        assert!(matches!(
            b.set_pin_icon(b.token(), &ordinary, Some("emoji:1F680"))
                .unwrap(),
            crate::data::pin_icon::PinIcon::Set(_)
        ));
        b.mark_seen(b.token(), &ordinary, 1_763_337_700_000)
            .unwrap();
        let seen = column(b, 1, ORDINARY, "Shared", "last_seen");
        widen(a, ops);
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(pins_of(b), [("App".to_owned(), "Shared".to_owned())]);
        assert_eq!(conversions(b).last(), Some(&(22, 23)));
        assert_eq!(
            column(b, 0, "", "Shared", "icon"),
            rusqlite::types::Value::Text("default".into())
        );
        assert_eq!(column(b, 0, "", "Shared", "last_seen"), seen);
        assert_eq!((repairs(a), repairs(b)), (0, 0));
    })
}

/// Witness 7: the copies' synced payloads differ beyond the owner: a newer
/// client wrote an unknown field into the Ordinary copy's entity. Nothing
/// synced may be dropped, so the copies stay apart like content variants:
/// Default's copy takes over the App identity, Ordinary's becomes a new App
/// entity with a derived lineage that carries the unknown field. No case.
#[test]
fn copies_whose_payloads_differ_beyond_the_owner_stay_apart_without_a_case() {
    with_pair(|a, ka, b, kb, server, ops| {
        narrowed(a, ka, b, kb, server, ops);
        let ordinary = id_of(a, 1, ORDINARY, "Shared");
        let payload: Vec<u8> =
            a.db.query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND local_claim=?",
                [ordinary.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let mut entity = wire::PhiEntity::decode(&payload).unwrap();
        let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
            panic!()
        };
        // Field 99, varint 1: unknown to this client.
        pin.unknown.extend([0x98, 0x06, 0x01]);
        server.revise(&entity.encode());
        replica::settle(a, ka, b, kb, server, ops, 25);
        let before = served_pins(server).len();
        widen(a, ops);
        assert_eq!(app_lineages(a).len(), 2);
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(app_lineages(b), app_lineages(a));
        assert_eq!(served_pins(server).len(), before + 1, "one new App entity");
        assert_eq!((repairs(a), repairs(b)), (0, 0));
        let carried = a
            .db
            .prepare("SELECT c.server_payload FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=4 AND t.pin_owner_kind=0")
            .unwrap()
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .map(Result::unwrap)
            .filter(|raw| raw.windows(3).any(|w| w == [0x98, 0x06, 0x01]))
            .count();
        assert_eq!(carried, 1, "the derived App Pin keeps the unknown field");
    })
}

/// Witness 8 (`OccupiedIdentity`): two round trips with an edit each. The
/// first widening keeps Default's renamed copy on the lineage and gives
/// Ordinary's a derived lineage; after narrowing again (both Profile copies
/// of the first round are taken over), Default's copy is renamed once more.
/// The second widening's ordinal-one variant names the derived lineage that
/// the earlier variant's copies already hold: the merge rule refuses to pick
/// another identity from local state, so it stays an explicit scope case. The
/// follower answers `RepairRequired`, every Pin write answers `STALE_SCOPE`
/// meanwhile, nothing is lost, and a cancel ends it.
#[test]
fn an_occupied_derived_identity_stays_an_explicit_case_that_a_cancel_ends() {
    with_pair(|a, ka, b, kb, server, ops| {
        narrowed(a, ka, b, kb, server, ops);
        let rename =
            |s: &mut Store<'_, '_>, ops: &mut Operations, owner: &str, from: &str, to: &str| {
                let id = id_of(s, 1, owner, from);
                let outcome = run(
                    s,
                    ops,
                    Command::EditPin(pins::Edit {
                        id,
                        owner: profile(owner),
                        scope_generation: generation(s),
                        title: Some(to.into()),
                        url: None,
                    }),
                );
                assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
            };
        rename(a, ops, "Default", "Shared", "One");
        replica::settle(a, ka, b, kb, server, ops, 25);
        widen(a, ops);
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(app_lineages(a).len(), 2);
        // Default's rename is later than the App backup's title: the merged
        // App Pin restates it as intent and publishes it; B shows it too.
        let mut titles: Vec<_> = pins_of(b).into_iter().map(|p| p.1).collect();
        titles.sort();
        assert_eq!(titles, ["One", "Shared"]);
        assert_eq!(app_lineages(b), app_lineages(a));
        change(a, ops, Scope::Profile);
        let progress = follow(a);
        assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
        replica::settle(a, ka, b, kb, server, ops, 25);
        rename(a, ops, "Default", "One", "Two");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let pinned = pins_of(a);
        let rows =
            a.db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap();
        change(a, ops, Scope::App);
        let progress = follow(a);
        assert!(
            matches!(progress, Progress::RepairRequired { .. }),
            "{progress:?}"
        );
        assert_eq!(repairs(a), 1);
        assert_eq!(
            pins_of(a),
            pinned,
            "the choice stays pending, nothing changes"
        );
        let blocked = run(
            a,
            ops,
            Command::EditPin(pins::Edit {
                id: id_of(a, 1, "Default", "Two"),
                owner: profile("Default"),
                scope_generation: generation(a),
                title: Some("Three".into()),
                url: None,
            }),
        );
        assert!(
            matches!(
                blocked,
                Outcome::Rejected {
                    reason: Rejection::StaleScope,
                    ..
                }
            ),
            "{blocked:?}"
        );
        let state = a.inspect_pin_scope(a.token()).unwrap().unwrap();
        let pending = state.pending.unwrap();
        let outcome = run(
            a,
            ops,
            Command::CancelPinScope(phi_core::pins::scope::CancelScope {
                transition: pending.operation,
                desired_revision: pending.revision,
            }),
        );
        assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
        assert!(
            a.inspect_pin_scope(a.token())
                .unwrap()
                .unwrap()
                .pending
                .is_none()
        );
        assert_eq!(pins_of(a), pinned);
        assert_eq!(
            a.db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
            rows,
            "nothing lost"
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        // The same Pins on B (equal ranks: the derived variant kept its
        // source's rank, so the two replicas may break the tie apart).
        let sorted = |mut v: Vec<(String, String)>| {
            v.sort();
            v
        };
        assert_eq!(sorted(pins_of(b)), sorted(pinned));
    })
}

#[path = "data_sync_pin_widening_4c_tests.rs"]
mod slice4c;
