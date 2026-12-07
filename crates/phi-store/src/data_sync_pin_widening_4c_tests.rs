//! Slice 4c: the ways in to what could still leave a widening pending after
//! slice 4b, walked as a user would, on enrolled replicas. Each witness says
//! what the reviewed Mac source (`574c20c4`) does in the same flow.
use super::*;

fn delete(store: &mut Store<'_, '_>, ops: &mut Operations, owner: &str, title: &str) {
    let id = id_of(store, 1, owner, title);
    let outcome = run(
        store,
        ops,
        Command::DeletePin(pins::Delete {
            id,
            owner: profile(owner),
            scope_generation: generation(store),
            only_this_pane: false,
        }),
    );
    assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
}
fn held(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn app_order(store: &Store<'_, '_>) -> Vec<String> {
    store
        .db
        .prepare("SELECT title FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_dormant=0 ORDER BY local_index")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// The deletions that the store decided itself (kind-24 records).
fn local_deletions(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=24",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn rounds(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    for _ in 0..3 {
        replica::round(a, ka, server, ops, 25);
        replica::round(b, kb, server, ops, 25);
    }
}
fn scope_of(store: &Store<'_, '_>) -> (Scope, bool) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    (state.actual, state.pending.is_some())
}

/// Item 1, both devices hold both Profiles. After a narrowing the user deletes
/// the Pin in every Profile, then widens. On the service the App entity is
/// still live (the narrowing kept A's App row as a backup with its claim) and
/// the copies are tombstones; each store holds the copies' deleted identities.
/// The Mac deletes every old target-scope row on a conversion
/// (`migratePinnedTabs`) and its sync tombstones the lineage, so the Pin stays
/// deleted. Before 4c the widening stayed an explicit case. Now the follower
/// first ends the backup as a local deletion of the App identity (a kind-24
/// record and a pending tombstone with a reserved stamp), then applies; the
/// App entity is published as a tombstone and the other Pin is untouched.
#[test]
fn a_pin_deleted_in_every_copy_stays_deleted_when_the_scope_returns() {
    with_pair(|a, ka, b, kb, server, ops| {
        create_app_pin(a, ops, "Shared");
        create_app_pin(a, ops, "Kept");
        narrowed(a, ka, b, kb, server, ops);
        delete(a, ops, "Default", "Shared");
        delete(a, ops, ORDINARY, "Shared");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let tombstones = served_pins(server).iter().filter(|p| p.2).count();
        assert_eq!(
            tombstones, 2,
            "the copies are tombstones, the App entity lives"
        );
        let decided = local_deletions(a);
        change(a, ops, Scope::App);
        let progress = follow(a);
        assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
        // Kind-31 format 18 (the ended claim is a retained obligation of the
        // conversion) around a v23 body.
        assert_eq!(conversions(a).last(), Some(&(18, 23)));
        assert_eq!(
            local_deletions(a),
            decided + 1,
            "the backup ended as a deletion"
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        let app = [("App".to_owned(), "Kept".to_owned())];
        assert_eq!(pins_of(a), app);
        assert_eq!(pins_of(b), app);
        assert_eq!(
            served_pins(server).iter().filter(|p| p.2).count(),
            3,
            "the App entity is a tombstone now"
        );
        assert_eq!((repairs(a), repairs(b)), (0, 0));
    })
}

/// [`with_pair`] where B does not have the account's second Profile
/// (`Ordinary`): A holds both Profiles, B only `Default`. The strict settle of
/// the harness does not apply: B keeps the account's Ordinary Profile as
/// pending inbound work, so these witnesses run plain rounds.
fn with_partial_pair(
    f: impl FnOnce(
        &mut Store<'_, '_>,
        &DevicePrivateKey,
        &mut Store<'_, '_>,
        &DevicePrivateKey,
        &mut Service,
        &mut Operations,
    ),
) {
    let fa = replica_fixture(111, 0);
    let fb = replica_fixture(112, 0);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 171);
    let kb = replica::initialize(&mut b, 172);
    seed_ordinary(&mut a);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(
        phi_core::wire::commits::Kind::Profile,
        &metadata_tests::profile(ORDINARY_UUID, "Work", 100),
    );
    let mut ops = Operations::default();
    for _ in 0..3 {
        replica::round(&mut a, &ka, &mut server, &mut ops, 25);
        replica::round(&mut b, &kb, &mut server, &mut ops, 25);
    }
    f(&mut a, &ka, &mut b, &kb, &mut server, &mut ops)
}
/// An App Pin "Shared", narrowed by A and adopted by B; B holds a copy in
/// Default only and A's Ordinary copy as held input of an owner it lacks.
fn partially_narrowed(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    create_app_pin(a, ops, "Shared");
    rounds(a, ka, b, kb, server, ops);
    change(a, ops, Scope::Profile);
    assert!(matches!(follow(a), Progress::Applied { .. }));
    rounds(a, ka, b, kb, server, ops);
    assert!(matches!(follow(b), Progress::Applied { .. }));
    rounds(a, ka, b, kb, server, ops);
    assert_eq!(pins_of(a).len(), 2);
    assert_eq!(
        pins_of(b),
        [(
            "Profile(LocalProfileId(\"Default\"))".to_owned(),
            "Shared".to_owned()
        )]
    );
    assert_eq!(held(b), 1, "A's Ordinary copy, of an owner B does not have");
}

/// Item 1, a device without a Profile: B deletes its only copy (Default); A's
/// Ordinary copy lives, and B holds it as input of an owner it lacks. B cannot
/// prove the Pin deleted, and it must not delete it: B's widening keeps its
/// App backup and claim unchanged (the copy it holds proves the Pin alive),
/// and A, adopting the choice, merges its Ordinary copy into the same App
/// identity. Both end with the App Pin. The Mac would delete its App row and
/// tombstone the identity: its candidates come only from the rows it has.
#[test]
fn a_device_without_a_profile_keeps_a_pin_that_lives_there() {
    with_partial_pair(|a, ka, b, kb, server, ops| {
        partially_narrowed(a, ka, b, kb, server, ops);
        delete(b, ops, "Default", "Shared");
        rounds(a, ka, b, kb, server, ops);
        assert_eq!(pins_of(b), []);
        assert_eq!(pins_of(a).len(), 1, "A's Ordinary copy");
        change(b, ops, Scope::App);
        assert!(matches!(follow(b), Progress::Applied { .. }));
        assert_eq!(pins_of(b), [("App".to_owned(), "Shared".to_owned())]);
        rounds(a, ka, b, kb, server, ops);
        assert!(matches!(follow(a), Progress::Applied { .. }));
        rounds(a, ka, b, kb, server, ops);
        assert!(matches!(follow(b), Progress::Stable));
        let app = [("App".to_owned(), "Shared".to_owned())];
        assert_eq!(pins_of(a), app);
        assert_eq!(pins_of(b), app);
        assert_eq!(
            (scope_of(a), scope_of(b)),
            ((Scope::App, false), (Scope::App, false))
        );
        assert_eq!((repairs(a), repairs(b)), (0, 0));
    })
}

/// Item 1, a device without a Profile, the Pin deleted in every copy and A
/// widening: A proves it (it holds every Profile) and ends its backup. B,
/// adopting the choice, receives the App identity's remote death while its
/// choice is pending; the follower lands that held death on B's backup first,
/// in the backup's scope, then applies. Nothing is pending on either device.
#[test]
fn a_device_without_a_profile_follows_a_pin_deleted_everywhere() {
    with_partial_pair(|a, ka, b, kb, server, ops| {
        partially_narrowed(a, ka, b, kb, server, ops);
        delete(a, ops, "Default", "Shared");
        delete(a, ops, ORDINARY, "Shared");
        rounds(a, ka, b, kb, server, ops);
        change(a, ops, Scope::App);
        assert!(matches!(follow(a), Progress::Applied { .. }));
        rounds(a, ka, b, kb, server, ops);
        let progress = follow(b);
        assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
        rounds(a, ka, b, kb, server, ops);
        assert_eq!((pins_of(a), pins_of(b)), (vec![], vec![]));
        assert_eq!(
            (scope_of(a), scope_of(b)),
            ((Scope::App, false), (Scope::App, false))
        );
        assert!(
            served_pins(server).iter().all(|p| p.2),
            "every Pin entity a tombstone"
        );
    })
}

/// Item 1, a device without a Profile initiating after a deletion everywhere:
/// B lacks Ordinary but holds the remote death of the Ordinary copy's
/// identity, so it proves the Pin deleted in every copy and ends its backup.
#[test]
fn a_device_without_a_profile_ends_a_pin_deleted_everywhere() {
    with_partial_pair(|a, ka, b, kb, server, ops| {
        partially_narrowed(a, ka, b, kb, server, ops);
        delete(a, ops, "Default", "Shared");
        delete(a, ops, ORDINARY, "Shared");
        rounds(a, ka, b, kb, server, ops);
        let decided = local_deletions(b);
        change(b, ops, Scope::App);
        assert!(matches!(follow(b), Progress::Applied { .. }));
        assert_eq!(local_deletions(b), decided + 1);
        rounds(a, ka, b, kb, server, ops);
        assert!(matches!(follow(a), Progress::Applied { .. }));
        rounds(a, ka, b, kb, server, ops);
        assert_eq!((pins_of(a), pins_of(b)), (vec![], vec![]));
        assert_eq!(
            (scope_of(a), scope_of(b)),
            ((Scope::App, false), (Scope::App, false))
        );
        assert!(served_pins(server).iter().all(|p| p.2));
    })
}

/// Item 2: a pair re-paired in one Profile. In Ordinary the user pairs "Left"
/// with "Other" (layout vertical, so "Right" is left alone and its layout
/// cleared), then pairs "Left" with "Right" again keeping each row's own
/// layout: Left keeps vertical, Right has none. Default still has the pair
/// with vertical on both. Before 4c, the two Left copies merged (same partner
/// lineage and content, same own layout) while the Right copies split (own
/// layout), so Right's second copy named a Left that names the first: a
/// non-reciprocal partner that kept the choice pending. The Mac writes exactly
/// that non-reciprocal link (`insertPinnedTabs` maps each candidate's partner
/// through its own source). Now a row's layout is in its class and a pair
/// carries its partner's class, so both pairs stay apart: two pairs, the
/// second on derived lineages, no case.
#[test]
fn a_pair_repaired_in_one_profile_stays_two_pairs() {
    with_pair(|a, ka, b, kb, server, ops| {
        let left = LocalTabId::new(create_app_pin(a, ops, "Left")).unwrap();
        let right = LocalTabId::new(create_app_pin(a, ops, "Right")).unwrap();
        create_app_pin(a, ops, "Other");
        split(a, ops, Owner::App, left, Some(right), vec![], "vertical");
        narrowed(a, ka, b, kb, server, ops);
        let id = |s: &Store<'_, '_>, t| id_of(s, 1, ORDINARY, t);
        let (l, r, o) = (id(a, "Left"), id(a, "Right"), id(a, "Other"));
        split(
            a,
            ops,
            profile(ORDINARY),
            l.clone(),
            Some(o),
            vec![],
            "vertical",
        );
        let outcome = run(
            a,
            ops,
            Command::SetPinSplit(pins::SetPinSplit {
                id: l,
                owner: profile(ORDINARY),
                scope_generation: generation(a),
                partner: Some(r),
                layout: phi_core::bookmarks::editing::Patch::Keep,
                panes: vec![],
            }),
        );
        assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
        // Since slice S6j5 both halves take the former layout of the pair's
        // anchor (the smaller lineage): `Left`'s `vertical` or `Right`'s none.
        let layouts = |t| column(a, 1, ORDINARY, t, "layout");
        let lineage = |t| match column(a, 1, ORDINARY, t, "pin_lineage") {
            rusqlite::types::Value::Blob(b) => String::from_utf8(b).unwrap(),
            rusqlite::types::Value::Text(t) => t,
            other => panic!("{other:?}"),
        };
        let anchor = if phi_core::split_wire::anchors_pair(&lineage("Left"), &lineage("Right")) {
            rusqlite::types::Value::Text("vertical".into())
        } else {
            rusqlite::types::Value::Null
        };
        assert_eq!(
            (layouts("Left"), layouts("Right")),
            (anchor.clone(), anchor)
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        widen(a, ops);
        let pairs = app_shape(a).iter().filter(|s| s.2 == 2).count();
        assert_eq!(pairs, 4, "{:?}", app_shape(a));
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(app_lineages(b), app_lineages(a));
        assert_eq!((repairs(a), repairs(b)), (0, 0));
    })
}

/// Item 3, held input that the P4 owner refuses. A renames the Default copy,
/// widens and publishes: the App identity (Default's "One") and a derived
/// identity for Ordinary's "Shared". B, which had pulled the rename, renames
/// its own Ordinary copy "Other" without having pulled the widening; its next
/// round pulls A's choice and holds A's App entities, and B's rename cannot be
/// published while the choice is pending. B's own ordinal-one candidate
/// ("Other") names the identity of A's held arrival ("Shared"): P4 matches
/// only equal signatures (owner policy G1-F3), and a collision with held input
/// cannot be left for later landing, so B's conversion stays blocked. Held
/// input lands only when the choice applies or is cancelled, so it is not a
/// wait that a round ends: B's choice stays pending, and B's Pin writes answer
/// `STALE_SCOPE`, until a cancel. Unchanged by 4c (and by 4b); reported.
#[test]
fn a_concurrent_rename_against_a_held_derived_identity_stays_pending() {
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
        for _ in 0..3 {
            replica::round(a, ka, server, ops, 25);
        }
        rename(b, ops, ORDINARY, "Shared", "Other");
        for _ in 0..3 {
            replica::round(b, kb, server, ops, 25);
            replica::round(a, ka, server, ops, 25);
        }
        assert_eq!(scope_of(b), (Scope::Profile, true));
        for _ in 0..3 {
            let progress = follow(b);
            assert!(
                matches!(
                    progress,
                    Progress::RepairRequired { .. } | Progress::Waiting(_)
                ),
                "{progress:?}"
            );
            replica::round(b, kb, server, ops, 25);
            replica::round(a, ka, server, ops, 25);
        }
        assert_eq!(scope_of(b), (Scope::Profile, true), "still pending");
        assert!(held(b) > 0);
    })
}

/// Item 4: A narrows; B, which had not pulled the narrowing, reorders the App
/// Pins and publishes. A pulls the reorder at Profile scope: by the M4 rule
/// for late updates of converted Pins it reaches A's copies first and then the
/// App backups, so a backup is never newer per field than every copy. A then
/// widens and the merged App Pins carry B's order; B adopts; both replicas and
/// the service show the same order under the strict settle.
#[test]
fn a_reorder_by_a_device_that_stayed_behind_converges() {
    with_pair(|a, ka, b, kb, server, ops| {
        create_app_pin(a, ops, "One");
        create_app_pin(a, ops, "Two");
        replica::settle(a, ka, b, kb, server, ops, 25);
        change(a, ops, Scope::Profile);
        assert!(matches!(follow(a), Progress::Applied { .. }));
        let one = id_of(b, 0, "", "One");
        let outcome = run(
            b,
            ops,
            Command::TransferPin(pins::TransferRequest {
                transfer: pins::Transfer {
                    id: one,
                    source: Owner::App,
                    target: Owner::App,
                    partner_hint: None,
                    index: 1,
                    index_includes_source: false,
                },
                scope_generation: generation(b),
            }),
        );
        assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
        replica::round(b, kb, server, ops, 25);
        for _ in 0..3 {
            replica::round(a, ka, server, ops, 25);
        }
        replica::settle(a, ka, b, kb, server, ops, 25);
        widen(a, ops);
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(app_order(a), ["Two", "One"]);
        assert_eq!(app_order(b), app_order(a));
    })
}

/// Item 5: B pulls A's narrowing and holds A's Profile copies; before B
/// follows, A returns to App. The choice returns to B's actual scope, and the
/// Profile-scoped copies stay held on B across later rounds and a later page:
/// they belong to a scope B is not in (the page owner parks input of another
/// scope, M4), not lost. When B later narrows itself, its conversion consumes
/// them and both replicas reach the strict fixed point.
#[test]
fn input_of_another_scope_stays_held_until_that_scope_is_entered() {
    with_pair(|a, ka, b, kb, server, ops| {
        create_app_pin(a, ops, "Shared");
        replica::settle(a, ka, b, kb, server, ops, 25);
        change(a, ops, Scope::Profile);
        assert!(matches!(follow(a), Progress::Applied { .. }));
        for _ in 0..3 {
            replica::round(a, ka, server, ops, 25);
        }
        replica::round(b, kb, server, ops, 25);
        assert_eq!(held(b), 2);
        widen(a, ops);
        for _ in 0..3 {
            replica::round(a, ka, server, ops, 25);
            replica::round(b, kb, server, ops, 25);
        }
        assert_eq!(scope_of(b), (Scope::App, false));
        create_app_pin(a, ops, "Later");
        for _ in 0..3 {
            replica::round(a, ka, server, ops, 25);
            replica::round(b, kb, server, ops, 25);
        }
        assert!(matches!(follow(b), Progress::Stable));
        assert_eq!(held(b), 2, "still held: input of a scope B is not in");
        change(b, ops, Scope::Profile);
        assert!(matches!(follow(b), Progress::Applied { .. }));
        assert_eq!(held(b), 0);
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(pins_of(a), pins_of(b));
    })
}

/// Item 1 with a split: a pair deleted in every Profile (each deletion takes
/// the whole pair). Both App backups of the pair qualify, so the pair ends
/// whole: two pending tombstones, no dangling partner, no case.
#[test]
fn a_pair_deleted_in_every_copy_ends_whole_when_the_scope_returns() {
    with_pair(|a, ka, b, kb, server, ops| {
        let left = LocalTabId::new(create_app_pin(a, ops, "Left")).unwrap();
        let right = LocalTabId::new(create_app_pin(a, ops, "Right")).unwrap();
        create_app_pin(a, ops, "Kept");
        split(a, ops, Owner::App, left, Some(right), vec![], "vertical");
        narrowed(a, ka, b, kb, server, ops);
        delete(a, ops, "Default", "Left");
        delete(a, ops, ORDINARY, "Left");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let decided = local_deletions(a);
        change(a, ops, Scope::App);
        let progress = follow(a);
        assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
        assert_eq!(local_deletions(a), decided + 2, "both backups of the pair");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let app = [("App".to_owned(), "Kept".to_owned())];
        assert_eq!(pins_of(a), app);
        assert_eq!(pins_of(b), app);
        assert_eq!((repairs(a), repairs(b)), (0, 0));
    })
}

fn ended_now(store: &Store<'_, '_>) -> Vec<LocalTabId> {
    crate::data::pins::ended_backups::ended(&store.db, Scope::Profile, Scope::App).unwrap()
}

/// Item 1, rule 4 (a mapped owner's copy must be a deleted identity): in the
/// state of the deletion witness the backup qualifies; with one copy's
/// identity read as not deleted (a synthetic flip inside a rolled-back
/// transaction) it does not, because that copy may live.
#[test]
fn a_backup_ends_only_when_every_mapped_copy_is_a_deleted_identity() {
    with_pair(|a, ka, b, kb, server, ops| {
        narrowed(a, ka, b, kb, server, ops);
        delete(a, ops, "Default", "Shared");
        delete(a, ops, ORDINARY, "Shared");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let backup = rows_of(a, 0);
        let ended: Vec<String> = ended_now(a)
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        assert_eq!(ended, backup);
        let app: Vec<u8> =
            a.db.query_row(
                "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=?",
                [backup[0].as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let lineage = phi_core::pin_identity::Key::decode(&app)
            .unwrap()
            .lineage()
            .to_owned();
        let copy = phi_core::pin_identity::Key::new(
            lineage,
            wire::PinOwner::Profile(ORDINARY_UUID.into()),
        )
        .unwrap();
        let tx = a.db.unchecked_transaction().unwrap();
        let flipped = tx
            .execute(
                "UPDATE entity_cursors SET deleted_at_ms=NULL,pending_delete=0 WHERE kind=4 AND identity=?",
                [copy.encode()],
            )
            .unwrap();
        assert_eq!(flipped, 1);
        assert_eq!(
            crate::data::pins::ended_backups::ended(&tx, Scope::Profile, Scope::App).unwrap(),
            vec![]
        );
        tx.rollback().unwrap();
    })
}

/// Item 1, rule 3 (no held live input of the lineage), and a way in that stays
/// pending: B renames its Ordinary copy and publishes; A, which had not pulled
/// the rename, deletes both copies and asks to widen, then pulls the rename
/// while its choice is pending. The held rename proves the Pin alive, so A's
/// backup does not end. The rename of a copy that A deleted is a conflict
/// between a local deletion and a remote edit; while the choice is pending the
/// rename stays held, so the widening is an explicit case (`RepairRequired`)
/// that only a cancel ends. After the cancel the page owner resolves the
/// conflict in the actual scope and both replicas converge.
#[test]
fn a_held_edit_of_a_deleted_copy_keeps_the_backup_and_stays_a_case() {
    with_pair(|a, ka, b, kb, server, ops| {
        narrowed(a, ka, b, kb, server, ops);
        let id = id_of(b, 1, ORDINARY, "Shared");
        let outcome = run(
            b,
            ops,
            Command::EditPin(pins::Edit {
                id,
                owner: profile(ORDINARY),
                scope_generation: generation(b),
                title: Some("Renamed".into()),
                url: None,
            }),
        );
        assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
        replica::round(b, kb, server, ops, 25);
        delete(a, ops, "Default", "Shared");
        delete(a, ops, ORDINARY, "Shared");
        change(a, ops, Scope::App);
        drop(replica::pull(a, ka, server, 25));
        assert!(held(a) > 0, "the rename is held by the pending choice");
        assert_eq!(ended_now(a), vec![], "a held live copy keeps the backup");
        let progress = follow(a);
        assert!(
            matches!(progress, Progress::RepairRequired { .. }),
            "{progress:?}"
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
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(scope_of(a), (Scope::Profile, false));
        assert_eq!(pins_of(a), pins_of(b));
    })
}

/// Item 1, rule 5 (the copy under an owner this device lacks must be recorded
/// dead): B, which lacks Ordinary, narrows; A adopts and creates the Ordinary
/// copy. Before B pulls that copy, B deletes its only copy and asks to widen.
/// B holds neither the Ordinary copy nor its death, so it cannot prove the Pin
/// deleted and does not end its backup. Before slice S6b the choice waited
/// until the copy arrived; since S6b (kind-31 v24, open point 55 item 4) B
/// keeps the backup unchanged and applies at once, publishing nothing for it.
/// Once the copy arrives A merges its copy, and both show the App Pin.
#[test]
fn a_device_without_a_profile_does_not_end_a_pin_whose_copy_has_not_arrived() {
    with_partial_pair(|a, ka, b, kb, server, ops| {
        create_app_pin(a, ops, "Shared");
        rounds(a, ka, b, kb, server, ops);
        change(b, ops, Scope::Profile);
        assert!(matches!(follow(b), Progress::Applied { .. }));
        for _ in 0..3 {
            replica::round(b, kb, server, ops, 25);
        }
        for _ in 0..3 {
            replica::round(a, ka, server, ops, 25);
            let _ = follow(a);
        }
        assert_eq!(pins_of(a).len(), 2, "A created the Ordinary copy");
        delete(b, ops, "Default", "Shared");
        change(b, ops, Scope::App);
        assert_eq!(held(b), 0, "the Ordinary copy has not arrived");
        assert_eq!(ended_now(b), vec![]);
        let progress = follow(b);
        assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
        assert!(last_body_is_v24(b));
        assert_eq!(pins_of(b), [("App".to_owned(), "Shared".to_owned())]);
        assert_eq!(repairs(b), 0);
        for _ in 0..3 {
            replica::round(b, kb, server, ops, 25);
            replica::round(a, ka, server, ops, 25);
            let _ = follow(b);
            let _ = follow(a);
        }
        let app = [("App".to_owned(), "Shared".to_owned())];
        assert_eq!(pins_of(b), app);
        assert_eq!(pins_of(a), app);
    })
}

/// Slice S6b (open point 55, item 4), the flow above: B cannot prove that its
/// App backup's Pin is deleted (the Ordinary copy of an owner B lacks has not
/// arrived). With the switch `KEEP_SCOPE_CASES` (no v24, the rule before S6b)
/// B's widening does not apply; under v24 it applies at once and keeps the
/// backup's row and claim unchanged, publishing nothing at it.
#[test]
fn an_unprovable_backup_is_kept_and_the_widening_applies() {
    for keep in [false, true] {
        with_partial_pair(|a, ka, b, kb, server, ops| {
            create_app_pin(a, ops, "Shared");
            rounds(a, ka, b, kb, server, ops);
            change(b, ops, Scope::Profile);
            assert!(matches!(follow(b), Progress::Applied { .. }));
            for _ in 0..3 {
                replica::round(b, kb, server, ops, 25);
            }
            for _ in 0..3 {
                replica::round(a, ka, server, ops, 25);
                let _ = follow(a);
            }
            delete(b, ops, "Default", "Shared");
            let backup = rows_of(b, 0);
            assert_eq!(backup.len(), 1);
            let claim: Vec<u8> =
                b.db.query_row(
                    "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=?",
                    [backup[0].as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            change(b, ops, Scope::App);
            assert_eq!(ended_now(b), vec![]);
            crate::data::tests::KEEP_SCOPE_CASES.with(|k| k.set(keep));
            let progress = follow(b);
            crate::data::tests::KEEP_SCOPE_CASES.with(|k| k.set(false));
            if keep {
                assert!(
                    !matches!(progress, Progress::Applied { .. }),
                    "{progress:?}"
                );
                return;
            }
            assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
            assert!(last_body_is_v24(b));
            assert_eq!(rows_of(b, 0), backup, "the backup's row is kept");
            let kept: (Option<String>, Option<Vec<u8>>) = b
                .db
                .query_row(
                    "SELECT local_claim,pending_outbound FROM entity_cursors WHERE kind=4 AND identity=?",
                    [&claim],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                kept,
                (Some(backup[0].clone()), None),
                "claim kept, nothing owed"
            );
            let tag = tag_of(&phi_core::pin_identity::Key::decode(&claim).unwrap());
            let before = served_pins(server).into_iter().find(|p| p.0 == tag);
            replica::round(b, kb, server, ops, 25);
            assert_eq!(
                served_pins(server).into_iter().find(|p| p.0 == tag),
                before,
                "nothing published at the kept backup"
            );
        })
    }
}

/// Whether the store's newest scope conversion carries a kind-31 v24 body.
fn last_body_is_v24(store: &Store<'_, '_>) -> bool {
    let raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let magic = b"phi-pin-scope-conversion-v24\0";
    raw.windows(magic.len()).any(|w| w == magic)
}

/// The client tag of a Pin identity.
fn tag_of(key: &phi_core::pin_identity::Key) -> String {
    phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Pin,
        identity: key.encode(),
    }
    .tag()
    .unwrap()
}
/// The wire identity that claims `row`.
fn claim_of(store: &Store<'_, '_>, row: &str) -> phi_core::pin_identity::Key {
    let identity: Vec<u8> = store
        .db
        .query_row(
            "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=?",
            [row],
            |r| r.get(0),
        )
        .unwrap();
    phi_core::pin_identity::Key::decode(&identity).unwrap()
}
/// The identity of the Pin's copy in the Ordinary Profile.
fn ordinary_copy(app: &phi_core::pin_identity::Key) -> phi_core::pin_identity::Key {
    phi_core::pin_identity::Key::new(
        app.lineage().to_owned(),
        wire::PinOwner::Profile(ORDINARY_UUID.into()),
    )
    .unwrap()
}
/// The state of [`a_device_without_a_profile_ends_a_pin_deleted_everywhere`]
/// before B asks to widen: A deleted both copies; B lacks Ordinary and holds
/// the Ordinary copy's death as a standing tag-only record (its tombstone
/// arrival at reason 5, disposition 3, and its `unmatched_tombstones` row).
/// With that evidence untouched the backup qualifies. Returns B's App backup,
/// the Ordinary copy's tag and the record's version.
fn ordinary_death(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) -> (String, String, i64) {
    partially_narrowed(a, ka, b, kb, server, ops);
    delete(a, ops, "Default", "Shared");
    delete(a, ops, ORDINARY, "Shared");
    rounds(a, ka, b, kb, server, ops);
    let backup = rows_of(b, 0);
    assert_eq!(backup.len(), 1);
    let tag = tag_of(&ordinary_copy(&claim_of(b, &backup[0])));
    let version: i64 =
        b.db.query_row(
            "SELECT u.server_version FROM unmatched_tombstones u JOIN unreadable_arrivals a ON a.birthday=u.birthday AND a.tag_hash=u.tag_hash AND a.server_version=u.server_version WHERE u.tag_hash=? AND a.reason=5 AND a.disposition=3",
            [&tag],
            |r| r.get(0),
        )
        .unwrap();
    let ended: Vec<String> = ended_now(b).iter().map(|id| id.as_str().into()).collect();
    assert_eq!(ended, backup, "the untouched evidence proves the death");
    (backup[0].clone(), tag, version)
}
/// B asks to widen with its (altered) evidence: the pre-step ends nothing, and
/// Apply then refuses the altered ledger with `refusal` (each state is
/// synthetic, and Apply's own ledger checks reject it; before the fix the
/// pre-step had already committed the deletion by then). Nothing is decided or
/// owed for publication: no kind-24 record, the backup row and its live claim
/// stay, the claim owes no tombstone and no Pin commit is prepared. The choice
/// stays pending.
fn left_alone(b: &mut Store<'_, '_>, ops: &mut Operations, backup: &str, refusal: &str) {
    let decided = local_deletions(b);
    let app = claim_of(b, backup);
    assert_eq!(ended_now(b), vec![]);
    change(b, ops, Scope::App);
    let progress = b.follow_pin_scope_at(b.token(), 0, Trigger::Wake, Some(date()));
    assert_eq!(format!("{:?}", progress.err()), format!("Some({refusal})"));
    assert_eq!(local_deletions(b), decided, "nothing was deleted");
    let prepared: i64 =
        b.db.query_row(
            "SELECT count(*) FROM prepared_commits WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(prepared, 0, "nothing is prepared for publication");
    assert_eq!(rows_of(b, 0), [backup.to_owned()], "the backup stays");
    let owed: (i64, i64, bool) =
        b.db.query_row(
            "SELECT pending_tombstone,pending_delete,local_claim IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",
            [app.encode()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        owed,
        (0, 0, true),
        "the App identity is still claimed and owes nothing"
    );
    assert_eq!(scope_of(b), (Scope::Profile, true));
}

/// Review of 4c (2026-11-22): a death recorded under an earlier birthday does
/// not prove a copy dead in the current account. The store retires its whole
/// raw ledger with the birthday (cleanup after a latched reset), so this state
/// is synthetic: the record's rows are moved to an earlier birthday. Before the
/// fix any reason-5 arrival of the tag counted and B deleted the App Pin.
#[test]
fn a_death_of_an_earlier_birthday_does_not_end_a_backup() {
    with_partial_pair(|a, ka, b, kb, server, ops| {
        let (backup, tag, _) = ordinary_death(a, ka, b, kb, server, ops);
        for table in ["unreadable_arrivals", "unmatched_tombstones"] {
            let moved =
                b.db.execute(
                    &format!("UPDATE {table} SET birthday='earlier-birthday' WHERE tag_hash=?"),
                    [&tag],
                )
                .unwrap();
            assert!(moved > 0);
        }
        left_alone(b, ops, &backup, "InvalidData");
    })
}

/// Review of 4c: a superseded death (disposition 2, resolved by a newer
/// version of the tag) does not stand. Only a death still held unmatched
/// (disposition 3) is the tag-only form; one already matched (disposition 7)
/// counts through its deleted cursor instead. Before the fix the superseded
/// arrival counted.
#[test]
fn a_superseded_death_does_not_end_a_backup() {
    with_partial_pair(|a, ka, b, kb, server, ops| {
        let (backup, tag, version) = ordinary_death(a, ka, b, kb, server, ops);
        let superseded =
            b.db.execute(
                "UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE tag_hash=? AND server_version=? AND reason=5",
                params![version + 1, tag, version],
            )
            .unwrap();
        assert_eq!(superseded, 1);
        left_alone(b, ops, &backup, "InvalidData");
    })
}

/// Review of 4c: a death followed by a newer arrival of the same identity
/// (here a live version this device holds but cannot read, so it is not a
/// held Pin that rule 3 sees) does not prove the copy dead: the identity may
/// have been re-created. A readable newer live version of an owner this device
/// lacks is held Pin input and was already refused by rule 3. Before the fix
/// the older death counted.
#[test]
fn a_death_followed_by_a_newer_arrival_does_not_end_a_backup() {
    with_partial_pair(|a, ka, b, kb, server, ops| {
        let (backup, tag, version) = ordinary_death(a, ka, b, kb, server, ops);
        let birthday: String =
            b.db.query_row("SELECT birthday FROM sync_state", [], |r| r.get(0))
                .unwrap();
        b.db.execute(
            "INSERT INTO unreadable_arrivals(birthday,tag_hash,server_version,server_id,envelope,inferred_kind,reason,key_fingerprint,build_discriminator,retry_count,last_seen_ms,disposition,resolved_by_version) VALUES(?,?,?,'re-created',x'00',NULL,1,x'00','synthetic',0,0,0,NULL)",
            params![birthday, tag, version + 1],
        )
        .unwrap();
        left_alone(b, ops, &backup, "UnsupportedState");
    })
}

/// Review of 4c, the sibling guards, each in a rolled-back transaction on a
/// state whose backup qualifies: a newer arrival of a mapped copy's deleted
/// identity (a re-creation under the same key), a newer arrival of the
/// backup's own identity, a latched reconfiguration (a birthday reset not yet
/// cleaned up), and an `unmatched_tombstones` row without its own tombstone
/// arrival each keep the backup. (A record at an unpublished version cannot
/// exist: the table's CHECK requires `server_version>0`.)
#[test]
fn stale_or_superseded_evidence_never_ends_a_backup() {
    with_pair(|a, ka, b, kb, server, ops| {
        narrowed(a, ka, b, kb, server, ops);
        delete(a, ops, "Default", "Shared");
        delete(a, ops, ORDINARY, "Shared");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let backup = rows_of(a, 0);
        let ended = |db: &Connection| {
            crate::data::pins::ended_backups::ended(db, Scope::Profile, Scope::App)
                .unwrap()
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(ended(&a.db), backup);
        let app = claim_of(a, &backup[0]);
        let birthday: String =
            a.db.query_row("SELECT birthday FROM sync_state", [], |r| r.get(0))
                .unwrap();
        for key in [ordinary_copy(&app), app.clone()] {
            let version: i64 =
                a.db.query_row(
                    "SELECT server_version FROM entity_cursors WHERE kind=4 AND identity=?",
                    [key.encode()],
                    |r| r.get(0),
                )
                .unwrap();
            let tx = a.db.unchecked_transaction().unwrap();
            tx.execute(
                "INSERT INTO unreadable_arrivals(birthday,tag_hash,server_version,server_id,envelope,inferred_kind,reason,key_fingerprint,build_discriminator,retry_count,last_seen_ms,disposition,resolved_by_version) VALUES(?,?,?,'newer',x'00',NULL,1,x'00','synthetic',0,0,0,NULL)",
                params![birthday, tag_of(&key), version + 1],
            )
            .unwrap();
            assert_eq!(ended(&tx), Vec::<String>::new(), "{key:?}");
            tx.rollback().unwrap();
        }
        let tx = a.db.unchecked_transaction().unwrap();
        tx.execute("UPDATE sync_state SET reconfiguration_required=1", [])
            .unwrap();
        assert_eq!(ended(&tx), Vec::<String>::new(), "a latched reset");
        tx.rollback().unwrap();
    });
    with_partial_pair(|a, ka, b, kb, server, ops| {
        let (_, tag, _) = ordinary_death(a, ka, b, kb, server, ops);
        let tx = b.db.unchecked_transaction().unwrap();
        let removed = tx
            .execute(
                "DELETE FROM unreadable_arrivals WHERE tag_hash=? AND reason=5 AND disposition=3",
                [&tag],
            )
            .unwrap();
        assert_eq!(removed, 1);
        assert_eq!(
            crate::data::pins::ended_backups::ended(&tx, Scope::Profile, Scope::App).unwrap(),
            vec![],
            "an unmatched tombstone without its own arrival"
        );
        tx.rollback().unwrap();
    })
}
