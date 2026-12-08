//! Witnesses of device-only Profiles (`docs/sync-design.md`, "Device-only
//! Profiles") on two enrolled replicas of one account and its service: a
//! Profile that the host keeps on its device, and everything it owns, reach
//! neither the service nor the other replica, never pause a round, and are
//! followed from the native list's mark.
use super::*;
use crate::data::profile_reconcile::Reconciled;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        movement::{self, Destination, Owner as TreeOwner, Parent},
    },
    commands::{CreateSpace, EmptyTitle, SpaceRef},
    ids::Generation,
    pins,
};

const AGENT: &str = "Profile 7";
const AGENT_NAME: &str = "Phi Agent (reserved)";

/// The native list of a replica: Default, Ordinary and the agents' Profile,
/// with the marks given.
fn natives(ordinary: bool, agent: Option<bool>) -> Vec<NativeProfile> {
    let mut list = vec![
        NativeProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Local".into(),
            device_only: false,
        },
        NativeProfile {
            id: LocalProfileId::new(ORDINARY.into()).unwrap(),
            name: "Work".into(),
            device_only: ordinary,
        },
    ];
    if let Some(mark) = agent {
        list.push(NativeProfile {
            id: LocalProfileId::new(AGENT.into()).unwrap(),
            name: AGENT_NAME.into(),
            device_only: mark,
        });
    }
    list
}
fn scope(store: &Store<'_, '_>, id: &str) -> Option<i64> {
    store
        .db
        .query_row("SELECT scope FROM profiles WHERE local_id=?", [id], |r| {
            r.get(0)
        })
        .optional()
        .unwrap()
}
fn reconciled(store: &mut Store<'_, '_>, list: &[NativeProfile]) -> Option<Reconciled> {
    // A round left open by the harness holds the Profile set; it ends first.
    store.sync_session.retire();
    match store
        .reconcile_native_profiles(store.token(), list)
        .unwrap()
    {
        Reconciliation::Changed { changed, .. } => Some(changed),
        Reconciliation::Unchanged => None,
        other => panic!("{other:?}"),
    }
}
/// A round whose native inventory is `list`, up to the admission's answer.
fn admit_list(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    list: Vec<NativeProfile>,
) -> Result<sync::Handle, Error> {
    let proof = fresh(store, private);
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let inventory = store
        .begin_sync_round(store.token(), current_domain(store), &proof, private, now)
        .unwrap();
    let handle = inventory.handle().clone();
    store
        .finish_sync_inventory(inventory, InventoryResult::Observed(list))
        .map(|()| handle)
}
fn run(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    store.execute_at(store.token(), &request, date()).unwrap()
}
/// What `profile` owns once filled: a Space with a bookmark, a Pin of the
/// current scope and a rule. Returns the Space.
fn fill(store: &mut Store<'_, '_>, ops: &mut Operations, profile: &str) -> LocalSpaceId {
    let profile_id = LocalProfileId::new(profile.into()).unwrap();
    let Outcome::SpaceCreated { id: space, .. } = run(
        store,
        ops,
        Command::CreateSpace(CreateSpace {
            profile: profile_id.clone(),
            name: "Agent work".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) else {
        panic!("space")
    };
    let outcome = run(
        store,
        ops,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("https://agent.test/".into()),
            title: Some("Agent bookmark".into()),
            empty_title: EmptyTitle::Preserve,
            secondary: None,
            assets: [None, None],
            destination: Destination {
                owner: TreeOwner {
                    profile: profile_id.clone(),
                    space: SpaceRef::Space(space.clone()),
                },
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    );
    assert!(matches!(outcome, Outcome::Created { .. }), "{outcome:?}");
    let (kind, generation): (i64, i64) = store
        .db
        .query_row(
            "SELECT actual_pin_scope,scope_generation FROM data_settings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let owner = match kind {
        1 => pins::Owner::Profile(profile_id.clone()),
        2 => pins::Owner::Space {
            profile: profile_id.clone(),
            space: SpaceRef::Space(space.clone()),
        },
        _ => panic!("an App Pin is no Profile's"),
    };
    let outcome = run(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner,
            scope_generation: Generation::new(generation).unwrap(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "Agent pin".into(),
                url: UrlInput::Serialized("https://agent-pin.test/".into()),
                partner: None,
                layout: None,
            }],
            index: None,
        }),
    );
    assert!(matches!(outcome, Outcome::Created { .. }), "{outcome:?}");
    let outcome = run(
        store,
        ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "agent.test".into(),
                    path: Some("/".into()),
                    ask: true,
                },
                target: phi_core::rules::Target::Space(space.clone()),
                index: None,
            }],
            ..Default::default()
        }),
    );
    assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
    space
}
/// Every trace of `profile` in sync state: a mapping, a Space mapping of its
/// Spaces, and a cursor with the account's state (a server row, or a baseline) that
/// claims one of its rows. A rule keeps a local cursor from its creation; it
/// stays local.
fn traces(store: &Store<'_, '_>, profile: &str) -> [i64; 4] {
    store
        .db
        .query_row(
            "SELECT (SELECT count(*) FROM profile_mappings WHERE local_id=?1),
             (SELECT count(*) FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id IN (SELECT local_id FROM spaces WHERE profile_id=?1)),
             (SELECT count(*) FROM entity_cursors WHERE (server_id IS NOT NULL OR server_payload IS NOT NULL OR reconciled_payload IS NOT NULL) AND local_claim IN (SELECT local_id FROM tab_rows WHERE profile_id=?1 OR pin_owner_id=?1 OR space_id IN (SELECT local_id FROM spaces WHERE profile_id=?1))),
             (SELECT count(*) FROM entity_cursors WHERE (server_id IS NOT NULL OR server_payload IS NOT NULL OR reconciled_payload IS NOT NULL) AND local_claim IN (SELECT local_id FROM url_rules WHERE space_id IN (SELECT local_id FROM spaces WHERE profile_id=?1)))",
            [profile],
            |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
        )
        .unwrap()
}
/// Every row that `profile` owns, comparable.
fn owned(store: &Store<'_, '_>, profile: &str) -> Vec<Vec<rusqlite::types::Value>> {
    let mut out = Vec::new();
    for sql in [
        "SELECT local_id,guid,display_name,availability,scope FROM profiles WHERE local_id=?1",
        "SELECT * FROM spaces WHERE profile_id=?1 ORDER BY local_id",
        "SELECT * FROM tab_rows WHERE profile_id=?1 OR pin_owner_id=?1 OR space_id IN (SELECT local_id FROM spaces WHERE profile_id=?1) ORDER BY local_id",
        "SELECT * FROM url_rules WHERE space_id IN (SELECT local_id FROM spaces WHERE profile_id=?1) ORDER BY local_id",
    ] {
        let mut q = store.db.prepare(sql).unwrap();
        let n = q.column_count();
        out.extend(
            q.query_map([profile], |r| {
                (0..n)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .map(Result::unwrap),
        );
    }
    out
}

/// The core's rename of the agents' Profile to "Agents", applied natively.
fn rename_agent(store: &mut Store<'_, '_>, list: Vec<NativeProfile>) {
    use crate::data::profile_rename as rename;
    let op = OperationId::from_bytes([0xa7; 16]);
    let local = LocalProfileId::new(AGENT.into()).unwrap();
    let rename::Start::Check(check) = store
        .begin_profile_rename(store.token(), op, local.clone(), "Agents".into())
        .unwrap()
    else {
        panic!("a new check")
    };
    let observation = rename::Observation {
        local: local.clone(),
        guid: check.guid().into(),
        incarnation: [42; 32],
        native: list,
        unavailable: false,
    };
    store
        .finish_profile_rename_check_at(check, Some(observation), 100)
        .unwrap()
        .unwrap();
    let attempt = store.issue_profile_rename(store.token(), op).unwrap();
    let request = attempt.request().clone();
    store
        .finish_profile_rename(
            attempt,
            rename::Outcome::Applied {
                local: request.local,
                guid: request.guid,
                incarnation: request.incarnation,
                name: "Agents".into(),
            },
        )
        .unwrap();
}

/// A device-only Profile taken in from the list, with a Space, a bookmark,
/// a Pin of its own and a rule, never pauses a round; rounds publish nothing
/// of it, and the other replica and the service never see it. Its rename and
/// its going away publish nothing either.
#[test]
fn a_device_only_profile_and_what_it_owns_reach_neither_the_service_nor_the_other_replica() {
    with_pair_in(1, |a, ka, b, kb, server, ops| {
        let list = natives(false, Some(true));
        // Taken in at the round's admission, which pauses once for it, as
        // for any change of the list.
        assert_eq!(
            admit_list(a, ka, list.clone()).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        assert_eq!(scope(a, AGENT), Some(1));
        fill(a, ops, AGENT);
        let mine = owned(a, AGENT);
        let on_server = served(server);
        let b_view = replica::projection(b);
        // The first round: admitted at once, publishes nothing.
        let h = admit_list(a, ka, list.clone()).expect("a device-only Profile never pauses");
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server, "nothing of it is published");
        assert_eq!(owned(a, AGENT), mine, "and nothing of it changes");
        assert_eq!(traces(a, AGENT), [0; 4]);
        replica::round(b, kb, server, ops, 25);
        assert_eq!(replica::projection(b), b_view);
        assert_eq!(scope(b, AGENT), None);
        // Renamed through the core's rename: still nothing.
        rename_agent(a, list.clone());
        assert_eq!(
            a.db.query_row(
                "SELECT display_name FROM profiles WHERE local_id=?",
                [AGENT],
                |r| r.get::<_, Option<String>>(0)
            )
            .unwrap()
            .as_deref(),
            Some("Agents")
        );
        let h = admit_list(a, ka, list.clone()).unwrap();
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server);
        // Gone natively: absent, and still nothing.
        let without = natives(false, None);
        assert_eq!(
            admit_list(a, ka, without.clone()).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        assert_eq!(availability(a, AGENT), Some(2));
        let h = admit_list(a, ka, without).unwrap();
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server);
        assert_eq!(traces(a, AGENT), [0; 4]);
        replica::round(b, kb, server, ops, 25);
        assert_eq!(replica::projection(b), b_view);
    })
}

/// A mark that arrives for a Profile taken in as ordinary but not mapped yet
/// is followed: the round that paused for it is admitted, and nothing of the
/// Profile is published. A cleared mark makes the row ordinary again, so the
/// round pauses for it as for any unmapped Profile. A mark on a mapped
/// Profile, or on the `Default` Profile, is refused: the row stays in the
/// account and keeps syncing.
#[test]
fn a_late_mark_is_followed_and_a_mark_on_a_profile_in_the_account_is_refused() {
    with_pair_in(1, |a, ka, _b, _kb, server, ops| {
        // Taken in as ordinary: the round pauses for its registration.
        assert_eq!(
            admit_list(a, ka, natives(false, Some(false))).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        assert_eq!(scope(a, AGENT), Some(0));
        assert_eq!(
            admit_list(a, ka, natives(false, Some(false))).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused)),
            "an ordinary unmapped Profile pauses"
        );
        fill(a, ops, AGENT);
        let on_server = served(server);
        // The mark arrives: followed at the admission, which pauses once.
        assert_eq!(
            admit_list(a, ka, natives(false, Some(true))).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        assert_eq!(scope(a, AGENT), Some(1));
        let h = admit_list(a, ka, natives(false, Some(true))).expect("admitted");
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server);
        assert_eq!(traces(a, AGENT), [0; 4]);
        // Refused on the mapped Ordinary and on Default.
        let mut refused = natives(true, Some(true));
        refused[0].device_only = true;
        let before = header(&a.db).unwrap();
        assert_eq!(reconciled(a, &refused), None);
        assert_eq!(header(&a.db).unwrap(), before, "a refusal writes nothing");
        assert_eq!(
            (scope(a, ORDINARY), scope(a, "Default")),
            (Some(0), Some(0))
        );
        let h = admit_list(a, ka, refused.clone()).expect("the refused marks do not pause");
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(traces(a, ORDINARY)[0], 1, "Ordinary stays in the account");
        // The count of refusals is the reconciliation's only record.
        let mut changed = refused.clone();
        changed[2].device_only = false;
        let unmarked = reconciled(a, &changed).unwrap();
        assert_eq!(
            unmarked.unmarked,
            [LocalProfileId::new(AGENT.into()).unwrap()]
        );
        assert_eq!(unmarked.refused, 2);
        // Cleared: ordinary again, so the round pauses for it.
        assert_eq!(scope(a, AGENT), Some(0));
        assert_eq!(
            admit_list(a, ka, natives(false, Some(false))).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
    })
}

/// Changes the Pin scope and has the follower apply it.
fn change_scope(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    target: pins::Scope,
    preferred_profile: Option<&str>,
    preferred_space: Option<&LocalSpaceId>,
) -> Outcome {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    run(
        store,
        ops,
        Command::ChangePinScope(pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: preferred_profile.map(|p| LocalProfileId::new(p.into()).unwrap()),
            preferred_space: preferred_space.cloned(),
        }),
    )
}
fn apply_scope(store: &mut Store<'_, '_>) {
    let progress = store
        .follow_pin_scope_at(
            store.token(),
            0,
            crate::data::pin_scope::follower::Trigger::ExplicitRetry,
            Some(date()),
        )
        .unwrap();
    assert!(
        matches!(
            progress,
            crate::data::pin_scope::follower::Progress::Applied { .. }
        ),
        "{progress:?}"
    );
}
fn rejected(outcome: Outcome) -> Rejection {
    match outcome {
        Outcome::Rejected { reason, .. } => reason,
        other => panic!("{other:?}"),
    }
}
/// The Pins of a replica with the agents' URL.
fn agent_pins(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND url='https://agent-pin.test/'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// A Pin scope change leaves a device-only Profile's Pins alone (the review
/// of A1): widening to the App scope does not fold them into the account's
/// App Pins, it does not wait for their owner's mapping, and narrowing back
/// neither retires them nor gives the Profile copies. Nothing of them reaches
/// the service or the other replica, and nothing of them is lost. A device-only
/// Profile, or one of its Spaces, is refused as the preferred owner.
#[test]
fn a_pin_scope_change_leaves_a_device_only_profiles_pins_alone() {
    with_pair_in(1, |a, ka, b, kb, server, ops| {
        let list = natives(false, Some(true));
        assert_eq!(
            admit_list(a, ka, list.clone()).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        let space = fill(a, ops, AGENT);
        let mine = owned(a, AGENT);
        assert_eq!(agent_pins(a), 1);
        // Refused as the preferred owner, with nothing changed.
        let before = header(&a.db).unwrap();
        assert_eq!(
            rejected(change_scope(a, ops, pins::Scope::App, Some(AGENT), None)),
            Rejection::UnavailableOwner
        );
        assert_eq!(header(&a.db).unwrap().0, before.0);
        // Widened to the App scope: applied at once, the agents' Pin stays
        // its Profile's and no App Pin carries it.
        assert!(matches!(
            change_scope(a, ops, pins::Scope::App, Some(ORDINARY), None),
            Outcome::PinScopeRequested { .. }
        ));
        apply_scope(a);
        assert_eq!(owned(a, AGENT), mine);
        assert_eq!(agent_pins(a), 1, "no App copy of the agents' Pin");
        let h = admit_list(a, ka, list.clone()).unwrap();
        pull_and_publish(a, &h, ka, server, ops);
        replica::round(b, kb, server, ops, 25);
        assert_eq!(agent_pins(b), 0, "nothing of it reached B");
        assert_eq!(traces(a, AGENT), [0; 4]);
        // Narrowed back: neither retired nor copied into.
        let pins_before: i64 =
            a.db.query_row(
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND profile_id=?",
                [AGENT],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            rejected(change_scope(a, ops, pins::Scope::Space, None, Some(&space))),
            Rejection::UnavailableOwner,
            "a Space of the device-only Profile is no preferred owner"
        );
        assert!(matches!(
            change_scope(a, ops, pins::Scope::Profile, None, None),
            Outcome::PinScopeRequested { .. }
        ));
        apply_scope(a);
        assert_eq!(owned(a, AGENT), mine);
        assert_eq!(
            a.db.query_row(
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND profile_id=?",
                [AGENT],
                |r| r.get::<_, i64>(0),
            )
            .unwrap(),
            pins_before
        );
        let h = admit_list(a, ka, list).unwrap();
        pull_and_publish(a, &h, ka, server, ops);
        replica::round(b, kb, server, ops, 25);
        assert_eq!(agent_pins(b), 0);
        assert_eq!(traces(a, AGENT), [0; 4]);
    })
}

/// No command carries a row across the boundary of a device-only Profile, in
/// either direction: moving, copying or converting its bookmarks and Pins,
/// transferring a Pin, rebinding a Space, retargeting a rule and the default
/// Space role are each refused with `UnavailableOwner`, with nothing written.
/// A round then publishes nothing of it, and its rows are as they were.
#[test]
fn no_command_carries_a_row_across_the_boundary_of_a_device_only_profile() {
    use phi_core::bookmarks::{cloning, movement::Selection};
    with_pair_in(1, |a, ka, _b, _kb, server, ops| {
        let list = natives(false, Some(true));
        assert_eq!(
            admit_list(a, ka, list.clone()).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        let space = fill(a, ops, AGENT);
        let ordinary_space: LocalSpaceId = LocalSpaceId::new(
            a.db.query_row(
                "SELECT local_id FROM spaces WHERE profile_id=?",
                [ORDINARY],
                |r| r.get::<_, String>(0),
            )
            .unwrap(),
        )
        .unwrap();
        let id = |sql: &str| -> LocalTabId {
            LocalTabId::new(
                a.db.query_row(sql, [AGENT], |r| r.get::<_, String>(0))
                    .unwrap(),
            )
            .unwrap()
        };
        let bookmark = id("SELECT local_id FROM tab_rows WHERE row_kind=1 AND profile_id=?");
        let pin = id("SELECT local_id FROM tab_rows WHERE row_kind=3 AND profile_id=?");
        let rule = phi_core::ids::LocalRuleId::new(
            a.db.query_row(
                "SELECT local_id FROM url_rules WHERE space_id IN (SELECT local_id FROM spaces WHERE profile_id=?)",
                [AGENT],
                |r| r.get::<_, String>(0),
            )
            .unwrap(),
        )
        .unwrap();
        let agent_owner = TreeOwner {
            profile: LocalProfileId::new(AGENT.into()).unwrap(),
            space: SpaceRef::Space(space.clone()),
        };
        let ordinary_owner = TreeOwner {
            profile: LocalProfileId::new(ORDINARY.into()).unwrap(),
            space: SpaceRef::Space(ordinary_space.clone()),
        };
        let generation = a.inspect_pin_scope(a.token()).unwrap().unwrap().generation;
        let mine = owned(a, AGENT);
        let ordinary = owned(a, ORDINARY);
        let commands = vec![
            (
                "move a bookmark out",
                Command::MoveBookmarks(movement::MoveRequest {
                    selection: Selection::new(vec![bookmark.clone()]).unwrap(),
                    source: agent_owner.clone(),
                    destination: Destination {
                        owner: ordinary_owner.clone(),
                        parent: Parent::UseRoot,
                    },
                    index: None,
                }),
            ),
            (
                "copy a bookmark out",
                Command::CloneBookmarks(cloning::CloneBookmarks {
                    rows: vec![cloning::ClonedRow {
                        id: bookmark.clone(),
                        whole: false,
                    }],
                    source: agent_owner.clone(),
                    destination: Destination {
                        owner: ordinary_owner.clone(),
                        parent: Parent::UseRoot,
                    },
                    index: None,
                }),
            ),
            (
                "convert a bookmark into an account Pin",
                Command::ConvertBookmarksToPins(pins::conversion::BookmarksToPins {
                    bookmarks: vec![pins::conversion::FromBookmark {
                        id: bookmark.clone(),
                        split: false,
                        extra_panes: 0,
                    }],
                    source: agent_owner.clone(),
                    target: pins::Owner::Profile(LocalProfileId::new(ORDINARY.into()).unwrap()),
                    scope_generation: generation,
                    index: None,
                }),
            ),
            (
                "convert its Pin into an account bookmark",
                Command::ConvertPinToBookmark(pins::conversion::PinToBookmark {
                    pin: pin.clone(),
                    owner: pins::Owner::Profile(LocalProfileId::new(AGENT.into()).unwrap()),
                    scope_generation: generation,
                    destination: Destination {
                        owner: ordinary_owner.clone(),
                        parent: Parent::UseRoot,
                    },
                    index: None,
                }),
            ),
            (
                "transfer its Pin",
                Command::TransferPin(pins::TransferRequest {
                    transfer: pins::Transfer {
                        id: pin.clone(),
                        source: pins::Owner::Profile(LocalProfileId::new(AGENT.into()).unwrap()),
                        target: pins::Owner::Profile(LocalProfileId::new(ORDINARY.into()).unwrap()),
                        partner_hint: None,
                        index: 0,
                        index_includes_source: false,
                    },
                    scope_generation: generation,
                }),
            ),
            (
                "rebind its Space",
                Command::RebindSpace(phi_core::commands::RebindSpace {
                    id: space.clone(),
                    profile: LocalProfileId::new(ORDINARY.into()).unwrap(),
                }),
            ),
            (
                "rebind an account Space into it",
                Command::RebindSpace(phi_core::commands::RebindSpace {
                    id: ordinary_space.clone(),
                    profile: LocalProfileId::new(AGENT.into()).unwrap(),
                }),
            ),
            (
                "retarget its rule",
                Command::EditRules(phi_core::rules::Request {
                    edits: vec![phi_core::rules::Edit {
                        id: rule.clone(),
                        content: None,
                        target: Some(phi_core::rules::Target::Space(ordinary_space.clone())),
                        index: None,
                    }],
                    ..Default::default()
                }),
            ),
            (
                "give it the default Space role",
                Command::SetDefaultSpace(space.clone()),
            ),
        ];
        for (label, command) in commands {
            let before = header(&a.db).unwrap().0;
            let outcome = run(a, ops, command);
            assert!(
                matches!(
                    outcome,
                    Outcome::Rejected {
                        reason: Rejection::UnavailableOwner,
                        ..
                    }
                ),
                "{label}: {outcome:?}"
            );
            assert_eq!(header(&a.db).unwrap().0, before, "{label}");
        }
        assert_eq!(owned(a, AGENT), mine);
        assert_eq!(owned(a, ORDINARY), ordinary);
        let on_server = served(server);
        let h = admit_list(a, ka, list).unwrap();
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server);
        assert_eq!(traces(a, AGENT), [0; 4]);
    })
}
