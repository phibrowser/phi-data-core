//! The follow-up round (finding 4 of the replica witnesses, fixed
//! 2026-11-23): a round that drained and held back a new bookmark of this
//! device only because its pull brought bookmarks of the same Space says so
//! at its end (`take_sync_follow_up`); the driver then asks for one more
//! round. What a publication admits is unchanged. The runtime witnesses are
//! in `replica_schedule_tests.rs` (`an_edit_made_before_the_echo_round_...`,
//! `a_held_edit_raises_no_follow_up_round`, `a_follow_up_round_that_gets_429_...`).
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::sync::publish;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        movement::{Destination, Owner, Parent},
    },
    commands::{EmptyTitle, SpaceRef},
    ids::LocalProfileId,
    wire::commits,
};

fn append(store: &mut Store<'_, '_>, ops: &mut Operations, title: &str) {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            title: Some(title.into()),
            url: UrlInput::Serialized(format!("https://{}.test/", title.to_lowercase())),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
            index: None,
            empty_title: EmptyTitle::Preserve,
            secondary: None,
            assets: [None, None],
        }),
    };
    let outcome = store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(1_000_000),
        )
        .unwrap();
    assert!(matches!(outcome, Outcome::Created { .. }), "{outcome:?}");
}

/// One round: the pull to its end, then every commit that the publication
/// prepares, accepted by the service, then the end of the round. Returns how
/// many commits went out and the follow-up that the round left.
fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) -> (usize, bool) {
    let h = replica::pull(store, private, server, 25);
    let mut commits = 0;
    while let Some(attempt) = replica::next(store, &h, private, ops) {
        let body = server.commit(attempt.device_id(), attempt.body());
        assert_eq!(
            replica::accept(store, attempt, &body),
            publish::Progress::Accepted
        );
        commits += 1;
    }
    let now = store.sync_session.observed_time();
    store.end_sync_round(store.token(), &h, now).unwrap();
    let follow_up = store.take_sync_follow_up(store.token()).unwrap();
    // Reading it cleared it.
    assert!(!store.take_sync_follow_up(store.token()).unwrap());
    (commits, follow_up)
}

#[test]
fn a_round_that_defers_a_ready_new_bookmark_leaves_one_follow_up() {
    let f = Fixture::new_replica("account", [97; 16]);
    {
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
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = replica::initialize(&mut store, 131);
    let mut server = Service::default();
    server.seed_profile(&store);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();

    // A round that brings no bookmark defers nothing.
    append(&mut store, &mut ops, "One");
    let (sent, follow_up) = round(&mut store, &private, &mut server, &mut ops);
    assert!(sent > 0);
    assert!(!follow_up);

    // The next round pulls the echo of One, a bookmark of the default Space,
    // and holds the new Two back: it publishes nothing and leaves the
    // follow-up.
    append(&mut store, &mut ops, "Two");
    let published = server.deliveries.len();
    assert_eq!(
        round(&mut store, &private, &mut server, &mut ops),
        (0, true)
    );
    assert_eq!(server.deliveries.len(), published);

    // The follow-up round brings nothing and publishes Two; it leaves none.
    let (sent, follow_up) = round(&mut store, &private, &mut server, &mut ops);
    assert_eq!(sent, 1);
    assert!(!follow_up);

    // Its echo defers nothing that waits: no follow-up, nothing sent.
    assert_eq!(
        round(&mut store, &private, &mut server, &mut ops),
        (0, false)
    );
}

// The converted Pins of a scope change (2026-11-30). A round dispatches Pins
// only under the Pin publication context that it captured at its start, and
// the context is withheld from the application of a choice until the
// service accepted its Settings register, so the round that publishes the
// setting never publishes the converted Pins. That round asks for the
// follow-up when Pins became publishable under the context of its end
// (`pins::publication::owed_after`), whichever came first, the application or
// the round's start.

/// When the Pin scope follower applies the pending choice.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Apply {
    /// Not in this round.
    No,
    /// Before the round begins, as at the turn after the command.
    BeforeBegin,
    /// Right after the round began, as at a round's start.
    AfterBegin,
}

/// One round as [`round`], with the follower applying the pending choice at
/// `apply`. A Pin section that waits for a dependency ends the publication,
/// as in a replica round.
fn round_applying(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    apply: Apply,
) -> (usize, bool) {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let follow = |store: &mut Store<'_, '_>| {
        let applied = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(matches!(applied, Progress::Applied { .. }), "{applied:?}");
    };
    if apply == Apply::BeforeBegin {
        follow(store);
    }
    let proof = fresh(store, private);
    let h = replica::begin_observed(store, private, &proof);
    if apply == Apply::AfterBegin {
        follow(store);
    }
    replica::pull_remaining(store, &h, private, server, 25);
    let mut commits = 0;
    loop {
        let attempt = match store
            .prepare_sync_next(store.token(), &h, ops.next(), private)
            .unwrap()
        {
            publish::Preparation::Ready(p) => {
                store.issue_sync_commit(store.token(), p, private).unwrap()
            }
            publish::Preparation::Blocked(publish::Block::MetadataPending) => continue,
            publish::Preparation::Blocked(
                publish::Block::Dependency | publish::Block::PinScope,
            )
            | publish::Preparation::NoChange => break,
            other => panic!("{other:?}"),
        };
        let body = server.commit(attempt.device_id(), attempt.body());
        assert_eq!(
            replica::accept(store, attempt, &body),
            publish::Progress::Accepted
        );
        commits += 1;
    }
    let now = store.sync_session.observed_time();
    store.end_sync_round(store.token(), &h, now).unwrap();
    let follow_up = store.take_sync_follow_up(store.token()).unwrap();
    assert!(!store.take_sync_follow_up(store.token()).unwrap());
    (commits, follow_up)
}

/// A replica store of the App scope with `pins` Pins published, and the
/// pending choice of the Profile scope taken.
fn chose_profile_scope(
    pins: usize,
    run: impl FnOnce(&mut Store<'_, '_>, &DevicePrivateKey, &mut Service, &mut Operations),
) {
    let f = Fixture::new_replica("account", [97; 16]);
    {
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
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = replica::initialize(&mut store, 131);
    let mut server = Service::default();
    server.seed_profile(&store);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    round(&mut store, &private, &mut server, &mut ops);
    for index in 0..pins {
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let request = Request {
            store: store.token.store,
            operation: ops.next(),
            expected_revision: None,
            command: Command::CreatePins(phi_core::pins::Create {
                owner: phi_core::pins::Owner::App,
                scope_generation: state.generation,
                entries: vec![phi_core::pins::NewPin {
                    panes: Vec::new(),
                    title: format!("Pin {index}"),
                    url: UrlInput::Serialized(format!("https://pin{index}.test/")),
                    partner: None,
                    layout: None,
                }],
                index: None,
            }),
        };
        let created = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(created, Outcome::Created { .. }), "{created:?}");
    }
    let (sent, follow_up) = round(&mut store, &private, &mut server, &mut ops);
    assert_eq!((sent > 0, follow_up), (pins > 0, false));
    assert_eq!(account_pins(&server), (pins, 0));
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target: phi_core::pins::Scope::Profile,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(
        matches!(requested, Outcome::PinScopeRequested { .. }),
        "{requested:?}"
    );
    run(&mut store, &private, &mut server, &mut ops);
}

/// The account's live Pins: of the App scope, and of the Profile scope.
fn account_pins(server: &Service) -> (usize, usize) {
    use phi_core::wire::{EntityKind, PinOwner};
    let mut counts = (0, 0);
    for entity in server.entities(commits::Kind::Pin) {
        if let Some(EntityKind::PinTab(pin)) = entity.kind {
            match pin.owner {
                PinOwner::App => counts.0 += 1,
                PinOwner::Profile(_) => counts.1 += 1,
                PinOwner::Space(_) => panic!("{pin:?}"),
            }
        }
    }
    counts
}

#[test]
fn the_round_that_publishes_a_scope_leaves_a_follow_up_for_the_converted_pins() {
    for apply in [Apply::BeforeBegin, Apply::AfterBegin] {
        chose_profile_scope(2, |store, private, server, ops| {
            // The round publishes the scope's setting, not the converted
            // Pins: it captured no Pin context (the choice was pending, or
            // waited for its setting), and asks for the follow-up.
            let (sent, follow_up) = round_applying(store, private, server, ops, apply);
            assert_eq!((sent, follow_up), (1, true), "{apply:?}");
            assert_eq!(account_pins(server).1, 0, "{apply:?}");
            // The follow-up round publishes them and asks for no other.
            let (sent, follow_up) = round_applying(store, private, server, ops, Apply::No);
            assert!(sent > 0, "{apply:?}");
            assert!(!follow_up, "{apply:?}");
            assert_eq!(account_pins(server).1, 2, "{apply:?}");
            assert_eq!(
                round_applying(store, private, server, ops, Apply::No),
                (0, false),
                "{apply:?}"
            );
        });
    }
}

#[test]
fn a_scope_without_pins_or_with_a_withheld_context_leaves_no_follow_up() {
    // Nothing of Pins to publish: the context changed, and no round more.
    chose_profile_scope(0, |store, private, server, ops| {
        let (sent, follow_up) = round_applying(store, private, server, ops, Apply::BeforeBegin);
        assert_eq!((sent, follow_up), (1, false));
        assert_eq!(
            round_applying(store, private, server, ops, Apply::No),
            (0, false)
        );
    });
    // The choice is not applied: the context is still withheld at the
    // round's end, so nothing is owed, and nothing of the Pins is published.
    chose_profile_scope(1, |store, private, server, ops| {
        let (_, follow_up) = round_applying(store, private, server, ops, Apply::No);
        assert!(!follow_up);
        assert_eq!(account_pins(server), (1, 0));
    });
}

// A choice of the Pin scope that a pull lands from another device
// (2026-11-30): the round that landed it says so at its end
// (`take_sync_pin_scope_landing`), and the driver wakes the follower, which
// applies it at once instead of at the start of the next round.

/// Whether the round that ended last landed a choice; reading it clears it.
fn landed(store: &mut Store<'_, '_>) -> bool {
    let landed = store.take_sync_pin_scope_landing(store.token()).unwrap();
    assert!(!store.take_sync_pin_scope_landing(store.token()).unwrap());
    landed
}

#[test]
fn a_round_that_lands_another_devices_scope_choice_says_so_once() {
    let fa = Fixture::new_replica("account", [97; 16]);
    let fb = Fixture::new_replica("account", [98; 16]);
    for f in [&fa, &fb] {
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
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 151);
    let kb = replica::initialize(&mut b, 152);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    // A round that lands no choice says nothing.
    round_applying(&mut b, &kb, &mut server, &mut ops, Apply::No);
    assert!(!landed(&mut b));

    // Device A chooses the Profile scope, applies it and publishes it; its
    // own choice is no landing, pending or applied.
    let state = a.inspect_pin_scope(a.token()).unwrap().unwrap();
    let choice = Request {
        store: a.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target: phi_core::pins::Scope::Profile,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let requested = a.execute_at(a.token(), &choice, date()).unwrap();
    assert!(
        matches!(requested, Outcome::PinScopeRequested { .. }),
        "{requested:?}"
    );
    round_applying(&mut a, &ka, &mut server, &mut ops, Apply::No);
    assert!(!landed(&mut a));
    round_applying(&mut a, &ka, &mut server, &mut ops, Apply::BeforeBegin);
    assert!(!landed(&mut a));

    // B's round pulls the choice: it is pending on B, and the round says
    // that it landed one.
    assert!(
        b.inspect_pin_scope(b.token())
            .unwrap()
            .unwrap()
            .pending
            .is_none()
    );
    round_applying(&mut b, &kb, &mut server, &mut ops, Apply::No);
    let pending = b.inspect_pin_scope(b.token()).unwrap().unwrap().pending;
    assert_eq!(
        pending.map(|pending| pending.intent.target),
        Some(phi_core::pins::Scope::Profile)
    );
    assert!(landed(&mut b));
    // The same choice, still pending at the next round's start, is told no
    // second time.
    round_applying(&mut b, &kb, &mut server, &mut ops, Apply::No);
    assert!(!landed(&mut b));
    // Applied, it asks for nothing either.
    round_applying(&mut b, &kb, &mut server, &mut ops, Apply::BeforeBegin);
    assert!(!landed(&mut b));
    assert_eq!(
        b.inspect_pin_scope(b.token()).unwrap().unwrap().actual,
        phi_core::pins::Scope::Profile
    );
}
