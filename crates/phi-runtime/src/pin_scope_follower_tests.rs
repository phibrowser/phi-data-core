//! The Pin scope follower through the runtime, on a mount that has no sync:
//! the follower needs only a mounted store. The worker's clock is moved by
//! the test.
use super::*;
use phi_core::{
    bookmarks::creation::UrlInput,
    ids::{Generation, StoreRevision},
    pins::{self, Owner, Scope},
};
use std::sync::atomic::{AtomicU64, Ordering};
#[path = "pin_conversion_scope_tests.rs"]
mod conversion;

/// A mounted store without sync, with its first rows and one Pin of the
/// default Profile, and a clock that only the test moves.
struct Follow {
    _account: Account,
    runtime: Runtime,
    handle: Handle,
    store: StoreId,
    clock: Arc<AtomicU64>,
    next: u8,
    /// Changes that the host was told and that no reader took yet.
    changes: Vec<(i64, Vec<Family>)>,
}

impl Follow {
    fn new() -> Self {
        let account = Account::new();
        let runtime = Runtime::new();
        let clock = Arc::new(AtomicU64::new(0));
        let mut config = account.fresh();
        config.probe.clock = Some(clock.clone());
        let handle = runtime.open(config).unwrap();
        let store = ready(&runtime, handle);
        assert!(matches!(
            run(&runtime, handle, store, 1, first_rows()),
            Outcome::Changed(_)
        ));
        let mut follow = Self {
            _account: account,
            runtime,
            handle,
            store,
            clock,
            next: 10,
            changes: Vec::new(),
        };
        let created = follow.execute(Command::CreatePins(pins::Create {
            owner: Owner::Profile(default_profile()),
            scope_generation: Generation::new(0).unwrap(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "A".into(),
                url: UrlInput::UserText("a.test".into()),
                partner: None,
                layout: None,
            }],
            index: None,
        }));
        assert!(matches!(created, Outcome::Created { .. }), "{created:?}");
        follow.changes.clear();
        follow
    }

    fn submit(&self, work: Work) -> Ticket {
        self.runtime.submit(self.handle, work).unwrap()
    }

    /// The completion of `ticket`; the changes before it are kept.
    fn completion(&mut self, ticket: Ticket) -> Completion {
        loop {
            match next(&self.runtime, self.handle) {
                Event::Changed { revision, families } => {
                    self.changes.push((revision.get(), families));
                }
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => return completion,
                other => panic!("{other:?}"),
            }
        }
    }

    fn execute(&mut self, command: Command) -> Outcome {
        self.next += 1;
        let ticket = self.submit(Work::Execute(Box::new(Request {
            operation: operation(self.next),
            store: self.store,
            expected_revision: None,
            command,
        })));
        match self.completion(ticket) {
            Completion::Outcome(outcome) => outcome,
            other => panic!("{other:?}"),
        }
    }

    /// The Pins family: its scope, its generation and the pending choice.
    fn scope(&mut self) -> (Scope, i64, Option<(OperationId, StoreRevision)>) {
        let ticket = self.submit(Work::Read(Family::Pins));
        match self.completion(ticket) {
            Completion::Snapshot(snapshot) => match snapshot.content {
                Content::Pins {
                    scope,
                    generation,
                    pending,
                    ..
                } => (
                    scope,
                    generation.get(),
                    pending.map(|p| (p.transition, p.desired_revision)),
                ),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    /// Asks for the Space scope from the Profile scope.
    fn choose_space(&mut self) -> (OperationId, StoreRevision) {
        let (scope, generation, _) = self.scope();
        assert_eq!(scope, Scope::Profile);
        let outcome = self.execute(Command::ChangePinScope(pins::scope::ChangeScope {
            source: Scope::Profile,
            target: Scope::Space,
            generation: Generation::new(generation).unwrap(),
            preferred_profile: None,
            preferred_space: None,
        }));
        match outcome {
            Outcome::PinScopeRequested { revision, .. } => (operation(self.next), revision),
            other => panic!("{other:?}"),
        }
    }

    /// Waits for the change that the follower tells when it applied a
    /// choice, and keeps it.
    fn followed(&mut self) {
        match next(&self.runtime, self.handle) {
            Event::Changed { revision, families } => {
                self.changes.push((revision.get(), families));
            }
            other => panic!("{other:?}"),
        }
    }

    /// Takes the event that names the follower's application after its
    /// change (ABI 1.35): its operation and revision.
    fn applied(&mut self) -> (OperationId, StoreRevision) {
        match next(&self.runtime, self.handle) {
            Event::PinScopeApplied {
                operation,
                revision,
            } => (operation, revision),
            other => panic!("{other:?}"),
        }
    }

    /// The Pin IDs that the conversion under `operation` changed.
    fn id_changes(&mut self, operation: OperationId) -> Option<Vec<pins::scope::IdChanges>> {
        let ticket = self.submit(Work::PinIdChanges(operation));
        match self.completion(ticket) {
            Completion::PinIdChanges(changes) => changes,
            other => panic!("{other:?}"),
        }
    }

    /// The IDs of the Pins that the family shows.
    fn pin_ids(&mut self) -> Vec<phi_core::ids::LocalTabId> {
        let ticket = self.submit(Work::Read(Family::Pins));
        match self.completion(ticket) {
            Completion::Snapshot(snapshot) => match snapshot.content {
                Content::Pins { pins, .. } => pins.into_iter().map(|pin| pin.id).collect(),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    /// Moves the clock and lets the worker look at its timers: what the
    /// follower told by then is kept.
    fn advance(&mut self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
        self.next += 1;
        let ticket = self.submit(Work::Receipt(operation(self.next)));
        self.completion(ticket);
        // A timer that came due with the work is taken at the next turn.
        while let Some(event) = polled(&self.runtime, self.handle, Duration::from_millis(100)) {
            match event {
                Event::Changed { revision, families } => {
                    self.changes.push((revision.get(), families));
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn a_desired_choice_is_applied_at_the_next_turn_on_a_store_without_sync() {
    let mut f = Follow::new();
    assert_eq!(f.scope(), (Scope::Profile, 0, None));
    let before = f.pin_ids();
    // The choice is taken, and the follower applies it at the next turn of
    // the worker: the Pins family is told twice, by the command and by the
    // follower, and the choice is no longer pending.
    let (transition, desired) = f.choose_space();
    f.followed();
    // The application follows its change, once, with the operation under
    // which the host reads the Pin IDs that it changed (ABI 1.35).
    let (applied, at) = f.applied();
    assert_eq!(at.get(), desired.get() + 1);
    f.advance(0);
    assert_eq!(
        f.changes,
        [
            (desired.get(), vec![Family::Pins]),
            (desired.get() + 1, vec![Family::Pins])
        ]
    );
    assert_eq!(f.scope(), (Scope::Space, 1, None));
    let after = f.pin_ids();
    assert_ne!(before, after);
    assert_eq!(
        f.id_changes(applied),
        Some(vec![pins::scope::IdChanges {
            owner: Owner::Space {
                profile: default_profile(),
                space: phi_core::commands::SpaceRef::Default,
            },
            changes: before.into_iter().zip(after).collect(),
        }])
    );
    // The command that asked for the scope converted nothing itself.
    assert_eq!(f.id_changes(transition), None);
    // A cancellation of the applied choice is refused as stale, and changes
    // nothing.
    f.changes.clear();
    let refused = f.execute(Command::CancelPinScope(pins::scope::CancelScope {
        transition,
        desired_revision: desired,
    }));
    assert!(
        matches!(
            refused,
            Outcome::Rejected {
                reason: phi_core::commands::Rejection::StaleRevision,
                ..
            }
        ),
        "{refused:?}"
    );
    f.advance(0);
    assert!(f.changes.is_empty(), "{:?}", f.changes);
    assert_eq!(f.scope(), (Scope::Space, 1, None));
    // Nothing more happens later: no timer of the follower is left.
    f.advance(600_000);
    assert!(f.changes.is_empty(), "{:?}", f.changes);
}
