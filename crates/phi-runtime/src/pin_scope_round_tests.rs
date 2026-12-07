//! The Pin scope follower on a device that syncs, with the synthetic host of
//! the round witnesses: a choice stays pending while a Pin commit waits for
//! the service, and the follower's other triggers. The worker's clock is
//! moved by the test.
use super::*;
use phi_core::{
    bookmarks::creation::UrlInput,
    ids::{Generation, LocalTabId},
    pins::{self, Owner, Scope, scope::IdChanges},
};
use phi_store::data::read::PendingScope;

impl Host {
    /// The IDs of the Pins family's rows.
    fn pin_ids(&mut self) -> Vec<LocalTabId> {
        match self.snapshot(Family::Pins).content {
            Content::Pins { pins, .. } => pins.into_iter().map(|pin| pin.id).collect(),
            other => panic!("{other:?}"),
        }
    }

    /// The Pin IDs that the conversion under `operation` changed (ABI 1.35).
    fn pin_id_changes(&mut self, operation: OperationId) -> Option<Vec<IdChanges>> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::PinIdChanges(operation))
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::PinIdChanges(changes),
            } => {
                assert_eq!(answered, ticket);
                changes
            }
            other => panic!("{other:?}"),
        }
    }

    /// The one application that the host was told since the last look: its
    /// event names the revision of the Pins change that it follows, and its
    /// operation answers the Pin IDs that changed: `before` became the Pins
    /// that the family shows now, in the default Space.
    fn applied_once(&mut self, told: i64, before: &[LocalTabId]) -> OperationId {
        let applied = std::mem::take(&mut self.applied);
        assert_eq!(applied.len(), 1, "{applied:?}");
        let (operation, revision) = applied[0];
        assert_eq!(revision.get(), told);
        let after = self.pin_ids();
        let changes = self.pin_id_changes(operation).expect("a conversion");
        // A conversion without Pins changed no ID, and is still one.
        let expected: Vec<_> = (!before.is_empty())
            .then(|| IdChanges {
                owner: Owner::Space {
                    profile: default_profile(),
                    space: phi_core::commands::SpaceRef::Default,
                },
                changes: before.iter().cloned().zip(after).collect(),
            })
            .into_iter()
            .collect();
        assert_eq!(changes, expected);
        // An operation of no conversion answers none.
        assert_eq!(
            self.pin_id_changes(OperationId::from_bytes([0xee; 16])),
            None
        );
        // The store's last completed conversion is this one (ABI 1.36).
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::LastPinScopeConversion { store: self.store },
            )
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::LastPinScopeConversion(last),
            } => {
                assert_eq!(answered, ticket);
                assert_eq!(last, Some(operation));
            }
            other => panic!("{other:?}"),
        }
        operation
    }

    /// The Pins family: its scope, its generation, the pending choice and
    /// how many Pins it lists.
    fn pin_scope(&mut self) -> (Scope, i64, Option<PendingScope>, usize) {
        match self.snapshot(Family::Pins).content {
            Content::Pins {
                scope,
                generation,
                pending,
                pins,
            } => (scope, generation.get(), pending, pins.len()),
            other => panic!("{other:?}"),
        }
    }

    /// Makes a Pin of the default Profile.
    fn pins_one(&mut self, title: &str) {
        let (_, generation, _, _) = self.pin_scope();
        let created = self.execute(Command::CreatePins(pins::Create {
            owner: Owner::Profile(default_profile()),
            scope_generation: Generation::new(generation).unwrap(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: title.into(),
                url: UrlInput::UserText(format!("{}.test", title.to_lowercase())),
                partner: None,
                layout: None,
            }],
            index: None,
        }));
        assert!(matches!(created, Outcome::Created { .. }), "{created:?}");
    }

    /// Asks for the Space scope from the Profile scope. Returns the
    /// operation and the desired revision, which a cancellation names.
    fn chooses_space(&mut self) -> (OperationId, StoreRevision) {
        let (scope, generation, _, _) = self.pin_scope();
        assert_eq!(scope, Scope::Profile);
        let outcome = self.execute(Command::ChangePinScope(pins::scope::ChangeScope {
            source: Scope::Profile,
            target: Scope::Space,
            generation: Generation::new(generation).unwrap(),
            preferred_profile: None,
            preferred_space: None,
        }));
        match outcome {
            Outcome::PinScopeRequested { revision, .. } => (operation(self.next_receipt), revision),
            other => panic!("{other:?}"),
        }
    }

    /// Runs the round that the Store's window starts, answering it up to
    /// the commit of a Pin, which the host holds back. Returns that commit.
    fn round_holding_the_pin_commit(&mut self) -> (EffectToken, http::Request) {
        self.advance(COALESCE_MS);
        loop {
            let event = match self.held.pop_front() {
                Some(event) => event,
                None => next(&self.runtime, self.handle),
            };
            match event {
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } => {}
                Event::PinScopeApplied {
                    operation,
                    revision,
                } => self.applied.push((operation, revision)),
                Event::Effect {
                    token,
                    effect: Effect::ObserveProfiles,
                } => self.give_profiles(token),
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } => {
                    let Some(http::Body::Octets(body)) = &request.body else {
                        panic!("{request:?}")
                    };
                    if commits::Request::restore(body).is_ok_and(|commit| {
                        commit
                            .entries()
                            .iter()
                            .any(|entry| entry.kind == commits::Kind::Pin)
                    }) {
                        return (token, request);
                    }
                    self.serve(token, request);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Asks for a round and answers it.
    fn rounds_once(&mut self) -> Vec<String> {
        self.request_round(SyncDemand::User);
        self.nudge();
        self.held.retain(|event| {
            !matches!(
                event,
                Event::Completed {
                    completion: Completion::Sync(SyncRequest::Requested),
                    ..
                }
            )
        });
        self.advance(COALESCE_MS);
        self.sync()
    }

    /// The Pins changes that the host was told since the last look, after
    /// work that lets the worker look at its timers, up to the worker's rest
    /// (`Rest`; until 2026-12-01 up to 200 ms without an event, which a
    /// follower's application under load outlasted). What else arrives is
    /// kept for the next reader, unanswered.
    fn pins_told(&mut self) -> Vec<i64> {
        self.nudge();
        let mut told = Vec::new();
        let mut kept = VecDeque::new();
        let mut rest = Rest::default();
        while let Some(event) = match self.held.pop_front() {
            Some(event) => Some(event),
            None => rest.next(&self.runtime, self.handle, self.store),
        } {
            match event {
                Event::Changed { revision, families } if families == [Family::Pins] => {
                    told.push(revision.get());
                }
                Event::Changed { revision, families } if families.is_empty() => {
                    self.tells(revision);
                }
                Event::PinScopeApplied {
                    operation,
                    revision,
                } => self.applied.push((operation, revision)),
                Event::Sync(status) => self.statuses.push(status),
                other => kept.push_back(other),
            }
        }
        self.held = kept;
        told
    }
}

#[test]
fn a_choice_stays_pending_while_a_pin_commit_waits_and_can_be_cancelled() {
    let mut host = Host::ready();
    host.sync();
    host.pins_one("A");
    // The round sends the Pin's commit, and the service has not answered.
    let (commit, request) = host.round_holding_the_pin_commit();
    // The choice is taken. The Store does not let the follower apply it
    // while the request's outcome is open: it stays pending.
    let (transition, desired) = host.chooses_space();
    assert!(host.pins_told().is_empty());
    let (scope, generation, pending, _) = host.pin_scope();
    assert_eq!((scope, generation), (Scope::Profile, 0));
    let pending = pending.expect("a pending choice");
    assert_eq!(
        (pending.transition, pending.target, pending.desired_revision),
        (transition, Scope::Space, desired)
    );
    // The pending choice is cancelled: the scope stays, and its generation
    // moves on.
    let cancelled = host.execute(Command::CancelPinScope(pins::scope::CancelScope {
        transition,
        desired_revision: desired,
    }));
    assert!(matches!(cancelled, Outcome::Changed(_)), "{cancelled:?}");
    assert_eq!(host.pin_scope(), (Scope::Profile, 1, None, 1));
    // The service answers the commit, and nothing more is applied.
    host.serve(commit, request);
    host.advance(COALESCE_MS);
    host.sync();
    assert!(host.pins_told().is_empty());
    assert_eq!(host.pin_scope(), (Scope::Profile, 1, None, 1));
    host.close();
}

#[test]
fn a_choice_that_waited_is_applied_at_the_start_of_the_next_round() {
    let mut host = Host::ready();
    host.sync();
    host.pins_one("A");
    let (commit, request) = host.round_holding_the_pin_commit();
    host.chooses_space();
    // The follower tried while the commit waited.
    assert!(host.pins_told().is_empty());
    // The answer settles the request; nothing wakes the follower yet.
    host.serve(commit, request);
    assert!(host.pins_told().is_empty());
    host.held
        .retain(|event| !matches!(event, Event::Changed { .. }));
    assert_eq!(host.pin_scope().0, Scope::Profile);
    let before = host.pin_ids();
    assert!(host.applied.is_empty());
    // The next round starts after the Store's window: its start wakes the
    // follower, which applies the choice, told once; the round publishes
    // the scope.
    host.advance(COALESCE_MS);
    let told = host.pins_told();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(host.sync(), ["pull", "commit Settings 1"]);
    assert_eq!(host.pin_scope(), (Scope::Space, 1, None, 1));
    // The application was told with its operation, which answers the Pin
    // IDs that it changed (ABI 1.35).
    host.applied_once(told[0], &before);
    host.close();
}

#[test]
fn a_choice_that_waited_is_applied_by_the_stores_retry_time() {
    let mut host = Host::ready();
    host.sync();
    host.pins_one("A");
    let (commit, request) = host.round_holding_the_pin_commit();
    // The follower tries at once and is held back; the Store names a retry
    // five seconds later.
    host.chooses_space();
    assert!(host.pins_told().is_empty());
    host.serve(commit, request);
    assert!(host.pins_told().is_empty());
    host.held
        .retain(|event| !matches!(event, Event::Changed { .. }));
    // A new pass of the startup begins and waits for the host, so no round
    // starts: only the follower's own time can wake it.
    let ticket = host.unlock();
    host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    let before = host.pin_ids();
    host.advance(4_999);
    assert!(host.pins_told().is_empty());
    assert!(host.applied.is_empty());
    host.advance(1);
    let told = host.pins_told();
    assert_eq!(told.len(), 1);
    assert_eq!(host.pin_scope(), (Scope::Space, 1, None, 1));
    host.applied_once(told[0], &before);
    host.close();
}

#[test]
fn a_pending_choice_is_applied_when_the_store_is_mounted_again() {
    let mut host = Host::ready();
    host.sync();
    host.pins_one("A");
    let (commit, request) = host.round_holding_the_pin_commit();
    host.chooses_space();
    assert!(host.pins_told().is_empty());
    host.serve(commit, request);
    assert!(host.pins_told().is_empty());
    host.held
        .retain(|event| !matches!(event, Event::Changed { .. }));
    let before = host.pin_ids();
    // The mount closes while the choice is pending.
    let account = host.close();
    // A new mount, which does not unlock sync: the follower applies the
    // choice at once, and the host is told the Pins family.
    let runtime = Runtime::new();
    let mut config = account.config();
    config.probe.clock = Some(Arc::new(AtomicU64::new(0)));
    let handle = runtime.open(config).unwrap();
    let store = match next(&runtime, handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    let told = match next(&runtime, handle) {
        Event::Changed { families, revision } => {
            assert_eq!(families, [Family::Pins]);
            revision
        }
        other => panic!("{other:?}"),
    };
    // The application follows its change with its operation (ABI 1.35).
    let applied = match next(&runtime, handle) {
        Event::PinScopeApplied {
            operation,
            revision,
        } => {
            assert_eq!(revision, told);
            operation
        }
        other => panic!("{other:?}"),
    };
    let ticket = runtime.submit(handle, Work::Read(Family::Pins)).unwrap();
    let after: Vec<_> = match next(&runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Snapshot(snapshot),
        } if answered == ticket => match snapshot.content {
            Content::Pins {
                scope: Scope::Space,
                pending: None,
                pins,
                ..
            } => pins.into_iter().map(|pin| pin.id).collect(),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    let expected = vec![IdChanges {
        owner: Owner::Space {
            profile: default_profile(),
            space: phi_core::commands::SpaceRef::Default,
        },
        changes: before.into_iter().zip(after).collect(),
    }];
    let changes = |runtime: &Runtime, handle| {
        let ticket = runtime.submit(handle, Work::PinIdChanges(applied)).unwrap();
        match next(runtime, handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::PinIdChanges(changes),
            } if answered == ticket => changes,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(changes(&runtime, handle), Some(expected.clone()));
    let _ = store;
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
    // The map is durable: a later mount reads the same one under the
    // follower's operation, and announces no second application.
    let mut config = account.config();
    config.probe.clock = Some(Arc::new(AtomicU64::new(0)));
    let handle = runtime.open(config).unwrap();
    assert!(matches!(
        next(&runtime, handle),
        Event::Mount(MountStatus::Ready { .. })
    ));
    assert_eq!(changes(&runtime, handle), Some(expected));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

#[test]
fn a_host_that_does_not_poll_accumulates_nothing_of_a_waiting_follower() {
    let mut host = Host::ready();
    host.sync();
    host.pins_one("A");
    let (commit, request) = host.round_holding_the_pin_commit();
    host.chooses_space();
    assert!(host.pins_told().is_empty());
    // The host stops polling. The follower's retries come and are held
    // back again, many times over.
    for _ in 0..12 {
        host.clock.fetch_add(60_000, Ordering::SeqCst);
        host.next_receipt += 1;
        host.runtime
            .submit(host.handle, Work::Receipt(operation(host.next_receipt)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(30));
    }
    // What waits names no change of the Pins family.
    let mut waiting = Vec::new();
    while let Some(event) = host
        .runtime
        .poll(host.handle, Some(Duration::from_millis(200)))
        .unwrap()
    {
        waiting.push(event);
    }
    assert!(
        !waiting.iter().any(|event| matches!(
            event,
            Event::Changed { families, .. } if families.contains(&Family::Pins)
        )),
        "{waiting:?}"
    );
    let _ = (commit, request);
    let (scope, _, pending, _) = host.pin_scope();
    assert_eq!(scope, Scope::Profile);
    assert!(pending.is_some());
}

#[test]
fn an_applied_choice_reaches_another_device_through_a_round() {
    let mut first = Host::ready();
    let service = first.service.clone();
    first.sync();
    let mut second = Host::ready_on(service, SECOND_DEVICE_KEY);
    second.sync();
    // The first device chooses the Space scope; the follower applies it at
    // the next turn, and the round publishes it.
    first.chooses_space();
    let told = first.pins_told();
    assert_eq!(told.len(), 1);
    // No Pin changed its ID, and the application is told all the same.
    first.applied_once(told[0], &[]);
    first.advance(COALESCE_MS);
    assert_eq!(first.sync(), ["pull", "commit Settings 1"]);
    assert_eq!(first.pin_scope().0, Scope::Space);
    // The second device makes a Pin of its own, which it has not published
    // yet. Its round pulls the choice, which then holds the Pin back: the
    // round publishes nothing. The Store tells the driver that the round
    // landed a choice (2026-11-30), and the follower applies it at the next
    // turn, with no request of the host and no wait for the poll; before, it
    // stayed pending until the start of the device's next round.
    second.pins_one("B");
    let before = second.pin_ids();
    assert_eq!(second.rounds_once(), ["pull"]);
    assert_eq!(second.pin_scope(), (Scope::Space, 1, None, 1));
    // The second device's own follower applied it: it is told there, and
    // its Pin changed its ID.
    assert_eq!(second.applied.len(), 1, "{:?}", second.applied);
    let (operation, _) = second.applied[0];
    let expected = vec![IdChanges {
        owner: Owner::Space {
            profile: default_profile(),
            space: phi_core::commands::SpaceRef::Default,
        },
        changes: before.into_iter().zip(second.pin_ids()).collect(),
    }];
    assert_eq!(second.pin_id_changes(operation), Some(expected));
    // The application asked for a round, which the scheduler starts after its
    // window: it publishes the converted Pin. Nothing follows it.
    second.advance(COALESCE_MS);
    assert_eq!(second.sync(), ["pull", "commit Pin 1"]);
    second.advance(COALESCE_MS);
    assert_eq!(second.sync(), Vec::<String>::new());
    first.close();
    second.close();
}

/// The ordinary order of a scope change (2026-11-30): the command, the
/// follower's application at the next turn, the round that the scheduler
/// starts after its window, and no round that the host asks for. That round
/// publishes the scope's setting; the converted Pins wait for the Pin context
/// of the new scope, and the Store asks for one more round at its end, which
/// publishes them after the next window. Before, they waited for the
/// scheduler's poll (five minutes on a healthy account). The further round
/// asks for no other.
#[test]
fn the_converted_pins_follow_the_scope_in_the_round_that_the_store_asks_for() {
    let mut host = Host::ready();
    host.sync();
    host.pins_one("A");
    host.advance(COALESCE_MS);
    assert_eq!(host.sync(), ["pull", "commit Pin 1"]);
    host.chooses_space();
    let told = host.pins_told();
    assert_eq!(told.len(), 1, "{told:?}");
    host.advance(COALESCE_MS);
    assert_eq!(host.sync(), ["pull", "commit Settings 1"]);
    assert_eq!(host.pin_scope(), (Scope::Space, 1, None, 1));
    host.advance(COALESCE_MS);
    assert_eq!(host.sync(), ["pull", "commit Pin 1"]);
    host.advance(COALESCE_MS);
    assert_eq!(host.sync(), Vec::<String>::new());
    host.close();
}
