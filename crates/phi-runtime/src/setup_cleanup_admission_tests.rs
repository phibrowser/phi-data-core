//! Finding V8 of the first run on a real device (2026-11-24): a removal of
//! this device with an open Pin repair case revoked the device at the service
//! and then stopped, because the local retirement waited for the case (G7.14,
//! accepted in M4). Since slice S3 of the settlement of Pin conflicts (the
//! coordinator's ruling D2 under the owner's decisions of 2026-11-25) a Pin
//! repair case never refuses a cleanup: the retirement settles what it can
//! and ends every case that is still open, keeping every row. Since slice S6c
//! neither does a Pin scope repair case: the retirement ends it and keeps the
//! pending scope choice. The admission read (finding V8, the implementer's
//! decision) still refuses for a native Profile effect in flight and an
//! unreconciled key operation.
use super::*;
use phi_store::{
    control::ControlStore,
    data::{Store, cleanup::Phase as CleanupPhase},
    locking::AccountLock,
};

impl Host {
    /// Runs a cleanup and tells what it asked for and how it ended.
    fn cleanup_answer(&mut self, mode: CleanupMode) -> (Vec<String>, Completion) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::SyncCleanup {
                    store: self.store,
                    mode,
                },
            )
            .unwrap();
        let mut asked = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Effect { token, effect } => asked.extend(self.does(token, effect)),
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => return (asked, completion),
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// The cleanup whose journal is pending, read from the closed store; the
    /// account is mounted again afterwards, and its sync is not unlocked.
    fn pending_cleanup(&mut self) -> Option<(phi_store::data::cleanup::Mode, CleanupPhase)> {
        assert_eq!(close(&self.runtime, self.handle).report, CloseReport::Clean);
        let pending = {
            let mut lock = AccountLock::acquire(&self.account.directory).unwrap();
            let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
            let store =
                Store::open(&mut control, &self.account.directory.join("data.sqlite")).unwrap();
            store
                .pending_sync_cleanup(store.token())
                .unwrap()
                .map(|cleanup| (cleanup.mode, cleanup.phase))
        };
        self.handle = self.runtime.open(self.account.config()).unwrap();
        self.store = loop {
            match next(&self.runtime, self.handle) {
                Event::Mount(MountStatus::Ready { store, .. }) => break store,
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        };
        self.revisions.clear();
        pending
    }
}

/// Device A of the real run: it made Pins, device B joined, A was removed
/// and joined again by a merge. Since the owner's rules of 2026-11-25 a kept
/// Pin of the same content is matched and one of different content is kept
/// beside the account's copy by the Store itself (slices S2 to S6h), so the
/// open case comes from what the Store does not settle. Since slice S6g a unit
/// of three that B grew into a unit of four while A was unpaired settles
/// (`with_grown_unit`), since slice S6h so does a pair that B grew into a
/// unit of three, and since slice S6i so does that unit when B ranked the
/// added pane first (the origins here from S6g to S6i). The open origin is
/// now a unit of three that B shrank to a pair and a solo while A was
/// unpaired (`grown::with_shrunk_unit`): no settlement takes it, so the
/// members' cases stay open and decidable. A renamed a member while unpaired.
/// Sync is unlocked.
fn with_open_case() -> (Host, Host, String) {
    let (mut a, b, code) = super::grown::with_shrunk_unit(
        &["PinnedOnA", "Second", "Third"],
        Some(("PinnedOnA", "RenamedOnA")),
    );
    assert_eq!(a.pin_family().2, ["RenamedOnA", "Second", "Third"]);
    (a, b, code)
}

/// The open origin before slice S6g: A made a split of three panes and
/// renamed one member while unpaired, and B meanwhile added a fourth pane to
/// it. The fourth lands on A as a Pin of its own; since S6g the group of A's
/// members' cases takes it as context and settles: both sides changed the
/// unit, so the account's unit of four stands and A's unit of three is kept
/// apart as a whole copy (published). No case is open.
fn with_grown_unit() -> (Host, Host, String) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_wide_split(&["PinnedOnA", "Second", "Third"]);
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    assert_eq!(b.pin_family().2.len(), 3);
    b.hands_over(&mut a);
    removed(&mut a);
    a.hands_over(&mut b);
    b.makes_pin("Fourth");
    b.sets_unit(
        "PinnedOnA",
        &["PinnedOnA", "Second", "Third", "Fourth"],
        None,
    );
    b.syncs();
    b.hands_over(&mut a);
    a.renames_pin("PinnedOnA", "RenamedOnA");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.pin_family().2, GROWN);
    (a, b, code)
}

/// A's Pins after `with_grown_unit`: the account's unit of four and A's own
/// unit of three kept apart.
const GROWN: [&str; 7] = [
    "Fourth",
    "PinnedOnA",
    "RenamedOnA",
    "Second",
    "Second",
    "Third",
    "Third",
];

impl Host {
    /// Makes one split of three or more panes in the default Space.
    fn makes_wide_split(&mut self, titles: &[&str]) {
        let (owner, generation) = self.pin_owner();
        self.next_operation += 1;
        let made = self.commands(
            self.next_operation,
            Command::CreatePins(phi_core::pins::Create {
                owner,
                scope_generation: generation,
                entries: titles
                    .iter()
                    .map(|title| phi_core::pins::NewPin {
                        panes: (0..titles.len()).collect(),
                        title: (*title).into(),
                        url: phi_core::bookmarks::creation::UrlInput::UserText(format!(
                            "{}.example",
                            title.to_lowercase()
                        )),
                        partner: None,
                        layout: Some("grid".into()),
                    })
                    .collect(),
                index: None,
            }),
        );
        assert!(matches!(made, Outcome::Created { .. }), "{made:?}");
    }
}

/// A cleanup of `mode` goes through to `outcome` (asking the service for
/// `request` first): the retirement ends any open case, every local Pin row
/// stays, nothing is pending, and the next mount opens.
fn ended_by_the_cleanup(
    a: &mut Host,
    mode: CleanupMode,
    request: Option<&str>,
    outcome: CleanupOutcome,
) {
    let rows = a.pin_rows().2;
    let (asked, answer) = a.cleanup_answer(mode);
    assert_eq!(
        asked
            .iter()
            .filter(|name| name.starts_with("PUT "))
            .map(|name| name
                .rsplit_once('/')
                .map_or(name.as_str(), |(head, _)| head))
            .collect::<Vec<_>>(),
        request.into_iter().collect::<Vec<_>>(),
        "{mode:?}"
    );
    assert!(
        matches!(answer, Completion::SyncCleanup(done) if done == SyncCleanup { mode, outcome }),
        "{mode:?}: {answer:?}"
    );
    // The mount after the retirement opens (this closes and mounts again).
    assert_eq!(a.pending_cleanup(), None, "{mode:?}");
    assert_eq!(a.pin_rows().2, rows, "{mode:?}: every row kept");
    assert!(a.repair_cases().is_empty(), "{mode:?}");
}

// Since slice S6g the three witnesses below run on the device whose unit met
// the account's grown unit, which settles (`with_grown_unit`); before S6g they
// witnessed that the cleanup ends the group's open cases. That a cleanup ends
// a case that it cannot settle is witnessed further below by the witnesses of
// S3b and S6c, whose origin (`with_open_case`) stays open.

#[test]
fn a_removal_after_a_grown_unit_settled_keeps_the_rows_and_a_merge_matches_them() {
    let (mut a, _b, code) = with_grown_unit();
    let revocations = a.service.revocations.len();
    ended_by_the_cleanup(
        &mut a,
        CleanupMode::RemoveThisDevice,
        Some("PUT /keys/v1/revoke-operations"),
        CleanupOutcome::DeviceRemoved,
    );
    assert_eq!(a.service.revocations.len(), revocations + 1);
    assert_eq!(a.pin_family().2, GROWN);
    // A merge afterwards meets the account's copies of both units, which
    // are A's kept rows: matched, no case, the same Pins.
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.pin_family().2, GROWN);
}

#[test]
fn a_reconfiguration_after_a_grown_unit_settled_keeps_the_rows() {
    let (mut a, _b, code) = with_grown_unit();
    ended_by_the_cleanup(
        &mut a,
        CleanupMode::Reconfigure,
        None,
        CleanupOutcome::Reconfigured,
    );
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.pin_family().2, GROWN);
}

#[test]
fn a_reset_by_the_last_device_after_a_grown_unit_settled_keeps_the_rows() {
    let (mut a, mut b, _code) = with_grown_unit();
    a.hands_over(&mut b);
    assert_eq!(
        b.cleans_up(CleanupMode::RemoveThisDevice),
        CleanupOutcome::DeviceRemoved
    );
    b.hands_over(&mut a);
    let resets = a.service.resets;
    ended_by_the_cleanup(
        &mut a,
        CleanupMode::ResetAccountSyncData,
        Some("PUT /keys/v1/reset-operations"),
        CleanupOutcome::AccountSyncDataDeleted,
    );
    assert_eq!(a.service.resets, resets + 1);
    assert_eq!(a.pin_family().2, GROWN);
}

// Slice S3b (the implementer's design under the owner's principle of
// 2026-11-25): "Use your account's data" after a removal is no longer refused
// by the terminal history of a Pin repair case.

impl Host {
    /// Decides every open Pin repair case as the user would through the
    /// listing (ABI 1.51), archiving the staged copies, and does not apply
    /// it: every case keeps its recorded decision (status 1). The open
    /// origin's cases are the members' cases of one unit again since slice
    /// S6h (as before S6g), whose applications the gates refuse; from S6g to
    /// S6h it was a pair's case, whose application went through (status 2).
    /// The witnesses of a recorded decision do not apply it.
    fn decides_repairs(&mut self) {
        use phi_core::pin_identity::resolution::{Action, Choice, Decision};
        let ticket = self
            .runtime
            .submit(self.handle, Work::ReadPinRepairCases { store: self.store })
            .unwrap();
        let cases = loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::PinRepairCases(cases),
                } if answered == ticket => break cases.cases,
                Event::Changed { .. } | Event::Sync(_) => {}
                other => panic!("{other:?}"),
            }
        };
        assert!(!cases.is_empty());
        let mut decided = 0;
        for case in cases {
            self.next_operation += 1;
            let recorded = self.commands(
                self.next_operation,
                Command::RecordPinRepairDecision(Decision {
                    case: case.case,
                    evidence_digest: case.evidence_digest,
                    generation: case.generation,
                    sources: case.sources.clone(),
                    choices: case
                        .contributions
                        .iter()
                        .map(|c| Choice {
                            contribution: c.contribution.clone(),
                            action: Action::Archive,
                        })
                        .collect(),
                }),
            );
            assert!(
                matches!(recorded, Outcome::PinRepairDecisionRecorded { .. }),
                "{recorded:?}"
            );
            decided += 1;
        }
        assert!(decided > 0);
    }

    /// Removes this device, sets sync up again by "Use your account's data"
    /// and syncs: the replace is admitted and the account's Pins arrive as
    /// ordinary rows, with no case.
    fn replaces_after_removal(&mut self, code: &str, expected: &[&str]) {
        removed(self);
        self.sets_up_again(code, Method::Replace);
        syncs_after_unit_setup(self);
        assert_eq!(self.pin_family().2, expected);
        assert!(self.repair_cases().is_empty());
    }
}

/// A device that settled a case by keeping both versions (status 5): the
/// replace is admitted and the account's Pins arrive, the kept copy at its
/// content-derived identity included, as ordinary rows.
#[test]
fn a_replace_after_a_settled_case_is_admitted_and_the_accounts_pins_arrive() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Kept"], None);
    a.hands_over(&mut b);
    b.renames_pin("Kept", "OnB");
    b.syncs();
    b.hands_over(&mut a);
    a.renames_pin("Kept", "OnA");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert_eq!(a.pin_family().2, ["OnA", "OnB"]);
    a.replaces_after_removal(&code, &["OnA", "OnB"]);
    // A second replace after another removal is admitted as well.
    a.replaces_after_removal(&code, &["OnA", "OnB"]);
}

/// A device whose case a removal ended (status 6): the replace is admitted.
#[test]
fn a_replace_after_an_ended_case_is_admitted_and_the_accounts_pins_arrive() {
    let (mut a, _b, code) = with_open_case();
    a.replaces_after_removal(&code, &ACCOUNT);
}

/// A device whose cases the user decided (status 1, M4) and did not apply:
/// the removal ends them with their recorded decisions, and the replace is
/// admitted. (The replace after status 2 is not witnessed here.)
#[test]
fn a_replace_after_cases_the_user_decided_is_admitted_and_the_accounts_pins_arrive() {
    let (mut a, _b, code) = with_open_case();
    a.decides_repairs();
    a.syncs();
    a.replaces_after_removal(&code, &ACCOUNT);
}

/// The account's Pins of `with_open_case`, sorted by title.
const ACCOUNT: [&str; 3] = ["PinnedOnA", "Second", "Third"];

// Slice S6a (the coordinator's rulings I2 on the implementer's design): an
// open stable case no longer holds a Pin scope choice. Before S6a the device
// with the open origin above froze when the other device changed the scope:
// the choice stayed pending, every Pin write answered `STALE_SCOPE`, and the
// user's Cancel answered `PIN_IDENTITY_REPAIR_REQUIRED` (the probe of the S6
// survey). Now the Store settles what it can under the scope fence and ends
// the rest (status 6, every row kept) before it applies or cancels.

impl Host {
    /// Runs one round that the user asks for and answers everything until
    /// the worker rests (`Rest`), keeping the scope applications it is told.
    pub(super) fn rounds_noting_scope(&mut self) -> (Vec<String>, usize) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand: SyncDemand::User,
                },
            )
            .unwrap();
        let mut commands = std::mem::take(&mut self.meanwhile);
        let mut applied = 0;
        let mut answered = false;
        let mut rest = Rest::default();
        loop {
            match rest.next(&self.runtime, self.handle, self.store) {
                // The request's answer came before the fence's.
                None => {
                    assert!(answered);
                    return (commands, applied);
                }
                Some(Event::Completed {
                    ticket: t,
                    completion: Completion::Sync(request),
                }) if t == ticket => {
                    assert_eq!(request, SyncRequest::Requested);
                    answered = true;
                }
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { .. }) => {}
                Some(Event::PinScopeApplied { .. }) => applied += 1,
                Some(Event::Effect { token, effect }) => {
                    if let Some(name) = self.does(token, effect)
                        && (name == "pull" || name.starts_with("commit"))
                    {
                        commands.push(name);
                    }
                }
                Some(other) => panic!("{other:?}"),
            }
        }
    }

    /// The Pins' scope, its generation and the pending choice.
    pub(super) fn pin_scope_state(
        &mut self,
    ) -> (
        pins::Scope,
        phi_core::ids::Generation,
        Option<phi_store::data::read::PendingScope>,
    ) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => match snapshot.content {
                    Content::Pins {
                        scope,
                        generation,
                        pending,
                        ..
                    } => return (scope, generation, pending),
                    other => panic!("{other:?}"),
                },
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Runs rounds until one sends nothing, at most ten: the choice that a
    /// round applied and the Pins that it converted are then on the service
    /// and this device is idle. The application asks for a further round
    /// that publishes (`local_edit`); whether that round runs inside the
    /// applying round's quiet window depends on the machine's speed, so a
    /// fixed number of rounds could hand the service over before the
    /// converted Pins were sent (the flake of `with_scope_case`, 2026-11-25).
    fn rounds_until_published(&mut self) {
        for _ in 0..10 {
            let (commands, _) = self.rounds_noting_scope();
            if !commands.iter().any(|c| c.starts_with("commit")) {
                return;
            }
        }
        panic!("the device kept publishing");
    }

    /// Asks for the Space scope from the Profile scope.
    fn chooses_space_scope(&mut self) {
        let (scope, generation, _) = self.pin_scope_state();
        assert_eq!(scope, pins::Scope::Profile);
        self.next_operation += 1;
        let chosen = self.commands(
            self.next_operation,
            Command::ChangePinScope(pins::scope::ChangeScope {
                source: scope,
                target: pins::Scope::Space,
                generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        );
        assert!(
            matches!(chosen, Outcome::PinScopeRequested { .. }),
            "{chosen:?}"
        );
    }
}

/// A holds the open origin (B grew A's unit with a pane ranked first while A
/// was unpaired, A renamed a member); B changes the Pin scope to Space, applies it
/// and publishes the choice. A's first round pulls the choice, and since
/// 2026-11-30 the end of that round wakes A's follower (before, it ran at the
/// start of A's next round): it settles what it can and ends A's open case
/// (status 6, every row kept), and the case no longer holds the choice. The
/// conversion then meets the same conflict as
/// held input of its own scope (the account's copies that the ended case
/// held) and stops at a scope case (`RepairRequired`), whose way out is the
/// three-way rule of slice S6e (waiting for the owner's answer to Q2) or a
/// cleanup: since slice S6c that scope case no longer refuses one.
#[test]
fn an_open_case_no_longer_holds_another_devices_scope_change() {
    let (mut a, mut b, _code) = with_open_case();
    let rows = a.pin_rows().2;
    a.hands_over(&mut b);
    b.chooses_space_scope();
    assert_eq!(b.rounds_noting_scope().1, 1, "B applied its choice");
    b.rounds_until_published();
    assert_eq!(b.pin_scope_state().0, pins::Scope::Space);
    b.hands_over(&mut a);
    a.rounds_noting_scope();
    assert!(
        a.pin_scope_state().2.is_some(),
        "pulled, followed, held by the scope case"
    );
    assert!(
        a.repair_cases().is_empty(),
        "the follower that the round woke ended the cases: {:?}",
        a.repair_cases()
    );
    for _ in 0..3 {
        assert_eq!(a.rounds_noting_scope().1, 0);
    }
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.pin_rows().2, rows, "every row kept");
    assert_eq!(close(&a.runtime, a.handle).report, CloseReport::Clean);
    let mut lock = AccountLock::acquire(&a.account.directory).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    let mut store = Store::open(&mut control, &a.account.directory.join("data.sqlite")).unwrap();
    let progress = store
        .follow_pin_scope(
            store.token(),
            0,
            phi_store::data::pin_scope::follower::Trigger::ExplicitRetry,
        )
        .unwrap();
    assert!(
        matches!(
            progress,
            phi_store::data::pin_scope::follower::Progress::RepairRequired { .. }
        ),
        "{progress:?}"
    );
    assert!(store.require_sync_cleanup_admissible(store.token()).is_ok());
}

/// The same state, and A's user cancels the pending choice before A's
/// follower ran: the cancel is no longer refused for the open cases (before
/// S6a it answered `PIN_IDENTITY_REPAIR_REQUIRED`). What a cancel does
/// otherwise is unchanged (open point Q1 of the owner): it returns this
/// device to its actual scope. Since 2026-11-30 the end of the round that
/// pulls the choice wakes the follower, so the cancel comes while that round
/// still waits: A has an edit of its own, whose commit follows the pull and
/// which the service has not answered yet.
#[test]
fn a_cancel_is_not_refused_for_an_open_case() {
    let (mut a, mut b, _code) = with_open_case();
    a.hands_over(&mut b);
    b.chooses_space_scope();
    b.rounds_noting_scope();
    b.rounds_noting_scope();
    b.hands_over(&mut a);
    a.makes_bookmark(SpaceRef::Default, "Edit");
    let (commit, request) = a.round_holding_a_commit();
    let (_, _, pending) = a.pin_scope_state();
    let pending = pending.expect("pulled, not yet followed");
    assert!(!a.repair_cases().is_empty(), "the cases are still open");
    a.next_operation += 1;
    let cancelled = run(
        &a.runtime,
        a.handle,
        a.store,
        a.next_operation,
        Command::CancelPinScope(pins::scope::CancelScope {
            transition: pending.transition,
            desired_revision: pending.desired_revision,
        }),
    );
    assert!(
        !matches!(cancelled, Outcome::Rejected { .. }),
        "{cancelled:?}"
    );
    let (scope, _, pending) = a.pin_scope_state();
    assert_eq!((scope, pending), (pins::Scope::Profile, None));
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    // The service answers the commit; the round ends with no choice pending.
    let answer = a.served(&request).1;
    a.answer(commit, answer);
    a.settles();
    let (scope, _, pending) = a.pin_scope_state();
    assert_eq!((scope, pending), (pins::Scope::Profile, None));
}

impl Host {
    /// Asks for a round and answers it up to its first commit, which the
    /// host holds back. Returns that commit.
    fn round_holding_a_commit(&mut self) -> (EffectToken, http::Request) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand: SyncDemand::User,
                },
            )
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Sync(SyncRequest::Requested),
                } if answered == ticket => {}
                Event::Changed { .. } | Event::PinScopeApplied { .. } => {}
                Event::Sync(status) => self.statuses.push(status),
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } if matches!(&request.body, Some(http::Body::Octets(body))
                    if phi_core::wire::commits::Request::restore(body).is_ok()) =>
                {
                    return (token, request);
                }
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

/// A case with a decision that a host recorded (status 1, M4) is not ended by
/// this path: the user's decision stays the user's, so it keeps holding the
/// choice (the follower waits, a cancel is refused) until it is applied or a
/// cleanup ends it. No host records a decision on a Mac of M5.
#[test]
fn a_case_with_a_recorded_decision_still_holds_the_choice() {
    let (mut a, mut b, _code) = with_open_case();
    a.decides_repairs();
    let cases = a.repair_cases();
    a.hands_over(&mut b);
    b.chooses_space_scope();
    b.rounds_noting_scope();
    b.hands_over(&mut a);
    for _ in 0..3 {
        assert_eq!(a.rounds_noting_scope().1, 0);
    }
    let (scope, _, pending) = a.pin_scope_state();
    assert_eq!(scope, pins::Scope::Profile);
    let pending = pending.expect("still pending");
    assert_eq!(a.repair_cases(), cases, "kept with their decisions");
    a.next_operation += 1;
    let cancelled = run(
        &a.runtime,
        a.handle,
        a.store,
        a.next_operation,
        Command::CancelPinScope(pins::scope::CancelScope {
            transition: pending.transition,
            desired_revision: pending.desired_revision,
        }),
    );
    assert!(
        matches!(
            cancelled,
            Outcome::Rejected {
                reason: phi_core::commands::Rejection::PinIdentityRepairRequired(_),
                ..
            }
        ),
        "{cancelled:?}"
    );
}

// Slice S6c (the coordinator's rulings I6 and I7 on the implementer's design,
// under the owner's principle of 2026-11-25): a Pin scope repair case never
// refuses a cleanup, and neither it nor a pending Pin scope choice refuses
// "Use your account's data". The retirement ends the case (a terminal kind-35
// envelope) and keeps the pending choice; the replace ends a case and drops
// the choice locally, publishing nothing.

impl Host {
    /// Closes the account, runs `read` on the Store, and mounts the account
    /// again; its sync is not unlocked.
    fn in_store<T>(&mut self, read: impl FnOnce(&mut Store<'_, '_>) -> T) -> T {
        assert_eq!(close(&self.runtime, self.handle).report, CloseReport::Clean);
        let value = {
            let mut lock = AccountLock::acquire(&self.account.directory).unwrap();
            let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
            let mut store =
                Store::open(&mut control, &self.account.directory.join("data.sqlite")).unwrap();
            read(&mut store)
        };
        self.handle = self.runtime.open(self.account.config()).unwrap();
        self.store = loop {
            match next(&self.runtime, self.handle) {
                Event::Mount(MountStatus::Ready { store, .. }) => break store,
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        };
        self.revisions.clear();
        value
    }

    /// Whether the scope repair case is current and whether a new cleanup
    /// would be admitted, read from the closed store.
    fn scope_case_now(&mut self, case: OperationId) -> (bool, bool) {
        self.in_store(|store| {
            let inspected = store
                .inspect_pin_scope_repair(store.token(), case)
                .unwrap()
                .expect("the case is kept");
            assert!(inspected.completion.is_none());
            (
                inspected.current,
                store.require_sync_cleanup_admissible(store.token()).is_ok(),
            )
        })
    }
}

/// The state of the S6a witness above: A follows B's change of the Pin scope
/// to Space, and its conversion stops at a scope case. Returns the case.
fn with_scope_case() -> (Host, Host, String, OperationId) {
    let (mut a, mut b, code) = with_open_case();
    a.hands_over(&mut b);
    b.chooses_space_scope();
    assert_eq!(b.rounds_noting_scope().1, 1, "B applied its choice");
    b.rounds_until_published();
    b.hands_over(&mut a);
    for _ in 0..4 {
        assert_eq!(a.rounds_noting_scope().1, 0);
    }
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    let case = a.in_store(|store| {
        let progress = store
            .follow_pin_scope(
                store.token(),
                0,
                phi_store::data::pin_scope::follower::Trigger::ExplicitRetry,
            )
            .unwrap();
        let phi_store::data::pin_scope::follower::Progress::RepairRequired { case, .. } = progress
        else {
            panic!("{progress:?}")
        };
        case
    });
    assert_eq!(a.scope_case_now(case), (true, true), "current, admitted");
    let (scope, _, pending) = a.pin_scope_state();
    assert_eq!(scope, pins::Scope::Profile);
    assert!(pending.is_some());
    a.unlocks_any();
    (a, b, code, case)
}

/// A removal with the scope case goes through: the service is asked, the
/// retirement ends the case (no longer current) and keeps every Pin row and the
/// pending choice, and the mounts after it open (section G of the S6 survey:
/// the retirement deleted the held input that the choice waited for). A new
/// setup by merge then does not apply the choice: A's kept rows (local Pins
/// without a sync identity now) meet the account's Space copies as held input,
/// and on the origins since slice S6h the follower records a new scope case
/// (before S6h, on the pair origin, it waited on `LocalRecovery`, state W2 of
/// the survey). Rounds pull and end; the user's cancel ends it.
#[test]
fn a_removal_with_a_pin_scope_case_ends_it_and_keeps_the_choice_and_the_rows() {
    use phi_store::data::pin_scope::follower::{Progress, Trigger};
    let (mut a, _b, code, case) = with_scope_case();
    let revocations = a.service.revocations.len();
    ended_by_the_cleanup(
        &mut a,
        CleanupMode::RemoveThisDevice,
        Some("PUT /keys/v1/revoke-operations"),
        CleanupOutcome::DeviceRemoved,
    );
    assert_eq!(a.service.revocations.len(), revocations + 1);
    let (scope, _, pending) = a.pin_scope_state();
    assert_eq!(scope, pins::Scope::Profile);
    let pending = pending.expect("the choice is kept");
    assert_eq!(pending.target, pins::Scope::Space);
    assert_eq!(a.pin_family().2, ["RenamedOnA", "Second", "Third"]);
    assert_eq!(a.scope_case_now(case), (false, true), "ended, admitted");
    a.sets_up_again(&code, Method::Merge);
    a.unlocks_any();
    for _ in 0..3 {
        assert_eq!(a.syncs_any(), ["pull"]);
    }
    let (scope, _, still) = a.pin_scope_state();
    assert_eq!(
        (scope, still.map(|p| p.transition)),
        (pins::Scope::Profile, Some(pending.transition))
    );
    let progress = a.in_store(|store| {
        store
            .follow_pin_scope(store.token(), 0, Trigger::ExplicitRetry)
            .unwrap()
    });
    // On the origins since slice S6h (the unit whose added pane B ranked
    // first, and since S6i the unit that B shrank to a pair) the merge after
    // the removal meets the account's changed split as held Space input, and
    // the conversion records a new scope case instead of waiting on
    // `LocalRecovery` (state W2 is no longer reached here). The cancel ends
    // it as it ended the wait.
    assert!(
        matches!(progress, Progress::RepairRequired { .. }),
        "{progress:?}"
    );
    a.next_operation += 1;
    let cancelled = run(
        &a.runtime,
        a.handle,
        a.store,
        a.next_operation,
        Command::CancelPinScope(pins::scope::CancelScope {
            transition: pending.transition,
            desired_revision: pending.desired_revision,
        }),
    );
    assert!(
        !matches!(cancelled, Outcome::Rejected { .. }),
        "{cancelled:?}"
    );
    assert_eq!(a.pin_scope_state().2, None);
}

/// Finding V8 after slice S6c, where no Pin case refuses a cleanup any more:
/// the admission read still refuses while the host has not answered a native
/// Profile creation (the user adds a Profile, and asks for the removal before
/// the platform made it). Nothing is staged or sent to the service, and the
/// unlock goes on; once the host answers, the addition ends and the same
/// removal goes through.
#[test]
fn a_removal_while_a_native_profile_creation_is_unanswered_is_refused_before_the_service_is_asked()
{
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    b.hands_over(&mut a);
    a.unlocks_any();
    a.next_operation += 1;
    let addition = a
        .runtime
        .submit(
            a.handle,
            Work::AddProfile {
                operation: OperationId::from_bytes([a.next_operation; 16]),
                store: a.store,
                name: "Later".into(),
            },
        )
        .unwrap();
    let (token, creation) = loop {
        match next(&a.runtime, a.handle) {
            Event::Effect {
                token,
                effect: effect @ Effect::CreateProfile { .. },
            } => break (token, effect),
            Event::Effect { token, effect } => {
                a.does(token, effect);
            }
            Event::Sync(status) => a.statuses.push(status),
            Event::Changed { .. } => {}
            other => panic!("{other:?}"),
        }
    };
    a.statuses.clear();
    let revocations = a.service.revocations.len();
    let (asked, answer) = a.cleanup_answer(CleanupMode::RemoveThisDevice);
    assert!(asked.is_empty(), "{asked:?}");
    assert!(
        matches!(
            answer,
            Completion::Failed(phi_store::data::Error::CleanupPendingNativeEffects)
        ),
        "{answer:?}"
    );
    assert_eq!(a.service.revocations.len(), revocations);
    // The unlock was not stopped: no status since, and a round runs.
    assert!(a.statuses.is_empty(), "{:?}", a.statuses);
    reports();
    assert_eq!(a.syncs_any(), ["pull"]);
    if let Some(report) = reports().last() {
        assert_eq!((report.problem, report.setup_required), (None, false));
    }
    // The host answers; the addition ends, and the removal goes through.
    a.does(token, creation);
    loop {
        match next(&a.runtime, a.handle) {
            Event::Completed {
                ticket,
                completion: Completion::ProfileAddition(_),
            } if ticket == addition => break,
            Event::Effect { token, effect } => {
                a.does(token, effect);
            }
            Event::Sync(status) => a.statuses.push(status),
            Event::Changed { .. } => {}
            other => panic!("{other:?}"),
        }
    }
    removed(&mut a);
    assert_eq!(a.service.revocations.len(), revocations + 1);
}

/// "Use your account's data" after a removal with the scope case and the
/// pending choice: admitted (before S6c the removal itself was refused, and the
/// replace answered `PendingWork` while a choice was pending). The replace
/// drops the choice locally and publishes nothing: A's rounds after the
/// pairing only pull. The account's scope (Space, B's choice) arrives with the
/// account's data as a remote choice that A's follower applies, and A ends with
/// the account's Pins in the account's scope, as B shows them.
#[test]
fn a_replace_after_a_removal_with_a_pin_scope_case_takes_the_accounts_scope() {
    let (mut a, mut b, code, case) = with_scope_case();
    removed(&mut a);
    assert!(
        a.pin_scope_state().2.is_some(),
        "the removal kept the choice"
    );
    assert_eq!(a.scope_case_now(case), (false, true));
    a.sets_up_again(&code, Method::Replace);
    let mut commands = a.unlocks_any();
    for _ in 0..3 {
        commands.extend(a.rounds_noting_scope().0);
    }
    assert!(commands.iter().all(|c| c == "pull"), "{commands:?}");
    let (scope, _, pending) = a.pin_scope_state();
    assert_eq!((scope, pending), (pins::Scope::Space, None));
    assert_eq!(a.pin_family().2, ACCOUNT);
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_scope_state().0, pins::Scope::Space);
    assert_eq!(b.pin_family().2, ACCOUNT);
}
