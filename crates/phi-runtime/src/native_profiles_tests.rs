//! A store follows the native Profiles of its device (open point 21): every
//! mount asks the host for its list and does not wait for it, the Store takes
//! the list in, and the host is told what moved. The round boundary is
//! witnessed in `native_profiles_steps_tests.rs`, with an account of two
//! mapped Profiles.
use super::*;
use phi_core::commands::CreateSpace;
use phi_store::data::read::{Content, Snapshot};

#[path = "native_profiles_follow_tests.rs"]
mod follow;

fn native(id: &str, name: &str) -> NativeProfileName {
    NativeProfileName {
        id: LocalProfileId::new(id.into()).unwrap(),
        name: name.into(),
        device_only: false,
    }
}

/// The families that a reconciliation names.
const FOLLOWED: [Family; 2] = [Family::Profiles, Family::Spaces];

/// The next event within `wait`, as a host sees it that answers the list of
/// the mount itself and leaves the invalidation stream alone.
fn raw(runtime: &Runtime, handle: Handle, wait: Duration) -> Option<Event> {
    loop {
        match runtime.poll(handle, Some(wait)).unwrap() {
            Some(Event::Verification { .. } | Event::Closing(_)) => {}
            Some(event) if quiet_stream(&event) || keys_notice(&event) => {}
            other => return other,
        }
    }
}

/// The next event, which must come soon.
fn soon(runtime: &Runtime, handle: Handle) -> Event {
    raw(runtime, handle, Duration::from_secs(10)).expect("an event within ten seconds")
}

/// Nothing arrives.
fn silent(runtime: &Runtime, handle: Handle) {
    let event = raw(runtime, handle, Duration::from_millis(300));
    assert!(event.is_none(), "{event:?}");
}

/// Reads a family. The answer must come soon: no read waits for the host.
fn read_now(runtime: &Runtime, handle: Handle, family: Family) -> Snapshot {
    let ticket = runtime.submit(handle, Work::Read(family)).unwrap();
    match soon(runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Snapshot(snapshot),
        } if answered == ticket => *snapshot,
        other => panic!("{other:?}"),
    }
}

/// Each Profile row with whether it is available.
fn profiles(snapshot: &Snapshot) -> Vec<(String, bool)> {
    match &snapshot.content {
        Content::Profiles(rows) => rows
            .iter()
            .map(|row| (row.id.as_str().to_owned(), row.available))
            .collect(),
        other => panic!("{other:?}"),
    }
}

/// Each Space of the strip by name with whether its Profile is available.
fn spaces(snapshot: &Snapshot) -> Vec<(String, bool)> {
    match &snapshot.content {
        Content::Spaces { strip, .. } => strip
            .iter()
            .map(|space| (space.name.clone(), space.profile_available))
            .collect(),
        other => panic!("{other:?}"),
    }
}

fn rows(expected: &[(&str, bool)]) -> Vec<(String, bool)> {
    expected
        .iter()
        .map(|(id, available)| ((*id).to_owned(), *available))
        .collect()
}

/// Mounts the account and takes `Ready` and the question for the native
/// list, which come in this order. Returns the handle and the question.
fn mounts(runtime: &Runtime, config: Config) -> (Handle, EffectToken) {
    let handle = runtime.open(config).unwrap();
    assert!(matches!(
        soon(runtime, handle),
        Event::Mount(MountStatus::Ready { .. })
    ));
    match soon(runtime, handle) {
        Event::Effect {
            token,
            effect: Effect::ObserveProfiles,
        } => (handle, token),
        other => panic!("{other:?}"),
    }
}

/// A guest's store, which never joins sync, with two Profiles and a Space
/// of the second one beside the default Space.
fn guest() -> (Account, Runtime) {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    let Command::InitializeAccount(mut first) = first_rows() else {
        panic!()
    };
    first.profiles = vec![native("Default", "Person 1"), native("Profile 2", "Work")];
    assert!(matches!(
        run(
            &runtime,
            handle,
            store,
            1,
            Command::InitializeAccount(first)
        ),
        Outcome::Changed(_)
    ));
    assert!(matches!(
        run(
            &runtime,
            handle,
            store,
            2,
            Command::CreateSpace(CreateSpace {
                profile: LocalProfileId::new("Profile 2".into()).unwrap(),
                name: "Errands".into(),
                color_hex: "#123456".into(),
                icon_name: "phi:test".into(),
                root_title: "Bookmarks".into(),
                after: None,
            })
        ),
        Outcome::SpaceCreated { .. }
    ));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
    (account, runtime)
}

#[test]
fn a_guest_store_follows_the_native_profiles_of_its_device_at_every_mount() {
    let (account, runtime) = guest();

    // The mount asks for the native list as its first effect, right after
    // `Ready`, and serves a read while the list has no answer.
    let (handle, list) = mounts(&runtime, account.config());
    let before = read_now(&runtime, handle, Family::Profiles);
    assert_eq!(
        profiles(&before),
        rows(&[("Default", true), ("Profile 2", true)])
    );

    // The device has a Profile that the store does not know, and has lost
    // one. The Store takes the first in and marks the second absent, and
    // the host is told that the Profiles and the Spaces changed.
    runtime
        .complete_effect(
            handle,
            list,
            EffectResult::Profiles(Some(vec![
                native("Default", "Person 1"),
                native("Profile 3", "Travel"),
            ])),
        )
        .unwrap();
    match soon(&runtime, handle) {
        Event::Changed { revision, families } => {
            assert_eq!(families, FOLLOWED);
            assert!(revision > before.revision);
        }
        other => panic!("{other:?}"),
    }
    let after = read_now(&runtime, handle, Family::Profiles);
    assert_eq!(
        profiles(&after),
        rows(&[("Default", true), ("Profile 2", false), ("Profile 3", true)])
    );
    // The Space of the lost Profile stays in the strip, unavailable.
    assert_eq!(
        spaces(&read_now(&runtime, handle, Family::Spaces)),
        rows(&[("Default", true), ("Errands", false)])
    );
    // The mount asked once.
    silent(&runtime, handle);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);

    // A list that the host cannot read writes nothing (it is asked again
    // later; `an_unreadable_list_is_asked_again_and_then_followed`).
    let (handle, list) = mounts(&runtime, account.config());
    runtime
        .complete_effect(handle, list, EffectResult::Profiles(None))
        .unwrap();
    silent(&runtime, handle);
    let unread = read_now(&runtime, handle, Family::Profiles);
    assert_eq!(unread.revision, after.revision);
    assert_eq!(profiles(&unread), profiles(&after));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);

    // The lost Profile is back: its row and its Space are available again.
    let (handle, list) = mounts(&runtime, account.config());
    runtime
        .complete_effect(
            handle,
            list,
            EffectResult::Profiles(Some(vec![
                native("Default", "Person 1"),
                native("Profile 2", "Work"),
                native("Profile 3", "Travel"),
            ])),
        )
        .unwrap();
    match soon(&runtime, handle) {
        Event::Changed { families, .. } => assert_eq!(families, FOLLOWED),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        profiles(&read_now(&runtime, handle, Family::Profiles)),
        rows(&[("Default", true), ("Profile 2", true), ("Profile 3", true)])
    );
    assert_eq!(
        spaces(&read_now(&runtime, handle, Family::Spaces)),
        rows(&[("Default", true), ("Errands", true)])
    );
    // The same list again changes nothing and tells nothing.
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
    let (handle, list) = mounts(&runtime, account.config());
    runtime
        .complete_effect(
            handle,
            list,
            EffectResult::Profiles(Some(vec![
                native("Default", "Person 1"),
                native("Profile 2", "Work"),
                native("Profile 3", "Travel"),
            ])),
        )
        .unwrap();
    silent(&runtime, handle);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

/// When a held or unread list asks again (`native_profiles.rs`).
const HELD_RETRY_MS: u64 = 10_000;

/// A configuration whose worker reads a clock that only the test moves.
fn clocked(mut config: Config) -> (Config, Arc<AtomicU64>) {
    let clock = Arc::new(AtomicU64::new(0));
    config.probe.clock = Some(clock.clone());
    (config, clock)
}

/// Moves the clock and wakes the worker with a receipt query, whose answer
/// is the next event. Returns what comes after it within a short wait.
fn advances(
    runtime: &Runtime,
    handle: Handle,
    clock: &AtomicU64,
    ms: u64,
    byte: u8,
) -> Option<Event> {
    clock.fetch_add(ms, Ordering::SeqCst);
    let ticket = runtime
        .submit(handle, Work::Receipt(operation(byte)))
        .unwrap();
    match soon(runtime, handle) {
        Event::Completed {
            ticket: answered, ..
        } if answered == ticket => {}
        other => panic!("{other:?}"),
    }
    raw(runtime, handle, Duration::from_millis(300))
}

/// The event is the question for the native list.
fn list_of(event: Option<Event>) -> EffectToken {
    match event {
        Some(Event::Effect {
            token,
            effect: Effect::ObserveProfiles,
        }) => token,
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_unreadable_list_is_asked_again_and_then_followed() {
    let (account, runtime) = guest();
    let (config, clock) = clocked(account.config());
    let (handle, list) = mounts(&runtime, config);
    // At launch the host has not loaded its list: the answer writes
    // nothing, and the list is asked again after the lane's interval, not
    // before.
    runtime
        .complete_effect(handle, list, EffectResult::Profiles(None))
        .unwrap();
    silent(&runtime, handle);
    assert!(advances(&runtime, handle, &clock, HELD_RETRY_MS - 1, 1).is_none());
    let list = list_of(advances(&runtime, handle, &clock, 1, 2));
    // Now it has the list, and the store follows it.
    runtime
        .complete_effect(
            handle,
            list,
            EffectResult::Profiles(Some(vec![native("Default", "Person 1")])),
        )
        .unwrap();
    match soon(&runtime, handle) {
        Event::Changed { families, .. } => assert_eq!(families, FOLLOWED),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        profiles(&read_now(&runtime, handle, Family::Profiles)),
        rows(&[("Default", true), ("Profile 2", false)])
    );
    // Followed: nothing is asked again.
    assert!(advances(&runtime, handle, &clock, HELD_RETRY_MS, 3).is_none());
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

#[test]
fn an_empty_store_takes_no_native_profile_in_before_its_first_rows() {
    // The first rows come from the host's own list, and a store with rows
    // refuses them: the Store holds the mount's list for an empty store,
    // which takes nothing in, and the list is asked again later.
    let account = Account::new();
    let runtime = Runtime::new();
    let (config, clock) = clocked(account.fresh());
    let (handle, list) = mounts(&runtime, config);
    let first = vec![native("Default", "Person 1")];
    runtime
        .complete_effect(handle, list, EffectResult::Profiles(Some(first.clone())))
        .unwrap();
    silent(&runtime, handle);
    let snapshot = read_now(&runtime, handle, Family::Profiles);
    assert!(profiles(&snapshot).is_empty());
    let store = snapshot.store;
    let list = list_of(advances(&runtime, handle, &clock, HELD_RETRY_MS, 1));
    runtime
        .complete_effect(handle, list, EffectResult::Profiles(Some(first)))
        .unwrap();
    silent(&runtime, handle);
    assert!(profiles(&read_now(&runtime, handle, Family::Profiles)).is_empty());
    // The first rows are accepted.
    assert!(matches!(
        run(&runtime, handle, store, 2, first_rows()),
        Outcome::Changed(_)
    ));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

impl Host {
    /// Closes the mount and mounts the account again with the same clocks.
    /// Returns the question for the native list of the new mount.
    fn remounts_for_list(&mut self) -> EffectToken {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let mut config = self.account.config();
        config.probe.clock = Some(self.clock.clone());
        config.probe.wall = Some(self.wall.clone());
        let (handle, list) = mounts(&self.runtime, config);
        self.handle = handle;
        list
    }

    fn lists(&self, token: EffectToken, list: &[(&str, &str)]) {
        let list = list.iter().map(|(id, name)| native(id, name)).collect();
        self.runtime
            .complete_effect(self.handle, token, EffectResult::Profiles(Some(list)))
            .unwrap();
    }

    /// The next ordered event is a change of the Profiles and the Spaces.
    fn followed(&mut self) -> StoreRevision {
        match self.event() {
            Event::Changed { revision, families } => {
                assert_eq!(families, FOLLOWED);
                revision
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn an_account_store_follows_the_native_profiles_of_its_device_at_every_mount() {
    // A device that joined the account, mounted again; its sync is not
    // unlocked. The host of these witnesses did not answer the list of the
    // mount yet.
    let mut host = Host::joined();
    // A read is served while the list waits: the list came before it.
    let before = host.snapshot(Family::Profiles);
    let list = *mount_lists().last().unwrap();
    assert_eq!(profiles(&before), rows(&[(NATIVE_PROFILE.0, true)]));

    // The device has a Profile that the store does not know: it becomes an
    // ordinary row of this device that is not mapped yet.
    host.lists(list, &[NATIVE_PROFILE, ("Profile 3", "Travel")]);
    assert!(host.followed() > before.revision);
    assert_eq!(
        profiles(&host.snapshot(Family::Profiles)),
        rows(&[(NATIVE_PROFILE.0, true), ("Profile 3", true)])
    );
    host.quiet();

    // The device lost the Profile of the account: its row and the default
    // Space are unavailable, and nothing is deleted.
    let list = host.remounts_for_list();
    let spaces_before = spaces(&host.snapshot(Family::Spaces));
    assert!(spaces_before.iter().all(|(_, available)| *available));
    host.lists(list, &[("Profile 3", "Travel")]);
    host.followed();
    assert_eq!(
        profiles(&host.snapshot(Family::Profiles)),
        rows(&[(NATIVE_PROFILE.0, false), ("Profile 3", true)])
    );
    let spaces_after = spaces(&host.snapshot(Family::Spaces));
    assert_eq!(spaces_after.len(), spaces_before.len());
    assert!(spaces_after.iter().all(|(_, available)| !*available));
    host.quiet();
    host.close();
}

impl Host {
    /// Takes everything that waits for the host, answering nothing.
    fn drains(&mut self) {
        loop {
            let event = match self.held.pop_front() {
                Some(event) => Some(event),
                None => polled(&self.runtime, self.handle, Duration::from_millis(500)),
            };
            match event {
                None => return,
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(_) => {}
            }
        }
    }
}

#[test]
fn a_round_that_followed_the_native_list_asks_for_no_catch_up_of_chromium() {
    let mut host = Host::ready();
    // The first round asks for its list; the default backfill beside it
    // ends first, so that nothing holds the store's Profiles.
    let list = host.profiles_effect();
    host.quiet();
    // The catch-up that a ready startup routes without a stream goes first,
    // after its window.
    host.advance(COALESCE_MS);
    host.drains();
    assert_eq!(
        routed(),
        [crate::ChromiumInvalidation::CatchUp {
            user_initiated: false
        }]
    );
    // The list differs from the rows: the Store follows it at the round's
    // boundary, and the driver asks for one new round. That is no demand of
    // the user: no catch-up for Chromium is armed, and none is routed after
    // the window in which the Store would gather one.
    host.lists(list, &[NATIVE_PROFILE, ("Profile 3", "Travel")]);
    host.drains();
    host.advance(COALESCE_MS);
    host.drains();
    host.advance(COALESCE_MS);
    host.drains();
    let hints = routed();
    assert!(
        !hints
            .iter()
            .any(|hint| matches!(hint, crate::ChromiumInvalidation::CatchUp { .. })),
        "{hints:?}"
    );
    assert_eq!(
        profiles(&host.snapshot(Family::Profiles)),
        rows(&[(NATIVE_PROFILE.0, true), ("Profile 3", true)])
    );
}

/// ABI 1.63: the host's device-only mark on its native list reaches the
/// store, which follows it at the mount, and the Profiles snapshot shows it;
/// a list without the mark makes the Profile ordinary again.
#[test]
fn a_device_only_mark_on_the_native_list_is_followed_and_shown() {
    let (account, runtime) = guest();
    let marked = |device_only: bool| {
        EffectResult::Profiles(Some(vec![
            native("Default", "Person 1"),
            native("Profile 2", "Work"),
            NativeProfileName {
                device_only,
                ..native("Profile 7", "Phi Agent (reserved)")
            },
        ]))
    };
    let shown = |snapshot: &Snapshot| -> Vec<(String, bool)> {
        match &snapshot.content {
            Content::Profiles(rows) => rows
                .iter()
                .map(|row| (row.id.as_str().to_owned(), row.device_only))
                .collect(),
            other => panic!("{other:?}"),
        }
    };
    for device_only in [true, false] {
        let (handle, list) = mounts(&runtime, account.config());
        runtime
            .complete_effect(handle, list, marked(device_only))
            .unwrap();
        match soon(&runtime, handle) {
            Event::Changed { families, .. } => assert_eq!(families, FOLLOWED),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            shown(&read_now(&runtime, handle, Family::Profiles)),
            rows(&[
                ("Default", false),
                ("Profile 2", false),
                ("Profile 7", device_only)
            ])
        );
        assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
    }
}
