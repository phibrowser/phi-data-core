//! Replica witnesses through the runtime for the driver's schedules: the
//! worker's timers on its test clock, the service's 429 and 503 during a
//! pull and a commit, the invalidation stream, the host's request during a
//! back-off, and a device closed in the middle of a round. Each runs on the
//! scenario of one family (bookmarks of the default Space) and ends in a
//! convergence of the devices.
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        editing::{EditBookmark, Patch},
        movement::{Destination, Owner as TreeOwner, Parent},
    },
    commands::EmptyTitle,
};

/// The least time that a 429 or a 503 holds the rounds back, the first
/// retry of a failed pass of the startup, and the reconnect of a stream
/// that ended after it was healthy (at most).
const LEAST_DEFERRAL_MS: u64 = 5_000;
const FIRST_RETRY_MS: u64 = 5_000;
const RECONNECT_MS: u64 = 1_000;

impl Replicas {
    /// Makes a bookmark at the root of the default Space of a device.
    fn bookmark(&mut self, index: usize, title: &str) {
        self.change(
            index,
            Command::CreateBookmark(CreateBookmark {
                url: UrlInput::Serialized(format!(
                    "https://{}.test/",
                    title.to_lowercase().replace(' ', "-")
                )),
                title: Some(title.into()),
                empty_title: EmptyTitle::Preserve,
                secondary: None,
                extra_panes: Vec::new(),
                assets: [None, None],
                destination: Destination {
                    owner: TreeOwner {
                        profile: LocalProfileId::new("Default".into()).unwrap(),
                        space: SpaceRef::Default,
                    },
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
        );
    }

    /// Renames a bookmark of a device, which it finds by its title.
    fn rename_bookmark(&mut self, index: usize, title: &str, to: &str) {
        let id = self.on(index, |device, plan| device.bookmark_named(plan, title).id);
        self.change(
            index,
            Command::EditBookmark(EditBookmark {
                id,
                owner: TreeOwner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                title: Some(to.into()),
                url: None,
                empty_title: EmptyTitle::Preserve,
                secondary_url: Patch::Keep,
                secondary_title: Patch::Keep,
                layout: Patch::Keep,
                icon: None,
                assets: [Patch::Keep, Patch::Keep],
                extra_panes: Patch::Keep,
            }),
        );
    }

    /// How many bookmarks with this title a device shows.
    fn bookmarks_titled(&mut self, index: usize, title: &str) -> usize {
        let needle = format!("folder=false {title:?} ");
        self.with(index, |device, plan| device.view(plan))
            .bookmarks
            .iter()
            .filter(|row| row.contains(&needle))
            .count()
    }

    fn advance(&mut self, index: usize, ms: u64) {
        self.on(index, |device, plan| device.advance(plan, ms));
    }

    /// Moves a device's clock to `at`.
    fn advance_to(&mut self, index: usize, at: u64) {
        let now = self.devices[index].now();
        assert!(now <= at, "{}: {now} is past {at}", name(index));
        self.advance(index, at - now);
    }

    fn clock(&self, index: usize) -> u64 {
        self.devices[index].now()
    }

    /// What the service was asked by a device from the entry `from` of the
    /// log on, each with the time of the device's clock.
    fn asked(&self, index: usize, from: usize) -> Vec<(u64, String)> {
        self.plan
            .commands(name(index), from)
            .into_iter()
            .map(|served| (served.at, served.what.clone()))
            .collect()
    }

    fn requests_round(&mut self, index: usize) {
        self.on(index, |device, plan| {
            assert_eq!(
                device.request_round(plan, SyncDemand::User),
                SyncRequest::Requested
            );
            device.settle(plan);
        });
    }

    /// Every device's stream is served from now on. A stream that is down
    /// opens again within its reconnect's longest delay, and its `ready`
    /// starts a catch-up round after the Store's window.
    fn serve_streams(&mut self) {
        for index in 0..self.count() {
            self.devices[index].stream.mode = StreamMode::Serve;
            self.advance(index, 60_000);
            self.advance(index, COALESCE_MS);
            assert!(
                self.devices[index].stream.open.is_some(),
                "{}: {:?}",
                name(index),
                self.devices[index].stream
            );
        }
    }

    fn hold(&mut self, index: usize, on: On, stale: bool, apply: bool) {
        self.devices[index].holds.push(Hold { on, stale, apply });
    }

    /// Closes a device's mount and mounts it again, and unlocks sync.
    fn restart(&mut self, index: usize) {
        self.on(index, |device, plan| {
            device.remount(plan);
            device.unlock(plan);
        });
    }
}

#[test]
fn the_periodic_round_the_startup_retry_and_the_request_timeout_run_on_the_worker_clock() {
    let mut account = Replicas::new(2);
    // An edit on A goes out after the Store's window of 250 ms, not before.
    account.bookmark(0, "One");
    let from = account.plan.log.len();
    account.advance(0, COALESCE_MS - 1);
    assert_eq!(account.asked(0, from), []);
    account.advance(0, 1);
    let sent: Vec<String> = account
        .asked(0, from)
        .into_iter()
        .map(|(_, what)| what)
        .collect();
    assert_eq!(sent, ["pull", "commit Bookmark 1"]);

    // B pulls it at its poll and not before. The first poll comes within a
    // minute and the window; the next one a minute after it.
    let from = account.plan.log.len();
    account.advance(1, POLL_MS + COALESCE_MS);
    account.advance(1, COALESCE_MS);
    let pulled = account.asked(1, from);
    let [(first, what)] = pulled.as_slice() else {
        panic!("{pulled:?}")
    };
    assert_eq!(what, "pull");
    let first = *first;
    assert_eq!(account.bookmarks_titled(1, "One"), 1);
    let from = account.plan.log.len();
    account.advance_to(1, first + POLL_MS - 4 * COALESCE_MS);
    assert_eq!(account.asked(1, from), []);
    account.advance(1, 4 * COALESCE_MS);
    account.advance(1, 2 * COALESCE_MS);
    let next = account.asked(1, from);
    assert!(
        matches!(next.as_slice(), [(at, what)]
            if what == "pull" && *at <= first + POLL_MS + 2 * COALESCE_MS),
        "{next:?}"
    );

    // The startup of B after a new mount: the key service is unavailable
    // twice, and the pass is tried again after five seconds, then after ten.
    account
        .plan
        .key_faults
        .push_back(("B", "/keys/v1/devices", 503));
    account
        .plan
        .key_faults
        .push_back(("B", "/keys/v1/devices", 503));
    let keys = account.plan.key_log.len();
    account.on(1, |device, plan| {
        device.remount(plan);
        let store = device.host.store;
        let started = device.run(plan, Work::Unlock { store }, "the unlock");
        assert!(
            matches!(started, Completion::Unlock(UnlockStart::Started)),
            "{started:?}"
        );
        device.settle(plan);
        assert_eq!(device.host.statuses.last(), Some(&SyncStatus::Waiting));
    });
    let start = account.clock(1);
    let lists = |account: &Replicas| {
        account.plan.key_log[keys..]
            .iter()
            .filter(|(device, _, path)| *device == "B" && path == "/keys/v1/devices")
            .map(|(_, at, _)| *at)
            .collect::<Vec<_>>()
    };
    assert_eq!(lists(&account), [start]);
    account.advance(1, FIRST_RETRY_MS - 1);
    assert_eq!(lists(&account), [start]);
    account.advance(1, 1);
    assert_eq!(lists(&account), [start, start + FIRST_RETRY_MS]);
    account.advance(1, 2 * FIRST_RETRY_MS - 1);
    assert_eq!(lists(&account).len(), 2);
    account.advance(1, 1);
    assert_eq!(
        lists(&account),
        [start, start + FIRST_RETRY_MS, start + 3 * FIRST_RETRY_MS]
    );
    assert_eq!(
        account.devices[1].host.statuses.last(),
        Some(&SyncStatus::Ready)
    );

    // A pull that the host never answers is given up after two minutes:
    // its late answer names nothing, and a later round converges.
    account.bookmark(0, "Two");
    account.advance(0, COALESCE_MS);
    account.hold(1, On::Pull, false, false);
    let from = account.plan.log.len();
    account.requests_round(1);
    assert_eq!(account.devices[1].held.len(), 1);
    account.advance(1, EFFECT_TIMEOUT_MS - 1);
    assert_eq!(account.asked(1, from).len(), 1);
    let held = account.devices[1].held.pop().unwrap();
    account.advance(1, 1);
    assert_eq!(
        account.devices[1].host.runtime.complete_effect(
            account.devices[1].host.handle,
            held.token,
            EffectResult::Http(HttpAnswer::NoResponse)
        ),
        Err(Error::UnknownEffect)
    );
    assert_eq!(account.bookmarks_titled(1, "Two"), 0);
    account.converge("after a pull that was given up");
    assert_eq!(account.bookmarks_titled(1, "Two"), 1);
}

#[test]
fn rate_limits_and_unavailability_hold_the_rounds_back_and_lose_or_double_nothing() {
    let mut account = Replicas::new(2);
    // A's pull gets 429 without a delay: the rounds wait five seconds, also
    // for a local edit and for the host's request meanwhile.
    account
        .plan
        .faults
        .push_back(Fault::of("A", On::Pull, 429, None));
    account.bookmark(0, "One");
    let from = account.plan.log.len();
    account.advance(0, COALESCE_MS);
    let refused = account.asked(0, from);
    let [(at, what)] = refused.as_slice() else {
        panic!("{refused:?}")
    };
    assert_eq!(what, "Pull 429");
    let at = *at;
    account.bookmark(0, "Two");
    account.requests_round(0);
    account.advance_to(0, at + LEAST_DEFERRAL_MS - 1);
    assert_eq!(
        account.asked(0, from).len(),
        1,
        "{:?}",
        account.asked(0, from)
    );
    account.advance(0, 1);
    account.advance(0, COALESCE_MS);
    let after: Vec<_> = account.asked(0, from)[1..].to_vec();
    assert!(
        after.first().is_some_and(|(when, what)| what == "pull"
            && *when >= at + LEAST_DEFERRAL_MS
            && *when <= at + LEAST_DEFERRAL_MS + COALESCE_MS),
        "{after:?}"
    );

    // The round that pulls the echo of A's commit holds a new bookmark back
    // and asks for a follow-up round (finding 4, fixed 2026-11-23); the
    // host's request settles the echo before the next step.
    account.requests_round(0);
    // A's commit gets 503 with a delay of thirty seconds. Nothing goes out
    // before it ends, also not for the host's request; then the commit is
    // sent again and taken.
    account
        .plan
        .faults
        .push_back(Fault::of("A", On::Commit, 503, Some("30")));
    account.bookmark(0, "Three");
    let from = account.plan.log.len();
    account.advance(0, COALESCE_MS);
    let asked = account.asked(0, from);
    assert_eq!(
        asked
            .iter()
            .map(|(_, what)| what.as_str())
            .collect::<Vec<_>>(),
        ["pull", "Commit 503"]
    );
    let at = asked[1].0;
    account.requests_round(0);
    account.advance_to(0, at + 30_000 - 1);
    assert_eq!(account.asked(0, from).len(), 2);
    account.advance(0, 1);
    account.advance(0, COALESCE_MS);
    let again = account.asked(0, from);
    assert!(
        again.len() >= 4
            && again[2].0 >= at + 30_000
            && again[2].1 == "pull"
            && again[3].1.starts_with("commit Bookmark 1"),
        "{again:?}"
    );

    // B's pull gets 503 without a delay. The failed round keeps B's edit
    // for later demand (it consumes no follow-up round): the host's request
    // during the back-off starts the next round when the back-off ends, not
    // before. Its commit gets 429 with a delay of twelve seconds, and a
    // request during that delay waits for it too.
    // B edits a bookmark that it has from A: an append beside A's own
    // would meet the order that the ignored witness
    // `concurrent_appends_to_one_folder_end_in_one_order` reports.
    account.converge("before B's edit");
    account.rename_bookmark(1, "One", "One by B");
    account
        .plan
        .faults
        .push_back(Fault::of("B", On::Pull, 503, None));
    account
        .plan
        .faults
        .push_back(Fault::of("B", On::Commit, 429, Some("12")));
    let from = account.plan.log.len();
    account.advance(1, COALESCE_MS);
    let asked = account.asked(1, from);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].1, "Pull 503");
    let at = asked[0].0;
    account.requests_round(1);
    account.advance_to(1, at + LEAST_DEFERRAL_MS - 1);
    assert_eq!(account.asked(1, from).len(), 1);
    account.advance(1, 1);
    // The round starts when the back-off ends, and its commit gets the 429.
    let asked = account.asked(1, from);
    let commit = at + LEAST_DEFERRAL_MS;
    assert_eq!(
        asked[1..].to_vec(),
        [
            (commit, "pull".to_owned()),
            (commit, "Commit 429".to_owned())
        ]
    );
    account.requests_round(1);
    account.advance_to(1, commit + 12_000 - 1);
    assert_eq!(account.asked(1, from).len(), 3);
    account.advance(1, 1);
    let asked = account.asked(1, from);
    assert!(
        asked.len() >= 5
            && asked[3] == (commit + 12_000, "pull".to_owned())
            && asked[4].1.starts_with("commit Bookmark 1"),
        "{asked:?}"
    );

    // The service recovered: both devices hold every bookmark once.
    account.converge("after 429 and 503");
    for (title, count) in [("One by B", 1), ("One", 0), ("Two", 1), ("Three", 1)] {
        for index in 0..2 {
            assert_eq!(account.bookmarks_titled(index, title), count, "{title}");
        }
    }
    assert!(account.plan.faults.is_empty());
}

#[test]
fn the_stream_wakes_the_other_device_also_after_a_drop_and_during_a_round() {
    let mut account = Replicas::new(2);
    account.serve_streams();
    // A healthy stream moves the poll to five minutes: a change on A
    // reaches B by its hint, within the Store's window.
    account.bookmark(0, "One");
    account.advance(0, COALESCE_MS);
    assert!(account.devices[1].stream.hints > 0);
    let from = account.plan.log.len();
    account.advance(1, COALESCE_MS);
    assert_eq!(
        account.asked(1, from).len(),
        1,
        "{:?}",
        account.asked(1, from)
    );
    assert_eq!(account.bookmarks_titled(1, "One"), 1);
    // A's own hint is demand too: its round pulls the echo of its commit.
    account.advance(0, COALESCE_MS);

    // B's connection ends. The stream opens again after its reconnect's
    // delay, and the next change of A comes through it.
    let opens = account.devices[1].stream.opens.len();
    account.on(1, |device, plan| device.end_stream(plan));
    account.advance(1, RECONNECT_MS);
    assert_eq!(account.devices[1].stream.opens.len(), opens + 1);
    assert!(account.devices[1].stream.open.is_some());
    account.advance(1, COALESCE_MS);
    account.bookmark(0, "Two");
    account.advance(0, COALESCE_MS);
    account.advance(1, COALESCE_MS);
    assert_eq!(account.bookmarks_titled(1, "Two"), 1);
    account.advance(0, COALESCE_MS);

    // A hint that arrives while B's round runs: the round's pull was
    // answered before A's next change, and the hint brings that change with
    // a round right after it.
    account.bookmark(0, "Three");
    account.advance(0, COALESCE_MS);
    account.advance(0, COALESCE_MS);
    account.hold(1, On::Pull, true, false);
    account.advance(1, COALESCE_MS);
    assert_eq!(account.devices[1].held.len(), 1);
    account.bookmark(0, "Four");
    let hints = account.devices[1].stream.hints;
    account.advance(0, COALESCE_MS);
    assert_eq!(account.devices[1].stream.hints, hints + 1);
    account.on(1, |device, plan| device.release(plan));
    assert_eq!(account.bookmarks_titled(1, "Three"), 1);
    assert_eq!(account.bookmarks_titled(1, "Four"), 0);
    let start = account.clock(1);
    account.advance(1, COALESCE_MS);
    account.advance(1, COALESCE_MS);
    assert_eq!(account.bookmarks_titled(1, "Four"), 1);
    assert!(account.clock(1) - start < POLL_MS);
    for index in 0..2 {
        assert!(account.devices[index].stream.open.is_some());
    }
    account.converge("through the stream");
}

#[test]
fn a_device_closed_in_the_middle_of_a_round_converges_after_its_remount() {
    let mut account = Replicas::new(2);
    // B's commit reaches the service, and B closes before its answer.
    account.bookmark(1, "Kept");
    account.hold(1, On::Commit, false, true);
    account.advance(1, COALESCE_MS);
    assert_eq!(account.devices[1].held.len(), 1);
    account.restart(1);
    account.converge("after B closed before the answer to its commit");
    // B's commit never reaches the service, and B closes.
    account.bookmark(1, "Lost answer");
    account.hold(1, On::Commit, false, false);
    account.advance(1, COALESCE_MS);
    assert_eq!(account.devices[1].held.len(), 1);
    account.restart(1);
    account.converge("after B closed before its commit went out");
    // A closes while its pull waits.
    account.bookmark(0, "Pulled");
    account.hold(0, On::Pull, false, false);
    account.advance(0, COALESCE_MS);
    assert_eq!(account.devices[0].held.len(), 1);
    account.restart(0);
    account.converge("after three interrupted rounds");
    for title in ["Kept", "Lost answer", "Pulled"] {
        for index in 0..2 {
            assert_eq!(account.bookmarks_titled(index, title), 1, "{title}");
        }
    }
}

#[test]
fn three_devices_converge_on_concurrent_edits_of_one_setting() {
    use phi_core::{settings::Key, wire::Scalar};
    let mut account = Replicas::new(3);
    // Each device changes the same setting and one of its own before any
    // round; the last edit of the shared one wins on every device, and each
    // device's own edit stays. (Bookmarks appended concurrently to one
    // folder are not used: the ignored witness
    // `concurrent_appends_to_one_folder_end_in_one_order` reports them.)
    let own = [
        Key::AlwaysShowURLPath,
        Key::AlwaysShowBookmarkBar,
        Key::NewTabsAtTop,
    ];
    for (index, theme) in ["first", "second", "third"].into_iter().enumerate() {
        account.change(
            index,
            Command::EditSetting {
                key: Key::Theme,
                value: Scalar::String(theme.into()),
            },
        );
        account.change(
            index,
            Command::EditSetting {
                key: own[index],
                value: Scalar::Bool(true),
            },
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    account.converge("three devices");
    for index in 0..3 {
        let settings = account.view(index).settings;
        assert!(
            settings.contains(&"Theme=Some(String(\"third\"))".to_owned()),
            "{settings:?}"
        );
        for key in own {
            assert!(
                settings.contains(&format!("{key:?}=Some(Bool(true))")),
                "{key:?} {settings:?}"
            );
        }
    }
}

/// Found by these witnesses (2026-11-22): a round whose pull lands bookmarks
/// (another device's, or the echo of this device's own accepted commit)
/// publishes no new bookmark of that Space that waits (the publication
/// defers new identities in a Space that the round's pull brought bookmarks
/// of), and the edit then waited for the next periodic round. Fixed
/// 2026-11-23 by the coordinator's decision, without a change of what a
/// publication admits: the round that held such an edit back asks for one
/// more round after the local edit's window, and that round publishes it.
/// (Named `an_edit_made_before_the_echo_round_goes_out_with_it` while it
/// was ignored.)
#[test]
fn an_edit_made_before_the_echo_round_goes_out_one_window_after_it() {
    let mut account = Replicas::new(2);
    account.bookmark(0, "One");
    account.advance(0, COALESCE_MS);
    account.bookmark(0, "Two");
    let from = account.plan.log.len();
    account.advance(0, COALESCE_MS);
    // The round of Two's window pulls the echo of One and holds Two back.
    let asked = account.asked(0, from);
    let [(echo, what)] = asked.as_slice() else {
        panic!("{asked:?}")
    };
    assert_eq!(what, "pull");
    let echo = *echo;
    // One window later the follow-up round publishes it.
    account.advance(0, COALESCE_MS);
    let asked = account.asked(0, from);
    assert!(
        matches!(asked.as_slice(), [_, (pull, p), (commit, c)]
            if p == "pull" && c == "commit Bookmark 1"
                && *pull >= echo + COALESCE_MS && *pull <= echo + 2 * COALESCE_MS
                && commit == pull),
        "{asked:?}"
    );
    // The follow-up round's own echo holds nothing back and raises no
    // further round: the next command is the poll.
    let from = account.plan.log.len();
    account.advance(0, POLL_MS - 4 * COALESCE_MS);
    assert_eq!(account.asked(0, from), []);
    account.converge("after the follow-up round");
}

/// An edit that cannot publish raises no follow-up round (finding 4, fixed
/// 2026-11-23): A's second bookmark is held after the service refused its
/// commit as too large; B's bookmarks then land on A in A's rounds, and A's
/// rounds over ten minutes are its polls, a minute apart, and nothing else.
#[test]
fn a_held_edit_raises_no_follow_up_round() {
    let mut account = Replicas::new(2);
    account.bookmark(0, "One");
    account.advance(0, COALESCE_MS);
    account
        .plan
        .faults
        .push_back(Fault::of("A", On::Commit, 413, None));
    account.bookmark(0, "Two");
    let from = account.plan.log.len();
    account.advance(0, COALESCE_MS);
    account.advance(0, COALESCE_MS);
    let asked: Vec<String> = account
        .asked(0, from)
        .into_iter()
        .map(|(_, what)| what)
        .collect();
    assert_eq!(asked, ["pull", "pull", "Commit 413"]);
    let held = account.on(0, |device, plan| device.held_input(plan));
    assert!(!held.outbound.is_empty(), "{held:?}");

    // B's bookmarks reach A's rounds; nothing more.
    let from = account.plan.log.len();
    for title in ["Three", "Four"] {
        account.bookmark(1, title);
        account.advance(1, COALESCE_MS);
    }
    // Steps of five seconds: a follow-up round would come one window after
    // the round that landed B's bookmarks, so at the next step, well within
    // a poll.
    for _ in 0..10 * POLL_MS / 5_000 {
        account.advance(0, 5_000);
    }
    assert_eq!(account.bookmarks_titled(0, "Four"), 1);
    let asked = account.asked(0, from);
    assert!(asked.iter().all(|(_, what)| what == "pull"), "{asked:?}");
    assert!(
        asked
            .windows(2)
            .all(|pair| pair[1].0 - pair[0].0 >= POLL_MS - 2 * COALESCE_MS),
        "{asked:?}"
    );
    assert!((9..=11).contains(&asked.len()), "{asked:?}");
}

/// The follow-up round is demand of the Store's scheduler like any local
/// edit (finding 4, fixed 2026-11-23): when the service answers its pull
/// with 429 and twelve seconds, nothing goes out before the twelve seconds
/// end, also not for the host's request, and then the held-back bookmark is
/// published once.
#[test]
fn a_follow_up_round_that_gets_429_waits_for_its_back_off() {
    let mut account = Replicas::new(2);
    account.bookmark(0, "One");
    account.advance(0, COALESCE_MS);
    account.bookmark(0, "Two");
    let from = account.plan.log.len();
    account.advance(0, COALESCE_MS);
    assert_eq!(account.asked(0, from).len(), 1);
    account
        .plan
        .faults
        .push_back(Fault::of("A", On::Pull, 429, Some("12")));
    account.advance(0, COALESCE_MS);
    let asked = account.asked(0, from);
    let [_, (at, what)] = asked.as_slice() else {
        panic!("{asked:?}")
    };
    assert_eq!(what, "Pull 429");
    let at = *at;
    account.requests_round(0);
    account.advance_to(0, at + 12_000 - 1);
    assert_eq!(account.asked(0, from).len(), 2);
    account.advance(0, 1);
    let asked = account.asked(0, from);
    assert!(
        asked.len() == 4
            && asked[2] == (at + 12_000, "pull".to_owned())
            && asked[3].1 == "commit Bookmark 1",
        "{asked:?}"
    );
    account.converge("after the back-off");
    for index in 0..2 {
        assert_eq!(account.bookmarks_titled(index, "Two"), 1);
    }
}

/// Finding 5 of these witnesses (2026-11-22): B makes and publishes a
/// bookmark at the end of the default Space's root; A, which has not pulled
/// it, makes one there too, and its next round pulls B's and publishes its
/// own. Both appends carry the same rank. A ordered them while its own row
/// had no identity, by the local ID that stands in for one, and B orders them
/// by their two identities, so that the devices kept different orders in
/// about a third of runs (the identity derives from the random operation of
/// A's commit). Since the owner's decision of 2026-11-23 the Store orders the
/// rows of one rank again when the service accepts the first commit of one of
/// them, and both devices end in the order of the identities. The pinned Mac
/// ends with the unpublished row first; the core's order can differ from it.
#[test]
fn concurrent_appends_to_one_folder_end_in_one_order() {
    let mut account = Replicas::new(2);
    account.bookmark(1, "Kept");
    account.advance(1, COALESCE_MS);
    account.bookmark(0, "Pulled");
    account.advance(0, COALESCE_MS);
    account.converge("concurrent appends");
}
