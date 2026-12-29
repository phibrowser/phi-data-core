use super::*;
use phi_core::{
    bookmarks::{
        creation::CreateFolder,
        movement::{Destination, Owner, Parent},
    },
    commands::{Command, EditSpace, InitializeAccount, NativeProfileName, Outcome, SpaceRef},
    ids::{LocalProfileId, LocalSpaceId},
};
use phi_store::data::read::Content;
use phi_store::data::space_deletion::{Observation, Outcome as HideOutcome};
use phi_store::{control::ControlStore, locking::AccountLock};
use std::{
    fs,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
};

pub(crate) type Hook = Arc<dyn Fn(&Work) + Send + Sync>;

#[path = "bookmark_cloning_tests.rs"]
pub(crate) mod bookmark_cloning;
#[path = "bookmark_import_tests.rs"]
pub(crate) mod bookmark_import;
#[path = "folder_bookmarks_tests.rs"]
pub(crate) mod folder_bookmarks;
#[path = "guest_transfer_tests.rs"]
mod guest_transfer;
#[path = "last_seen_tests.rs"]
mod last_seen;
#[path = "measurement_tests.rs"]
mod measurement;
#[path = "migration_session_tests.rs"]
mod migration_session;
#[path = "pin_conversion_tests.rs"]
pub(crate) mod pin_conversion;
#[path = "pin_scope_follower_tests.rs"]
mod pin_follow;
#[path = "pin_import_tests.rs"]
pub(crate) mod pin_import;
#[path = "row_images_tests.rs"]
mod row_images;
#[path = "setup_tests.rs"]
mod setup;
#[path = "unlock_tests.rs"]
mod unlock;

static NEXT: AtomicU64 = AtomicU64::new(0);
const WAIT: Duration = Duration::from_secs(120);

struct Account {
    directory: PathBuf,
}
impl Account {
    fn new() -> Self {
        let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-runtime-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        Self { directory }
    }
    /// An account that is expected to be active already.
    fn config(&self) -> Config {
        Config::new(identity(), self.directory.clone(), "data.sqlite".into())
    }
    /// The host attests that discovery found no legacy source.
    fn fresh(&self) -> Config {
        let mut config = self.config();
        config.no_legacy_source = Some(NoLegacySource::attested_by_host_discovery());
        config
    }
}
impl Drop for Account {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn identity() -> Identity {
    Identity::new("backend".into(), "account".into()).unwrap()
}

/// The next event that is not replaceable progress. A host of these
/// witnesses leaves the invalidation stream alone: it never answers the
/// open, a close of it asks nothing of the host, and hints for Chromium are
/// kept for a witness of the routing. It does not answer the native list
/// that a mount asks for either, as a host whose list is not loaded yet;
/// the token is kept for a witness of the lane.
fn next(runtime: &Runtime, handle: Handle) -> Event {
    loop {
        match runtime.poll(handle, Some(WAIT)).unwrap() {
            Some(Event::Verification { .. } | Event::Closing(_)) => {}
            Some(event) if quiet_stream(&event) || mount_list(&event) || keys_notice(&event) => {}
            Some(event) => return event,
            None => panic!("no event arrived"),
        }
    }
}

/// What happened to the invalidation stream while a host that leaves it
/// alone polled: an open with its token and its path, or a close.
#[derive(Clone, Debug, Eq, PartialEq)]
enum StreamEvent {
    Opened(EffectToken, String),
    Closed(EffectToken),
}

thread_local! {
    /// The events of the stream that `next` and `polled` took on this
    /// thread, in their order. A witness of the stream reads them.
    static STREAM_EVENTS: std::cell::RefCell<Vec<StreamEvent>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The hints for Chromium that `next` and `polled` took on this thread,
    /// in their order. A witness of the routing reads them.
    static ROUTED: std::cell::RefCell<Vec<crate::ChromiumInvalidation>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The native lists that mounts asked for and that `next` and `polled`
    /// took on this thread, in their order. A witness of the lane reads them.
    static MOUNT_LISTS: std::cell::RefCell<Vec<EffectToken>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// How many notices that the Chromium passphrases changed `next` and
    /// `polled` took on this thread. A witness of the passphrase reads them.
    static KEYS_NOTICES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many notices of a request to start over `next` and `polled` took
    /// on this thread (ABI 1.62).
    static START_OVER_NOTICES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The hosts that this thread mounts offer starting over
    /// (`Policy::start_over_requests`), for the witnesses of ABI 1.62.
    static OFFERS_START_OVER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The reduced statuses that `next` and `polled` took on this thread, in
    /// their order. A witness of the reduced status reads them.
    static REPORTS: std::cell::RefCell<Vec<crate::SyncReport>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The reduced statuses that were taken since the last call.
fn reports() -> Vec<crate::SyncReport> {
    REPORTS.with(|reports| std::mem::take(&mut *reports.borrow_mut()))
}

/// The notices of a request to start over since the last call.
fn start_over_notices() -> usize {
    START_OVER_NOTICES.with(|notices| notices.replace(0))
}

/// The notices that the Chromium passphrases changed since the last call.
fn keys_notices() -> usize {
    KEYS_NOTICES.with(|notices| notices.replace(0))
}

/// Asks for the Chromium passphrase of `profile` (ABI 1.39) while nothing
/// else waits, and takes the secret when the answer announces one.
fn chromium_passphrase(
    runtime: &Runtime,
    handle: Handle,
    store: StoreId,
    profile: &str,
) -> (crate::ChromiumPassphrase, Option<String>) {
    let ticket = runtime
        .submit(
            handle,
            Work::ChromiumPassphrase {
                store,
                profile: LocalProfileId::new(profile.into()).unwrap(),
            },
        )
        .unwrap();
    match next(runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::ChromiumPassphrase(answer),
        } if answered == ticket => {
            let secret = runtime
                .take_secret(handle, ticket)
                .unwrap()
                .map(|secret| secret.expose().to_owned());
            (answer, secret)
        }
        other => panic!("{other:?}"),
    }
}

/// A notice that the Chromium passphrases changed, which a host that holds
/// none does not act on: it is counted for a witness of the passphrase.
fn keys_notice(event: &Event) -> bool {
    if matches!(event, Event::ChromiumKeysChanged) {
        KEYS_NOTICES.with(|notices| notices.set(notices.get() + 1));
        return true;
    }
    // The notice of a request to start over (ABI 1.62) is counted too.
    if matches!(event, Event::StartOverNotice) {
        START_OVER_NOTICES.with(|notices| notices.set(notices.get() + 1));
        return true;
    }
    // The reduced status (ABI 1.40) is kept apart in the same way.
    if let Event::SyncReport(report) = event {
        REPORTS.with(|reports| reports.borrow_mut().push(*report));
        return true;
    }
    false
}

/// The native lists that mounts asked for since the last call.
fn mount_lists() -> Vec<EffectToken> {
    MOUNT_LISTS.with(|lists| std::mem::take(&mut *lists.borrow_mut()))
}

/// The native list that a mount asks for as its first effect, which a host
/// of these witnesses does not answer: it is kept for a witness of the lane.
fn mount_list(event: &Event) -> bool {
    match event {
        Event::Effect {
            token,
            effect: Effect::ObserveProfiles,
        } if token.serial == 1 => {
            MOUNT_LISTS.with(|lists| lists.borrow_mut().push(*token));
            true
        }
        _ => false,
    }
}

/// The hints for Chromium that were taken since the last call.
fn routed() -> Vec<crate::ChromiumInvalidation> {
    ROUTED.with(|routed| std::mem::take(&mut *routed.borrow_mut()))
}

/// The events of the stream that were taken since the last call.
fn stream_events() -> Vec<StreamEvent> {
    STREAM_EVENTS.with(|events| std::mem::take(&mut *events.borrow_mut()))
}

/// An event of the invalidation stream, which a host that leaves the stream
/// alone does not see: it is kept for a witness of the stream, or of the
/// routing of its hints.
fn quiet_stream(event: &Event) -> bool {
    if let Event::ChromiumInvalidation(invalidation) = event {
        ROUTED.with(|routed| routed.borrow_mut().push(invalidation.clone()));
        return true;
    }
    let taken = match event {
        Event::Effect {
            token,
            effect: Effect::OpenInvalidationStream { path },
        } => StreamEvent::Opened(*token, path.clone()),
        Event::StreamClosed { stream } => StreamEvent::Closed(*stream),
        _ => return false,
    };
    STREAM_EVENTS.with(|events| events.borrow_mut().push(taken));
    true
}

/// The next event within `wait`, as a host that leaves the invalidation
/// stream alone sees it.
fn polled(runtime: &Runtime, handle: Handle, wait: Duration) -> Option<Event> {
    loop {
        match runtime.poll(handle, Some(wait)).unwrap() {
            Some(event) if quiet_stream(&event) || mount_list(&event) || keys_notice(&event) => {}
            other => return other,
        }
    }
}

/// The window of the Store's scheduler: a round that a local edit, or the
/// end of a round, asks for starts this long after the request, and nothing
/// is said in between. No other timer of the worker is this short; the next
/// shortest waits five seconds.
const SOON: Duration = Duration::from_millis(phi_core::sync::schedule::COALESCE_MS);

/// The operation of the harmless work with which a harness fences the
/// worker: a receipt of an operation that no test runs.
const FENCE: u8 = 0xFE;

/// Numbers the steps of every worker in this process, in the order in which
/// they begin.
static STEPS: AtomicU64 = AtomicU64::new(0);

/// What the step witness of the worker (`announcement_witness.rs`) recorded
/// last for a store.
#[derive(Clone, Copy, Debug)]
struct StepRecord {
    /// The number of the latest step that began.
    step: u64,
    /// The latest step of accepted work: its number, the work's ticket and
    /// the time to the worker's earliest timer then (`None`: no timer).
    work: Option<(u64, Ticket, Option<Duration>)>,
}

static RESTS: Mutex<BTreeMap<StoreId, StepRecord>> = Mutex::new(BTreeMap::new());

/// Kept by the step witness at the start of every step of the worker of
/// `store`; `work` names a step of accepted work, with the time to the
/// worker's earliest timer.
pub(crate) fn record_step(store: StoreId, work: Option<(Ticket, Option<Duration>)>) {
    let step = STEPS.fetch_add(1, Ordering::SeqCst) + 1;
    let mut rests = RESTS.lock().unwrap_or_else(PoisonError::into_inner);
    let record = rests
        .entry(store)
        .or_insert(StepRecord { step, work: None });
    record.step = step;
    if let Some((ticket, wake_in)) = work {
        record.work = Some((step, ticket, wake_in));
    }
}

fn step_record(store: StoreId) -> Option<StepRecord> {
    RESTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&store)
        .copied()
}

/// The step of the fence `ticket` and the time to the worker's earliest
/// timer then, or `None` when other work of the store ran after the fence,
/// so that the record is no longer the fence's.
fn rest_at(store: StoreId, ticket: Ticket) -> Option<(u64, Option<Duration>)> {
    step_record(store)
        .and_then(|record| record.work)
        .filter(|(_, at, _)| *at == ticket)
        .map(|(step, _, wake_in)| (step, wake_in))
}

/// Tells a harness that does everything the worker asks for when the worker
/// has come to rest, from the worker's own state and never from a time
/// without an event (M5, 2026-11-30; until then a harness took 400 ms
/// without an event for the end, and a step of the Store or the window of
/// the scheduler took longer under load). The worker rests when it took
/// every answer that the host gave and no timer of its own is due within
/// `SOON`. The proof is a fence: harmless work that the worker takes only
/// after every answer given before it (answers run before work), whose
/// completion follows every event of the steps before it (events keep their
/// order), and at whose step the witness records the worker's earliest
/// timer. A fence across which the host was handed an effect, or after which
/// other work of the host ran, proves nothing, and another follows. A timer
/// due within `SOON` (a round that the scheduler starts by itself, or a
/// step that is due now) is waited for until the worker begins the step that
/// it starts (the witness numbers the steps), and the worker is fenced
/// again. A rest that does not come within `WAIT` fails the test with what
/// was pending.
#[derive(Default)]
pub(crate) struct Rest {
    /// The fence that the worker has not answered yet.
    fence: Option<Ticket>,
    /// An effect went to the host since the fence was handed over.
    handed: bool,
    /// The last fence was clean and found no timer within `SOON`: what the
    /// poll still holds (the replaceable statuses) is handed out, and then
    /// the worker rests.
    resting: bool,
    /// When the wait began.
    since: Option<Instant>,
    /// The time to the earliest timer at the last clean fence.
    last: Option<Option<Duration>>,
}

impl Rest {
    /// The next event for the harness to handle, or `None` once the worker
    /// rests. The fences' own completions are taken here.
    pub(crate) fn next(
        &mut self,
        runtime: &Runtime,
        handle: Handle,
        store: StoreId,
    ) -> Option<Event> {
        let since = *self.since.get_or_insert_with(Instant::now);
        loop {
            let wait = if self.fence.is_some() {
                WAIT.saturating_sub(since.elapsed())
            } else {
                Duration::ZERO
            };
            match polled(runtime, handle, wait) {
                None if self.fence.is_some() => panic!(
                    "the worker did not come to rest within {WAIT:?}: the fence {:?} is unanswered; \
                     the earliest timer at the last clean fence: {:?}",
                    self.fence, self.last
                ),
                None if self.resting => {
                    *self = Self::default();
                    return None;
                }
                None => {
                    assert!(
                        since.elapsed() < WAIT,
                        "the worker did not come to rest within {WAIT:?}; \
                         the earliest timer at the last clean fence: {:?}",
                        self.last
                    );
                    let fence = runtime
                        .submit(handle, Work::Receipt(operation(FENCE)))
                        .unwrap();
                    self.fence = Some(fence);
                    self.handed = false;
                }
                Some(Event::Completed { ticket, .. }) if Some(ticket) == self.fence => {
                    self.fence = None;
                    let Some((step, wake_in)) = rest_at(store, ticket).filter(|_| !self.handed)
                    else {
                        continue;
                    };
                    self.last = Some(wake_in);
                    match wake_in {
                        // The worker acts on this timer by itself: wait until
                        // it begins the step after the fence, which nothing
                        // but that timer can start, and fence it again. (A
                        // fence handed over at once would be taken before
                        // the timer, since work runs first.)
                        Some(soon) if soon <= SOON => {
                            while step_record(store).is_none_or(|record| record.step <= step) {
                                assert!(
                                    since.elapsed() < WAIT,
                                    "the worker did not act on its timer due in {soon:?} \
                                     within {WAIT:?}"
                                );
                                std::thread::sleep(Duration::from_millis(1));
                            }
                        }
                        _ => self.resting = true,
                    }
                }
                Some(event) => {
                    if matches!(event, Event::Effect { .. }) {
                        self.handed = true;
                        self.resting = false;
                    }
                    return Some(event);
                }
            }
        }
    }

    /// The next event while the host still holds an effect that it has not
    /// answered: no fence is handed over, since the worker could take it
    /// before that answer. A fence that is still out is taken here and
    /// proves nothing.
    pub(crate) fn next_holding(&mut self, runtime: &Runtime, handle: Handle) -> Event {
        loop {
            match polled(runtime, handle, WAIT) {
                Some(Event::Completed { ticket, .. }) if Some(ticket) == self.fence => {
                    self.fence = None;
                }
                Some(event) => {
                    if matches!(event, Event::Effect { .. }) {
                        self.handed = true;
                        self.resting = false;
                    }
                    return event;
                }
                None => panic!("no event arrived"),
            }
        }
    }
}

fn ready(runtime: &Runtime, handle: Handle) -> StoreId {
    match next(runtime, handle) {
        Event::Mount(MountStatus::Ready { store, revision }) => {
            assert_eq!(revision.get(), 0);
            store
        }
        other => panic!("{other:?}"),
    }
}

fn close(runtime: &Runtime, handle: Handle) -> Closed {
    runtime.begin_close(handle, None).unwrap();
    runtime.join_close(handle, Some(WAIT)).unwrap().unwrap()
}

fn operation(byte: u8) -> OperationId {
    OperationId::from_bytes([byte; 16])
}

/// A command that an empty store answers without changing data.
fn request(store: StoreId, byte: u8) -> Request {
    Request {
        operation: operation(byte),
        store,
        expected_revision: None,
        command: Command::SetDefaultSpace(LocalSpaceId::new("missing".into()).unwrap()),
    }
}

/// A probe that reports each started work item and holds it until released.
fn gate(
    config: &mut Config,
    poison: Option<OperationId>,
) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (started, observe) = mpsc::channel();
    let (release, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    config.probe.hook = Some(Arc::new(move |work: &Work| {
        started.send(()).unwrap();
        held.lock().unwrap().recv().unwrap();
        if let (Some(poison), Work::Receipt(operation)) = (poison, work)
            && poison == *operation
        {
            panic!("injected worker panic");
        }
    }));
    (observe, release)
}

#[test]
fn an_empty_account_mounts_runs_work_in_order_and_closes_cleanly() {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);

    let first = runtime.submit(handle, Work::Receipt(operation(1))).unwrap();
    let second = runtime
        .submit(handle, Work::Execute(Box::new(request(store, 1))))
        .unwrap();
    let third = runtime.submit(handle, Work::Receipt(operation(1))).unwrap();
    assert!(first < second && second < third);
    assert!(matches!(
        next(&runtime, handle),
        Event::Completed { ticket, completion: Completion::Receipt(None) } if ticket == first
    ));
    let outcome = match next(&runtime, handle) {
        Event::Completed {
            ticket,
            completion: Completion::Outcome(outcome),
        } if ticket == second => outcome,
        other => panic!("{other:?}"),
    };
    // The answer of an accepted command is a durable receipt.
    match next(&runtime, handle) {
        Event::Completed {
            ticket,
            completion: Completion::Receipt(Some(receipt)),
        } if ticket == third => assert_eq!(receipt, outcome),
        other => panic!("{other:?}"),
    }
    assert!(runtime.poll(handle, None).unwrap().is_none());

    let closed = close(&runtime, handle);
    assert_eq!(closed.report, CloseReport::Clean);
    assert!(matches!(
        closed.undelivered.as_slice(),
        [Event::Closed {
            report: CloseReport::Clean,
            error: None
        }]
    ));

    // A joined handle is dead for every call, also after its slot is reused.
    let again = runtime.open(account.config()).unwrap();
    assert_ne!(again, handle);
    assert_eq!(Handle::from_bits(again.to_bits()), again);
    assert_ne!(handle.to_bits(), 0);
    for stale in [handle, Handle::from_bits(0), Handle::from_bits(u64::MAX)] {
        assert_eq!(
            runtime
                .submit(stale, Work::Receipt(operation(1)))
                .unwrap_err(),
            Error::InvalidHandle
        );
        assert_eq!(runtime.cancel(stale, first), Err(Error::InvalidHandle));
        assert_eq!(runtime.cancel_mount(stale), Err(Error::InvalidHandle));
        assert!(matches!(
            runtime.poll(stale, None),
            Err(Error::InvalidHandle)
        ));
        assert_eq!(runtime.begin_close(stale, None), Err(Error::InvalidHandle));
        assert!(matches!(
            runtime.join_close(stale, None),
            Err(Error::InvalidHandle)
        ));
    }

    // The same store mounts again without the attestation and keeps the receipt.
    assert_eq!(ready(&runtime, again), store);
    let ticket = runtime.submit(again, Work::Receipt(operation(1))).unwrap();
    match next(&runtime, again) {
        Event::Completed {
            ticket: completed,
            completion: Completion::Receipt(Some(receipt)),
        } if completed == ticket => assert_eq!(receipt, outcome),
        other => panic!("{other:?}"),
    }
    assert_eq!(close(&runtime, again).report, CloseReport::Clean);
}

#[test]
fn an_empty_account_gets_its_first_rows_and_the_host_follows_the_change_feed() {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    // The events of one work item: every change event, then its completion.
    let finish = |work: Work| {
        let ticket = runtime.submit(handle, work).unwrap();
        let mut changes = vec![];
        loop {
            match next(&runtime, handle) {
                Event::Changed { revision, families } => changes.push((revision.get(), families)),
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => return (changes, completion),
                other => panic!("{other:?}"),
            }
        }
    };
    let execute = |byte: u8, command: Command| match finish(Work::Execute(Box::new(Request {
        operation: operation(byte),
        store,
        expected_revision: None,
        command,
    }))) {
        (changes, Completion::Outcome(outcome)) => (changes, outcome),
        other => panic!("{other:?}"),
    };
    let read = |family: Family| match finish(Work::Read(family)) {
        (changes, Completion::Snapshot(snapshot)) => {
            assert!(changes.is_empty(), "a read changes nothing");
            assert_eq!(snapshot.store, store);
            *snapshot
        }
        other => panic!("{other:?}"),
    };
    let spaces = |snapshot: Snapshot| match snapshot.content {
        Content::Spaces {
            strip,
            default_space,
        } => (
            snapshot.revision.get(),
            strip
                .into_iter()
                .map(|space| space.name)
                .collect::<Vec<_>>(),
            default_space,
        ),
        other => panic!("{other:?}"),
    };
    let role = || Command::SetDefaultSpace(LocalSpaceId::new("default-space".into()).unwrap());
    let default = || LocalProfileId::new("Default".into()).unwrap();
    let reserved = LocalSpaceId::new("default-space".into()).unwrap();

    // An activated empty store: nothing to show, and the role has no target.
    assert_eq!(read(Family::Profiles).content, Content::Profiles(vec![]));
    assert_eq!(spaces(read(Family::Spaces)), (0, vec![], reserved.clone()));
    let (changes, rejected) = execute(1, role());
    assert!(matches!(rejected, Outcome::Rejected { .. }));
    assert!(changes.is_empty(), "a rejection announces nothing");

    // The first rows name their four families, before their completion.
    let first_rows = || {
        Command::InitializeAccount(InitializeAccount {
            profiles: vec![NativeProfileName {
                id: default(),
                name: "Person 1".into(),
                device_only: false,
            }],
            owner: default(),
            root_title: "Bookmarks".into(),
            preferences: phi_core::settings::CapturedPreferences::new(
                phi_core::settings::ALL
                    .into_iter()
                    .filter_map(|key| Some((key, key.default_value()?))),
            )
            .unwrap(),
        })
    };
    let (changes, first) = execute(2, first_rows());
    assert!(matches!(first, Outcome::Changed(revision) if revision.get() == 1));
    assert_eq!(
        changes,
        [(
            1,
            vec![
                Family::Profiles,
                Family::Spaces,
                Family::Bookmarks,
                Family::Settings
            ]
        )]
    );
    match read(Family::Settings).content {
        Content::Settings(settings) => assert_eq!(settings.len(), 11),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        spaces(read(Family::Spaces)),
        (1, vec!["Default".to_owned()], reserved.clone())
    );
    match read(Family::Profiles).content {
        Content::Profiles(profiles) => {
            assert_eq!(profiles.len(), 1);
            assert_eq!(profiles[0].display_name.as_deref(), Some("Person 1"));
        }
        other => panic!("{other:?}"),
    }
    // The same operation again answers from its receipt and announces nothing.
    let (changes, replayed) = execute(2, first_rows());
    assert_eq!(replayed, first);
    assert!(changes.is_empty());

    // The role command now finds the default Space.
    let (_, after) = execute(3, role());
    assert!(!matches!(after, Outcome::Rejected { .. }), "{after:?}");
    // Each command names its own family at its own revision.
    let (changes, folder) = execute(
        4,
        Command::CreateFolder(CreateFolder {
            title: "Reading".into(),
            destination: Destination {
                owner: Owner {
                    profile: default(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    );
    assert!(matches!(folder, Outcome::Created { .. }));
    assert_eq!(
        changes,
        [(folder.revision().get(), vec![Family::Bookmarks])]
    );
    let (changes, renamed) = execute(
        5,
        Command::EditSpace(EditSpace {
            id: reserved.clone(),
            name: Some("Home".into()),
            color_hex: None,
            icon_name: None,
        }),
    );
    let revision = renamed.revision().get();
    assert!(revision > folder.revision().get());
    assert_eq!(changes, [(revision, vec![Family::Spaces])]);
    assert_eq!(
        spaces(read(Family::Spaces)),
        (revision, vec!["Home".to_owned()], reserved.clone())
    );
    // A setting edit announces the Settings family.
    let (changes, edited) = execute(
        6,
        Command::EditSetting {
            key: phi_core::settings::Key::Theme,
            value: phi_core::wire::Scalar::String("ocean".into()),
        },
    );
    let revision = edited.revision().get();
    assert!(matches!(edited, Outcome::Changed(_)));
    assert_eq!(changes, [(revision, vec![Family::Settings])]);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);

    // The rows are durable: the next mount starts at the same revision, shows
    // the same strip and still answers the first-rows operation.
    let handle = runtime.open(account.config()).unwrap();
    match next(&runtime, handle) {
        Event::Mount(MountStatus::Ready {
            store: again,
            revision: mounted,
        }) => {
            assert_eq!(again, store);
            assert_eq!(mounted.get(), revision);
        }
        other => panic!("{other:?}"),
    }
    let ticket = runtime.submit(handle, Work::Read(Family::Spaces)).unwrap();
    match next(&runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Snapshot(snapshot),
        } if answered == ticket => assert_eq!(
            spaces(*snapshot),
            (revision, vec!["Home".to_owned()], reserved)
        ),
        other => panic!("{other:?}"),
    }
    let ticket = runtime.submit(handle, Work::Receipt(operation(2))).unwrap();
    match next(&runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Receipt(Some(receipt)),
        } if answered == ticket => assert_eq!(receipt, first),
        other => panic!("{other:?}"),
    }
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

#[test]
fn a_mount_that_cannot_be_admitted_says_why_and_still_joins() {
    let runtime = Runtime::new();
    let unavailable = |config: Config| -> MountError {
        let handle = runtime.open(config).unwrap();
        let error = match next(&runtime, handle) {
            Event::Mount(MountStatus::Unavailable(error)) => error,
            other => panic!("{other:?}"),
        };
        assert!(matches!(
            next(&runtime, handle),
            Event::Closed {
                report: CloseReport::NotMounted,
                error: None
            }
        ));
        assert_eq!(
            runtime
                .submit(handle, Work::Receipt(operation(1)))
                .unwrap_err(),
            Error::Retired
        );
        let closed = runtime.join_close(handle, Some(WAIT)).unwrap().unwrap();
        assert_eq!(closed.report, CloseReport::NotMounted);
        assert!(closed.undelivered.is_empty());
        error
    };

    // No control, and the host did not attest an empty account.
    let account = Account::new();
    assert!(matches!(
        unavailable(account.config()),
        MountError::NotActivated
    ));
    assert!(!account.directory.join("control.sqlite").exists());
    assert!(!account.directory.join("data.sqlite").exists());

    // A recorded legacy source is never activated here, attested or not.
    let account = Account::new();
    {
        let mut lock = AccountLock::acquire(&account.directory).unwrap();
        ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 50).unwrap();
    }
    // With the journal's status: no attempt yet (M6-1).
    let required = phi_store::migration::Status {
        authority: Some(phi_store::migration::AuthorityKind::Legacy),
        legacy_source: true,
        attempt: None,
        export: None,
        build: None,
    };
    assert!(matches!(
        unavailable(account.fresh()),
        MountError::MigrationRequired(Some(status)) if *status == required
    ));
    // Without the attestation the same.
    assert!(matches!(
        unavailable(account.config()),
        MountError::MigrationRequired(Some(status)) if *status == required
    ));
    assert!(!account.directory.join("data.sqlite").exists());

    // One account has one owner: a second mount cannot take the OS lock.
    let account = Account::new();
    let owner = runtime.open(account.fresh()).unwrap();
    ready(&runtime, owner);
    assert!(matches!(
        unavailable(account.config()),
        MountError::Lock(locking::Error::Busy)
    ));
    assert_eq!(close(&runtime, owner).report, CloseReport::Clean);
}

#[test]
fn a_full_mailbox_refuses_work_and_never_blocks_close() {
    let account = Account::new();
    let runtime = Runtime::new();
    let mut config = account.fresh();
    config.policy.mailbox = 3;
    let (started, release) = gate(&mut config, None);
    let handle = runtime.open(config).unwrap();
    ready(&runtime, handle);

    let running = runtime.submit(handle, Work::Receipt(operation(1))).unwrap();
    started.recv_timeout(WAIT).unwrap();
    let queued = [
        runtime.submit(handle, Work::Receipt(operation(2))).unwrap(),
        runtime.submit(handle, Work::Receipt(operation(3))).unwrap(),
    ];
    // One running and two waiting fill the bound of three.
    assert_eq!(
        runtime
            .submit(handle, Work::Receipt(operation(4)))
            .unwrap_err(),
        Error::Busy
    );

    // Close is a flag, not a mailbox entry: it is accepted while the mailbox is full.
    runtime.begin_close(handle, None).unwrap();
    assert_eq!(
        runtime
            .submit(handle, Work::Receipt(operation(4)))
            .unwrap_err(),
        Error::Retired
    );
    assert!(
        runtime
            .join_close(handle, Some(Duration::from_millis(20)))
            .unwrap()
            .is_none()
    );

    // Accepted work still runs, in order, before the close checkpoint.
    for _ in 0..3 {
        release.send(()).unwrap();
    }
    let closed = runtime.join_close(handle, Some(WAIT)).unwrap().unwrap();
    assert_eq!(closed.report, CloseReport::Clean);
    let completed: Vec<Ticket> = closed
        .undelivered
        .iter()
        .filter_map(|event| match event {
            Event::Completed {
                ticket,
                completion: Completion::Receipt(None),
            } => Some(*ticket),
            _ => None,
        })
        .collect();
    assert_eq!(completed, [running, queued[0], queued[1]]);
    assert!(matches!(
        closed.undelivered.last(),
        Some(Event::Closed {
            report: CloseReport::Clean,
            error: None
        })
    ));
}

#[test]
fn cancel_removes_only_work_that_has_not_started() {
    let account = Account::new();
    let runtime = Runtime::new();
    let mut config = account.fresh();
    let (started, release) = gate(&mut config, None);
    let handle = runtime.open(config).unwrap();
    let store = ready(&runtime, handle);

    let running = runtime
        .submit(handle, Work::Execute(Box::new(request(store, 1))))
        .unwrap();
    started.recv_timeout(WAIT).unwrap();
    let queued = runtime
        .submit(handle, Work::Execute(Box::new(request(store, 2))))
        .unwrap();
    assert_eq!(runtime.cancel(handle, queued), Ok(true));
    assert_eq!(runtime.cancel(handle, queued), Ok(false));
    assert_eq!(runtime.cancel(handle, running), Ok(false));
    assert!(matches!(
        next(&runtime, handle),
        Event::Completed { ticket, completion: Completion::Cancelled } if ticket == queued
    ));

    // The running command is not undone: it reports its own outcome.
    release.send(()).unwrap();
    assert!(matches!(
        next(&runtime, handle),
        Event::Completed { ticket, completion: Completion::Outcome(_) } if ticket == running
    ));

    // The cancelled command wrote nothing, not even a receipt.
    let ticket = runtime.submit(handle, Work::Receipt(operation(2))).unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        next(&runtime, handle),
        Event::Completed { ticket: completed, completion: Completion::Receipt(None) }
            if completed == ticket
    ));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

#[test]
fn a_worker_that_fails_hands_out_its_last_status_and_report_before_closed() {
    let account = Account::new();
    let runtime = Runtime::new();
    let mut config = account.fresh();
    let (started, release) = gate(&mut config, Some(operation(9)));
    let handle = runtime.open(config).unwrap();
    ready(&runtime, handle);
    let running = runtime.submit(handle, Work::Receipt(operation(9))).unwrap();
    started.recv_timeout(WAIT).unwrap();
    // A status, a report and a notice wait in their slots, as the unlock and
    // the stream leave them, when the worker fails.
    let report = SyncReport {
        last_success_ms: None,
        round_running: false,
        problem: Some(SyncProblem::Offline),
        failed_rounds: 1,
        setup_required: false,
    };
    {
        let mount = runtime.mount(handle).unwrap();
        let mut shared = mount.guard();
        shared.status = Some(SyncStatus::Waiting);
        shared.sync_report = Some(report);
        shared.start_over_notice = true;
    }
    release.send(()).unwrap();
    // The host polls only after the worker has ended.
    let mount = runtime.mount(handle).unwrap();
    let deadline = Instant::now() + WAIT;
    while mount.guard().report.is_none() {
        assert!(Instant::now() < deadline, "the worker did not end");
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(mount);
    let mut events = Vec::new();
    while let Some(event) = runtime.poll(handle, Some(WAIT)).unwrap() {
        if !mount_list(&event) {
            events.push(event);
        }
    }
    assert!(
        matches!(
            events.as_slice(),
            [
                Event::Completed {
                    ticket,
                    completion: Completion::Interrupted
                },
                Event::Sync(SyncStatus::Waiting),
                Event::SyncReport(told),
                Event::Closed {
                    report: CloseReport::Poisoned,
                    error: None
                },
            ] if *ticket == running && *told == report
        ),
        "{events:?}"
    );
    runtime.begin_close(handle, None).unwrap();
    let closed = runtime.join_close(handle, Some(WAIT)).unwrap().unwrap();
    assert!(closed.undelivered.is_empty());
}

#[test]
fn a_panic_poisons_the_runtime_and_the_account_mounts_again() {
    let account = Account::new();
    let runtime = Runtime::new();
    let mut config = account.fresh();
    let (started, release) = gate(&mut config, Some(operation(9)));
    let handle = runtime.open(config).unwrap();
    let store = ready(&runtime, handle);

    let running = runtime.submit(handle, Work::Receipt(operation(9))).unwrap();
    started.recv_timeout(WAIT).unwrap();
    let queued = runtime
        .submit(handle, Work::Execute(Box::new(request(store, 2))))
        .unwrap();
    release.send(()).unwrap();

    // The work in flight has an unknown outcome; work behind it never started.
    assert!(matches!(
        next(&runtime, handle),
        Event::Completed { ticket, completion: Completion::Interrupted } if ticket == running
    ));
    assert!(matches!(
        next(&runtime, handle),
        Event::Completed { ticket, completion: Completion::Retired } if ticket == queued
    ));
    assert!(matches!(
        next(&runtime, handle),
        Event::Closed {
            report: CloseReport::Poisoned,
            error: None
        }
    ));
    assert_eq!(
        runtime
            .submit(handle, Work::Receipt(operation(1)))
            .unwrap_err(),
        Error::Poisoned
    );
    runtime.begin_close(handle, None).unwrap();
    let closed = runtime.join_close(handle, Some(WAIT)).unwrap().unwrap();
    assert_eq!(closed.report, CloseReport::Poisoned);
    assert!(closed.undelivered.is_empty());

    // The store was dropped without a checkpoint and the lock was released.
    // A new mount verifies from data, and the retired command left no receipt.
    let again = runtime.open(account.config()).unwrap();
    assert_eq!(ready(&runtime, again), store);
    let ticket = runtime.submit(again, Work::Receipt(operation(2))).unwrap();
    assert!(matches!(
        next(&runtime, again),
        Event::Completed { ticket: completed, completion: Completion::Receipt(None) }
            if completed == ticket
    ));
    assert_eq!(close(&runtime, again).report, CloseReport::Clean);
}

#[test]
fn transient_verification_failures_retry_twice_and_a_request_ends_the_wait() {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);

    let failing = |retry: Duration| {
        let mut config = account.config();
        config.policy.verification_deadline = Duration::ZERO;
        config.policy.retry_delays = [retry; 2];
        runtime.open(config).unwrap()
    };
    let retrying = |handle: Handle, expected: u8| {
        assert!(matches!(
            next(&runtime, handle),
            Event::Mount(MountStatus::Retrying {
                attempt,
                cause: snapshot::Incomplete::Deadline,
                ..
            }) if attempt == expected
        ));
    };
    let ended = |handle: Handle| {
        assert!(matches!(
            next(&runtime, handle),
            Event::Closed {
                report: CloseReport::NotMounted,
                error: None
            }
        ));
        let closed = runtime.join_close(handle, Some(WAIT)).unwrap().unwrap();
        assert_eq!(closed.report, CloseReport::NotMounted);
    };

    // Three attempts in all, then the mount is unavailable until asked again.
    let handle = failing(Duration::from_millis(1));
    retrying(handle, 1);
    retrying(handle, 2);
    assert!(matches!(
        next(&runtime, handle),
        Event::Mount(MountStatus::Unavailable(MountError::Store(
            data::Error::VerificationIncomplete(snapshot::Incomplete::Deadline)
        )))
    ));
    ended(handle);

    // A cancellation ends the retry wait and is never retried.
    let handle = failing(Duration::from_secs(3600));
    retrying(handle, 1);
    runtime.cancel_mount(handle).unwrap();
    assert!(matches!(
        next(&runtime, handle),
        Event::Mount(MountStatus::Unavailable(MountError::Cancelled))
    ));
    ended(handle);

    // So does a close request.
    let handle = failing(Duration::from_secs(3600));
    retrying(handle, 1);
    runtime.begin_close(handle, None).unwrap();
    assert!(matches!(
        next(&runtime, handle),
        Event::Mount(MountStatus::Unavailable(MountError::Closed))
    ));
    ended(handle);

    // None of this touched the store.
    let handle = runtime.open(account.config()).unwrap();
    assert_eq!(ready(&runtime, handle), store);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

#[test]
fn completions_that_nobody_takes_keep_their_mailbox_places() {
    let account = Account::new();
    let runtime = Runtime::new();
    let mut config = account.fresh();
    config.policy.mailbox = 2;
    let handle = runtime.open(config).unwrap();
    ready(&runtime, handle);

    // Whether or not the worker already ran them, two untaken results fill it.
    let first = runtime.submit(handle, Work::Receipt(operation(1))).unwrap();
    runtime.submit(handle, Work::Receipt(operation(2))).unwrap();
    assert_eq!(
        runtime
            .submit(handle, Work::Receipt(operation(3)))
            .unwrap_err(),
        Error::Busy
    );
    assert!(matches!(
        next(&runtime, handle),
        Event::Completed { ticket, completion: Completion::Receipt(None) } if ticket == first
    ));
    runtime.submit(handle, Work::Receipt(operation(3))).unwrap();
    assert_eq!(
        runtime
            .submit(handle, Work::Receipt(operation(4)))
            .unwrap_err(),
        Error::Busy
    );
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

/// A mounted account with its first rows and a second Space.
struct Spaces {
    account: Account,
    runtime: Runtime,
    handle: Handle,
    store: StoreId,
    /// The Space beside the default Space.
    work: LocalSpaceId,
}

fn default_profile() -> LocalProfileId {
    LocalProfileId::new("Default".into()).unwrap()
}

fn first_rows() -> Command {
    Command::InitializeAccount(InitializeAccount {
        profiles: vec![NativeProfileName {
            id: default_profile(),
            name: "Person 1".into(),
            device_only: false,
        }],
        owner: default_profile(),
        root_title: "Bookmarks".into(),
        preferences: phi_core::settings::CapturedPreferences::new(
            phi_core::settings::ALL
                .into_iter()
                .filter_map(|key| Some((key, key.default_value()?))),
        )
        .unwrap(),
    })
}

/// Runs one command and returns its outcome, passing over change events.
fn run(runtime: &Runtime, handle: Handle, store: StoreId, byte: u8, command: Command) -> Outcome {
    let ticket = runtime
        .submit(
            handle,
            Work::Execute(Box::new(Request {
                operation: operation(byte),
                store,
                expected_revision: None,
                command,
            })),
        )
        .unwrap();
    loop {
        match next(runtime, handle) {
            Event::Changed { .. } => {}
            Event::Completed {
                ticket: answered,
                completion: Completion::Outcome(outcome),
            } if answered == ticket => return outcome,
            other => panic!("{other:?}"),
        }
    }
}

fn new_space(
    runtime: &Runtime,
    handle: Handle,
    store: StoreId,
    byte: u8,
    name: &str,
) -> LocalSpaceId {
    match run(
        runtime,
        handle,
        store,
        byte,
        Command::CreateSpace(phi_core::commands::CreateSpace {
            profile: default_profile(),
            name: name.into(),
            color_hex: "#123456".into(),
            icon_name: "phi:test".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) {
        Outcome::SpaceCreated { id, .. } => id,
        other => panic!("{other:?}"),
    }
}

impl Spaces {
    fn new() -> Self {
        let account = Account::new();
        let runtime = Runtime::new();
        let handle = runtime.open(account.fresh()).unwrap();
        let store = ready(&runtime, handle);
        assert!(matches!(
            run(&runtime, handle, store, 1, first_rows()),
            Outcome::Changed(_)
        ));
        let work = new_space(&runtime, handle, store, 2, "Work");
        Self {
            account,
            runtime,
            handle,
            store,
            work,
        }
    }

    fn delete(&self, byte: u8, space: &LocalSpaceId) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::DeleteSpace {
                    operation: operation(byte),
                    store: self.store,
                    space: space.clone(),
                },
            )
            .unwrap()
    }

    fn next(&self) -> Event {
        next(&self.runtime, self.handle)
    }

    /// The next event, which must be the effect that observes `space`.
    fn observe(&self, space: &LocalSpaceId) -> EffectToken {
        match self.next() {
            Event::Effect {
                token,
                effect: Effect::ObserveSpace { space: asked },
            } if asked == *space => token,
            other => panic!("{other:?}"),
        }
    }

    /// The next event that is not a change, which must be the effect that
    /// hides `space` for operation `byte`.
    fn hide(&self, byte: u8, space: &LocalSpaceId, lookup: bool) -> EffectToken {
        loop {
            match self.next() {
                Event::Changed { .. } => {}
                Event::Effect {
                    token,
                    effect:
                        Effect::HideSpace {
                            operation: asked,
                            space: hidden,
                            profile,
                            lookup: asks,
                        },
                } if asked == operation(byte) && hidden == *space && asks == lookup => {
                    assert_eq!(profile, default_profile());
                    return token;
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn present(&self, token: EffectToken, space: &LocalSpaceId, importing: bool) {
        self.runtime
            .complete_effect(
                self.handle,
                token,
                EffectResult::SpaceObserved(Observation::Present {
                    local: space.clone(),
                    importing,
                }),
            )
            .unwrap();
    }

    fn hidden(&self, token: EffectToken, outcome: HideOutcome) {
        self.runtime
            .complete_effect(self.handle, token, EffectResult::SpaceHidden(outcome))
            .unwrap();
    }

    /// The completion of `ticket` with the changes announced before it.
    fn completion(&self, ticket: Ticket) -> (Vec<(i64, Vec<Family>)>, Completion) {
        let mut changes = Vec::new();
        loop {
            match self.next() {
                Event::Changed { revision, families } => changes.push((revision.get(), families)),
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => return (changes, completion),
                other => panic!("{other:?}"),
            }
        }
    }

    fn read(&self, family: Family) -> Content {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(family))
            .unwrap();
        match self.next() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Snapshot(snapshot),
            } if answered == ticket => snapshot.content,
            other => panic!("{other:?}"),
        }
    }

    fn all(&self) -> Vec<Content> {
        Family::ALL
            .into_iter()
            .map(|family| self.read(family))
            .collect()
    }

    fn strip(&self) -> Vec<LocalSpaceId> {
        match self.read(Family::Spaces) {
            Content::Spaces { strip, .. } => strip.into_iter().map(|space| space.id).collect(),
            other => panic!("{other:?}"),
        }
    }
}

fn default_space() -> LocalSpaceId {
    LocalSpaceId::new("default-space".into()).unwrap()
}

#[test]
fn a_space_is_deleted_after_the_host_observed_it_and_took_its_windows_off() {
    let s = Spaces::new();
    // Something that the Space owns: a folder under its bookmark root.
    assert!(matches!(
        run(
            &s.runtime,
            s.handle,
            s.store,
            3,
            Command::CreateFolder(CreateFolder {
                title: "Reading".into(),
                destination: Destination {
                    owner: Owner {
                        profile: default_profile(),
                        space: SpaceRef::Space(s.work.clone()),
                    },
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
        ),
        Outcome::Created { .. }
    ));
    let before = s.all();
    assert_eq!(s.strip(), [default_space(), s.work.clone()]);

    let ticket = s.delete(40, &s.work);
    let observe = s.observe(&s.work);
    assert!(observe.mount > 0 && observe.serial > 0);
    // The worker is free while the effect waits: a read is answered.
    assert_eq!(s.strip(), [default_space(), s.work.clone()]);
    // An answer of another kind is refused and the effect still waits. A
    // token of another mount or another serial names nothing.
    let hidden = EffectResult::SpaceHidden(HideOutcome::Hidden);
    assert_eq!(
        s.runtime.complete_effect(s.handle, observe, hidden.clone()),
        Err(Error::WrongEffectResult)
    );
    for forged in [
        EffectToken {
            mount: observe.mount + 1,
            ..observe
        },
        EffectToken {
            serial: observe.serial + 1,
            ..observe
        },
    ] {
        assert_eq!(
            s.runtime.complete_effect(s.handle, forged, hidden.clone()),
            Err(Error::UnknownEffect)
        );
    }
    s.present(observe, &s.work, false);
    // An effect is answered once.
    assert_eq!(
        s.runtime.complete_effect(
            s.handle,
            observe,
            EffectResult::SpaceObserved(Observation::Unavailable)
        ),
        Err(Error::UnknownEffect)
    );

    // The dispatch is recorded, then the host is asked to act. Nothing is
    // deleted before it answers.
    let hide = s.hide(40, &s.work, false);
    assert_ne!(hide.serial, observe.serial);
    assert_eq!(s.strip(), [default_space(), s.work.clone()]);
    s.hidden(hide, HideOutcome::Hidden);
    let (changes, completion) = s.completion(ticket);
    let Completion::SpaceDeletion(SpaceDeletion::Deleted(revision)) = completion else {
        panic!("{completion:?}")
    };
    // The deletion is announced before its completion, at its revision.
    let (announced, families) = changes.last().expect("the deletion announces a change");
    assert_eq!(*announced, revision.get());
    let after = s.all();
    assert_eq!(s.strip(), [default_space()]);
    for (old, new) in before.iter().zip(&after) {
        if old != new {
            assert!(
                families.contains(&new.family()),
                "{:?} changed without being named",
                new.family()
            );
        }
    }
    assert_ne!(
        before[Family::ALL
            .iter()
            .position(|f| *f == Family::Spaces)
            .unwrap()],
        after[1]
    );
    assert_ne!(
        before[Family::ALL
            .iter()
            .position(|f| *f == Family::Bookmarks)
            .unwrap()],
        after[Family::ALL
            .iter()
            .position(|f| *f == Family::Bookmarks)
            .unwrap()],
        "the tree of the Space is gone"
    );

    // The same operation again answers from its record without an effect.
    let again = s.delete(40, &s.work);
    let (changes, completion) = s.completion(again);
    assert!(changes.is_empty());
    assert!(matches!(
        completion,
        Completion::SpaceDeletion(SpaceDeletion::Deleted(same)) if same == revision
    ));
    assert_eq!(close(&s.runtime, s.handle).report, CloseReport::Clean);
}

#[test]
fn a_space_deletion_that_the_host_defers_or_refuses_deletes_nothing() {
    let s = Spaces::new();
    let all = [default_space(), s.work.clone()];

    // An import runs: nothing is written, and the same operation asks again.
    let ticket = s.delete(40, &s.work);
    s.present(s.observe(&s.work), &s.work, true);
    assert!(matches!(
        s.completion(ticket),
        (changes, Completion::SpaceDeletion(SpaceDeletion::Importing)) if changes.is_empty()
    ));
    // The host cannot observe the Space: the deletion fails and writes nothing.
    let ticket = s.delete(40, &s.work);
    s.runtime
        .complete_effect(
            s.handle,
            s.observe(&s.work),
            EffectResult::SpaceObserved(Observation::Unavailable),
        )
        .unwrap();
    assert!(matches!(
        s.completion(ticket).1,
        Completion::Failed(data::Error::RecoveryRequired)
    ));
    // The host observed another Space than the one asked for.
    let ticket = s.delete(40, &s.work);
    s.present(s.observe(&s.work), &default_space(), false);
    assert!(matches!(
        s.completion(ticket).1,
        Completion::Failed(data::Error::StaleSession)
    ));
    // A command between the observation and its answer makes it stale.
    let ticket = s.delete(40, &s.work);
    let observe = s.observe(&s.work);
    assert!(matches!(
        run(
            &s.runtime,
            s.handle,
            s.store,
            4,
            Command::EditSpace(EditSpace {
                id: default_space(),
                name: Some("Home".into()),
                color_hex: None,
                icon_name: None,
            }),
        ),
        Outcome::Changed(_)
    ));
    s.present(observe, &s.work, false);
    assert!(matches!(
        s.completion(ticket).1,
        Completion::Failed(data::Error::StaleSession)
    ));
    assert_eq!(s.strip(), all);

    // The host keeps the windows: nothing is deleted and the operation is
    // finished. A new operation deletes the Space.
    let ticket = s.delete(40, &s.work);
    s.present(s.observe(&s.work), &s.work, false);
    s.hidden(s.hide(40, &s.work, false), HideOutcome::NotHidden);
    assert!(matches!(
        s.completion(ticket).1,
        Completion::SpaceDeletion(SpaceDeletion::NotDeleted)
    ));
    assert_eq!(s.strip(), all);
    let again = s.delete(40, &s.work);
    assert!(matches!(
        s.completion(again),
        (changes, Completion::SpaceDeletion(SpaceDeletion::NotDeleted)) if changes.is_empty()
    ));
    let ticket = s.delete(41, &s.work);
    s.present(s.observe(&s.work), &s.work, false);
    s.hidden(s.hide(41, &s.work, false), HideOutcome::Hidden);
    assert!(matches!(
        s.completion(ticket).1,
        Completion::SpaceDeletion(SpaceDeletion::Deleted(_))
    ));
    assert_eq!(s.strip(), [default_space()]);

    // The last Space of a user stays, and nothing is recorded for it.
    let ticket = s.delete(42, &default_space());
    s.present(s.observe(&default_space()), &default_space(), false);
    assert!(matches!(
        s.completion(ticket),
        (changes, Completion::SpaceDeletion(SpaceDeletion::LastSpace)) if changes.is_empty()
    ));
    // A Space that does not exist, and a request for another store.
    let missing = LocalSpaceId::new("missing".into()).unwrap();
    let ticket = s.delete(43, &missing);
    assert!(matches!(
        s.completion(ticket).1,
        Completion::Failed(data::Error::RecoveryRequired)
    ));
    let ticket = s
        .runtime
        .submit(
            s.handle,
            Work::DeleteSpace {
                operation: operation(44),
                store: StoreId::from_bytes([9; 16]),
                space: default_space(),
            },
        )
        .unwrap();
    assert!(matches!(
        s.completion(ticket).1,
        Completion::Failed(data::Error::StaleSession)
    ));
    assert_eq!(s.strip(), [default_space()]);
    assert_eq!(close(&s.runtime, s.handle).report, CloseReport::Clean);
}

#[test]
fn a_hide_without_an_answer_is_resolved_by_the_same_operation() {
    let s = Spaces::new();
    // The host cannot tell whether the windows left.
    let ticket = s.delete(40, &s.work);
    s.present(s.observe(&s.work), &s.work, false);
    s.hidden(s.hide(40, &s.work, false), HideOutcome::Unknown);
    assert!(matches!(
        s.completion(ticket).1,
        Completion::SpaceDeletion(SpaceDeletion::Unknown)
    ));
    assert_eq!(s.strip(), [default_space(), s.work.clone()]);
    // The same operation asks what happened, without a new observation.
    let ticket = s.delete(40, &s.work);
    let lookup = s.hide(40, &s.work, true);
    s.hidden(lookup, HideOutcome::Unknown);
    assert!(matches!(
        s.completion(ticket).1,
        Completion::SpaceDeletion(SpaceDeletion::Unknown)
    ));

    // The mount closes while the host still works on the lookup. The work is
    // answered as unknown, and the late answer names nothing.
    let ticket = s.delete(40, &s.work);
    let lookup = s.hide(40, &s.work, true);
    s.runtime.begin_close(s.handle, None).unwrap();
    let (_, completion) = s.completion(ticket);
    assert!(matches!(
        completion,
        Completion::SpaceDeletion(SpaceDeletion::Unknown)
    ));
    assert!(matches!(
        s.next(),
        Event::Closed {
            report: CloseReport::Clean,
            ..
        }
    ));
    assert_eq!(
        s.runtime.complete_effect(
            s.handle,
            lookup,
            EffectResult::SpaceHidden(HideOutcome::Hidden)
        ),
        Err(Error::UnknownEffect)
    );
    let closed = s.runtime.join_close(s.handle, Some(WAIT)).unwrap().unwrap();
    assert_eq!(closed.report, CloseReport::Clean);
    assert_eq!(
        s.runtime.complete_effect(
            s.handle,
            lookup,
            EffectResult::SpaceHidden(HideOutcome::Hidden)
        ),
        Err(Error::InvalidHandle)
    );

    // After a new mount the same operation resolves the deletion. A token of
    // the earlier mount names nothing here.
    let handle = s.runtime.open(s.account.config()).unwrap();
    let store = match next(&s.runtime, handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    assert_eq!(store, s.store);
    let ticket = s
        .runtime
        .submit(
            handle,
            Work::DeleteSpace {
                operation: operation(40),
                store,
                space: s.work.clone(),
            },
        )
        .unwrap();
    let token = match next(&s.runtime, handle) {
        Event::Effect {
            token,
            effect: Effect::HideSpace { lookup: true, .. },
        } => token,
        other => panic!("{other:?}"),
    };
    assert!(
        token.mount > lookup.mount,
        "a new mount has a new generation"
    );
    assert_eq!(
        s.runtime.complete_effect(
            handle,
            lookup,
            EffectResult::SpaceHidden(HideOutcome::Hidden)
        ),
        Err(Error::UnknownEffect)
    );
    s.runtime
        .complete_effect(
            handle,
            token,
            EffectResult::SpaceHidden(HideOutcome::Hidden),
        )
        .unwrap();
    loop {
        match next(&s.runtime, handle) {
            Event::Changed { .. } => {}
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => {
                assert!(matches!(
                    completion,
                    Completion::SpaceDeletion(SpaceDeletion::Deleted(_))
                ));
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(close(&s.runtime, handle).report, CloseReport::Clean);
}

#[test]
fn work_that_waits_for_the_host_ends_with_the_mount() {
    // Closed before the observation: nothing was written.
    let s = Spaces::new();
    let ticket = s.delete(40, &s.work);
    let observe = s.observe(&s.work);
    s.runtime.begin_close(s.handle, None).unwrap();
    assert!(matches!(
        s.completion(ticket),
        (changes, Completion::Cancelled) if changes.is_empty()
    ));
    assert!(matches!(
        s.next(),
        Event::Closed {
            report: CloseReport::Clean,
            ..
        }
    ));
    assert_eq!(
        s.runtime.complete_effect(
            s.handle,
            observe,
            EffectResult::SpaceObserved(Observation::Unavailable)
        ),
        Err(Error::UnknownEffect)
    );
    s.runtime.join_close(s.handle, Some(WAIT)).unwrap().unwrap();
    // The operation left no record: after a new mount it starts again.
    let handle = s.runtime.open(s.account.config()).unwrap();
    let store = match next(&s.runtime, handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    s.runtime
        .submit(
            handle,
            Work::DeleteSpace {
                operation: operation(40),
                store,
                space: s.work.clone(),
            },
        )
        .unwrap();
    assert!(matches!(
        next(&s.runtime, handle),
        Event::Effect {
            effect: Effect::ObserveSpace { .. },
            ..
        }
    ));
    assert_eq!(close(&s.runtime, handle).report, CloseReport::Clean);

    // A panic interrupts the work that waits as well as the work that runs.
    let account = Account::new();
    let runtime = Runtime::new();
    let mut config = account.fresh();
    let (observe, release) = gate(&mut config, Some(operation(9)));
    let handle = runtime.open(config).unwrap();
    let store = ready(&runtime, handle);
    let step = |work: Work| {
        let ticket = runtime.submit(handle, work).unwrap();
        observe.recv().unwrap();
        release.send(()).unwrap();
        ticket
    };
    let execute = |byte: u8, command: Command| {
        step(Work::Execute(Box::new(Request {
            operation: operation(byte),
            store,
            expected_revision: None,
            command,
        })))
    };
    execute(1, first_rows());
    execute(
        2,
        Command::CreateSpace(phi_core::commands::CreateSpace {
            profile: default_profile(),
            name: "Work".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:test".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    );
    let mut work = None;
    for _ in 0..2 {
        loop {
            match next(&runtime, handle) {
                Event::Changed { .. } => {}
                Event::Completed {
                    completion: Completion::Outcome(Outcome::SpaceCreated { id, .. }),
                    ..
                } => {
                    work = Some(id);
                    break;
                }
                Event::Completed { .. } => break,
                other => panic!("{other:?}"),
            }
        }
    }
    let work = work.unwrap();
    let waiting = step(Work::DeleteSpace {
        operation: operation(40),
        store,
        space: work,
    });
    let Event::Effect { token, .. } = next(&runtime, handle) else {
        panic!("the deletion asks the host first")
    };
    let running = step(Work::Receipt(operation(9)));
    let mut interrupted = Vec::new();
    loop {
        match next(&runtime, handle) {
            Event::Completed {
                ticket,
                completion: Completion::Interrupted,
            } => interrupted.push(ticket),
            Event::Closed { report, .. } => {
                assert_eq!(report, CloseReport::Poisoned);
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    interrupted.sort_by_key(|ticket| ticket.get());
    assert_eq!(interrupted, [waiting, running]);
    // A poisoned mount takes no answer.
    assert_eq!(
        runtime.complete_effect(
            handle,
            token,
            EffectResult::SpaceObserved(Observation::Unavailable)
        ),
        Err(Error::UnknownEffect)
    );
    runtime.join_close(handle, Some(WAIT)).unwrap().unwrap();
}

#[test]
fn an_answer_is_accepted_when_the_mailbox_is_full() {
    let account = Account::new();
    let runtime = Runtime::new();
    let mut config = account.fresh();
    config.policy.mailbox = 3;
    let handle = runtime.open(config).unwrap();
    let store = ready(&runtime, handle);
    assert!(matches!(
        run(&runtime, handle, store, 1, first_rows()),
        Outcome::Changed(_)
    ));
    let work = new_space(&runtime, handle, store, 2, "Work");
    let delete = |byte: u8| {
        runtime.submit(
            handle,
            Work::DeleteSpace {
                operation: operation(byte),
                store,
                space: work.clone(),
            },
        )
    };
    // Three deletions wait for the host: the mailbox is full.
    let tickets: Vec<Ticket> = (40..43).map(|byte| delete(byte).unwrap()).collect();
    let tokens: Vec<EffectToken> = tickets
        .iter()
        .map(|_| match next(&runtime, handle) {
            Event::Effect { token, .. } => token,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(delete(43), Err(Error::Busy));
    assert_eq!(
        runtime.submit(handle, Work::Read(Family::Spaces)),
        Err(Error::Busy)
    );
    // An answer needs no place in the mailbox.
    for token in &tokens {
        runtime
            .complete_effect(
                handle,
                *token,
                EffectResult::SpaceObserved(Observation::Present {
                    local: work.clone(),
                    importing: true,
                }),
            )
            .unwrap();
    }
    for ticket in tickets {
        match next(&runtime, handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::SpaceDeletion(SpaceDeletion::Importing),
            } => assert_eq!(answered, ticket),
            other => panic!("{other:?}"),
        }
    }
    assert!(delete(43).is_ok());
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

/// M5 O31 (ABI 1.47): the held-input read runs on the account worker at one
/// view revision, changes nothing and refuses another store's ID.
#[test]
fn the_held_input_read_counts_nothing_on_an_empty_account_and_names_its_store() {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    let finish = |work: Work| {
        let ticket = runtime.submit(handle, work).unwrap();
        match next(&runtime, handle) {
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => completion,
            other => panic!("{other:?}"),
        }
    };
    let first = run(&runtime, handle, store, 1, first_rows());
    match finish(Work::ReadHeldInput { store }) {
        Completion::HeldInput(held) => {
            assert_eq!(held.store, store);
            assert_eq!(held.revision, first.revision());
            assert!(held.inbound.is_empty() && held.outbound.is_empty());
            assert!(!held.pin_input_unclassified);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        finish(Work::ReadHeldInput {
            store: StoreId::from_bytes([0xee; 16])
        }),
        Completion::Failed(phi_store::data::Error::StaleSession)
    ));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

/// M5 W4 and W5 (ABI 1.51): the listing of the open Pin repair cases runs on
/// the account worker at one view revision and refuses another store's ID;
/// the two repair commands reach the Store, which answers a case that it
/// does not hold with its own rejection.
#[test]
fn the_pin_repair_listing_and_commands_run_through_the_worker() {
    use phi_core::pin_identity::resolution::{Apply, Decision};
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    let finish = |work: Work| {
        let ticket = runtime.submit(handle, work).unwrap();
        match next(&runtime, handle) {
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => completion,
            other => panic!("{other:?}"),
        }
    };
    let first = run(&runtime, handle, store, 1, first_rows());
    match finish(Work::ReadPinRepairCases { store }) {
        Completion::PinRepairCases(cases) => {
            assert_eq!(cases.store, store);
            assert_eq!(cases.revision, first.revision());
            assert!(cases.cases.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        finish(Work::ReadPinRepairCases {
            store: StoreId::from_bytes([0xee; 16])
        }),
        Completion::Failed(phi_store::data::Error::StaleSession)
    ));
    let case = OperationId::from_bytes([17; 16]);
    let generation = phi_core::ids::Generation::new(1).unwrap();
    for (operation, command) in [
        (
            2,
            Command::RecordPinRepairDecision(Decision {
                case,
                evidence_digest: [18; 32],
                generation,
                sources: Vec::new(),
                choices: Vec::new(),
            }),
        ),
        (
            3,
            Command::ApplyPinRepair(Apply {
                case,
                evidence_digest: [18; 32],
                decision: OperationId::from_bytes([61; 16]),
                generation,
            }),
        ),
    ] {
        assert!(matches!(
            run(&runtime, handle, store, operation, command),
            Outcome::Rejected {
                reason: phi_core::commands::Rejection::NotFound,
                ..
            }
        ));
    }
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

/// M5 O32 (ABI 1.48): the preview of a bookmark deletion and the page of
/// deletion warnings run on the account worker, change nothing, and a
/// warnings cursor of another revision is refused.
#[test]
fn a_bookmark_deletion_is_previewed_and_its_warnings_are_paged_through_the_worker() {
    use phi_core::bookmarks::{
        deletion::DeleteRequest,
        movement::{Owner, Selection},
    };
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    let finish = |work: Work| {
        let ticket = runtime.submit(handle, work).unwrap();
        match next(&runtime, handle) {
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => completion,
            other => panic!("{other:?}"),
        }
    };
    let first = run(&runtime, handle, store, 1, first_rows());
    let request = DeleteRequest {
        selection: Selection::new(vec![
            phi_core::ids::LocalTabId::new("no-such-row".into()).unwrap(),
        ])
        .unwrap(),
        owner: Owner {
            profile: default_profile(),
            space: phi_core::commands::SpaceRef::Default,
        },
    };
    match finish(Work::PreviewBookmarkDeletion {
        store,
        request: request.clone(),
    }) {
        Completion::BookmarkDeletionPreview(preview) => {
            assert_eq!(preview.store, store);
            assert_eq!(preview.revision, first.revision());
            assert_eq!(
                preview.refused,
                Some(phi_core::commands::Rejection::NotFound)
            );
        }
        other => panic!("{other:?}"),
    }
    match finish(Work::ReadBookmarkDeletionWarnings { store, after: None }) {
        Completion::BookmarkDeletionWarnings(page) => {
            assert!(page.warnings.is_empty() && !page.more);
        }
        other => panic!("{other:?}"),
    }
    let stale = phi_store::data::sync::BookmarkDeletionWarningCursor::new(
        first.revision().get() + 1,
        phi_core::ids::BatchId::from_bytes([7; 16]),
    );
    assert!(matches!(
        finish(Work::ReadBookmarkDeletionWarnings {
            store,
            after: Some(stale)
        }),
        Completion::Failed(phi_store::data::Error::StaleSession)
    ));
    let other = StoreId::from_bytes([0xee; 16]);
    assert!(matches!(
        finish(Work::PreviewBookmarkDeletion {
            store: other,
            request
        }),
        Completion::Failed(phi_store::data::Error::StaleSession)
    ));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}
