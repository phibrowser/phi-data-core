//! Replica witnesses through the runtime (W6): two or three devices of one
//! synthetic account, each a mounted runtime with a store, a device key and a
//! host of its own, converge through the driver's own rounds. No witness
//! calls a Store sync function: every round is started by the worker, by its
//! clock, by the invalidation stream or by the host's request, and every
//! request reaches the account's services through the `Http` effect of the
//! device's host.
//!
//! The harness:
//! - the account (`Replicas`) owns the synthetic key service and the sync
//!   service model of the Store's replica witnesses; a device uses them while
//!   it is driven (`Replicas::on`), as the setup witnesses hand them over;
//! - one scripted fault plan (`Plan::faults`) answers chosen commands of the
//!   sync protocol with a 429 or a 503, with or without a `Retry-After`,
//!   before the service sees them; every command is logged with the device,
//!   the time of its clock and the answer;
//! - a device's stream (`Stream`) is down, refused, silent or served: a served
//!   stream gets `ready`, and every commit that the service accepted from
//!   another device is told to it as a hint;
//! - each device's worker runs on a test clock that only `advance` moves;
//! - every wait is bounded and fails by an assertion that names the device
//!   and what it waited for.
//!
//! What converged means (`Replicas::assert_converged`): the host-visible
//! snapshots of the six families are equal on every device once the local
//! identities are replaced by names and the device-local members are left
//! out, each device's held input is empty, the service holds no entity whose
//! last answer was a rejection and no batch was sent again after it was
//! accepted, and one more round on each device sends no commit, changes no
//! content and names no family.
use super::*;
use crate::{StreamDelivery, StreamHead, SyncDemand, SyncRequest};
use phi_core::{
    ids::{Generation, LocalRuleId},
    pins,
};
use phi_store::data::held_input::HeldInput;
use phi_store::data::read::{Content, Snapshot};
use std::collections::VecDeque;
use std::time::Instant;

#[path = "replica_family_tests.rs"]
mod families;
#[path = "replica_schedule_tests.rs"]
mod schedules;

/// The Store's fallback poll, the window in which its scheduler gathers
/// demand, and the time the driver gives one effect.
const POLL_MS: u64 = 60_000;
const COALESCE_MS: u64 = 250;
const EFFECT_TIMEOUT_MS: u64 = 120_000;
/// How long a device must stay silent, in real time, to count as settled,
/// the longest a nudge or a ticket may take, and the longest one settling may
/// take before a witness fails with a reason.
const QUIET: Duration = Duration::from_millis(120);
const ANSWER_LIMIT: Duration = Duration::from_secs(20);
const SETTLE_LIMIT: Duration = Duration::from_secs(45);
/// The most rounds of every device that a convergence may take.
const PASSES: usize = 8;
/// The private keys of the devices: the first one created the account.
const KEYS: [[u8; 32]; 3] = [DEVICE_KEY, OTHER_DEVICE_KEY, [113; 32]];
const NAMES: [&str; 3] = ["A", "B", "C"];
/// The events of the stream protocol that a served stream sends.
const READY: &[u8] = b"event: ready\ndata: {}\n\n";

/// The name of the device at `index`.
fn name(index: usize) -> &'static str {
    NAMES[index]
}

fn hint(source: &str) -> Vec<u8> {
    format!(
        "event: invalidate\ndata: {{\"namespace\":\"chromium:phi\",\"data_types\":[2000],\"source_client_id\":\"{source}\"}}\n\n"
    )
    .into_bytes()
}

/// A command of the sync protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum On {
    Pull,
    Commit,
}

/// One scripted answer of the service: the next command of this kind (of
/// this device, or of any) gets this status and these `Retry-After` fields,
/// and the service does not see it.
#[derive(Clone, Debug)]
struct Fault {
    device: Option<&'static str>,
    on: On,
    status: u16,
    retry_after: Option<&'static str>,
}
impl Fault {
    fn of(device: &'static str, on: On, status: u16, retry_after: Option<&'static str>) -> Self {
        Self {
            device: Some(device),
            on,
            status,
            retry_after,
        }
    }
    fn answer(&self) -> HttpAnswer {
        HttpAnswer::Response {
            status: self.status,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: self.retry_after.map(str::to_owned).into_iter().collect(),
        }
    }
}

/// A command as the account's service saw it.
#[derive(Clone, Debug)]
struct Served {
    device: &'static str,
    /// The time of the device's clock.
    at: u64,
    on: On,
    /// `pull`, `commit` with each entity's kind and answer, a status of the
    /// fault plan, or `held`.
    what: String,
    status: u16,
}

/// The fault plan and the log of the account.
#[derive(Default)]
struct Plan {
    faults: VecDeque<Fault>,
    log: Vec<Served>,
    /// Commit bodies whose 200 reached the device that sent them.
    accepted: BTreeSet<Vec<u8>>,
    /// A batch that a device sent again after its acceptance reached it.
    resent: Vec<String>,
    /// Requests of the key service that get this status before the service
    /// sees them: the device, the start of the path, the status.
    key_faults: VecDeque<(&'static str, &'static str, u16)>,
    /// Every request of the key service: the device, the time of its clock
    /// and the path.
    key_log: Vec<(&'static str, u64, String)>,
}
impl Plan {
    /// The commands of `device` from the entry `from` of the log on.
    fn commands(&self, device: &str, from: usize) -> Vec<&Served> {
        self.log[from..]
            .iter()
            .filter(|served| served.device == device)
            .collect()
    }
}

/// What the host does with an open of the invalidation stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamMode {
    /// No answer arrives: the open fails as offline.
    Down,
    /// The head of an event stream and `ready`.
    Serve,
}

#[derive(Debug)]
struct Stream {
    mode: StreamMode,
    /// The stream that is open and healthy.
    open: Option<EffectToken>,
    /// Every open that the core asked for, with the time of the clock.
    opens: Vec<(u64, EffectToken)>,
    /// Every close that the core told.
    closes: Vec<EffectToken>,
    /// The hints handed to the core.
    hints: usize,
}

/// A command of the sync protocol that the host keeps unanswered.
#[derive(Clone, Copy, Debug)]
struct Hold {
    on: On,
    /// A held pull is answered later with the page that the service gave
    /// when it was asked.
    stale: bool,
    /// The service takes a held commit when it arrives; only its answer
    /// is kept back.
    apply: bool,
}

struct Held {
    token: EffectToken,
    request: http::Request,
    page: Option<HttpAnswer>,
}

/// One device of the account.
struct Replica {
    name: &'static str,
    host: Host,
    clock: Arc<AtomicU64>,
    stream: Stream,
    holds: Vec<Hold>,
    held: Vec<Held>,
    /// Completions that no wait took yet.
    completions: Vec<(Ticket, Completion)>,
    /// The families of every change event, in order.
    changes: Vec<Vec<Family>>,
    next_op: u32,
}

impl Replica {
    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn operation(&mut self) -> OperationId {
        self.next_op += 1;
        let mut bytes = [0xA5; 16];
        bytes[0] = self.name.as_bytes()[0];
        bytes[12..].copy_from_slice(&self.next_op.to_be_bytes());
        OperationId::from_bytes(bytes)
    }

    fn submit(&mut self, work: Work) -> Ticket {
        self.host.runtime.submit(self.host.handle, work).unwrap()
    }

    fn poll(&mut self, wait: Duration) -> Option<Event> {
        self.host
            .runtime
            .poll(self.host.handle, Some(wait))
            .unwrap_or_else(|error| panic!("{}: poll failed: {error:?}", self.name))
    }

    /// Takes one event as the host does.
    fn take(&mut self, plan: &mut Plan, event: Event) {
        match event {
            Event::Effect { token, effect } => self.effect(plan, token, effect),
            Event::Changed { revision, families } => {
                self.host.revisions.push(revision.get());
                self.changes.push(families);
            }
            Event::Sync(status) => self.host.statuses.push(status),
            Event::Completed { ticket, completion } => self.completions.push((ticket, completion)),
            Event::StreamClosed { stream } => {
                self.stream.closes.push(stream);
                if self.stream.open == Some(stream) {
                    self.stream.open = None;
                }
            }
            Event::ChromiumInvalidation(_)
            | Event::ChromiumKeysChanged
            | Event::SyncReport(_)
            | Event::PinScopeApplied { .. }
            | Event::Verification { .. }
            | Event::Closing(_) => {}
            other => panic!("{}: {other:?}", self.name),
        }
    }

    fn effect(&mut self, plan: &mut Plan, token: EffectToken, effect: Effect) {
        match effect {
            Effect::Http(request) if request.path.starts_with("/chromium-sync/") => {
                self.command(plan, token, request)
            }
            Effect::OpenInvalidationStream { path } => {
                assert!(path.starts_with("/sync/invalidations?client_id="), "{path}");
                self.open_stream(token);
            }
            Effect::Http(request) => {
                plan.key_log
                    .push((self.name, self.now(), request.path.clone()));
                let fault = plan.key_faults.iter().position(|(device, path, _)| {
                    *device == self.name && request.path.starts_with(path)
                });
                match fault {
                    Some(index) => {
                        let (_, _, status) = plan.key_faults.remove(index).unwrap();
                        self.host.answer(
                            token,
                            HttpAnswer::Response {
                                status,
                                body: Vec::new(),
                                date: Vec::new(),
                                retry_after: Vec::new(),
                            },
                        );
                    }
                    None => {
                        self.host.does(token, Effect::Http(request));
                    }
                }
            }
            effect => {
                self.host.does(token, effect);
            }
        }
    }

    /// Answers a command of the sync protocol: held, by the fault plan, or
    /// by the service.
    fn command(&mut self, plan: &mut Plan, token: EffectToken, request: http::Request) {
        let Some(http::Body::Octets(body)) = &request.body else {
            panic!("{}: {request:?}", self.name)
        };
        let commit = phi_core::wire::commits::Request::restore(body).is_ok();
        let on = if commit { On::Commit } else { On::Pull };
        let at = self.now();
        let log = |what: String, status: u16| Served {
            device: self.name,
            at,
            on,
            what,
            status,
        };
        if let Some(index) = self.holds.iter().position(|hold| hold.on == on) {
            let hold = self.holds.remove(index);
            let page = ((on == On::Pull && hold.stale) || (on == On::Commit && hold.apply))
                .then(|| self.host.command(&request).1);
            plan.log.push(log("held".into(), 0));
            self.held.push(Held {
                token,
                request,
                page,
            });
            return;
        }
        if let Some(index) = plan
            .faults
            .iter()
            .position(|fault| fault.on == on && fault.device.is_none_or(|d| d == self.name))
        {
            let fault = plan.faults.remove(index).unwrap();
            plan.log
                .push(log(format!("{on:?} {}", fault.status), fault.status));
            self.host.answer(token, fault.answer());
            return;
        }
        if commit && plan.accepted.contains(body) {
            plan.resent.push(format!("{} at {at}", self.name));
        }
        let body = body.clone();
        let (what, answer) = self.host.command(&request);
        if commit {
            plan.accepted.insert(body);
        }
        plan.log.push(log(what, 200));
        self.host.answer(token, answer);
    }

    /// Answers the held commands, with the page that a stale pull was given
    /// or with what the service answers now. A token that the core gave up
    /// names nothing; its command reaches no service.
    fn release(&mut self, plan: &mut Plan) {
        for held in std::mem::take(&mut self.held) {
            let answer = match held.page {
                Some(page) => page,
                None => {
                    let (what, answer) = self.host.command(&held.request);
                    let on = if what == "pull" { On::Pull } else { On::Commit };
                    plan.log.push(Served {
                        device: self.name,
                        at: self.now(),
                        on,
                        what: format!("released {what}"),
                        status: 200,
                    });
                    answer
                }
            };
            let commit = match &held.request.body {
                Some(http::Body::Octets(body)) => phi_core::wire::commits::Request::restore(body)
                    .is_ok()
                    .then(|| body.clone()),
                _ => None,
            };
            let delivered = self
                .host
                .runtime
                .complete_effect(self.host.handle, held.token, EffectResult::Http(answer))
                .is_ok();
            if let (true, Some(body)) = (delivered, commit) {
                plan.accepted.insert(body);
            }
        }
        self.settle(plan);
    }

    fn open_stream(&mut self, token: EffectToken) {
        self.stream.opens.push((self.now(), token));
        let head = match self.stream.mode {
            StreamMode::Down => None,
            StreamMode::Serve => Some(StreamHead {
                status: 200,
                content_type: vec!["text/event-stream".into()],
                date: Vec::new(),
                retry_after: Vec::new(),
            }),
        };
        let served = head.is_some();
        self.host
            .runtime
            .complete_effect(self.host.handle, token, EffectResult::StreamOpened(head))
            .unwrap();
        if served {
            self.stream.open = Some(token);
            self.submit(Work::StreamBytes {
                store: self.host.store,
                stream: token,
                data: READY.to_vec(),
            });
        }
    }

    /// Hands a hint to the open stream. Returns whether one was open.
    fn hint(&mut self, plan: &mut Plan, source: &str) -> bool {
        let Some(stream) = self.stream.open else {
            return false;
        };
        let ticket = self.submit(Work::StreamBytes {
            store: self.host.store,
            stream,
            data: hint(source),
        });
        self.stream.hints += 1;
        let taken = self.wait(plan, ticket, "a hint");
        assert!(
            matches!(taken, Completion::Stream(StreamDelivery::Taken)),
            "{}: {taken:?}",
            self.name
        );
        true
    }

    /// The host's connection of the stream ends.
    fn end_stream(&mut self, plan: &mut Plan) {
        let stream = self.stream.open.take().expect("an open stream");
        let ticket = self.submit(Work::StreamEnded {
            store: self.host.store,
            stream,
        });
        self.wait(plan, ticket, "the end of the stream");
    }

    /// Work that changes nothing, so that the worker looks at its clock.
    /// Returns whether anything else arrived before its answer.
    fn nudge(&mut self, plan: &mut Plan) -> bool {
        let operation = OperationId::from_bytes([0xEE; 16]);
        let ticket = self.submit(Work::Receipt(operation));
        let start = Instant::now();
        let mut other = false;
        loop {
            let left = ANSWER_LIMIT.saturating_sub(start.elapsed());
            assert!(
                !left.is_zero(),
                "{}: the worker did not answer a nudge within {ANSWER_LIMIT:?}",
                self.name
            );
            match self.poll(left) {
                Some(Event::Completed {
                    ticket: answered,
                    completion: Completion::Receipt(None),
                }) if answered == ticket => return other,
                Some(event) => {
                    other = true;
                    self.take(plan, event);
                }
                None => {}
            }
        }
    }

    /// Does everything that the device asks for until it is silent: no
    /// event within `QUIET`, a nudge with nothing before its answer, and no
    /// event within `QUIET` after it.
    fn settle(&mut self, plan: &mut Plan) {
        let start = Instant::now();
        loop {
            assert!(
                start.elapsed() < SETTLE_LIMIT,
                "{}: not settled after {SETTLE_LIMIT:?}; the last commands: {:?}",
                self.name,
                plan.log.iter().rev().take(8).collect::<Vec<_>>()
            );
            if let Some(event) = self.poll(QUIET) {
                self.take(plan, event);
                continue;
            }
            if self.nudge(plan) {
                continue;
            }
            match self.poll(QUIET) {
                Some(event) => self.take(plan, event),
                None => return,
            }
        }
    }

    /// Moves the device's clock forward and does what that starts.
    fn advance(&mut self, plan: &mut Plan, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
        self.nudge(plan);
        self.settle(plan);
    }

    /// Takes the completion of `ticket`, doing everything else meanwhile.
    fn wait(&mut self, plan: &mut Plan, ticket: Ticket, what: &str) -> Completion {
        let start = Instant::now();
        loop {
            if let Some(index) = self.completions.iter().position(|(t, _)| *t == ticket) {
                return self.completions.remove(index).1;
            }
            let left = ANSWER_LIMIT.saturating_sub(start.elapsed());
            assert!(
                !left.is_zero(),
                "{}: no answer to {what} within {ANSWER_LIMIT:?}",
                self.name
            );
            if let Some(event) = self.poll(left) {
                self.take(plan, event);
            }
        }
    }

    fn run(&mut self, plan: &mut Plan, work: Work, what: &str) -> Completion {
        let ticket = self.submit(work);
        self.wait(plan, ticket, what)
    }

    fn execute(&mut self, plan: &mut Plan, command: Command) -> Outcome {
        let what = format!("{command:?}");
        let operation = self.operation();
        let store = self.host.store;
        match self.run(
            plan,
            Work::Execute(Box::new(Request {
                operation,
                store,
                expected_revision: None,
                command,
            })),
            &what,
        ) {
            Completion::Outcome(outcome) => outcome,
            other => panic!("{}: {other:?}", self.name),
        }
    }

    fn read(&mut self, plan: &mut Plan, family: Family) -> Snapshot {
        match self.run(plan, Work::Read(family), "a read") {
            Completion::Snapshot(snapshot) => *snapshot,
            other => panic!("{}: {other:?}", self.name),
        }
    }

    fn held_input(&mut self, plan: &mut Plan) -> HeldInput {
        let store = self.host.store;
        match self.run(plan, Work::ReadHeldInput { store }, "the held input") {
            Completion::HeldInput(held) => *held,
            other => panic!("{}: {other:?}", self.name),
        }
    }

    /// Asks for a round as the host does.
    fn request_round(&mut self, plan: &mut Plan, demand: SyncDemand) -> SyncRequest {
        let store = self.host.store;
        match self.run(plan, Work::Sync { store, demand }, "a request for a round") {
            Completion::Sync(request) => request,
            other => panic!("{}: {other:?}", self.name),
        }
    }

    /// Closes the mount and mounts the store again on the device's clock.
    /// The stream and the held commands of the mount end with it.
    fn remount(&mut self, plan: &mut Plan) {
        let closed = close(&self.host.runtime, self.host.handle);
        assert_eq!(closed.report, CloseReport::Clean, "{}", self.name);
        let mut config = self.host.account.config();
        config.probe.clock = Some(self.clock.clone());
        self.host.handle = self.host.runtime.open(config).unwrap();
        self.stream.open = None;
        self.held.clear();
        self.completions.clear();
        let start = Instant::now();
        self.host.store = loop {
            assert!(
                start.elapsed() < ANSWER_LIMIT,
                "{}: the mount was not ready",
                self.name
            );
            match self.poll(ANSWER_LIMIT) {
                Some(Event::Mount(MountStatus::Ready { store, .. })) => break store,
                Some(Event::Mount(MountStatus::Retrying { .. }) | Event::Verification { .. })
                | None => {}
                Some(other) => panic!("{}: {other:?}", self.name),
            }
        };
        self.host.statuses.clear();
        self.settle(plan);
    }

    /// Starts the unlock of sync and does everything that it and the rounds
    /// that it starts ask for. The startup must reach `Ready`.
    fn unlock(&mut self, plan: &mut Plan) {
        let store = self.host.store;
        let started = self.run(plan, Work::Unlock { store }, "the unlock");
        assert!(
            matches!(started, Completion::Unlock(UnlockStart::Started)),
            "{}: {started:?}",
            self.name
        );
        self.settle(plan);
        assert_eq!(
            self.host.statuses.last(),
            Some(&SyncStatus::Ready),
            "{}: {:?}",
            self.name,
            self.host.statuses
        );
    }

    /// A round by the device's own poll: the clock passes the poll and the
    /// Store's window.
    fn polls(&mut self, plan: &mut Plan) {
        self.advance(plan, POLL_MS + COALESCE_MS);
        self.advance(plan, COALESCE_MS);
    }

    /// The content of every family, with the view revision of each read.
    fn contents(&mut self, plan: &mut Plan) -> Vec<Content> {
        Family::ALL
            .into_iter()
            .map(|family| self.read(plan, family).content)
            .collect()
    }

    /// What the device shows of the six families, comparable across devices.
    fn view(&mut self, plan: &mut Plan) -> View {
        let contents = self.contents(plan);
        View::of(&contents)
    }

    fn space_named(&mut self, plan: &mut Plan, name: &str) -> LocalSpaceId {
        match self.read(plan, Family::Spaces).content {
            Content::Spaces { strip, .. } => {
                strip
                    .into_iter()
                    .find(|space| space.name == name)
                    .unwrap_or_else(|| panic!("{}: no Space {name}", self.name))
                    .id
            }
            other => panic!("{other:?}"),
        }
    }

    /// The Pin scope and the generation that Pin commands name.
    fn pin_scope(&mut self, plan: &mut Plan) -> (pins::Scope, Generation) {
        match self.read(plan, Family::Pins).content {
            Content::Pins {
                scope, generation, ..
            } => (scope, generation),
            other => panic!("{other:?}"),
        }
    }

    fn pin_named(&mut self, plan: &mut Plan, title: &str) -> phi_store::data::read::Pin {
        match self.read(plan, Family::Pins).content {
            Content::Pins { pins, .. } => pins
                .into_iter()
                .find(|pin| pin.title == title)
                .unwrap_or_else(|| panic!("{}: no Pin {title}", self.name)),
            other => panic!("{other:?}"),
        }
    }

    fn bookmark_named(&mut self, plan: &mut Plan, title: &str) -> phi_store::data::read::Bookmark {
        match self.read(plan, Family::Bookmarks).content {
            Content::Bookmarks(rows) => rows
                .into_iter()
                .find(|row| row.title == title)
                .unwrap_or_else(|| panic!("{}: no bookmark {title}", self.name)),
            other => panic!("{other:?}"),
        }
    }

    fn rule_for(&mut self, plan: &mut Plan, host: &str) -> LocalRuleId {
        match self.read(plan, Family::Rules).content {
            Content::Rules(rules) => {
                rules
                    .into_iter()
                    .find(|rule| rule.host == host)
                    .unwrap_or_else(|| panic!("{}: no rule {host}", self.name))
                    .id
            }
            other => panic!("{other:?}"),
        }
    }
}

/// What a device shows of the six families, with every local identity
/// replaced by a name and the device-local members left out, so that two
/// devices compare. Left out, as the documents list them
/// ([read models](../../../docs/architecture.md#read-models)): the last
/// seen time, the images and the row revision that tags them, the update
/// time of a row (`updated_ms`), the layout, the icon and `needs_metadata`
/// of a row, the custom icon of a Pin, and the members of a Pin's split of
/// three or four panes (they publish as solos). The Pin generation counts
/// this device's scope changes and is no account value.
#[derive(Clone, Debug, Eq, PartialEq)]
struct View {
    profiles: Vec<String>,
    spaces: Vec<String>,
    pins: Vec<String>,
    bookmarks: Vec<String>,
    rules: Vec<String>,
    settings: Vec<String>,
}

impl View {
    fn of(contents: &[Content]) -> Self {
        let mut view = View {
            profiles: Vec::new(),
            spaces: Vec::new(),
            pins: Vec::new(),
            bookmarks: Vec::new(),
            rules: Vec::new(),
            settings: Vec::new(),
        };
        let mut profile_names = BTreeMap::new();
        let mut space_names = BTreeMap::new();
        for content in contents {
            match content {
                Content::Profiles(rows) => {
                    for row in rows {
                        let name = row.display_name.clone().unwrap_or_default();
                        profile_names.insert(row.id.as_str().to_owned(), name.clone());
                        view.profiles
                            .push(format!("{name:?} available={}", row.available));
                    }
                    view.profiles.sort();
                }
                Content::Spaces { strip, .. } => {
                    for space in strip {
                        space_names.insert(space.id.as_str().to_owned(), space.name.clone());
                    }
                }
                _ => {}
            }
        }
        let profile = |id: &LocalProfileId| {
            profile_names
                .get(id.as_str())
                .cloned()
                .unwrap_or_else(|| format!("?{}", id.as_str()))
        };
        let space = |id: &LocalSpaceId| {
            space_names
                .get(id.as_str())
                .cloned()
                .unwrap_or_else(|| "?hidden".into())
        };
        let space_ref = |space_ref: &SpaceRef| match space_ref {
            SpaceRef::Default => "default".to_owned(),
            SpaceRef::Space(id) => space(id),
        };
        for content in contents {
            match content {
                Content::Spaces {
                    strip,
                    default_space,
                } => {
                    for row in strip {
                        view.spaces.push(format!(
                            "{} {:?} {} {} available={} {:?}",
                            profile(&row.profile),
                            row.name,
                            row.color_hex,
                            row.icon_name,
                            row.profile_available,
                            row.appearance
                        ));
                    }
                    view.spaces
                        .push(format!("default {}", space(default_space)));
                }
                Content::Pins {
                    scope,
                    pending,
                    pins,
                    ..
                } => {
                    view.pins.push(format!(
                        "scope {scope:?} pending {:?}",
                        pending.as_ref().map(|pending| pending.target)
                    ));
                    let titles: BTreeMap<&str, &str> = pins
                        .iter()
                        .map(|pin| (pin.id.as_str(), pin.title.as_str()))
                        .collect();
                    for pin in pins {
                        let owner = match &pin.owner {
                            pins::Owner::App => "app".to_owned(),
                            pins::Owner::Profile(id) => profile(id),
                            pins::Owner::Space { profile: p, space } => {
                                format!("{}/{}", profile(p), space_ref(space))
                            }
                        };
                        view.pins.push(format!(
                            "{owner} {:?} {} partner={:?} created={}",
                            pin.title,
                            pin.url,
                            pin.partner
                                .as_ref()
                                .map(|partner| titles.get(partner.as_str()).copied()),
                            pin.created_ms
                        ));
                    }
                }
                Content::Bookmarks(rows) => {
                    let mut depth: BTreeMap<&str, usize> = BTreeMap::new();
                    for row in rows {
                        // An empty tree is compared too: the landing of a
                        // Space makes its root (finding 2, fixed 2026-11-23).
                        let level = row
                            .parent
                            .as_ref()
                            .map_or(0, |parent| depth.get(parent.as_str()).map_or(99, |d| d + 1));
                        depth.insert(row.id.as_str(), level);
                        // A root is the tree of its owner on each device, no
                        // entity of the account: its title is the host's
                        // localized one (`CreateSpace`), empty for the root
                        // that a round makes for an arriving Space, and it has
                        // no time of its own.
                        let (title, created) = if row.parent.is_some() {
                            (row.title.as_str(), row.created_ms)
                        } else {
                            ("(root)", 0)
                        };
                        view.bookmarks.push(format!(
                            "{}/{} {level} folder={} {:?} {} override={:?} second={:?} {:?} extra={:?} source={} created={created}",
                            profile(&row.owner.profile),
                            space_ref(&row.owner.space),
                            row.folder,
                            title,
                            row.url,
                            row.override_title,
                            row.secondary_url,
                            row.secondary_title,
                            row.extra_panes,
                            row.source,
                        ));
                    }
                }
                Content::Rules(rules) => {
                    for rule in rules {
                        let target = match &rule.target {
                            phi_core::rules::Target::Space(id) => space(id),
                            other => format!("{other:?}"),
                        };
                        view.rules.push(format!(
                            "{target} {} {:?} ask={}",
                            rule.host, rule.path_prefix, rule.ask
                        ));
                    }
                }
                Content::Settings(settings) => {
                    for setting in settings {
                        view.settings
                            .push(format!("{:?}={:?}", setting.key, setting.value));
                    }
                }
                _ => {}
            }
        }
        view
    }

    /// The members in which two views differ, for a failure's message.
    fn differences(&self, other: &View) -> Vec<String> {
        let mut differences = Vec::new();
        for (name, mine, theirs) in [
            ("profiles", &self.profiles, &other.profiles),
            ("spaces", &self.spaces, &other.spaces),
            ("pins", &self.pins, &other.pins),
            ("bookmarks", &self.bookmarks, &other.bookmarks),
            ("rules", &self.rules, &other.rules),
            ("settings", &self.settings, &other.settings),
        ] {
            if mine != theirs {
                differences.push(format!("{name}:\n  {mine:#?}\n  vs {theirs:#?}"));
            }
        }
        differences
    }
}

/// The devices of one synthetic account and its services.
struct Replicas {
    keys: Service,
    sync: sync_service::Service,
    plan: Plan,
    devices: Vec<Replica>,
}

impl Replicas {
    /// An account that its first device created and paired, joined and
    /// paired by `count - 1` more devices with the recovery code. Every
    /// device then mounts again on its own test clock and unlocks sync, and
    /// the devices converge through their rounds. Each device has the native
    /// Profile `Default` and leaves the stream down.
    fn new(count: usize) -> Self {
        assert!((2..=3).contains(&count));
        let (mut first, code) = Host::paired_with(&[("Default", "Person 1")]);
        let mut keys = std::mem::take(&mut first.service);
        let mut sync = std::mem::take(&mut first.sync);
        let mut hosts = vec![first];
        for key in &KEYS[1..count] {
            let mut host = Host::with_profiles(&[("Default", "Person 1")]);
            host.key = *key;
            host.service = std::mem::take(&mut keys);
            host.sync = std::mem::take(&mut sync);
            assert_eq!(host.joins(&code).1, Join::Joined);
            assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
            host.views();
            assert_eq!(host.pairs(None).1, Pairing::Paired);
            keys = std::mem::take(&mut host.service);
            sync = std::mem::take(&mut host.sync);
            hosts.push(host);
        }
        let devices = hosts
            .into_iter()
            .enumerate()
            .map(|(index, host)| Replica {
                name: name(index),
                host,
                clock: Arc::new(AtomicU64::new(0)),
                stream: Stream {
                    mode: StreamMode::Down,
                    open: None,
                    opens: Vec::new(),
                    closes: Vec::new(),
                    hints: 0,
                },
                holds: Vec::new(),
                held: Vec::new(),
                completions: Vec::new(),
                changes: Vec::new(),
                next_op: 0,
            })
            .collect();
        let mut replicas = Self {
            keys,
            sync,
            plan: Plan::default(),
            devices,
        };
        for index in 0..count {
            replicas.on(index, |device, plan| {
                device.remount(plan);
                device.unlock(plan);
            });
        }
        replicas.converge("the first rounds of the account");
        replicas
    }

    fn count(&self) -> usize {
        self.devices.len()
    }

    /// Drives one device with the account's services. A commit that the
    /// service accepted from it meanwhile is told, as a hint, to every other
    /// device whose stream is open.
    fn on<T>(&mut self, index: usize, f: impl FnOnce(&mut Replica, &mut Plan) -> T) -> T {
        let from = self.plan.log.len();
        let out = self.with(index, f);
        let name = self.devices[index].name;
        let committed = self.plan.log[from..]
            .iter()
            .any(|served| served.device == name && served.on == On::Commit && served.status == 200);
        if committed {
            // The service tells every open stream, the author's too: its
            // own echo is demand as well.
            let source = self.devices[index].host.key[0].to_string();
            for other in 0..self.count() {
                self.with(other, |device, plan| device.hint(plan, &source));
            }
        }
        out
    }

    fn with<T>(&mut self, index: usize, f: impl FnOnce(&mut Replica, &mut Plan) -> T) -> T {
        let device = &mut self.devices[index];
        std::mem::swap(&mut device.host.service, &mut self.keys);
        std::mem::swap(&mut device.host.sync, &mut self.sync);
        let out = f(device, &mut self.plan);
        std::mem::swap(&mut device.host.service, &mut self.keys);
        std::mem::swap(&mut device.host.sync, &mut self.sync);
        out
    }

    fn execute(&mut self, index: usize, command: Command) -> Outcome {
        self.on(index, |device, plan| device.execute(plan, command))
    }

    /// Runs a command that must change the store.
    fn change(&mut self, index: usize, command: Command) -> Outcome {
        let what = format!("{command:?}");
        let outcome = self.execute(index, command);
        assert!(
            !matches!(outcome, Outcome::Rejected { .. } | Outcome::Unchanged(_)),
            "{}: {outcome:?} for {what}",
            name(index)
        );
        outcome
    }

    fn view(&mut self, index: usize) -> View {
        self.with(index, |device, plan| device.view(plan))
    }

    fn views(&mut self) -> Vec<View> {
        (0..self.count())
            .map(|index| self.with(index, |device, plan| device.view(plan)))
            .collect()
    }

    /// The differences of every device's view from the first device's.
    fn divergence(&mut self) -> Vec<String> {
        let views = self.views();
        views[1..]
            .iter()
            .enumerate()
            .flat_map(|(index, view)| {
                views[0]
                    .differences(view)
                    .into_iter()
                    .map(move |difference| format!("A vs {}: {difference}", NAMES[index + 1]))
            })
            .collect()
    }

    fn contents(&mut self) -> Vec<Vec<Content>> {
        (0..self.count())
            .map(|index| self.with(index, |device, plan| device.contents(plan)))
            .collect()
    }

    /// Rounds of every device by its own poll until a fixed point: the
    /// views are equal, nothing is held, and a whole pass changed no
    /// content on any device (so the echo of a device's own commits was
    /// pulled too). Then the checks of `assert_converged`.
    fn converge(&mut self, what: &str) {
        let mut last = None;
        for _ in 0..PASSES {
            for index in 0..self.count() {
                self.on(index, |device, plan| device.polls(plan));
            }
            let contents = self.contents();
            if self.divergence().is_empty()
                && self.nothing_held()
                && last.as_ref() == Some(&contents)
            {
                break;
            }
            last = Some(contents);
        }
        self.assert_converged(what);
    }

    fn nothing_held(&mut self) -> bool {
        (0..self.count()).all(|index| {
            self.with(index, |device, plan| {
                let held = device.held_input(plan);
                held.inbound.is_empty() && held.outbound.is_empty()
            })
        })
    }

    /// The account converged: see the module's documentation.
    fn assert_converged(&mut self, what: &str) {
        let divergence = self.divergence();
        assert!(
            divergence.is_empty(),
            "{what}: the devices differ after {PASSES} rounds each:\n{}\nthe commits: {:#?}",
            divergence.join("\n"),
            self.plan
                .log
                .iter()
                .filter(|served| served.on == On::Commit)
                .map(|served| format!("{} {} {}", served.device, served.at, served.what))
                .collect::<Vec<_>>()
        );
        assert!(
            self.plan.resent.is_empty(),
            "{what}: an accepted batch was sent again: {:?}",
            self.plan.resent
        );
        for index in 0..self.count() {
            let held = self.with(index, |device, plan| device.held_input(plan));
            assert!(
                held.inbound.is_empty() && held.outbound.is_empty() && !held.pin_input_unclassified,
                "{what}: {} holds input: {held:?}",
                name(index)
            );
        }
        let mut last: BTreeMap<String, u64> = BTreeMap::new();
        for delivery in &self.sync.deliveries {
            let request = phi_core::wire::commits::Request::restore(&delivery.body).unwrap();
            for (entry, reply) in request.entries().iter().zip(&delivery.replies) {
                last.insert(format!("{:?} {}", entry.kind, entry.tag), reply.code);
            }
        }
        let rejected: Vec<_> = last.iter().filter(|(_, code)| **code > 2).collect();
        assert!(
            rejected.is_empty(),
            "{what}: the service's last answer rejected {rejected:?}"
        );
        // One more round on each device, which the host asks for: it pulls,
        // publishes nothing, changes no content and names no family.
        for index in 0..self.count() {
            let from = self.plan.log.len();
            let (before, after, named) = self.with(index, |device, plan| {
                let before = device.contents(plan);
                let changes = device.changes.len();
                assert_eq!(
                    device.request_round(plan, SyncDemand::User),
                    SyncRequest::Requested
                );
                device.settle(plan);
                let after = device.contents(plan);
                let named: Vec<Family> = device.changes[changes..]
                    .iter()
                    .flatten()
                    .copied()
                    .collect();
                (before, after, named)
            });
            let commands: Vec<_> = self.plan.commands(name(index), from);
            assert!(
                !commands.is_empty() && commands.iter().all(|served| served.what == "pull"),
                "{what}: the further round of {} sent {commands:?}",
                name(index)
            );
            let changed: Vec<String> = before
                .iter()
                .zip(&after)
                .filter(|(before, after)| before != after)
                .map(|(before, after)| format!("{before:?}\n  became {after:?}"))
                .collect();
            assert!(
                changed.is_empty(),
                "{what}: the further round of {} changed content:\n{}",
                name(index),
                changed.join("\n")
            );
            assert!(
                named.is_empty(),
                "{what}: the further round of {} named {named:?}",
                name(index)
            );
        }
    }
}

#[test]
fn two_devices_of_an_account_converge_after_their_first_rounds() {
    let mut account = Replicas::new(2);
    let views = account.views();
    // Both show the account's one Profile with its default Space, and the
    // same settings.
    assert_eq!(views[0].profiles, ["\"Person 1\" available=true"]);
    assert_eq!(views[0].spaces.len(), 2, "{:?}", views[0].spaces);
    assert!(!views[0].settings.is_empty());
    // Every device's first rounds went through the service.
    for name in ["A", "B"] {
        assert!(
            account
                .plan
                .commands(name, 0)
                .iter()
                .any(|served| served.what == "pull"),
            "{name}"
        );
    }
}
