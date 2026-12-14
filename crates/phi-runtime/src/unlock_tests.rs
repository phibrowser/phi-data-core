//! The unlock of the account's sync through the runtime, with a synthetic
//! host that answers the device key, the requests of the key service and the
//! pulls of a round. Nothing here reaches a network or a secret store.
use super::*;
use base64::Engine;
use joined_account::{DEVICE_KEY, Joined, NATIVE_PROFILE, PROFILE};
use phi_core::commands::NativeProfileName;
use phi_core::keys::{
    DevicePrivateKey,
    http::{self, Method},
};
use phi_core::wire::{commits, updates};
use phi_store::data::read::Family;
use std::sync::atomic::AtomicI64;

#[path = "chromium_passphrase_tests.rs"]
mod chromium_passphrase;
#[path = "test_support/joined_account.rs"]
mod joined_account;
#[path = "round_tests.rs"]
mod round;
/// The service model of the Store's replica witnesses. The setup witnesses
/// use it too.
#[allow(dead_code)]
#[path = "../../phi-store/src/data_sync_replica_service_model.rs"]
pub(super) mod service;
use service::Service;
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

/// The first retry of a failed pass, and the time the Store gives a request.
const FIRST_RETRY_MS: u64 = 5_000;
const EFFECT_TIMEOUT_MS: u64 = 120_000;
/// The wall-clock time at which the host hands over every answer:
/// Tue, 14 Nov 2023 22:13:20 GMT.
const WALL_MS: i64 = 1_700_000_000_000;
/// The birthday of the synthetic service's store, as the service model
/// names it.
const BIRTHDAY: &str = "birthday";

fn varint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 128 {
        bytes.push(value as u8 | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}

fn int(field: u64, value: u64) -> Vec<u8> {
    [varint(field << 3), varint(value)].concat()
}

fn bytes(field: u64, value: &[u8]) -> Vec<u8> {
    [
        varint(field << 3 | 2),
        varint(value.len() as u64),
        value.to_vec(),
    ]
    .concat()
}

/// One page of a pull as the service answers it: the entries, whether more
/// follow, the new marker of the Phi data type and the store's birthday.
fn page_of(marker: &[u8], birthday: &str, more: bool, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut updates: Vec<u8> = entries.iter().flat_map(|entry| bytes(1, entry)).collect();
    updates.extend(int(4, u64::from(more)));
    updates.extend(bytes(
        5,
        &[int(1, updates::DATA_TYPE), bytes(2, marker)].concat(),
    ));
    [bytes(2, &updates), bytes(6, birthday.as_bytes())].concat()
}

fn page(marker: &[u8], more: bool, entries: &[Vec<u8>]) -> HttpAnswer {
    ok(page_of(marker, BIRTHDAY, more, entries))
}

/// One entity of a page: `payload` sealed with the account's domain key
/// under the tag of its identity.
fn arrival(version: u64, payload: &[u8]) -> Vec<u8> {
    let key = phi_core::sync::prepared::EntityKey::from_payload(payload).unwrap();
    let tag = key.tag().unwrap();
    let sealed = phi_core::keys::seal_symmetric(
        payload,
        &phi_core::keys::SymmetricKey::from_bytes(&joined_account::DOMAIN_KEY).unwrap(),
    )
    .unwrap();
    [
        bytes(1, format!("server-{tag}").as_bytes()),
        int(4, version),
        int(18, 0),
        bytes(21, &bytes(updates::DATA_TYPE, &bytes(1, &sealed))),
        bytes(23, tag.as_bytes()),
    ]
    .concat()
}

/// A Space of the account that the account's one Profile owns.
fn remote_space(id: &str, name: &str) -> Vec<u8> {
    use phi_core::wire::{EntityKind, Message, PhiEntity, SettingValue, SpaceEntity};
    PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: id.into(),
            profile_uuid: Some(SettingValue::string(PROFILE, 31)),
            name: Some(SettingValue::string(name, 31)),
            color_hex: Some(SettingValue::string("#123456", 31)),
            icon_name: Some(SettingValue::string("circle", 31)),
            rank: Some(SettingValue::string("V", 31)),
            created_at_ms: 123,
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}

fn device_key() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&DEVICE_KEY).unwrap()
}

/// The private key of a second device of the account.
const SECOND_DEVICE_KEY: [u8; 32] = [102; 32];

fn ok(body: Vec<u8>) -> HttpAnswer {
    HttpAnswer::Response {
        status: 200,
        body,
        date: Vec::new(),
        retry_after: Vec::new(),
    }
}

fn natives() -> Vec<NativeProfileName> {
    vec![NativeProfileName {
        id: LocalProfileId::new(NATIVE_PROFILE.0.into()).unwrap(),
        name: NATIVE_PROFILE.1.into(),
        device_only: false,
    }]
}

fn profile_list_request() -> http::Request {
    http::Request {
        method: Method::Get,
        path: "/keys/v1/profiles".into(),
        body: None,
    }
}

fn profile_key_request() -> http::Request {
    http::Request {
        method: Method::Get,
        path: format!("/keys/v1/profiles/{PROFILE}"),
        body: None,
    }
}

/// The answers of the synthetic service for the joined account.
struct Enrolled(Joined);
impl Enrolled {
    fn devices(&self, status: &str) -> HttpAnswer {
        ok(self.0.devices(status))
    }
    fn device_envelope(&self) -> HttpAnswer {
        ok(self.0.device_envelope())
    }
    fn domain_key(&self) -> HttpAnswer {
        ok(self.0.domain_key())
    }
    fn envelope_request(&self) -> http::Request {
        http::device_envelope(&self.0.device_id()).unwrap()
    }
}

/// A mounted account with its synthetic host.
struct Host {
    account: Account,
    runtime: Runtime,
    handle: Handle,
    store: StoreId,
    enrolled: Enrolled,
    /// The worker's clock in milliseconds. It moves only through `advance`.
    clock: Arc<AtomicU64>,
    /// The wall-clock time of the host, in milliseconds since 1970, at which
    /// its answers count as received and which the retention sweeps read.
    wall: Arc<AtomicI64>,
    /// The `Date` fields with which the sync service answers a command of
    /// the sync protocol; none unless a witness sets them.
    date: Vec<String>,
    /// Whether the Store admitted a round of this enrollment before. The
    /// first admission initializes the roles of the account.
    admitted: bool,
    /// The sync service of the account. Hosts that share it are devices of
    /// one account.
    service: Rc<RefCell<Service>>,
    /// The private key of this device.
    device_key: [u8; 32],
    /// Every status that the host took, in order.
    statuses: Vec<SyncStatus>,
    next_receipt: u8,
    /// The view revision that a step told which changed no family.
    told: Option<StoreRevision>,
    /// Ordered events that arrived while `nudge` waited for its own answer.
    /// The worker can look at its timers before it takes the work of a
    /// nudge, so what a timer starts can come first. They are read next, in
    /// their order.
    held: VecDeque<Event>,
    /// Every application of the Pin scope follower that the host was told
    /// (ABI 1.35): its operation and revision, in order.
    applied: Vec<(OperationId, StoreRevision)>,
}
impl Host {
    /// An account with its first rows that joined sync, mounted again.
    fn joined() -> Self {
        Self::joined_to(Rc::default(), DEVICE_KEY)
    }

    /// A device with this private key that joined the account of `service`,
    /// mounted again.
    fn joined_to(service: Rc<RefCell<Service>>, device_key: [u8; 32]) -> Self {
        let account = Account::new();
        let runtime = Runtime::new();
        let handle = runtime.open(account.fresh()).unwrap();
        let store = ready(&runtime, handle);
        assert!(matches!(
            run(&runtime, handle, store, 1, first_rows()),
            Outcome::Changed(_)
        ));
        assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
        let enrolled = Enrolled(joined_account::join_as(
            &account.directory,
            &identity(),
            device_key,
        ));
        let clock = Arc::new(AtomicU64::new(0));
        let mut config = account.config();
        config.probe.clock = Some(clock.clone());
        config.policy.start_over_requests = OFFERS_START_OVER.with(std::cell::Cell::get);
        let wall = Arc::new(AtomicI64::new(WALL_MS));
        config.probe.wall = Some(wall.clone());
        let handle = runtime.open(config).unwrap();
        let store = match next(&runtime, handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        Self {
            account,
            runtime,
            handle,
            store,
            enrolled,
            clock,
            admitted: false,
            service,
            device_key,
            statuses: Vec::new(),
            next_receipt: 100,
            told: None,
            held: VecDeque::new(),
            applied: Vec::new(),
            wall,
            date: Vec::new(),
        }
    }

    /// The next event of the mount: one that a nudge kept, or one that the
    /// runtime hands over.
    fn taken(&mut self) -> Event {
        loop {
            let event = match self.held.pop_front() {
                Some(event) => event,
                None => next(&self.runtime, self.handle),
            };
            match event {
                // A step that changed no family told its revision: the host
                // keeps it and reads nothing again.
                Event::Changed { revision, families } if families.is_empty() => {
                    self.tells(revision);
                }
                // The follower's application follows its change; the host
                // keeps its operation.
                Event::PinScopeApplied {
                    operation,
                    revision,
                } => self.applied.push((operation, revision)),
                other => return other,
            }
        }
    }

    /// The next ordered event. Statuses on the way are recorded.
    fn event(&mut self) -> Event {
        loop {
            match self.taken() {
                Event::Sync(status) => self.statuses.push(status),
                other => return other,
            }
        }
    }

    /// Waits until the host has taken `status`. No ordered event may arrive
    /// before it.
    fn reaches(&mut self, status: SyncStatus) {
        while self.statuses.last() != Some(&status) {
            match self.taken() {
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?} before {status:?}"),
            }
        }
    }

    /// Nothing more arrives: no effect, no completion, no other status. A
    /// revision that a step told without a family is kept, as `taken` keeps
    /// it.
    fn quiet(&mut self) {
        for event in std::mem::take(&mut self.held) {
            match event {
                Event::Changed { revision, families } if families.is_empty() => {
                    self.tells(revision);
                }
                other => self.held.push_back(other),
            }
        }
        assert!(self.held.is_empty(), "{:?}", self.held);
        loop {
            let event = polled(&self.runtime, self.handle, Duration::from_millis(200));
            match event {
                Some(Event::Changed { revision, families }) if families.is_empty() => {
                    self.tells(revision);
                }
                event => {
                    assert!(event.is_none(), "{event:?}");
                    return;
                }
            }
        }
    }

    fn unlock(&mut self) -> Ticket {
        self.runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap()
    }

    fn started(&mut self, ticket: Ticket, expected: UnlockStart) {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Unlock(start),
            } => assert_eq!((answered, start), (ticket, expected)),
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event is the effect that asks for the device key.
    fn key_effect(&mut self) -> EffectToken {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::ReadDeviceKey,
            } => token,
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event is this request to the service.
    fn request(&mut self, expected: &http::Request) -> EffectToken {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::Http(request),
            } => {
                assert_eq!(&request, expected);
                token
            }
            other => panic!("{other:?}"),
        }
    }

    fn answer(&self, token: EffectToken, answer: HttpAnswer) {
        self.runtime
            .complete_effect(self.handle, token, EffectResult::Http(answer))
            .unwrap();
    }

    fn give_key(&self, token: EffectToken) {
        self.runtime
            .complete_effect_with_key(
                self.handle,
                token,
                DevicePrivateKey::from_bytes(&self.device_key).unwrap(),
            )
            .unwrap();
    }

    /// Starts an unlock and answers the device key.
    fn unlock_with_key(&mut self) {
        let ticket = self.unlock();
        let key = self.key_effect();
        self.started(ticket, UnlockStart::Started);
        self.give_key(key);
    }

    /// Answers the device list and the device envelope of one pass.
    fn unlock_device(&mut self) {
        let list = self.request(&http::list_devices());
        self.answer(list, self.enrolled.devices("active"));
        let envelope = self.request(&self.enrolled.envelope_request());
        self.answer(envelope, self.enrolled.device_envelope());
    }

    /// The next ordered event asks for the native Profile list.
    fn profiles_effect(&mut self) -> EffectToken {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::ObserveProfiles,
            } => token,
            other => panic!("{other:?}"),
        }
    }

    fn give_profiles(&self, token: EffectToken) {
        self.runtime
            .complete_effect(self.handle, token, EffectResult::Profiles(Some(natives())))
            .unwrap();
    }

    /// Answers the reading half of the Profile resolution of the joined
    /// account: the native list for the maintenance and for the review, the
    /// account's Profile list and the key of its one Profile.
    fn resolve_reads(&mut self) {
        let list = self.profiles_effect();
        // Nothing moves before the host answers, so the status is taken
        // here and not replaced on the way.
        self.reaches(SyncStatus::Resolving);
        self.give_profiles(list);
        let list = self.profiles_effect();
        self.give_profiles(list);
        let registry = self.request(&profile_list_request());
        self.answer(registry, ok(self.enrolled.0.profile_list()));
        let key = self.request(&profile_key_request());
        self.answer(key, ok(self.enrolled.0.profile_key()));
    }

    /// Resolves the Profiles, up to `Ready`.
    fn resolve(&mut self) {
        self.resolve_reads();
        self.reaches_ready();
    }

    /// Waits until the startup is `Ready` and carries the default backfill
    /// that begins with it: its native Profile list, and the read of the key
    /// of the account's one Profile, whose envelope has its flag. The status
    /// is handed out when no ordered event waits, so it arrives before the
    /// list or right after it. The backfill runs beside the first round, so
    /// what arrives before its read is kept, in its order, for the reader of
    /// the next event.
    fn reaches_ready(&mut self) {
        let list = self.profiles_effect();
        self.reaches(SyncStatus::Ready);
        self.give_profiles(list);
        let mut kept = Vec::new();
        let read = loop {
            match self.taken() {
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } if request == profile_key_request() => break token,
                other => kept.push(other),
            }
        };
        self.answer(read, ok(self.enrolled.0.profile_key()));
        for event in kept.into_iter().rev() {
            self.held.push_front(event);
        }
    }

    /// Resolves the Profiles in a pass after a full replay, up to `Ready`.
    /// A discovery of the account's Profiles comes first, with its own
    /// native list and its own read of the account's list; it reads no key,
    /// because the account has no Profile that the device does not know.
    /// The registration review follows as in the first pass.
    fn resolve_after_replay(&mut self) {
        let list = self.profiles_effect();
        self.reaches(SyncStatus::Resolving);
        self.give_profiles(list);
        for _review in ["discovery", "registration"] {
            let list = self.profiles_effect();
            self.give_profiles(list);
            let registry = self.request(&profile_list_request());
            self.answer(registry, ok(self.enrolled.0.profile_list()));
        }
        let key = self.request(&profile_key_request());
        self.answer(key, ok(self.enrolled.0.profile_key()));
        self.reaches_ready();
    }

    /// The pull of a round with this cursor: a command of the sync protocol
    /// under this device's ID.
    fn pull_request(&self, marker: &[u8], birthday: &str) -> http::Request {
        http::Request {
            method: Method::Post,
            path: format!(
                "/chromium-sync/phi/command/?client_id={}",
                self.enrolled.0.device_id()
            ),
            body: Some(http::Body::Octets(
                updates::request(marker, birthday).unwrap(),
            )),
        }
    }

    /// The next ordered event says that a writer without a ticket advanced
    /// the view. Which families it names, the witness of the worker's steps
    /// checks (`announcement_witness.rs`); `changed_naming` tells them.
    fn changed(&mut self) -> StoreRevision {
        self.changed_naming().0
    }

    /// As `changed`, with the families that the event names. A step that
    /// changed no family told its revision alone (`taken` keeps it): then
    /// the next event is something else, or nothing comes, and the told
    /// revision is the step's, with no family.
    fn changed_naming(&mut self) -> (StoreRevision, Vec<Family>) {
        loop {
            let event = match self.held.pop_front() {
                Some(event) => Some(event),
                None => polled(&self.runtime, self.handle, Duration::from_secs(2)),
            };
            match event {
                Some(Event::Changed { revision, families }) if families.is_empty() => {
                    self.tells(revision);
                }
                Some(Event::PinScopeApplied {
                    operation,
                    revision,
                }) => self.applied.push((operation, revision)),
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { revision, families }) => return (revision, families),
                Some(other) => {
                    self.held.push_front(other);
                    return (self.told.expect("a told revision"), Vec::new());
                }
                None => return (self.told.expect("a told revision"), Vec::new()),
            }
        }
    }

    /// The first part of a round: the native Profile list, asked anew, and
    /// then the pull with this cursor. The first round that the Store admits
    /// for an enrollment initializes the roles of the account, and the host
    /// is told before the pull is sent.
    fn round_starts(&mut self, marker: &[u8], birthday: &str) -> EffectToken {
        let list = self.profiles_effect();
        self.give_profiles(list);
        if !std::mem::replace(&mut self.admitted, true) {
            self.changed();
        }
        self.request(&self.pull_request(marker, birthday))
    }

    /// The first round after the first `Ready` of a mount, which starts at
    /// once: a pull from the beginning that brings nothing, and then the
    /// first publication of the account.
    fn first_round(&mut self) {
        let pull = self.round_starts(b"", "");
        self.answer(pull, page(b"m1", false, &[]));
        self.changed();
        self.first_publication();
    }

    /// The next ordered event is a commit: a command of the sync protocol
    /// under this device's ID whose body is a commit request.
    fn commit(&mut self) -> (EffectToken, Vec<u8>, commits::Request) {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::Http(request),
            } => {
                assert_eq!(request.method, Method::Post);
                assert_eq!(request.path, self.pull_request(b"", "").path);
                let Some(http::Body::Octets(body)) = request.body else {
                    panic!("{:?}", request.body)
                };
                let commit = commits::Request::restore(&body).unwrap();
                (token, body, commit)
            }
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event is a commit of one entity of `kind`. The
    /// service takes it, and the host is told that the view advanced.
    fn accepted(&mut self, kind: commits::Kind) -> commits::RetainedEntry {
        self.accepted_at(kind).0
    }

    /// As `accepted`, with the revision that the answer was announced at.
    fn accepted_at(&mut self, kind: commits::Kind) -> (commits::RetainedEntry, StoreRevision) {
        let (token, body, commit) = self.commit();
        assert_eq!(commit.birthday(), BIRTHDAY);
        let [entry] = commit.entries() else {
            panic!("{:?}", commit.entries())
        };
        assert_eq!(entry.kind, kind);
        let device = self.enrolled.0.device_id();
        let answer = self.service.borrow_mut().commit(&device, &body);
        assert_eq!(
            self.service.borrow().deliveries.last().unwrap().replies[0].code,
            1
        );
        self.answer(token, ok(answer));
        let revision = self.changed();
        (entry.clone(), revision)
    }

    /// What a joined account publishes after its first drained pull: its
    /// settings, then its Profile, for which the Store asks for the native
    /// Profile list once more, then its default Space. Each is a new entity
    /// of the account.
    /// The round then sweeps, as the first round after a `Ready` does:
    /// six commits that remove nothing, of which the host is told the
    /// revision and no family when the round ends.
    fn first_publication(&mut self) {
        let mut published = None;
        for kind in [
            commits::Kind::Settings,
            commits::Kind::Profile,
            commits::Kind::Space,
        ] {
            if kind == commits::Kind::Profile {
                let list = self.profiles_effect();
                self.give_profiles(list);
            }
            let (entry, revision) = self.accepted_at(kind);
            assert_eq!((entry.base_version, entry.deleted), (0, false));
            assert_eq!(entry.server_id, None);
            published = Some(revision);
        }
        let swept = StoreRevision::new(published.unwrap().get() + 6).unwrap();
        loop {
            let event = match self.held.pop_front() {
                Some(event) => event,
                None => next(&self.runtime, self.handle),
            };
            match event {
                Event::Changed { revision, families } if families.is_empty() => {
                    self.tells(revision);
                    if revision == swept {
                        return;
                    }
                }
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Moves the worker's clock forward and wakes the worker.
    fn advance(&mut self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
        self.nudge();
    }

    /// Work that changes nothing, so that the worker looks at its timers.
    /// The worker can look at them before it takes this work: what a timer
    /// started by then arrives before the answer, and is kept for the reader
    /// of the next event.
    fn nudge(&mut self) {
        self.next_receipt += 1;
        let ticket = self
            .runtime
            .submit(self.handle, Work::Receipt(operation(self.next_receipt)))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Receipt(None),
                } if answered == ticket => return,
                Event::Sync(status) => self.statuses.push(status),
                other => self.held.push_back(other),
            }
        }
    }

    /// Closes the mount. Nothing is left for the host but the end itself.
    fn close(self) -> Account {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        assert_only_the_end(&closed);
        self.account
    }
}

/// Closes the mount, as the mount tests do. A step of the startup that
/// changed no family tells its revision, and one that no poll took is among
/// what the close hands over. The hosts of these tests keep such a revision
/// and nothing else of it, so it is taken off here, with the events of the
/// invalidation stream and the hints for Chromium, which these hosts leave
/// alone.
fn close(runtime: &Runtime, handle: Handle) -> Closed {
    let mut closed = super::close(runtime, handle);
    closed.undelivered.retain(|event| {
        !matches!(event, Event::Changed { families, .. } if families.is_empty())
            && !matches!(
                event,
                Event::StreamClosed { .. } | Event::ChromiumInvalidation(_)
            )
            && !matches!(
                event,
                Event::Effect {
                    effect: Effect::OpenInvalidationStream { .. },
                    ..
                }
            )
    });
    closed
}

/// The host took every event but the end of the mount: `Closed`, and before
/// it the report that the close leaves when it ended a round or the unlock,
/// which says that no round runs any more.
fn assert_only_the_end(closed: &Closed) {
    assert!(
        matches!(
            closed.undelivered.as_slice(),
            [Event::Closed {
                report: CloseReport::Clean,
                error: None
            }] | [
                Event::SyncReport(SyncReport {
                    round_running: false,
                    ..
                }),
                Event::Closed {
                    report: CloseReport::Clean,
                    error: None
                }
            ]
        ),
        "{:?}",
        closed.undelivered
    );
}

/// No file of the account holds the device private key.
fn assert_no_key_on_disk(account: &Account) {
    let mut files = 0;
    for entry in fs::read_dir(&account.directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            files += 1;
            let bytes = fs::read(&path).unwrap();
            assert!(
                !bytes
                    .windows(DEVICE_KEY.len())
                    .any(|window| window == DEVICE_KEY),
                "{path:?} holds the device private key"
            );
        }
    }
    assert!(files >= 2, "the account has a control and a data file");
}

#[test]
fn a_joined_account_unlocks_its_device_and_its_domain_key_through_the_host() {
    let mut host = Host::joined();
    let ticket = host.unlock();
    // The unlock asks for the device key first and is no work of the ticket.
    let key = host.key_effect();
    host.started(ticket, UnlockStart::Started);
    assert!(key.mount > 0 && key.serial > 0);
    // The key is not an ordinary result, and an ordinary result of another
    // kind is refused. The effect still waits.
    assert_eq!(
        host.runtime
            .complete_effect(host.handle, key, EffectResult::Http(HttpAnswer::NoResponse)),
        Err(Error::WrongEffectResult)
    );
    assert_eq!(
        host.runtime.complete_effect_with_key(
            host.handle,
            EffectToken {
                serial: key.serial + 1,
                ..key
            },
            device_key()
        ),
        Err(Error::UnknownEffect)
    );
    host.give_key(key);
    // An effect is answered once.
    assert_eq!(
        host.runtime
            .complete_effect_with_key(host.handle, key, device_key()),
        Err(Error::UnknownEffect)
    );

    // The device list, then the envelope of this device, then the domain
    // key: each is one request, sent only after the answer before it.
    let list = host.request(&http::Request {
        method: Method::Get,
        path: "/keys/v1/devices".into(),
        body: None,
    });
    // A key does not answer a request.
    assert_eq!(
        host.runtime
            .complete_effect_with_key(host.handle, list, device_key()),
        Err(Error::WrongEffectResult)
    );
    // Nor does either answer about the device key (ABI 1.67 for the
    // unavailable secret store); the request still waits.
    for answer in [
        EffectResult::DeviceKeyMissing,
        EffectResult::DeviceKeyUnavailable,
    ] {
        assert_eq!(
            host.runtime.complete_effect(host.handle, list, answer),
            Err(Error::WrongEffectResult)
        );
    }
    host.quiet();
    assert_eq!(host.statuses, [SyncStatus::Unlocking]);
    host.answer(list, host.enrolled.devices("active"));
    let envelope = host.request(&http::Request {
        method: Method::Get,
        path: format!("/keys/v1/devices/{}/envelope", host.enrolled.0.device_id()),
        body: None,
    });
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::Request {
        method: Method::Get,
        path: "/keys/v1/domains/phi".into(),
        body: None,
    });
    host.answer(domain, host.enrolled.domain_key());

    // The keys are unlocked, and the Profiles are resolved next. The first
    // round follows at once.
    host.resolve();
    host.first_round();
    assert_eq!(
        host.statuses,
        [
            SyncStatus::Unlocking,
            SyncStatus::Resolving,
            SyncStatus::Ready
        ]
    );
    host.quiet();
    // The worker serves other work all along.
    host.nudge();

    let account = host.close();
    assert_no_key_on_disk(&account);
}

#[test]
fn an_account_that_has_not_joined_has_nothing_to_unlock() {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    let unlock = |store| runtime.submit(handle, Work::Unlock { store }).unwrap();
    let ticket = unlock(store);
    match next(&runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Unlock(UnlockStart::NotEnrolled),
        } => assert_eq!(answered, ticket),
        other => panic!("{other:?}"),
    }
    // The store of another mount is refused before anything is read.
    let ticket = unlock(StoreId::from_bytes([9; 16]));
    match next(&runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(phi_store::data::Error::StaleSession),
        } => assert_eq!(answered, ticket),
        other => panic!("{other:?}"),
    }
    // No effect and no status came of either.
    let event = polled(&runtime, handle, Duration::from_millis(200));
    assert!(event.is_none(), "{event:?}");
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

#[test]
fn a_host_without_the_device_key_ends_the_unlock() {
    let mut host = Host::joined();
    let ticket = host.unlock();
    let key = host.key_effect();
    host.started(ticket, UnlockStart::Started);
    host.runtime
        .complete_effect(host.handle, key, EffectResult::DeviceKeyMissing)
        .unwrap();
    host.reaches(SyncStatus::DeviceKeyMissing);
    // Nothing is sent to the service and nothing is retried.
    host.advance(10 * EFFECT_TIMEOUT_MS);
    host.quiet();
    // A new request starts a new unlock, which asks for the key again.
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    assert_eq!(
        host.statuses,
        [
            SyncStatus::Unlocking,
            SyncStatus::DeviceKeyMissing,
            SyncStatus::Unlocking,
            SyncStatus::Resolving,
            SyncStatus::Ready
        ]
    );
    host.close();
}

/// A host whose secret store cannot be read now (ABI 1.67) ends the unlock
/// as a missing key does, but with its own status and problem: nothing is
/// sent to the service, nothing is retried, and a new request reads the key
/// again and unlocks as before.
#[test]
fn a_host_whose_secret_store_cannot_be_read_ends_the_unlock_with_its_own_status() {
    let mut host = Host::joined();
    reports();
    let ticket = host.unlock();
    let key = host.key_effect();
    host.started(ticket, UnlockStart::Started);
    host.runtime
        .complete_effect(host.handle, key, EffectResult::DeviceKeyUnavailable)
        .unwrap();
    host.reaches(SyncStatus::DeviceKeyUnavailable);
    // Nothing is sent to the service and nothing is retried.
    host.advance(10 * EFFECT_TIMEOUT_MS);
    host.quiet();
    let report = reports().last().copied().expect("a reduced status");
    assert_eq!(report.problem, Some(SyncProblem::DeviceKeyUnavailable));
    assert!(!report.setup_required);
    // A new request starts a new unlock, which asks for the key again; with
    // the key it goes on as for any device that holds one.
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    assert_eq!(
        host.statuses,
        [
            SyncStatus::Unlocking,
            SyncStatus::DeviceKeyUnavailable,
            SyncStatus::Unlocking,
            SyncStatus::Resolving,
            SyncStatus::Ready
        ]
    );
    assert_ne!(
        reports().last().and_then(|report| report.problem),
        Some(SyncProblem::DeviceKeyUnavailable)
    );
    host.close();
}

#[test]
fn a_failed_pass_waits_and_tries_again_by_itself() {
    let mut host = Host::joined();
    host.unlock_with_key();
    // The service cannot be reached: the pass fails and a retry is set.
    let list = host.request(&http::list_devices());
    host.answer(list, HttpAnswer::NoResponse);
    host.reaches(SyncStatus::Waiting);
    // Not before its time.
    host.advance(FIRST_RETRY_MS - 1);
    host.quiet();
    // The retry needs no new request of the host and no new key.
    host.advance(1);
    let list = host.request(&http::list_devices());
    host.reaches(SyncStatus::Unlocking);

    // The host never answers. After the Store's two minutes the request is
    // given up: its token is dead, and the pass failed.
    host.advance(EFFECT_TIMEOUT_MS - 1);
    host.quiet();
    host.advance(1);
    host.reaches(SyncStatus::Waiting);
    assert_eq!(
        host.runtime.complete_effect(
            host.handle,
            list,
            EffectResult::Http(host.enrolled.devices("active"))
        ),
        Err(Error::UnknownEffect)
    );
    // The second retry comes later than the first.
    host.advance(2 * FIRST_RETRY_MS - 1);
    host.quiet();
    host.advance(1);
    host.unlock_device();
    // A server error on the domain key fails the pass as well.
    let domain = host.request(&http::domain_key());
    host.answer(
        domain,
        HttpAnswer::Response {
            status: 503,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    host.reaches(SyncStatus::Waiting);
    // A request of the host does not wait for the timer.
    let ticket = host.unlock();
    let list = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    host.answer(list, host.enrolled.devices("active"));
    let envelope = host.request(&host.enrolled.envelope_request());
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    // The timer of the failed pass is gone: its third retry would come
    // twenty seconds after the failure. The next round is not due by then.
    host.advance(4 * FIRST_RETRY_MS);
    host.quiet();
    host.close();
}

#[test]
fn a_refused_token_stops_the_unlock_until_the_host_asks_again() {
    let mut host = Host::joined();
    host.unlock_with_key();
    let list = host.request(&http::list_devices());
    host.answer(
        list,
        HttpAnswer::Response {
            status: 401,
            body: b"{}".to_vec(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    host.reaches(SyncStatus::NotSignedIn);
    // Nothing is retried by itself.
    host.advance(10 * EFFECT_TIMEOUT_MS);
    host.quiet();
    // The host signed in again and asks: the same unlock runs a new pass
    // with the key it has.
    let ticket = host.unlock();
    let list = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    host.answer(list, host.enrolled.devices("active"));
    let envelope = host.request(&host.enrolled.envelope_request());
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    host.close();
}

#[test]
fn a_device_that_the_service_revoked_must_join_again() {
    let mut host = Host::joined();
    host.unlock_with_key();
    let list = host.request(&http::list_devices());
    host.answer(list, host.enrolled.devices("revoked"));
    host.reaches(SyncStatus::NeedsJoin);
    host.advance(10 * EFFECT_TIMEOUT_MS);
    host.quiet();
    // The store recorded it: there is nothing to unlock any more, also
    // after a new mount.
    let ticket = host.unlock();
    host.started(ticket, UnlockStart::NotEnrolled);
    host.quiet();
    let account = host.close();
    let runtime = Runtime::new();
    let handle = runtime.open(account.config()).unwrap();
    let store = match next(&runtime, handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    let ticket = runtime.submit(handle, Work::Unlock { store }).unwrap();
    match next(&runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Unlock(UnlockStart::NotEnrolled),
        } => assert_eq!(answered, ticket),
        other => panic!("{other:?}"),
    }
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

#[test]
fn an_unlock_ends_with_the_mount_and_its_effects_are_never_answered() {
    let mut host = Host::joined();
    host.unlock_with_key();
    let list = host.request(&http::list_devices());
    host.reaches(SyncStatus::Unlocking);
    // The request waits and a retry timer could run: neither holds the
    // close back.
    host.runtime.begin_close(host.handle, None).unwrap();
    let closed = host
        .runtime
        .join_close(host.handle, Some(WAIT))
        .unwrap()
        .unwrap();
    assert_eq!(closed.report, CloseReport::Clean);
    assert_only_the_end(&closed);
    assert_eq!(
        host.runtime.complete_effect(
            host.handle,
            list,
            EffectResult::Http(HttpAnswer::NoResponse)
        ),
        Err(Error::InvalidHandle)
    );
    assert_no_key_on_disk(&host.account);

    // A new mount unlocks from the beginning: nothing of the keys was kept.
    let handle = host.runtime.open(host.account.config()).unwrap();
    host.handle = handle;
    host.store = match next(&host.runtime, handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    host.statuses.clear();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    host.close();
}

#[test]
fn a_domain_key_that_the_service_does_not_have_is_created_once() {
    let missing = || HttpAnswer::Response {
        status: 404,
        body: Vec::new(),
        date: Vec::new(),
        retry_after: Vec::new(),
    };
    // What the create carries: the envelope of the new key, as JSON.
    let created = |host: &mut Host| -> (EffectToken, Vec<u8>) {
        match host.event() {
            Event::Effect {
                token,
                effect: Effect::Http(request),
            } => {
                assert_eq!(request.method, Method::Put);
                assert_eq!(request.path, "/keys/v1/domains/phi");
                // The key service takes JSON.
                let Some(http::Body::Json(body)) = request.body else {
                    panic!("{:?}", request.body)
                };
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let envelope = base64::engine::general_purpose::STANDARD
                    .decode(body["domain_key_envelope"].as_str().unwrap())
                    .unwrap();
                assert_eq!(body.as_object().unwrap().len(), 1);
                (token, envelope)
            }
            other => panic!("{other:?}"),
        }
    };

    // The create is applied: the key is read again and unlocks.
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let read = host.request(&http::domain_key());
    host.answer(read, missing());
    let (put, envelope) = created(&mut host);
    assert_ne!(envelope, host.enrolled.0.domain_envelope);
    host.answer(
        put,
        HttpAnswer::Response {
            status: 201,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    let read = host.request(&http::domain_key());
    host.answer(read, ok(Joined::domain_key_body(&envelope)));
    host.resolve();
    host.first_round();
    host.quiet();
    host.close();

    // Another device created it first: the create is lost, and the key of
    // the winner is read and unlocks.
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let read = host.request(&http::domain_key());
    host.answer(read, missing());
    let (put, _) = created(&mut host);
    host.answer(
        put,
        HttpAnswer::Response {
            status: 409,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    let read = host.request(&http::domain_key());
    host.answer(read, host.enrolled.domain_key());
    host.resolve();
    host.first_round();

    // A key that is still missing after the create is not created again in
    // the same pass: the pass fails.
    let mut again = Host::joined();
    again.unlock_with_key();
    again.unlock_device();
    let read = again.request(&http::domain_key());
    again.answer(read, missing());
    let (put, _) = created(&mut again);
    again.answer(
        put,
        HttpAnswer::Response {
            status: 201,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    let read = again.request(&http::domain_key());
    again.answer(read, missing());
    again.reaches(SyncStatus::Waiting);
    again.quiet();
    again.close();
    host.close();
}

#[test]
fn the_latest_status_that_nobody_took_is_handed_over_at_close() {
    let mut host = Host::joined();
    host.unlock_with_key();
    let list = host.request(&http::list_devices());
    host.answer(list, HttpAnswer::NoResponse);
    // The host does not poll any more. An accepted answer runs before the
    // close, and the status and the report that it led to are among what
    // the close hands over, before `Closed`, which is the last event.
    let closed = close(&host.runtime, host.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    assert!(
        matches!(
            closed.undelivered.as_slice(),
            [
                Event::Sync(SyncStatus::Waiting),
                Event::SyncReport(SyncReport {
                    problem: Some(SyncProblem::Offline),
                    round_running: false,
                    ..
                }),
                Event::Closed {
                    report: CloseReport::Clean,
                    error: None
                }
            ]
        ),
        "{:?}",
        closed.undelivered
    );
}

#[test]
fn one_told_revision_at_most_waits_for_a_host_that_does_not_poll() {
    // A host that polls: the revision that a pass without an answer leaves.
    let mut host = Host::told_at_mount();
    host.unlock_with_key();
    let list = host.request(&http::list_devices());
    host.answer(list, HttpAnswer::NoResponse);
    host.reaches(SyncStatus::Waiting);
    let left = host.view_revision();
    assert!(host.told.is_some_and(|told| told == left));
    host.close();

    // A host that takes nothing after the device key. The request for the
    // device list is the next effect of the mount; the host answers it
    // without taking its event, as soon as the worker has asked.
    let mut host = Host::joined();
    let ticket = host.unlock();
    let key = host.key_effect();
    host.started(ticket, UnlockStart::Started);
    host.give_key(key);
    let list = EffectToken {
        serial: key.serial + 1,
        ..key
    };
    loop {
        match host.runtime.complete_effect(
            host.handle,
            list,
            EffectResult::Http(HttpAnswer::NoResponse),
        ) {
            Ok(()) => break,
            Err(Error::UnknownEffect) => std::thread::sleep(Duration::from_millis(1)),
            Err(other) => panic!("{other:?}"),
        }
    }
    // The startup told a revision before the request and another when the
    // pass had failed. The second took the place of the first: the close,
    // which runs after the accepted answer, hands over one, the later.
    let closed = super::close(&host.runtime, host.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    let told: Vec<StoreRevision> = closed
        .undelivered
        .iter()
        .filter_map(|event| match event {
            Event::Changed { revision, families } if families.is_empty() => Some(*revision),
            _ => None,
        })
        .collect();
    assert_eq!(told, [left]);
}

#[test]
fn a_request_that_is_withdrawn_before_the_host_took_it_is_not_delivered() {
    let mut host = Host::joined();
    host.unlock_with_key();
    // The key is an accepted answer, so it runs before the close: the
    // request for the device list is queued, and the host never takes it.
    // The close ends the unlock and withdraws the request. An effect whose
    // token is dead is not handed over.
    let closed = close(&host.runtime, host.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    assert!(
        closed
            .undelivered
            .iter()
            .all(|event| !matches!(event, Event::Effect { .. })),
        "{:?}",
        closed.undelivered
    );
    assert!(matches!(
        closed.undelivered.last(),
        Some(Event::Closed {
            report: CloseReport::Clean,
            error: None
        })
    ));
}

#[test]
fn the_profiles_are_resolved_from_the_native_list_and_the_accounts_profile_keys() {
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());

    // First the native Profile list, for the maintenance. An answer of the
    // service does not answer it, and a list does not answer a request.
    let list = host.profiles_effect();
    host.reaches(SyncStatus::Resolving);
    assert_eq!(
        host.runtime.complete_effect(
            host.handle,
            list,
            EffectResult::Http(HttpAnswer::NoResponse)
        ),
        Err(Error::WrongEffectResult)
    );
    host.quiet();
    host.give_profiles(list);
    // The review asks for the list again: its evidence is its own.
    let list = host.profiles_effect();
    host.give_profiles(list);
    // Then the account's Profile list, then the key of the one Profile that
    // the native Profile is mapped to. The paths are the Store's.
    let registry = host.request(&profile_list_request());
    assert_eq!(
        host.runtime
            .complete_effect(host.handle, registry, EffectResult::Profiles(None)),
        Err(Error::WrongEffectResult)
    );
    host.quiet();
    host.answer(registry, ok(host.enrolled.0.profile_list()));
    let key = host.request(&profile_key_request());
    host.quiet();
    host.answer(key, ok(host.enrolled.0.profile_key()));
    host.reaches_ready();
    assert_eq!(
        host.statuses,
        [
            SyncStatus::Unlocking,
            SyncStatus::Resolving,
            SyncStatus::Ready
        ]
    );
    // The startup asks nothing more: the rounds follow, on the Store's
    // schedule. A new request of the host starts a new pass with the key
    // that is held.
    host.first_round();
    host.quiet();
    let ticket = host.unlock();
    let devices = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    host.answer(devices, host.enrolled.devices("active"));
    let envelope = host.request(&host.enrolled.envelope_request());
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    // The first round replayed the account, so this pass also discovers the
    // account's Profiles.
    host.resolve_after_replay();
    // The Store asks for a round with the new pass: it starts at once and
    // pulls from where the first one ended.
    let pull = host.round_starts(b"m1", BIRTHDAY);
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.quiet();
    let account = host.close();
    assert_no_key_on_disk(&account);
}

#[test]
fn a_request_during_the_resolution_runs_one_more_pass_after_it() {
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    let list = host.profiles_effect();
    host.reaches(SyncStatus::Resolving);
    // Three requests while the Profiles are resolved are one demand.
    for _ in 0..3 {
        let ticket = host.unlock();
        host.started(ticket, UnlockStart::Started);
    }
    host.quiet();
    host.give_profiles(list);
    let list = host.profiles_effect();
    host.give_profiles(list);
    let registry = host.request(&profile_list_request());
    host.answer(registry, ok(host.enrolled.0.profile_list()));
    let key = host.request(&profile_key_request());
    host.answer(key, ok(host.enrolled.0.profile_key()));
    // The resolution ended, and the demand starts one new pass at once.
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    host.quiet();
    assert_eq!(
        host.statuses.last(),
        Some(&SyncStatus::Ready),
        "{:?}",
        host.statuses
    );
    assert_eq!(
        host.statuses
            .iter()
            .filter(|status| **status == SyncStatus::Resolving)
            .count(),
        2,
        "{:?}",
        host.statuses
    );
    host.close();
}

#[test]
fn a_native_list_that_cannot_be_read_leaves_the_startup_resolving() {
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    let list = host.profiles_effect();
    host.reaches(SyncStatus::Resolving);
    host.runtime
        .complete_effect(host.handle, list, EffectResult::Profiles(None))
        .unwrap();
    // No pass runs without a list, and nothing asks for it again yet.
    host.quiet();
    host.advance(10 * EFFECT_TIMEOUT_MS);
    host.quiet();
    assert_eq!(
        host.statuses,
        [SyncStatus::Unlocking, SyncStatus::Resolving]
    );
    host.close();
}

#[test]
fn a_review_without_answers_ends_at_the_stores_deadline_and_the_startup_is_ready() {
    // The account's Profile list has no answer.
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    let list = host.profiles_effect();
    host.reaches(SyncStatus::Resolving);
    host.give_profiles(list);
    let list = host.profiles_effect();
    host.give_profiles(list);
    let registry = host.request(&profile_list_request());
    host.answer(registry, HttpAnswer::NoResponse);
    host.quiet();
    host.advance(EFFECT_TIMEOUT_MS - 1);
    host.quiet();
    // The Store ends the review. The pass failed, and the startup is ready
    // all the same: the Profile stays held by its own gate.
    host.advance(1);
    host.reaches_ready();
    host.first_round();
    host.quiet();
    host.close();

    // The key of the Profile has no answer: the host never answers.
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    let list = host.profiles_effect();
    host.reaches(SyncStatus::Resolving);
    host.give_profiles(list);
    let list = host.profiles_effect();
    host.give_profiles(list);
    let registry = host.request(&profile_list_request());
    host.answer(registry, ok(host.enrolled.0.profile_list()));
    let key = host.request(&profile_key_request());
    host.advance(EFFECT_TIMEOUT_MS - 1);
    host.quiet();
    host.advance(1);
    host.reaches_ready();
    // The read was given up with its review: its token is dead.
    assert_eq!(
        host.runtime.complete_effect(
            host.handle,
            key,
            EffectResult::Http(ok(host.enrolled.0.profile_key()))
        ),
        Err(Error::UnknownEffect)
    );
    host.first_round();
    host.close();

    // A server error on the list ends the review at once.
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    let list = host.profiles_effect();
    host.reaches(SyncStatus::Resolving);
    host.give_profiles(list);
    let list = host.profiles_effect();
    host.give_profiles(list);
    let registry = host.request(&profile_list_request());
    host.answer(
        registry,
        HttpAnswer::Response {
            status: 503,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    host.reaches_ready();
    host.first_round();
    host.close();
}

#[test]
fn a_token_that_the_service_refuses_during_the_resolution_stops_the_startup() {
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    let list = host.profiles_effect();
    host.reaches(SyncStatus::Resolving);
    host.give_profiles(list);
    let list = host.profiles_effect();
    host.give_profiles(list);
    let registry = host.request(&profile_list_request());
    host.answer(
        registry,
        HttpAnswer::Response {
            status: 401,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    // The Store withdrew the device authorization, and with it the startup.
    host.reaches(SyncStatus::Stopped);
    host.advance(10 * EFFECT_TIMEOUT_MS);
    host.quiet();
    // A new request starts over, with a new read of the device key.
    host.unlock_with_key();
    let devices = host.request(&http::list_devices());
    host.answer(
        devices,
        HttpAnswer::Response {
            status: 401,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    host.reaches(SyncStatus::NotSignedIn);
    host.close();
}

impl Host {
    /// The view revision of the store, as a read of this moment sees it.
    /// What arrives before the answer is kept for the reader of the next
    /// event.
    fn view_revision(&mut self) -> StoreRevision {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Profiles))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => return snapshot.revision,
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { revision, families } if families.is_empty() => {
                    self.tells(revision);
                }
                other => self.held.push_back(other),
            }
        }
    }

    /// Keeps a revision that a step told without a family. Each one is later
    /// than the one before it: a revision is told once.
    fn tells(&mut self, revision: StoreRevision) {
        assert!(
            self.told < Some(revision),
            "{revision:?} after {:?}",
            self.told
        );
        self.told = Some(revision);
    }

    /// Whether the host was told the view revision of the store before the
    /// event that it took last. What is told after that event is too late
    /// for it: the host is asked for something and knows the revision.
    fn knew_the_revision(&mut self) -> bool {
        let told = self.told;
        told == Some(self.view_revision())
    }

    /// Whether the host was told the view revision that the store has now,
    /// which is the one that its next command is checked against. What
    /// arrives until the read is answered counts: the startup rests.
    fn knows_the_revision(&mut self) -> bool {
        let now = self.view_revision();
        self.told == Some(now)
    }

    /// A joined account that is mounted again, with the revision that the
    /// mount told.
    fn told_at_mount() -> Self {
        let mut host = Host::joined();
        host.told = Some(host.view_revision());
        host
    }
}

#[test]
fn the_startup_tells_the_revision_that_each_of_its_steps_leaves() {
    // The steps of the startup change no family and advance the view. When
    // the host is asked for something, it was told already the revision that
    // a command of this moment is checked against; and when the startup
    // rests, it is told what the last steps left.
    let mut host = Host::told_at_mount();
    let ticket = host.unlock();
    let key = host.key_effect();
    assert!(host.knew_the_revision());
    host.started(ticket, UnlockStart::Started);
    host.give_key(key);
    let list = host.request(&http::list_devices());
    assert!(host.knew_the_revision());
    host.answer(list, host.enrolled.devices("active"));
    let request = host.enrolled.envelope_request();
    let envelope = host.request(&request);
    assert!(host.knew_the_revision());
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::domain_key());
    assert!(host.knew_the_revision());
    host.answer(domain, host.enrolled.domain_key());
    // The native list for the maintenance and for the review, the account's
    // Profile list, and the key of its Profile.
    for _ in 0..2 {
        let list = host.profiles_effect();
        assert!(host.knew_the_revision());
        host.give_profiles(list);
    }
    let registry = host.request(&profile_list_request());
    assert!(host.knew_the_revision());
    host.answer(registry, ok(host.enrolled.0.profile_list()));
    let key = host.request(&profile_key_request());
    assert!(host.knew_the_revision());
    host.answer(key, ok(host.enrolled.0.profile_key()));
    // The pass ends. The first round starts at once, with its own
    // announcements, so the mount is closed without looking further.
    host.reaches_ready();
    assert!(host.knows_the_revision());
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);

    // A pass that fails leaves a revision, and so does the retry that a
    // timer starts and a token that the service refuses.
    let mut host = Host::told_at_mount();
    host.unlock_with_key();
    let list = host.request(&http::list_devices());
    host.answer(list, HttpAnswer::NoResponse);
    host.reaches(SyncStatus::Waiting);
    assert!(host.knows_the_revision());
    host.advance(FIRST_RETRY_MS);
    let list = host.request(&http::list_devices());
    assert!(host.knew_the_revision());
    host.answer(
        list,
        HttpAnswer::Response {
            status: 401,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    host.reaches(SyncStatus::NotSignedIn);
    assert!(host.knows_the_revision());
    host.close();

    // A token that the service refuses during the resolution withdraws the
    // startup in the Store: the host is told the revision that this left.
    let mut host = Host::told_at_mount();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    let list = host.profiles_effect();
    host.give_profiles(list);
    let list = host.profiles_effect();
    host.give_profiles(list);
    let registry = host.request(&profile_list_request());
    host.answer(
        registry,
        HttpAnswer::Response {
            status: 401,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
    );
    host.reaches(SyncStatus::Stopped);
    assert!(host.knows_the_revision());
    host.close();

    // A host without the device key ends the startup, and no step follows
    // that could tell what this left.
    let mut host = Host::told_at_mount();
    let ticket = host.unlock();
    let key = host.key_effect();
    host.started(ticket, UnlockStart::Started);
    host.runtime
        .complete_effect(host.handle, key, EffectResult::DeviceKeyMissing)
        .unwrap();
    host.reaches(SyncStatus::DeviceKeyMissing);
    assert!(host.knows_the_revision());
    host.close();
}

/// With the key state of this device's envelope, a `phi` key that the
/// service does not have is created only on the conditional route bound to
/// it, as the Mac client at `3d5863f2` does; a 404 (an instance without the
/// route) and `key_state_changed` write nothing, nothing falls back to the
/// unconditional create, and the pass waits for its retry. Without a key
/// state the create is unconditional, and the read after this startup's
/// own create is no evidence: nothing is named from it.
#[test]
fn a_domain_key_is_created_bound_to_the_key_state_of_this_device() {
    const STATE: &str = "0e5c8a52-4b1d-4c7e-9a3f-2d6b8c1e7f40";
    let answered = |status: u16, body: &[u8]| HttpAnswer::Response {
        status,
        body: body.to_vec(),
        date: Vec::new(),
        retry_after: Vec::new(),
    };
    // The startup's create: its path, and the envelope that it carries.
    let created = |host: &mut Host| -> (EffectToken, String, Vec<u8>) {
        match host.event() {
            Event::Effect {
                token,
                effect: Effect::Http(request),
            } => {
                assert_eq!(request.method, Method::Put);
                let Some(http::Body::Json(body)) = request.body else {
                    panic!("{:?}", request.body)
                };
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body.as_object().unwrap().len(), 1);
                let envelope = base64::engine::general_purpose::STANDARD
                    .decode(body["domain_key_envelope"].as_str().unwrap())
                    .unwrap();
                (token, request.path, envelope)
            }
            other => panic!("{other:?}"),
        }
    };
    let key_body = |envelope: &[u8], key: &str| {
        let mut body: serde_json::Value =
            serde_json::from_slice(&Joined::domain_key_body(envelope)).unwrap();
        body["key_state_id"] = key.into();
        body["account_key_state_id"] = STATE.into();
        ok(serde_json::to_vec(&body).unwrap())
    };
    let bound = format!("/keys/v1/key-states/{STATE}/domains/phi");

    for (status, body) in [
        (201, &b""[..]),
        (404, &br#"{"message":"Not Found"}"#[..]),
        (409, &br#"{"code":"key_state_changed","message":"no"}"#[..]),
    ] {
        let mut host = Host::joined();
        host.unlock_with_key();
        let list = host.request(&http::list_devices());
        host.answer(list, host.enrolled.devices("active"));
        let envelope = host.request(&host.enrolled.envelope_request());
        let mut named: serde_json::Value = match host.enrolled.device_envelope() {
            HttpAnswer::Response { body, .. } => serde_json::from_slice(&body).unwrap(),
            other => panic!("{other:?}"),
        };
        named["key_state_id"] = STATE.into();
        host.answer(envelope, ok(serde_json::to_vec(&named).unwrap()));
        let read = host.request(&http::domain_key());
        host.answer(read, answered(404, b""));
        let (put, path, envelope) = created(&mut host);
        assert_eq!(path, bound);
        host.answer(put, answered(status, body));
        if status == 201 {
            let read = host.request(&http::domain_key());
            host.answer(read, key_body(&envelope, STATE));
            host.resolve();
            host.first_round();
        } else {
            host.reaches(SyncStatus::Waiting);
        }
        host.quiet();
        host.close();
    }

    // No key state: the unconditional create, and the read after it names
    // nothing although it carries the account's key state.
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let read = host.request(&http::domain_key());
    host.answer(read, answered(404, b""));
    let (put, path, envelope) = created(&mut host);
    assert_eq!(path, "/keys/v1/domains/phi");
    host.answer(put, answered(201, b""));
    let read = host.request(&http::domain_key());
    host.answer(read, key_body(&envelope, ""));
    host.resolve();
    host.first_round();
    host.quiet();
    host.close();
}

/// Waits, without polling, until `done` holds for the mount's shared state.
fn until_shared(host: &Host, done: impl Fn(&Shared) -> bool) {
    let mount = host.runtime.mount(host.handle).unwrap();
    let deadline = Instant::now() + WAIT;
    while !done(&mount.guard()) {
        assert!(Instant::now() < deadline, "the mount did not get there");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Every event that a host polls from now until the poll comes back empty.
fn polled_to_the_end(runtime: &Runtime, handle: Handle) -> Vec<Event> {
    let mut events = Vec::new();
    while let Some(event) = runtime.poll(handle, Some(WAIT)).unwrap() {
        events.push(event);
    }
    events
}

#[test]
fn a_status_and_a_report_that_no_poll_took_come_before_closed_and_nothing_follows_it() {
    let host = Host::joined();
    host.runtime
        .submit(host.handle, Work::Unlock { store: host.store })
        .unwrap();
    // The unlock announces its status; the host has not polled it yet.
    until_shared(&host, |shared| {
        shared.status.is_some() && shared.sync_report.is_some()
    });
    host.runtime.begin_close(host.handle, None).unwrap();
    until_shared(&host, |shared| shared.report.is_some());
    let events = polled_to_the_end(&host.runtime, host.handle);
    let closed = events
        .iter()
        .position(|event| matches!(event, Event::Closed { .. }))
        .expect("no Closed event");
    assert_eq!(closed, events.len() - 1, "{events:?}");
    assert!(
        events[..closed]
            .iter()
            .any(|event| matches!(event, Event::Sync(_))),
        "{events:?}"
    );
    assert!(
        events[..closed]
            .iter()
            .any(|event| matches!(event, Event::SyncReport(_))),
        "{events:?}"
    );
    assert!(matches!(
        events[closed],
        Event::Closed {
            report: CloseReport::Clean,
            error: None
        }
    ));
    // The joined handle hands over nothing more.
    let closed = host
        .runtime
        .join_close(host.handle, Some(WAIT))
        .unwrap()
        .unwrap();
    assert!(closed.undelivered.is_empty(), "{:?}", closed.undelivered);
}

#[test]
fn a_close_with_nothing_pending_ends_with_closed() {
    let mut host = Host::joined();
    host.quiet();
    host.runtime.begin_close(host.handle, None).unwrap();
    until_shared(&host, |shared| shared.report.is_some());
    let events = polled_to_the_end(&host.runtime, host.handle);
    let last = events.last().expect("no event");
    assert!(
        matches!(
            last,
            Event::Closed {
                report: CloseReport::Clean,
                error: None
            }
        ),
        "{events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::Closed { .. }))
            .count(),
        1
    );
    assert!(
        host.runtime
            .poll(host.handle, Some(WAIT))
            .unwrap()
            .is_none()
    );
}
