//! The pulling half of a round through the runtime, with the synthetic host
//! of the unlock witnesses: it answers the native Profile list and the pulls
//! as a service would. Nothing here reaches a network.
use super::*;
use phi_core::commands::{CreateSpace, EditSpace};
use phi_core::wire::{EntityKind, Message, PhiEntity, SettingValue};
use phi_store::data::read::{Content, Snapshot};

#[path = "native_profiles_tests.rs"]
mod native_profiles;
#[path = "pin_scope_round_tests.rs"]
mod pin_scope;
#[path = "retention_tests.rs"]
mod retention;
#[path = "invalidation_stream_tests.rs"]
mod stream;
#[path = "sync_report_tests.rs"]
mod sync_report;

/// The Store's fallback poll, the window in which its scheduler gathers
/// demand, and the least time that a 429 or a 503 holds the rounds back.
const POLL_MS: u64 = 60_000;
const COALESCE_MS: u64 = 250;
const LEAST_DEFERRAL_MS: u64 = 5_000;

fn status(status: u16) -> HttpAnswer {
    HttpAnswer::Response {
        status,
        body: Vec::new(),
        date: Vec::new(),
        retry_after: Vec::new(),
    }
}

/// The names of the Spaces that the service holds for the account.
fn service_spaces(service: &Rc<RefCell<Service>>) -> Vec<String> {
    let mut names: Vec<String> = service
        .borrow()
        .entities(commits::Kind::Space)
        .into_iter()
        .map(|entity| match entity.kind {
            Some(EntityKind::Space(space)) => space.name.unwrap_or_default().str().to_owned(),
            other => panic!("{other:?}"),
        })
        .collect();
    names.sort();
    names
}

/// Another device of the account renames the Space with this name on the
/// service, with an edit stamp of its own clock.
fn peer_renames(service: &Rc<RefCell<Service>>, from: &str, to: &str, stamp: i64) {
    let key = phi_core::keys::SymmetricKey::from_bytes(&joined_account::DOMAIN_KEY).unwrap();
    let mut service = service.borrow_mut();
    let (row, mut entity) = service
        .rows
        .values()
        .filter(|row| row.kind == commits::Kind::Space && !row.deleted)
        .map(|row| {
            let sealed = commits::encrypted_payload(&row.specifics).unwrap();
            let plain = phi_core::keys::open_symmetric(sealed, &key).unwrap();
            (row.clone(), PhiEntity::decode(plain.expose()).unwrap())
        })
        .find(|(_, entity)| {
            matches!(&entity.kind, Some(EntityKind::Space(space))
                if space.name.as_ref().is_some_and(|name| name.str() == from))
        })
        .unwrap();
    let Some(EntityKind::Space(space)) = &mut entity.kind else {
        panic!()
    };
    space.name = Some(SettingValue::string(to, stamp));
    let sealed = phi_core::keys::seal_symmetric(&entity.encode(), &key).unwrap();
    let specifics = commits::specifics(&sealed).unwrap();
    let request = commits::Request::new(
        &[commits::Entry {
            kind: commits::Kind::Space,
            tag: &row.tag,
            server_id: Some(&row.id),
            base_version: row.version as i64,
            specifics: Some(&specifics),
            deleted: false,
        }],
        BIRTHDAY,
        "peer-device",
    )
    .unwrap();
    service.commit("peer-device", request.body());
    assert_eq!(service.deliveries.last().unwrap().replies[0].code, 1);
}

/// The answers of the service model to a commit: 1 is accepted, 2 is a
/// conflict with what the service holds.
const ACCEPTED: u64 = 1;
const CONFLICT: u64 = 2;

impl Host {
    /// A joined account whose startup is ready. The first round is about to
    /// ask for the native Profile list.
    fn ready() -> Self {
        Self::ready_on(Rc::default(), DEVICE_KEY)
    }

    /// A device of the account of `service` whose startup is ready.
    fn ready_on(service: Rc<RefCell<Service>>, device_key: [u8; 32]) -> Self {
        let mut host = Host::joined_to(service, device_key);
        host.unlock_with_key();
        host.unlock_device();
        let domain = host.request(&http::domain_key());
        host.answer(domain, host.enrolled.domain_key());
        host.resolve();
        host
    }

    fn snapshot(&mut self, family: Family) -> Snapshot {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(family))
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Snapshot(snapshot),
            } => {
                assert_eq!(answered, ticket);
                *snapshot
            }
            other => panic!("{other:?}"),
        }
    }

    /// The names of the Spaces of the strip, in its order.
    fn spaces(&mut self) -> Vec<String> {
        match self.snapshot(Family::Spaces).content {
            Content::Spaces { strip, .. } => strip.into_iter().map(|space| space.name).collect(),
            other => panic!("{other:?}"),
        }
    }

    /// Sends a command and takes its outcome. What it changed is announced
    /// first.
    fn execute(&mut self, command: Command) -> Outcome {
        self.next_receipt += 1;
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Execute(Box::new(Request {
                    operation: operation(self.next_receipt),
                    store: self.store,
                    expected_revision: None,
                    command,
                })),
            )
            .unwrap();
        loop {
            match self.event() {
                Event::Changed { .. } => {}
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Outcome(outcome),
                } => {
                    assert_eq!(answered, ticket);
                    return outcome;
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Deletes a Space of this device: the host observes it and takes its
    /// windows off, and the rows go.
    fn delete_space(&mut self, space: &LocalSpaceId) {
        self.next_receipt += 1;
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::DeleteSpace {
                    operation: operation(self.next_receipt),
                    store: self.store,
                    space: space.clone(),
                },
            )
            .unwrap();
        loop {
            match self.event() {
                Event::Changed { .. } => {}
                Event::Effect {
                    token,
                    effect: Effect::ObserveSpace { space: asked },
                } => {
                    assert_eq!(&asked, space);
                    self.observed(token, &asked, false);
                }
                Event::Effect {
                    token,
                    effect: Effect::HideSpace { .. },
                } => self.hidden(token, HideOutcome::Hidden),
                Event::Completed {
                    ticket: answered,
                    completion: Completion::SpaceDeletion(SpaceDeletion::Deleted(_)),
                } => {
                    assert_eq!(answered, ticket);
                    return;
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Answers an `ObserveSpace`: the Space is a window target.
    fn observed(&self, token: EffectToken, space: &LocalSpaceId, importing: bool) {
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

    /// Answers a `HideSpace`.
    fn hidden(&self, token: EffectToken, outcome: HideOutcome) {
        self.runtime
            .complete_effect(self.handle, token, EffectResult::SpaceHidden(outcome))
            .unwrap();
    }

    /// The local ID of the Space of the strip with this name.
    fn space_named(&mut self, name: &str) -> LocalSpaceId {
        match self.snapshot(Family::Spaces).content {
            Content::Spaces { strip, .. } => {
                strip
                    .into_iter()
                    .find(|space| space.name == name)
                    .unwrap_or_else(|| panic!("no Space {name}"))
                    .id
            }
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event asks whether this Space is a window target.
    fn observe_effect(&mut self, space: &LocalSpaceId) -> EffectToken {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::ObserveSpace { space: asked },
            } => {
                assert_eq!(&asked, space);
                token
            }
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event asks the host to take the windows off this
    /// Space of the default Profile, or what an earlier hide did.
    fn hide_effect(&mut self, space: &LocalSpaceId, lookup: bool) -> (EffectToken, OperationId) {
        match self.event() {
            Event::Effect {
                token,
                effect:
                    Effect::HideSpace {
                        operation,
                        space: asked,
                        profile,
                        lookup: asked_again,
                    },
            } => {
                assert_eq!((&asked, &profile), (space, &default_profile()));
                assert_eq!(asked_again, lookup);
                (token, operation)
            }
            other => panic!("{other:?}"),
        }
    }

    /// Asks for a round.
    fn request_round(&mut self, demand: SyncDemand) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand,
                },
            )
            .unwrap()
    }

    /// The next ordered event answers a request for a round.
    fn requested(&mut self, ticket: Ticket, expected: SyncRequest) {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Sync(request),
            } => assert_eq!((answered, request), (ticket, expected)),
            other => panic!("{other:?}"),
        }
    }

    /// Renames the default Space of this device.
    fn rename_default_space(&mut self, name: &str) {
        assert!(matches!(
            self.execute(Command::EditSpace(EditSpace {
                id: default_space(),
                name: Some(name.into()),
                color_hex: None,
                icon_name: None,
            })),
            Outcome::Changed(_)
        ));
    }

    /// Answers one command of the sync protocol through the service model
    /// and names it: `pull`, or `commit` with the kind of each entity and
    /// the service's answer for it.
    fn serve(&mut self, token: EffectToken, request: http::Request) -> String {
        assert_eq!(request.method, Method::Post);
        let Some(http::Body::Octets(body)) = request.body else {
            panic!("{:?}", request.body)
        };
        let device = self.enrolled.0.device_id();
        let (name, answer) = match commits::Request::restore(&body) {
            Ok(commit) => {
                let answer = self.service.borrow_mut().commit(&device, &body);
                let service = self.service.borrow();
                let replies = &service.deliveries.last().unwrap().replies;
                let entities: Vec<String> = commit
                    .entries()
                    .iter()
                    .zip(replies)
                    .map(|(entry, reply)| format!("{:?} {}", entry.kind, reply.code))
                    .collect();
                (format!("commit {}", entities.join(", ")), answer)
            }
            Err(_) => ("pull".to_owned(), self.service.borrow().pull(&body, 100)),
        };
        self.answer(
            token,
            HttpAnswer::Response {
                status: 200,
                body: answer,
                date: self.date.clone(),
                retry_after: Vec::new(),
            },
        );
        name
    }

    /// Answers everything that the rounds ask for through the service
    /// model, until the worker rests (`Rest`), and tells the commands of the
    /// sync protocol in their order.
    fn sync(&mut self) -> Vec<String> {
        let mut commands = Vec::new();
        let mut rest = Rest::default();
        loop {
            let event = match self.held.pop_front() {
                Some(event) => Some(event),
                None => rest.next(&self.runtime, self.handle, self.store),
            };
            match event {
                None => return commands,
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { .. }) => {}
                Some(Event::PinScopeApplied {
                    operation,
                    revision,
                }) => self.applied.push((operation, revision)),
                Some(Event::Effect {
                    token,
                    effect: Effect::ObserveProfiles,
                }) => {
                    self.admitted = true;
                    self.give_profiles(token);
                }
                Some(Event::Effect {
                    token,
                    effect: Effect::Http(request),
                }) => commands.push(self.serve(token, request)),
                Some(other) => panic!("{other:?}"),
            }
        }
    }

    /// The first part of a round against the service model: the native
    /// Profile list, and the pull that the service answers.
    fn pulls_from_the_service(&mut self) {
        let list = self.profiles_effect();
        self.give_profiles(list);
        if !std::mem::replace(&mut self.admitted, true) {
            self.changed();
        }
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::Http(request),
            } => assert_eq!(self.serve(token, request), "pull"),
            other => panic!("{other:?}"),
        }
        self.changed();
    }

    /// A late answer to an effect that the core gave up names nothing.
    fn assert_dead(&self, token: EffectToken, result: EffectResult) {
        assert_eq!(
            self.runtime.complete_effect(self.handle, token, result),
            Err(Error::UnknownEffect)
        );
    }

    /// Nothing happens until the Store's next poll, and then the Store
    /// gathers demand for its window before the round starts. `since` is the
    /// time on the worker's clock from which the poll counts.
    fn idle_until_the_poll(&mut self, since: u64) {
        let now = self.clock.load(Ordering::SeqCst);
        let poll = since + POLL_MS;
        assert!(now < poll, "{now} {poll}");
        self.advance(poll - now - 1);
        self.quiet();
        self.advance(1);
        self.quiet();
        self.advance(COALESCE_MS - 1);
        self.quiet();
        self.advance(1);
    }
}

#[test]
fn a_ready_account_pulls_the_accounts_changes_by_itself() {
    let mut host = Host::ready();
    // The round asks for the native Profile list anew, and nothing moves
    // before the host answers.
    let list = host.profiles_effect();
    let before = host.spaces();
    let revision = host.snapshot(Family::Spaces).revision;
    host.quiet();
    host.give_profiles(list);
    // The Store admits the round. The first admission of an enrollment
    // initializes the roles of the account, and the host is told.
    let initialized = host.changed();
    host.admitted = true;
    assert!(initialized > revision);
    // Then the first page, from the beginning: a command of the sync
    // protocol under this device's ID, as raw bytes.
    let pull = host.request(&http::Request {
        method: Method::Post,
        path: format!(
            "/chromium-sync/phi/command/?client_id={}",
            host.enrolled.0.device_id()
        ),
        body: Some(http::Body::Octets(updates::request(b"", "").unwrap())),
    });
    // A list does not answer a pull.
    assert_eq!(
        host.runtime
            .complete_effect(host.handle, pull, EffectResult::Profiles(Some(natives()))),
        Err(Error::WrongEffectResult)
    );
    host.quiet();
    assert_eq!(host.spaces(), before);

    // The page brings a Space of the account's Profile, and more follows.
    // The host is told that the view advanced before the next page is asked.
    host.answer(
        pull,
        page(
            b"first",
            true,
            &[arrival(1, &remote_space("remote-space", "Remote"))],
        ),
    );
    let landed = host.changed();
    assert!(landed > initialized);
    let pull = host.request(&host.pull_request(b"first", BIRTHDAY));
    let mut expected = before.clone();
    expected.push("Remote".into());
    assert_eq!(host.spaces(), expected);
    assert_eq!(host.snapshot(Family::Spaces).revision, landed);

    // The last page. The publication follows; the witnesses of the
    // publication look at it.
    host.answer(pull, page(b"last", false, &[]));
    assert!(host.changed() > landed);
    host.first_publication();
    host.quiet();
    assert_eq!(host.spaces(), expected);

    // The next round comes with the Store's poll, counted from the mount,
    // and pulls from where the last one ended.
    host.idle_until_the_poll(0);
    let pull = host.round_starts(b"last", BIRTHDAY);
    host.answer(pull, page(b"last", false, &[]));
    host.changed();
    host.quiet();
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));

    let account = host.close();
    assert_no_key_on_disk(&account);
}

/// Precise announcements (2026-11-22): a step of a round names the families
/// that the Store counted for it, never all six for a page that lands one
/// Space, and a round that changes nothing names no family; it tells only
/// the revision that its commits moved the view to. The witness of the
/// worker's steps (`announcement_witness.rs`) checks in every test that no
/// family that changed is left out.
#[test]
fn a_round_names_only_the_families_that_its_steps_changed() {
    let mut host = Host::ready();
    let list = host.profiles_effect();
    host.give_profiles(list);
    // The first admission initializes the roles of the account: the
    // default Space role and the Pin scope.
    let (_, families) = host.changed_naming();
    assert!(!families.is_empty(), "{families:?}");
    assert!(
        families
            .iter()
            .all(|family| matches!(family, Family::Spaces | Family::Pins)),
        "{families:?}"
    );
    host.admitted = true;
    let pull = host.request(&host.pull_request(b"", ""));
    // A page that brings a Space names the Spaces, and neither the rules
    // nor the settings, which it did not touch.
    host.answer(
        pull,
        page(
            b"first",
            true,
            &[arrival(1, &remote_space("remote-space", "Remote"))],
        ),
    );
    let (_, families) = host.changed_naming();
    assert!(families.contains(&Family::Spaces), "{families:?}");
    assert!(
        !families.contains(&Family::Rules) && !families.contains(&Family::Settings),
        "{families:?}"
    );
    let pull = host.request(&host.pull_request(b"first", BIRTHDAY));
    host.answer(pull, page(b"last", false, &[]));
    host.changed();
    host.first_publication();
    host.quiet();
    // A later round brings nothing and publishes nothing: its page moves
    // the view and names no family.
    host.idle_until_the_poll(0);
    let pull = host.round_starts(b"last", BIRTHDAY);
    let before = host.told;
    host.answer(pull, page(b"last", false, &[]));
    let (revision, families) = host.changed_naming();
    assert_eq!(families, Vec::<Family>::new());
    assert!(Some(revision) > before, "{revision:?} {before:?}");
    host.quiet();
    host.close();
}

#[test]
fn a_pull_that_fails_ends_the_round_and_the_next_poll_tries_again() {
    let mut host = Host::ready();
    // Nothing came back.
    let pull = host.round_starts(b"", "");
    host.answer(pull, HttpAnswer::NoResponse);
    host.quiet();
    // The next round starts from the same place.
    host.idle_until_the_poll(0);
    let pull = host.round_starts(b"", "");
    // A server error ends the round as well.
    host.answer(pull, status(500));
    host.quiet();
    host.idle_until_the_poll(POLL_MS);
    let pull = host.round_starts(b"", "");
    // An answer that is no page of the protocol ends it too.
    host.answer(pull, ok(b"not a page".to_vec()));
    host.quiet();
    host.idle_until_the_poll(2 * POLL_MS);
    let pull = host.round_starts(b"", "");
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.first_publication();
    host.quiet();
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    host.close();
}

#[test]
fn a_service_that_asks_for_time_holds_the_rounds_back() {
    let mut host = Host::ready();
    let pull = host.round_starts(b"", "");
    // 503 with a delay beyond the poll: the next round waits for it.
    host.answer(
        pull,
        HttpAnswer::Response {
            status: 503,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: vec!["90".into()],
        },
    );
    host.quiet();
    // The poll comes due meanwhile and starts nothing.
    host.advance(POLL_MS + COALESCE_MS);
    host.quiet();
    host.advance(90_000 - POLL_MS - COALESCE_MS - 1);
    host.quiet();
    // The delay is over. The poll that came due is demand, which the Store
    // gathered for its window when the watchdog of the invalidation stream,
    // which this host never answers, asked the Store at the poll: that
    // window has passed, and the round starts at once.
    host.advance(1);
    let pull = host.round_starts(b"", "");
    // 429 without a delay holds the rounds back for the least time. No
    // round follows at once, and the poll outlasts the delay.
    host.answer(pull, status(429));
    host.quiet();
    host.advance(LEAST_DEFERRAL_MS);
    host.quiet();
    // The stream's watchdog and its reconnect ask the Store meanwhile, at
    // times that the reconnect's jitter sets, and the Store observes the
    // poll whenever it is asked: the round comes with the poll and its
    // window, not before.
    host.advance(149_000 - 90_000 - LEAST_DEFERRAL_MS);
    host.quiet();
    host.advance(1_000 + COALESCE_MS);
    let pull = host.round_starts(b"", "");
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.first_publication();
    host.quiet();
    host.close();
}

#[test]
fn a_round_gives_up_on_an_effect_that_the_host_does_not_answer() {
    let mut host = Host::ready();
    // The native Profile list of the round has no answer.
    let list = host.profiles_effect();
    host.advance(EFFECT_TIMEOUT_MS - 1);
    host.quiet();
    host.advance(1);
    host.quiet();
    host.assert_dead(list, EffectResult::Profiles(Some(natives())));
    // The poll came due meanwhile: after the Store's window the next round
    // starts, and its pull has no answer either.
    host.advance(COALESCE_MS);
    let pull = host.round_starts(b"", "");
    host.advance(EFFECT_TIMEOUT_MS - 1);
    host.quiet();
    host.advance(1);
    host.quiet();
    host.assert_dead(pull, EffectResult::Http(page(b"m1", false, &[])));
    // Nothing was taken from the page that came too late.
    host.advance(COALESCE_MS);
    let pull = host.round_starts(b"", "");
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.first_publication();
    host.quiet();
    host.close();
}

#[test]
fn a_new_pass_of_the_startup_ends_the_round_in_progress() {
    let mut host = Host::ready();
    let pull = host.round_starts(b"", "");
    // The host asks for another pass while the pull is in flight.
    let ticket = host.unlock();
    let devices = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    host.reaches(SyncStatus::Unlocking);
    // The round ended with the authorization that it used.
    host.assert_dead(pull, EffectResult::Http(page(b"m1", false, &[])));
    host.answer(devices, host.enrolled.devices("active"));
    let envelope = host.request(&host.enrolled.envelope_request());
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    // The Store asks for a round with the new pass: it starts at once, under
    // the authorization of that pass.
    let pull = host.round_starts(b"", "");
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.first_publication();
    host.quiet();
    host.close();
}

#[test]
fn a_token_that_the_service_refuses_on_a_pull_starts_a_new_pass() {
    let mut host = Host::ready();
    let pull = host.round_starts(b"", "");
    host.answer(pull, status(401));
    // The startup finds out whether the token is still good.
    let devices = host.request(&http::list_devices());
    host.reaches(SyncStatus::Unlocking);
    host.answer(devices, status(401));
    host.reaches(SyncStatus::NotSignedIn);
    // Nothing is retried, and no round runs, also at the poll.
    host.advance(2 * POLL_MS);
    host.quiet();
    assert_eq!(
        host.statuses,
        [
            SyncStatus::Unlocking,
            SyncStatus::Resolving,
            SyncStatus::Ready,
            SyncStatus::Unlocking,
            SyncStatus::NotSignedIn
        ]
    );
    host.close();

    // A 403 is no refusal of the token: the round failed, nothing more.
    let mut host = Host::ready();
    let pull = host.round_starts(b"", "");
    host.answer(pull, status(403));
    host.quiet();
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    host.close();
}

#[test]
fn a_round_that_reaches_the_page_budget_is_followed_by_the_next_at_once() {
    let mut host = Host::ready();
    let mut pull = host.round_starts(b"", "");
    let mut marker = Vec::new();
    for number in 0..64u8 {
        let next = vec![b'p', number];
        host.answer(pull, page(&next, true, &[]));
        host.changed();
        marker = next;
        if number < 63 {
            pull = host.request(&host.pull_request(&marker, BIRTHDAY));
        }
    }
    // The budget of one round is used up. The service has more, so the next
    // round starts without waiting for the poll.
    let pull = host.round_starts(&marker, BIRTHDAY);
    host.answer(pull, page(b"end", false, &[]));
    host.changed();
    host.first_publication();
    host.quiet();
    host.close();
}

#[test]
fn the_clock_of_the_service_is_read_from_the_date_of_a_page() {
    let mut host = Host::ready();
    let pull = host.round_starts(b"", "");
    // The service's clock is one hour ahead of the device's.
    host.answer(
        pull,
        HttpAnswer::Response {
            status: 200,
            body: page_of(b"m1", BIRTHDAY, false, &[]),
            date: vec!["Tue, 14 Nov 2023 23:13:20 GMT".into()],
            retry_after: Vec::new(),
        },
    );
    host.changed();
    host.first_publication();
    host.quiet();
    let account = host.close();
    let mut lock = AccountLock::acquire(&account.directory).unwrap();
    let control = ControlStore::open(&mut lock, &identity()).unwrap();
    assert_eq!(control.state().unwrap().wall_offset, 3_600_000);
}

#[test]
fn an_account_that_the_service_reset_stops_syncing() {
    let mut host = Host::ready();
    host.first_round();
    host.idle_until_the_poll(0);
    // The store of the service has another birthday now.
    let pull = host.round_starts(b"m1", BIRTHDAY);
    host.answer(pull, ok(page_of(b"m2", "b2", false, &[])));
    host.changed();
    host.reaches(SyncStatus::Stopped);
    // No round runs any more, and a new request finds nothing to unlock.
    host.advance(2 * POLL_MS);
    host.quiet();
    let ticket = host.unlock();
    host.started(ticket, UnlockStart::NotEnrolled);
    host.quiet();
    host.close();
}

#[test]
fn the_spaces_of_a_large_page_all_land_in_the_round_that_brought_them() {
    let mut host = Host::ready();
    let pull = host.round_starts(b"", "");
    let before = host.spaces().len();
    // More Spaces than the Store lands with one page: it continues after
    // the last page, and the driver lets it run to its end.
    let entries: Vec<Vec<u8>> = (0..30)
        .map(|number| {
            arrival(
                1,
                &remote_space(
                    &format!("remote-{number:02}"),
                    &format!("Remote {number:02}"),
                ),
            )
        })
        .collect();
    host.answer(pull, page(b"m1", false, &entries));
    // The host is told once, when all of it landed.
    host.changed();
    host.first_publication();
    host.quiet();
    assert_eq!(host.spaces().len(), before + 30);
    host.close();
}

#[test]
fn a_round_ends_with_the_mount_and_the_next_mount_pulls_again() {
    let mut host = Host::ready();
    let pull = host.round_starts(b"", "");
    // The pull waits for the host: it does not hold the close back.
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
            pull,
            EffectResult::Http(page(b"m1", false, &[]))
        ),
        Err(Error::InvalidHandle)
    );
    assert_no_key_on_disk(&host.account);

    // A new mount unlocks again, and its first round pulls from the
    // beginning: nothing of the round that ended was kept.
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
    let pull = host.round_starts(b"", "");
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.first_publication();
    host.quiet();
    host.close();
}

/// What a joined account publishes in its first round.
fn first_publication() -> Vec<String> {
    [
        "pull",
        "commit Settings 1",
        "commit Profile 1",
        "commit Space 1",
    ]
    .map(str::to_owned)
    .to_vec()
}

#[test]
fn a_local_edit_is_published_by_a_round_that_follows_it() {
    let mut host = Host::ready();
    // The first round publishes the account's settings, its Profile and its
    // default Space. The service holds them afterwards.
    assert_eq!(host.sync(), first_publication());
    let before = service_spaces(&host.service);
    assert_eq!(before.len(), 1);

    // The user renames the default Space. The Store gathers such demand for
    // its window, and then a round starts by itself.
    host.rename_default_space("Home");
    host.advance(COALESCE_MS - 1);
    host.quiet();
    host.advance(1);
    host.pulls_from_the_service();
    // The commit names the entity that the service holds, at the version
    // that the service gave it, and the service takes it.
    let known = host
        .service
        .borrow()
        .rows
        .values()
        .find(|row| row.kind == commits::Kind::Space)
        .unwrap()
        .clone();
    let entry = host.accepted(commits::Kind::Space);
    assert_eq!(entry.server_id.as_deref(), Some(known.id.as_str()));
    assert_eq!(entry.base_version, known.version as i64);
    assert!(!entry.deleted);
    assert_eq!(service_spaces(&host.service), ["Home"]);
    host.quiet();

    // The round at the next poll has nothing to publish.
    host.idle_until_the_poll(0);
    assert_eq!(host.sync(), ["pull"]);
    assert_eq!(host.spaces(), ["Home"]);
    let account = host.close();
    assert_no_key_on_disk(&account);
}

#[test]
fn a_commit_without_an_answer_is_sent_again_by_a_later_round() {
    let mut host = Host::ready();
    assert_eq!(host.sync(), first_publication());
    host.rename_default_space("Home");
    host.advance(COALESCE_MS);
    host.pulls_from_the_service();
    // Nothing comes back for the commit: the round is over, and nothing is
    // sent again before the next round. The round prepared the commit and
    // recorded that its outcome is unknown, after its last announcement: its
    // end announces that, so the host knows the revision that its next
    // command is checked against.
    let (commit, sent, _) = host.commit();
    host.answer(commit, HttpAnswer::NoResponse);
    let told = host.changed();
    assert_eq!(told, host.view_revision());
    host.quiet();
    assert_eq!(service_spaces(&host.service), ["Default"]);
    // The next round sends the same bytes again, and the service takes them.
    host.idle_until_the_poll(0);
    host.pulls_from_the_service();
    let (commit, again, _) = host.commit();
    assert_eq!(again, sent);
    let device = host.enrolled.0.device_id();
    let answer = host.service.borrow_mut().commit(&device, &again);
    host.answer(commit, ok(answer));
    host.changed();
    host.quiet();
    assert_eq!(service_spaces(&host.service), ["Home"]);
    host.close();
}

#[test]
fn a_commit_that_conflicts_pulls_again_before_it_publishes() {
    let mut host = Host::ready();
    assert_eq!(host.sync(), first_publication());
    host.rename_default_space("Home");
    host.advance(COALESCE_MS);
    host.pulls_from_the_service();
    // Another device renamed the Space after this pull, with an older edit
    // stamp. The commit of this device then names a version that the
    // service no longer holds.
    let (commit, body, _) = host.commit();
    peer_renames(&host.service, "Default", "Peer", 1);
    let device = host.enrolled.0.device_id();
    let answer = host.service.borrow_mut().commit(&device, &body);
    assert_eq!(
        host.service.borrow().deliveries.last().unwrap().replies[0].code,
        CONFLICT
    );
    host.answer(commit, ok(answer));
    // The Store wants what the service holds first: the round pulls again,
    // and then publishes the edit of this device, which is the later one.
    assert_eq!(
        host.sync(),
        ["pull".to_owned(), format!("commit Space {ACCEPTED}")]
    );
    assert_eq!(service_spaces(&host.service), ["Home"]);
    assert_eq!(host.spaces(), ["Home"]);
    host.close();
}

#[test]
fn a_token_that_the_service_refuses_on_a_commit_starts_a_new_pass() {
    let mut host = Host::ready();
    assert_eq!(host.sync(), first_publication());
    host.rename_default_space("Home");
    host.advance(COALESCE_MS);
    host.pulls_from_the_service();
    let (commit, _, _) = host.commit();
    host.answer(commit, status(401));
    // The Store keeps the answer with the commit, whose outcome stays
    // unknown.
    host.changed();
    let devices = host.request(&http::list_devices());
    host.reaches(SyncStatus::Unlocking);
    host.answer(devices, status(401));
    host.reaches(SyncStatus::NotSignedIn);
    host.quiet();
    host.close();
}

#[test]
fn two_devices_of_an_account_converge_through_the_service() {
    let mut first = Host::ready();
    let service = first.service.clone();
    assert_eq!(first.sync(), first_publication());
    // A second device of the account, with its own key and its own store.
    let mut second = Host::ready_on(service.clone(), SECOND_DEVICE_KEY);
    assert_ne!(first.enrolled.0.device_id(), second.enrolled.0.device_id());
    second.sync();

    // The first device makes a Space. Its round publishes it.
    let created = first.execute(Command::CreateSpace(CreateSpace {
        profile: default_profile(),
        name: "Shared".into(),
        color_hex: "#3A6FF8".into(),
        icon_name: "phi:phi-icon-view-grid-add".into(),
        root_title: "Bookmarks".into(),
        after: None,
    }));
    assert!(
        matches!(created, Outcome::SpaceCreated { .. }),
        "{created:?}"
    );
    first.advance(COALESCE_MS);
    assert_eq!(first.sync(), ["pull", "commit Space 1"]);
    assert!(service_spaces(&service).contains(&"Shared".to_owned()));
    // The second device has it after its next round.
    assert!(!second.spaces().contains(&"Shared".to_owned()));
    second.idle_until_the_poll(0);
    assert_eq!(second.sync(), ["pull"]);
    assert_eq!(second.spaces(), first.spaces());
    assert!(second.spaces().contains(&"Shared".to_owned()));

    // And back: the second device renames its default Space, and the first
    // device has the name after its next round.
    second.rename_default_space("Home");
    second.advance(COALESCE_MS);
    assert_eq!(second.sync(), ["pull", "commit Space 1"]);
    first.idle_until_the_poll(0);
    assert_eq!(first.sync(), ["pull"]);
    assert_eq!(first.spaces(), second.spaces());
    assert!(first.spaces().contains(&"Home".to_owned()));
    first.close();
    second.close();
}

/// Two devices of one account that both have the Space `Shared`, which the
/// first device then deletes and publishes. The second device has not synced
/// since; its next round is due at its second poll.
fn a_space_deleted_on_another_device() -> (Host, Host, LocalSpaceId) {
    let mut first = Host::ready();
    let service = first.service.clone();
    assert_eq!(first.sync(), first_publication());
    let mut second = Host::ready_on(service.clone(), SECOND_DEVICE_KEY);
    second.sync();
    let created = first.execute(Command::CreateSpace(CreateSpace {
        profile: default_profile(),
        name: "Shared".into(),
        color_hex: "#3A6FF8".into(),
        icon_name: "phi:phi-icon-view-grid-add".into(),
        root_title: "Bookmarks".into(),
        after: None,
    }));
    let Outcome::SpaceCreated { id, .. } = created else {
        panic!("{created:?}")
    };
    first.advance(COALESCE_MS);
    assert_eq!(first.sync(), ["pull", "commit Space 1"]);
    second.idle_until_the_poll(0);
    assert_eq!(second.sync(), ["pull"]);
    let there = second.space_named("Shared");
    // The first device deletes the Space, and its round publishes that.
    first.delete_space(&id);
    assert!(!first.spaces().contains(&"Shared".to_owned()));
    first.advance(COALESCE_MS);
    let published = first.sync();
    assert_eq!(published.first().map(String::as_str), Some("pull"));
    assert!(published.len() > 1, "{published:?}");
    assert!(!service_spaces(&service).contains(&"Shared".to_owned()));
    (first, second, there)
}

#[test]
fn a_space_that_another_device_deleted_loses_its_windows_and_leaves_the_strip() {
    let (mut first, mut second, space) = a_space_deleted_on_another_device();
    // The round of the second device pulls the deletion. Before anything
    // else it asks whether the Space is a window target, and nothing moves
    // before the host answers: the Space is still in the strip.
    second.idle_until_the_poll(POLL_MS);
    second.pulls_from_the_service();
    let observe = second.observe_effect(&space);
    second.quiet();
    assert!(second.spaces().contains(&"Shared".to_owned()));
    // A hide does not answer the observation.
    assert_eq!(
        second.runtime.complete_effect(
            second.handle,
            observe,
            EffectResult::SpaceHidden(HideOutcome::Hidden)
        ),
        Err(Error::WrongEffectResult)
    );
    second.observed(observe, &space, false);
    // Then the host is asked to take the windows off the Space, under an
    // operation that the core chose. The Space stays until it answers.
    let (hide, _) = second.hide_effect(&space, false);
    second.quiet();
    assert!(second.spaces().contains(&"Shared".to_owned()));
    second.hidden(hide, HideOutcome::Hidden);
    // The host is told, and the Space is gone. The round goes on and has
    // nothing of this device to publish for the Space.
    second.changed();
    assert_eq!(second.sync(), Vec::<String>::new());
    assert!(!second.spaces().contains(&"Shared".to_owned()));
    assert_eq!(second.spaces(), first.spaces());
    // The next round asks nothing about the Space.
    second.idle_until_the_poll(2 * POLL_MS);
    assert_eq!(second.sync(), ["pull"]);
    first.close();
    second.close();
}

#[test]
fn a_space_hide_waits_while_an_import_runs_and_is_asked_again_as_a_lookup_without_an_answer() {
    let (first, mut second, space) = a_space_deleted_on_another_device();
    // An import runs: the Store defers the hide, nothing is asked of the
    // host, and the round goes on.
    second.idle_until_the_poll(POLL_MS);
    second.pulls_from_the_service();
    let observe = second.observe_effect(&space);
    second.observed(observe, &space, true);
    assert_eq!(second.sync(), Vec::<String>::new());
    assert!(second.spaces().contains(&"Shared".to_owned()));
    // The next round asks again. This time the host never answers the hide:
    // after two minutes its token is dead and the round is over.
    second.idle_until_the_poll(2 * POLL_MS);
    second.pulls_from_the_service();
    let observe = second.observe_effect(&space);
    second.observed(observe, &space, false);
    let (hide, operation) = second.hide_effect(&space, false);
    second.advance(EFFECT_TIMEOUT_MS - 1);
    second.quiet();
    second.advance(1);
    // The round is over. It recorded the dispatch of the hide after its last
    // announcement, and its end announces that.
    let told = second.changed();
    assert_eq!(told, second.view_revision());
    second.quiet();
    second.assert_dead(hide, EffectResult::SpaceHidden(HideOutcome::Hidden));
    assert!(second.spaces().contains(&"Shared".to_owned()));
    // The round after it asks what that hide did, under the same operation
    // and without a new observation. The host says that the windows left.
    second.advance(COALESCE_MS);
    second.pulls_from_the_service();
    let (lookup, again) = second.hide_effect(&space, true);
    assert_eq!(again, operation);
    second.hidden(lookup, HideOutcome::Hidden);
    second.changed();
    assert_eq!(second.sync(), Vec::<String>::new());
    assert!(!second.spaces().contains(&"Shared".to_owned()));
    first.close();
    second.close();
}

#[test]
fn a_backfill_that_the_host_does_not_answer_is_given_up_beside_the_rounds() {
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve_reads();
    // The startup is ready, and the default backfill asks for the native
    // Profile list. The host never answers it. The first round runs beside
    // it, to its end.
    let list = host.profiles_effect();
    host.reaches(SyncStatus::Ready);
    host.first_round();
    host.quiet();
    // A round that becomes due while the backfill waits starts all the
    // same, and runs to its end.
    host.idle_until_the_poll(0);
    let pull = host.round_starts(b"m1", BIRTHDAY);
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.quiet();
    // Two minutes after it was asked the backfill is over, and its token is
    // dead. The startup stays ready.
    let now = host.clock.load(Ordering::SeqCst);
    host.advance(EFFECT_TIMEOUT_MS - 1 - now);
    host.quiet();
    host.advance(1);
    host.quiet();
    host.assert_dead(list, EffectResult::Profiles(Some(natives())));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    host.close();
}

#[test]
fn a_hide_that_the_host_did_not_do_is_asked_again_under_a_new_operation() {
    let (first, mut second, space) = a_space_deleted_on_another_device();
    second.idle_until_the_poll(POLL_MS);
    second.pulls_from_the_service();
    let observe = second.observe_effect(&space);
    second.observed(observe, &space, false);
    let (hide, operation) = second.hide_effect(&space, false);
    // The host could not take the windows off: that operation is over, and
    // the Space stays.
    second.hidden(hide, HideOutcome::NotHidden);
    second.changed();
    assert_eq!(second.sync(), Vec::<String>::new());
    assert!(second.spaces().contains(&"Shared".to_owned()));
    // The next round starts a new hide.
    second.idle_until_the_poll(2 * POLL_MS);
    second.pulls_from_the_service();
    let observe = second.observe_effect(&space);
    second.observed(observe, &space, false);
    let (hide, again) = second.hide_effect(&space, false);
    assert_ne!(again, operation);
    second.hidden(hide, HideOutcome::Hidden);
    second.changed();
    assert_eq!(second.sync(), Vec::<String>::new());
    assert!(!second.spaces().contains(&"Shared".to_owned()));
    first.close();
    second.close();
}

#[test]
fn the_host_asks_for_a_round_and_one_starts_as_soon_as_the_schedule_allows() {
    // Before the unlock is ready a request is not kept.
    let mut host = Host::joined();
    let ticket = host.request_round(SyncDemand::User);
    host.requested(ticket, SyncRequest::NotReady);
    host.quiet();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    host.quiet();

    // The store of another mount is refused.
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::Sync {
                store: StoreId::from_bytes([9; 16]),
                demand: SyncDemand::User,
            },
        )
        .unwrap();
    match host.event() {
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(phi_store::data::Error::StaleSession),
        } => assert_eq!(answered, ticket),
        other => panic!("{other:?}"),
    }
    host.quiet();

    // The user asks: a round starts at once, long before the poll.
    let ticket = host.request_round(SyncDemand::User);
    let list = host.profiles_effect();
    host.requested(ticket, SyncRequest::Requested);
    host.give_profiles(list);
    let pull = host.request(&host.pull_request(b"m1", BIRTHDAY));
    // A request while the round runs starts no second round beside it.
    let ticket = host.request_round(SyncDemand::User);
    host.requested(ticket, SyncRequest::Requested);
    host.quiet();
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    // It is kept as demand: the next round follows the one in progress.
    let pull = host.round_starts(b"m1", BIRTHDAY);
    // The service asks for time. A request of the user does not shorten it.
    host.answer(
        pull,
        HttpAnswer::Response {
            status: 503,
            body: Vec::new(),
            date: Vec::new(),
            retry_after: vec!["90".into()],
        },
    );
    host.quiet();
    let ticket = host.request_round(SyncDemand::User);
    host.requested(ticket, SyncRequest::Requested);
    host.quiet();
    host.advance(89_999);
    host.quiet();
    host.advance(1);
    let pull = host.round_starts(b"m1", BIRTHDAY);
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.quiet();
    host.close();
}

/// Device B's launch (2026-12-01): the app's activation asks for a round in
/// the foreground while the first pass of the unlock is in flight. The pass
/// ends with the key held, so the foreground's request to try again has
/// nothing left to do: the key chain runs once and the first round follows
/// (until then a second pass ran first).
#[test]
fn a_foreground_request_during_a_pass_that_unlocks_leaves_no_second_pass() {
    let mut host = Host::joined();
    host.unlock_with_key();
    let devices = host.request(&http::list_devices());
    let ticket = host.request_round(SyncDemand::Foreground);
    host.requested(ticket, SyncRequest::NotReady);
    host.answer(devices, host.enrolled.devices("active"));
    let envelope = host.request(&host.enrolled.envelope_request());
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    // The first round, not the device list of a second pass.
    host.first_round();
    host.quiet();
    assert_eq!(
        host.statuses
            .iter()
            .filter(|status| **status == SyncStatus::Unlocking)
            .count(),
        1,
        "{:?}",
        host.statuses
    );
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    host.close();
}

/// A foreground request during a pass that ends without the key (the
/// service did not answer, or refused the token) is applied when the pass
/// ends: a new pass starts at once, without the retry's wait.
#[test]
fn a_foreground_request_during_a_pass_that_fails_starts_the_next_pass_at_once() {
    for answer in [HttpAnswer::NoResponse, status(401)] {
        let mut host = Host::joined();
        host.unlock_with_key();
        let devices = host.request(&http::list_devices());
        let ticket = host.request_round(SyncDemand::Foreground);
        host.requested(ticket, SyncRequest::NotReady);
        host.answer(devices, answer.clone());
        // No time passes: the next pass asks for the device list at once.
        let devices = host.request(&http::list_devices());
        host.answer(devices, host.enrolled.devices("active"));
        let envelope = host.request(&host.enrolled.envelope_request());
        host.answer(envelope, host.enrolled.device_envelope());
        let domain = host.request(&http::domain_key());
        host.answer(domain, host.enrolled.domain_key());
        host.resolve();
        host.first_round();
        host.quiet();
        assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
        host.close();
    }
}

/// A foreground request while the startup waits for its retry starts a new
/// pass at once, as the round request's rule says.
#[test]
fn a_foreground_request_while_the_unlock_waits_for_its_retry_starts_a_pass_at_once() {
    let mut host = Host::joined();
    host.unlock_with_key();
    let devices = host.request(&http::list_devices());
    host.answer(devices, HttpAnswer::NoResponse);
    host.reaches(SyncStatus::Waiting);
    host.quiet();
    let ticket = host.request_round(SyncDemand::Foreground);
    let devices = host.request(&http::list_devices());
    host.requested(ticket, SyncRequest::NotReady);
    host.answer(devices, host.enrolled.devices("active"));
    let envelope = host.request(&host.enrolled.envelope_request());
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    host.quiet();
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    host.close();
}

#[test]
fn an_app_that_comes_to_the_foreground_lets_a_refused_unlock_try_again() {
    let mut host = Host::joined();
    host.unlock_with_key();
    let devices = host.request(&http::list_devices());
    host.answer(devices, status(401));
    host.reaches(SyncStatus::NotSignedIn);
    host.quiet();
    // A request of the user starts nothing: no round can run.
    let ticket = host.request_round(SyncDemand::User);
    host.requested(ticket, SyncRequest::NotReady);
    host.quiet();
    // The app comes to the foreground: the unlock tries again with the key
    // that it holds. The request itself is not kept.
    let ticket = host.request_round(SyncDemand::Foreground);
    let devices = host.request(&http::list_devices());
    host.requested(ticket, SyncRequest::NotReady);
    host.answer(devices, host.enrolled.devices("active"));
    let envelope = host.request(&host.enrolled.envelope_request());
    host.answer(envelope, host.enrolled.device_envelope());
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    host.quiet();
    // At `Ready` the foreground asks for a round, and the unlock is left
    // alone.
    let ticket = host.request_round(SyncDemand::Foreground);
    let list = host.profiles_effect();
    host.requested(ticket, SyncRequest::Requested);
    host.give_profiles(list);
    let pull = host.request(&host.pull_request(b"m1", BIRTHDAY));
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.quiet();
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    host.close();
}
