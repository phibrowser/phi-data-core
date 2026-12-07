//! The retention sweeps through the runtime, with the synthetic host of the
//! round witnesses. The test moves both the
//! worker's monotonic clock and the host's wall clock.
use super::*;
use phi_core::rules;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// The wall-clock time of the machine, in milliseconds since 1970: the
/// Store dates a deletion that a command makes with it.
fn machine_wall() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// An HTTP date (IMF-fixdate) of a time in milliseconds since 1970.
fn http_date(ms: i64) -> String {
    let seconds = ms.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    // The civil date of a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{weekday}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        months[(month - 1) as usize],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

impl Host {
    /// Answers everything that a pass of the startup and the rounds ask for
    /// until the worker rests (`Rest`), and keeps every change that the host
    /// was told: its revision and how many families it names.
    fn settles(&mut self) -> Vec<(i64, usize)> {
        let mut told = Vec::new();
        let mut rest = Rest::default();
        loop {
            let event = match self.held.pop_front() {
                Some(event) => Some(event),
                None => rest.next(&self.runtime, self.handle, self.store),
            };
            match event {
                None => return told,
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { revision, families }) => {
                    told.push((revision.get(), families.len()));
                }
                Some(Event::Completed {
                    completion: Completion::Sync(SyncRequest::Requested) | Completion::Receipt(None),
                    ..
                }) => {}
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
                }) => {
                    if request == http::list_devices() {
                        self.answer(token, self.enrolled.devices("active"));
                    } else if request == self.enrolled.envelope_request() {
                        self.answer(token, self.enrolled.device_envelope());
                    } else if request == http::domain_key() {
                        self.answer(token, self.enrolled.domain_key());
                    } else if request == profile_list_request() {
                        self.answer(token, ok(self.enrolled.0.profile_list()));
                    } else if request == profile_key_request() {
                        self.answer(token, ok(self.enrolled.0.profile_key()));
                    } else {
                        self.serve(token, request);
                    }
                }
                Some(other) => panic!("{other:?}"),
            }
        }
    }

    /// As `settles`, until `done` holds for what the host was told: the
    /// sweeps of a round work without a word until their end, which can
    /// take longer than the quiet that `settles` waits for.
    fn settles_until(&mut self, done: impl Fn(&[(i64, usize)]) -> bool) -> Vec<(i64, usize)> {
        let mut told = Vec::new();
        for _ in 0..50 {
            told.extend(self.settles());
            if done(&told) {
                return told;
            }
        }
        panic!("{told:?}")
    }

    /// As `settles`, until the sweeps of the round ended.
    fn settles_swept(&mut self) -> Vec<(i64, usize)> {
        self.settles_until(has_swept)
    }

    /// A new pass of the startup up to `Ready`, with its first round, until
    /// its sweeps ended. Returns what the host was told.
    fn passes_again(&mut self) -> Vec<(i64, usize)> {
        let ticket = self.unlock();
        let list = self.request(&http::list_devices());
        self.started(ticket, UnlockStart::Started);
        self.answer(list, self.enrolled.devices("active"));
        self.statuses.clear();
        let told = self.settles_swept();
        assert_eq!(self.statuses.last(), Some(&SyncStatus::Ready));
        told
    }

    /// The view revision, as a read tells it.
    fn revision(&mut self) -> i64 {
        self.snapshot(Family::Settings).revision.get()
    }

    /// As `settles`, until the service answered `entries` more entries of
    /// commits than it had: a round that publishes many rows prepares its
    /// commit for longer than the quiet that `settles` waits for, and the
    /// commit must not reach the host inside the next command.
    fn settles_published(&mut self, entries: usize) {
        let answered = |host: &Self| -> usize {
            let service = host.service.borrow();
            service.deliveries.iter().map(|d| d.replies.len()).sum()
        };
        let before = answered(self);
        for _ in 0..50 {
            self.settles();
            if answered(self) >= before + entries {
                self.settles();
                return;
            }
        }
        panic!("{} of {entries}", answered(self) - before)
    }

    /// Creates `count` URL rules of the default Space, publishes them,
    /// deletes them and publishes their deletion. The confirmed deletion
    /// removes the rule's row; its cursor stays for the retention.
    fn rules_deleted(&mut self, count: usize) {
        let creates = (0..count)
            .map(|index| rules::Create {
                content: rules::Content {
                    host: format!("rule{index}.example"),
                    path: None,
                    ask: false,
                },
                target: rules::Target::Default,
                index: None,
            })
            .collect();
        let ids = match self.execute(Command::EditRules(rules::Request {
            creates,
            ..Default::default()
        })) {
            Outcome::RulesCreated { ids, .. } => ids,
            other => panic!("{other:?}"),
        };
        self.advance(COALESCE_MS);
        self.settles_published(count);
        assert!(matches!(
            self.execute(Command::EditRules(rules::Request {
                deletes: ids,
                ..Default::default()
            })),
            Outcome::Changed(_)
        ));
        self.advance(COALESCE_MS);
        self.settles_published(count);
    }
}

/// Whether the host was told the end of a round's sweeps: a revision six
/// commits or more after the change before it, with no family or every
/// family.
fn has_swept(told: &[(i64, usize)]) -> bool {
    told.windows(2).any(|pair| {
        let [(before, _), (end, families)] = pair else {
            return false;
        };
        end - before >= 6 && (*families == 0 || *families == Family::ALL.len())
    })
}

/// The end of the sweeps of the last round that swept: how many commits
/// they made since the change before them, and whether the host was told
/// every family (something was removed) or only the revision.
fn swept(told: &[(i64, usize)]) -> (i64, bool) {
    let [.., (before, _), (end, families)] = told else {
        panic!("{told:?}")
    };
    (end - before, *families == Family::ALL.len())
}

impl Host {
    /// A new pass at the wall-clock time `wall`, the service answering the
    /// sync protocol with `date`.
    fn passes_at(&mut self, wall: i64, date: Option<i64>) -> Vec<(i64, usize)> {
        self.wall.store(wall, Ordering::SeqCst);
        self.date = date.map(http_date).into_iter().collect();
        self.passes_again()
    }
}

#[test]
fn the_first_round_after_ready_sweeps_and_tells_only_the_revision() {
    let mut host = Host::ready();
    // The first round publishes the first rows, then sweeps: six sweeps,
    // one commit each, which removed nothing. The host is told the revision
    // and no family; the view is at that revision.
    let told = host.settles_swept();
    assert_eq!(swept(&told), (6, false), "{told:?}");
    assert_eq!(told.last().unwrap().0, host.revision());
    // A later round of the same pass does not sweep: it moves the view only
    // by what it does itself, a pull that brings nothing, and names no
    // family (precise announcements).
    let before = host.revision();
    host.request_round(SyncDemand::User);
    host.advance(COALESCE_MS);
    let told = host.settles();
    assert_eq!(told, [(before + 1, 0)], "{told:?}");
    // The first round of a new pass sweeps again.
    let told = host.passes_again();
    assert_eq!(swept(&told), (6, false), "{told:?}");
    host.close();
}

#[test]
fn a_row_past_its_retention_by_both_clocks_goes_and_no_clock_alone_deletes_early() {
    let mut host = Host::ready();
    host.settles_swept();
    // A rule made, published, deleted and its deletion published now.
    let now = machine_wall();
    host.wall.store(now, Ordering::SeqCst);
    host.rules_deleted(1);
    // 29 days later nothing is past its retention.
    assert_eq!(swept(&host.passes_at(now + 29 * DAY_MS, None)), (6, false));
    // A local clock that jumped back deletes nothing.
    assert_eq!(swept(&host.passes_at(now - 365 * DAY_MS, None)), (6, false));
    // A local clock a year ahead, with a fresh measurement of the service's
    // clock: the corrected time is the earlier one, and nothing goes.
    assert_eq!(
        swept(&host.passes_at(now + 365 * DAY_MS, Some(now))),
        (6, false)
    );
    // A service whose clock is 31 days ahead of a local clock that is not:
    // the earlier time is the local one, and nothing goes.
    assert_eq!(
        swept(&host.passes_at(now, Some(now + 31 * DAY_MS))),
        (6, false)
    );
    // 31 days later by both clocks the rule goes: every family is told.
    let day31 = now + 31 * DAY_MS;
    assert_eq!(swept(&host.passes_at(day31, Some(day31))), (6, true));
    // And it is gone: the next sweeps remove nothing.
    assert_eq!(swept(&host.passes_at(day31, Some(day31))), (6, false));
    host.close();
}

#[test]
fn a_sweep_with_more_rows_than_one_step_continues_and_takes_work_between_steps() {
    let mut host = Host::ready();
    host.settles_swept();
    // 27 rules made, published, deleted and their deletions published: more
    // than the 25 rows of one step.
    let now = machine_wall();
    host.wall.store(now, Ordering::SeqCst);
    host.rules_deleted(27);
    let day31 = now + 31 * DAY_MS;
    host.wall.store(day31, Ordering::SeqCst);
    host.date = vec![http_date(day31)];
    // An edit that the round of the next pass publishes: the sweeps begin
    // when the host answers its commit.
    host.rename_default_space("Desk");
    let ticket = host.unlock();
    let list = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    host.answer(list, host.enrolled.devices("active"));
    // The host answers the pass and the round. Right after it answered the
    // round's commit it reads, and reads again as soon as the first read is
    // answered and a little time passed, while the sweeps run.
    let mut told = Vec::new();
    let mut reads = Vec::new();
    let mut asked = false;
    loop {
        let event = match host.held.pop_front() {
            Some(event) => Some(event),
            None => polled(&host.runtime, host.handle, Duration::from_millis(300)),
        };
        match event {
            None if has_swept(&told) => break,
            None => {}
            Some(Event::Sync(status)) => host.statuses.push(status),
            Some(Event::Changed { revision, families }) => {
                told.push((revision.get(), families.len()));
            }
            Some(Event::Completed {
                completion: Completion::Snapshot(snapshot),
                ..
            }) => {
                reads.push(snapshot.revision.get());
                if reads.len() == 1 {
                    // A step of the sweeps takes milliseconds: the second read
                    // comes while they run.
                    std::thread::sleep(Duration::from_millis(5));
                    host.runtime
                        .submit(host.handle, Work::Read(Family::Settings))
                        .unwrap();
                }
            }
            Some(Event::Effect {
                token,
                effect: Effect::ObserveProfiles,
            }) => host.give_profiles(token),
            Some(Event::Effect {
                token,
                effect: Effect::Http(request),
            }) => {
                if request == host.enrolled.envelope_request() {
                    host.answer(token, host.enrolled.device_envelope());
                } else if request == http::domain_key() {
                    host.answer(token, host.enrolled.domain_key());
                } else if request == profile_list_request() {
                    host.answer(token, ok(host.enrolled.0.profile_list()));
                } else if request == profile_key_request() {
                    host.answer(token, ok(host.enrolled.0.profile_key()));
                } else {
                    let name = host.serve(token, request);
                    if name.starts_with("commit") && !std::mem::replace(&mut asked, true) {
                        host.runtime
                            .submit(host.handle, Work::Read(Family::Settings))
                            .unwrap();
                    }
                }
            }
            Some(other) => panic!("{other:?}"),
        }
    }
    // Seven commits: two steps for the rules' cursors and one for each
    // other kind. The rules' rows went when the service confirmed their
    // deletions, so their sweep has one step. (Until 2026-11-23 a rule of
    // the default Space was never published, its deleted row waited for
    // this sweep, and the count was eight.) Every family is told once, at
    // the round's end.
    let (commits, removed) = swept(&told);
    assert_eq!((commits, removed), (7, true), "{told:?}");
    let end = told.last().unwrap().0;
    assert_eq!(end, host.revision());
    // Both reads were answered before the last step: the second one, sent
    // while the sweeps ran, did not wait for them.
    assert_eq!(reads.len(), 2, "{reads:?}");
    assert!(
        reads
            .iter()
            .all(|read| end - commits <= *read && *read < end),
        "{reads:?} {told:?}"
    );
    // The round ended after its last step: a later round of the pass does
    // not sweep.
    host.request_round(SyncDemand::User);
    host.advance(COALESCE_MS);
    let told = host.settles();
    assert_eq!(told, [(end + 1, 0)], "{told:?}");
    host.close();
}

#[test]
fn the_local_sweep_runs_after_ready_and_removes_only_what_is_past_its_retention() {
    let mut host = Host::ready();
    host.settles_swept();
    // A Space made and deleted on this device before a round published it:
    // a never-mapped local deletion, dated now.
    let now = machine_wall();
    host.wall.store(now, Ordering::SeqCst);
    let space = match host.execute(Command::CreateSpace(CreateSpace {
        profile: default_profile(),
        name: "Brief".into(),
        color_hex: "#3A6FF8".into(),
        icon_name: "phi:phi-icon-view-grid-add".into(),
        root_title: "Bookmarks".into(),
        after: None,
    })) {
        Outcome::SpaceCreated { id, .. } => id,
        other => panic!("{other:?}"),
    };
    host.delete_space(&space);
    host.advance(COALESCE_MS);
    host.settles();
    // 29 days later the pass's round sweeps and nothing is removed; the
    // local sweep removes nothing either and tells nothing.
    let told = host.passes_at(now + 29 * DAY_MS, None);
    assert_eq!(swept(&told), (6, false), "{told:?}");
    // 31 days later the local sweep removes it, in one commit of its own,
    // and every family is told.
    let day31 = now + 31 * DAY_MS;
    let mut told = host.passes_at(day31, Some(day31));
    // The local sweep's word can come after the round's end.
    let local_told = |told: &[(i64, usize)]| told.last().is_some_and(|(_, families)| *families > 0);
    if !local_told(&told) {
        told.extend(host.settles_until(local_told));
    }
    let [.., (round, 0), (local, families)] = told.as_slice() else {
        panic!("{told:?}")
    };
    assert_eq!(
        (local - round, *families),
        (1, Family::ALL.len()),
        "{told:?}"
    );
    // It ran once: the next pass removes nothing more.
    assert_eq!(swept(&host.passes_at(day31, Some(day31))), (6, false));
    host.close();
}

#[test]
fn sweeps_that_a_new_pass_interrupts_tell_only_the_revision_when_they_removed_nothing() {
    let mut host = Host::ready();
    // The first round, answered by hand up to its last commit.
    let pull = host.round_starts(b"", "");
    host.answer(pull, page(b"m1", false, &[]));
    host.changed();
    host.accepted(commits::Kind::Settings);
    let list = host.profiles_effect();
    host.give_profiles(list);
    host.accepted(commits::Kind::Profile);
    let (token, body, _) = host.commit();
    let device = host.enrolled.0.device_id();
    let answer = host.service.borrow_mut().commit(&device, &body);
    host.answer(token, ok(answer));
    // The answer to the last commit is announced; then the sweeps begin.
    let published = host.changed().get();
    // Reads are taken between two steps: the host reads until a step of
    // the sweeps has committed, and a new pass of the startup then ends the
    // round before its sweeps are over.
    loop {
        let revision = host.snapshot(Family::Settings).revision.get();
        if revision > published {
            assert!(revision < published + 6, "{revision} {published}");
            break;
        }
    }
    let ticket = host.unlock();
    let mut told = Vec::new();
    let list = loop {
        let event = match host.held.pop_front() {
            Some(event) => event,
            None => next(&host.runtime, host.handle),
        };
        match event {
            Event::Changed { revision, families } => told.push((revision.get(), families)),
            Event::Sync(status) => host.statuses.push(status),
            Event::Effect {
                token,
                effect: Effect::Http(request),
            } if request == http::list_devices() => break token,
            other => panic!("{other:?}"),
        }
    };
    host.started(ticket, UnlockStart::Started);
    // The sweeps removed nothing: the host is told the revision of their
    // commits and no family.
    // (A step of the new pass can tell a later revision in its place.)
    assert!(
        told.iter().all(|(_, families)| families.is_empty()),
        "{told:?}"
    );
    assert!(
        told.last()
            .is_some_and(|(revision, _)| *revision > published),
        "{told:?}"
    );
    let _ = list;
    host.close();
}
