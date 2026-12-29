//! The transfer of a guest's data into an account through the runtime
//! (ABI 1.73; `docs/guest-transfer.md`): the mounts of a guest and of an
//! account in one process, as at a sign-in from Guest Mode. The rules of what
//! moves are the Store's and are witnessed there; the setup of sync after a
//! transfer is in `setup_guest_transfer_tests.rs`.
use super::*;
use crate::{
    GuestMappings, GuestRefusal, GuestTransferFinish, GuestTransferred,
    host::{convert, schema::Event as HostEvent, wire},
    worker::guest_transfer::{PAGE_BYTES, page},
};
use phi_core::{
    bookmarks::creation::{CreateBookmark, UrlInput},
    commands::EmptyTitle,
    ids::{Generation, LocalTabId},
    pins::{self, Owner as PinOwner, Scope},
    rules::{Content as RuleContent, Create, Request as EditRules, Target},
};
use phi_store::{
    data::guest_transfer::{Count, Fate, GuestStore, Kind, Mapping, Refusal, Report, Transfer},
    snapshot,
};

const FOLDER: &str = "From Guest Mode";

/// What a transfer names of a guest's store.
pub(super) fn guest_store(guest: &Account) -> GuestStore {
    GuestStore {
        identity: guest_identity(),
        path: guest.directory.join("data.sqlite"),
    }
}
fn guest_identity() -> Identity {
    Identity::new("local".into(), "guest".into()).unwrap()
}
fn guest_config(guest: &Account) -> Config {
    let mut config = guest.fresh();
    config.identity = guest_identity();
    config.guest = true;
    config
}

/// Opens a new guest's store with a Space, two bookmarks, a Pin and a rule,
/// and leaves it mounted.
pub(super) fn mounted_guest(runtime: &Runtime) -> (Account, Handle, StoreId) {
    let guest = Account::new();
    let handle = runtime.open(guest_config(&guest)).unwrap();
    let store = ready(runtime, handle);
    run(runtime, handle, store, 1, first_rows());
    let own = new_space(runtime, handle, store, 2, "Own");
    bookmark(runtime, handle, store, 3, SpaceRef::Default, "a");
    bookmark(runtime, handle, store, 4, SpaceRef::Space(own.clone()), "b");
    let pinned = run(
        runtime,
        handle,
        store,
        5,
        Command::CreatePins(pins::Create {
            owner: PinOwner::Profile(default_profile()),
            scope_generation: Generation::new(0).unwrap(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "p".into(),
                url: UrlInput::UserText("p.test".into()),
                partner: None,
                layout: None,
            }],
            index: None,
        }),
    );
    assert!(matches!(pinned, Outcome::Created { .. }), "{pinned:?}");
    let ruled = run(
        runtime,
        handle,
        store,
        6,
        Command::EditRules(EditRules {
            creates: vec![Create {
                content: RuleContent {
                    host: "r.test".into(),
                    path: None,
                    ask: false,
                },
                target: Target::Space(own),
                index: None,
            }],
            ..Default::default()
        }),
    );
    assert!(matches!(ruled, Outcome::RulesCreated { .. }), "{ruled:?}");
    (guest, handle, store)
}

/// A closed guest's store; see [`mounted_guest`].
pub(super) fn closed_guest(runtime: &Runtime) -> Account {
    let (guest, handle, _) = mounted_guest(runtime);
    assert_eq!(close(runtime, handle).report, CloseReport::Clean);
    guest
}

fn bookmark(
    runtime: &Runtime,
    handle: Handle,
    store: StoreId,
    byte: u8,
    space: SpaceRef,
    title: &str,
) {
    let made = run(
        runtime,
        handle,
        store,
        byte,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::UserText(format!("{title}.test")),
            title: Some(title.into()),
            empty_title: EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
            destination: Destination {
                owner: Owner {
                    profile: default_profile(),
                    space,
                },
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    );
    assert!(matches!(made, Outcome::Created { .. }), "{made:?}");
}

pub(super) fn transfer(store: StoreId, id: u8, guest: GuestStore) -> Work {
    Work::TransferGuest {
        store,
        transfer: Box::new(Transfer {
            id: operation(id),
            guest,
            folder_title: FOLDER.into(),
        }),
    }
}

/// Submits a work and returns the changes that were told before its answer.
fn answer(runtime: &Runtime, handle: Handle, work: Work) -> (Vec<Vec<Family>>, Completion) {
    let ticket = runtime.submit(handle, work).unwrap();
    let mut told = Vec::new();
    loop {
        match next(runtime, handle) {
            Event::Changed { families, .. } => told.push(families),
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => return (told, completion),
            other => panic!("{other:?}"),
        }
    }
}
fn transferred(
    runtime: &Runtime,
    handle: Handle,
    work: Work,
) -> (Vec<Vec<Family>>, GuestTransferred) {
    match answer(runtime, handle, work) {
        (told, Completion::GuestTransferred(answer)) => (told, answer),
        other => panic!("{other:?}"),
    }
}
fn refused(runtime: &Runtime, handle: Handle, work: Work) -> GuestRefusal {
    match transferred(runtime, handle, work) {
        (told, GuestTransferred::Refused(refusal)) if told.is_empty() => refusal,
        other => panic!("{other:?}"),
    }
}
fn status(runtime: &Runtime, handle: Handle, store: StoreId, id: u8) -> Option<Report> {
    let work = Work::GuestTransferStatus {
        store,
        transfer: operation(id),
    };
    match answer(runtime, handle, work) {
        (told, Completion::GuestTransferState(report)) if told.is_empty() => report,
        other => panic!("{other:?}"),
    }
}
fn mappings(
    runtime: &Runtime,
    handle: Handle,
    store: StoreId,
    id: u8,
    offset: u64,
    limit: u32,
) -> GuestMappings {
    let work = Work::GuestTransferMappings {
        store,
        transfer: operation(id),
        offset,
        limit,
    };
    match answer(runtime, handle, work) {
        (told, Completion::GuestTransferMappings(page)) if told.is_empty() => page,
        other => panic!("{other:?}"),
    }
}
fn finish(runtime: &Runtime, handle: Handle, store: StoreId, id: u8) -> GuestTransferFinish {
    let work = Work::FinishGuestTransfer {
        store,
        transfer: operation(id),
    };
    match answer(runtime, handle, work) {
        // The finish changes no family.
        (told, Completion::GuestTransferFinished(finish))
            if told.iter().all(|families| families.is_empty()) =>
        {
            finish
        }
        other => panic!("{other:?}"),
    }
}
fn read(runtime: &Runtime, handle: Handle, family: Family) -> Content {
    match answer(runtime, handle, Work::Read(family)) {
        (_, Completion::Snapshot(snapshot)) => snapshot.content,
        other => panic!("{other:?}"),
    }
}
/// What the read model shows: the Spaces, and the titles of the bookmarks
/// and of the Pins, and the hosts of the rules.
fn shown(runtime: &Runtime, handle: Handle) -> [Vec<String>; 4] {
    let Content::Spaces { strip, .. } = read(runtime, handle, Family::Spaces) else {
        panic!()
    };
    let Content::Bookmarks(bookmarks) = read(runtime, handle, Family::Bookmarks) else {
        panic!()
    };
    let Content::Pins { pins, .. } = read(runtime, handle, Family::Pins) else {
        panic!()
    };
    let Content::Rules(rules) = read(runtime, handle, Family::Rules) else {
        panic!()
    };
    [
        strip.into_iter().map(|space| space.name).collect(),
        bookmarks
            .into_iter()
            .filter(|row| row.parent.is_some())
            .map(|row| row.title)
            .collect(),
        pins.into_iter().map(|pin| pin.title).collect(),
        rules.into_iter().map(|rule| rule.host).collect(),
    ]
}

/// The store of a mount that opens a store again.
fn again(runtime: &Runtime, handle: Handle) -> StoreId {
    match next(runtime, handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    }
}

/// An account's store with its first rows.
fn mounted_account(runtime: &Runtime) -> (Account, Handle, StoreId) {
    let account = Account::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(runtime, handle);
    run(runtime, handle, store, 1, first_rows());
    (account, handle, store)
}

/// A sign-in from Guest Mode, step by step, with every answer lost once.
#[test]
fn a_guest_moves_into_the_account_and_is_retired() {
    let runtime = Runtime::new();
    let (guest, guest_handle, _) = mounted_guest(&runtime);
    let (account, handle, store) = mounted_account(&runtime);
    let before = shown(&runtime, handle);

    // The host did not close the guest's mount yet.
    assert_eq!(
        refused(&runtime, handle, transfer(store, 0x51, guest_store(&guest))),
        GuestRefusal::Store(Refusal::GuestBusy)
    );
    assert_eq!(status(&runtime, handle, store, 0x51), None);
    assert_eq!(close(&runtime, guest_handle).report, CloseReport::Clean);

    // The families are told before the answer, in one change.
    let (told, answer) = transferred(&runtime, handle, transfer(store, 0x51, guest_store(&guest)));
    let GuestTransferred::Committed(report) = answer else {
        panic!("{answer:?}")
    };
    assert_eq!(
        told,
        [vec![
            Family::Spaces,
            Family::Pins,
            Family::Bookmarks,
            Family::Rules
        ]]
    );
    let count = |kind, fate, rows| Count { kind, fate, rows };
    assert_eq!(
        report.counts,
        [
            count(Kind::Space, Fate::Moved, 1),
            count(Kind::Space, Fate::Merged, 1),
            count(Kind::Bookmark, Fate::Moved, 2),
            count(Kind::Pin, Fate::Moved, 1),
            count(Kind::Rule, Fate::Moved, 1),
        ]
    );
    // The mounted account shows it, without a new mount.
    let after = shown(&runtime, handle);
    assert_ne!(after, before);
    assert_eq!(after[0].last().unwrap(), "Own");
    let mut titles = after[1].clone();
    titles.sort();
    assert_eq!(titles, [FOLDER, "a", "b"]);
    assert_eq!(
        (&after[2][..], &after[3][..]),
        (&["p".to_owned()][..], &["r.test".to_owned()][..])
    );

    // The mappings in pages, and one page of all.
    let all = mappings(&runtime, handle, store, 0x51, 0, 0);
    assert!(all.found);
    assert_eq!((all.offset, all.total), (0, report.mappings as u64));
    assert_eq!(all.mappings.len(), report.mappings);
    let mut paged = Vec::new();
    while (paged.len() as u64) < all.total {
        let page = mappings(&runtime, handle, store, 0x51, paged.len() as u64, 3);
        assert_eq!((page.offset, page.total), (paged.len() as u64, all.total));
        assert!((1..=3).contains(&page.mappings.len()));
        paged.extend(page.mappings);
    }
    assert_eq!(paged, all.mappings);
    let past = mappings(&runtime, handle, store, 0x51, u64::MAX, 0);
    assert!(past.found && past.mappings.is_empty());
    let unknown = mappings(&runtime, handle, store, 0x52, 0, 0);
    assert!(!unknown.found && unknown.total == 0 && unknown.mappings.is_empty());

    // The answer was lost: the process ends, and the next mount has it all.
    let undelivered = runtime
        .submit(handle, transfer(store, 0x51, guest_store(&guest)))
        .unwrap();
    let closed = close(&runtime, handle);
    assert!(closed.undelivered.iter().any(|event| matches!(
        event,
        Event::Completed { ticket, completion: Completion::GuestTransferred(GuestTransferred::Committed(_)) }
            if *ticket == undelivered
    )));
    let handle = runtime.open(account.config()).unwrap();
    assert_eq!(again(&runtime, handle), store);
    assert_eq!(status(&runtime, handle, store, 0x51), Some(report.clone()));
    // The same transfer again tells no change and writes nothing.
    assert_eq!(
        transferred(&runtime, handle, transfer(store, 0x51, guest_store(&guest))),
        (Vec::new(), GuestTransferred::Committed(report.clone()))
    );
    // A host that forgot its ID gets the recorded transfer, and its ID.
    assert_eq!(
        transferred(&runtime, handle, transfer(store, 0x52, guest_store(&guest))),
        (
            Vec::new(),
            GuestTransferred::AlreadyTransferred(report.clone())
        )
    );
    assert_eq!(report.transfer, operation(0x51));
    assert_eq!(shown(&runtime, handle), after);

    // The finish of an unknown transfer retires nothing; the recorded one
    // does, once and for good.
    assert_eq!(
        finish(&runtime, handle, store, 0x52),
        GuestTransferFinish::Unknown
    );
    for _ in 0..2 {
        assert_eq!(
            finish(&runtime, handle, store, 0x51),
            GuestTransferFinish::Retired
        );
    }
    let done = status(&runtime, handle, store, 0x51).unwrap();
    assert!(done.finished && done.mappings == 0);
    assert_eq!(done.counts, report.counts);
    let page = mappings(&runtime, handle, store, 0x51, 0, 0);
    assert!(page.found && page.total == 0 && page.mappings.is_empty());

    // No mount opens the retired guest, and the host learns why.
    retired(&runtime, &guest);
    assert_eq!(
        refused(&runtime, handle, transfer(store, 0x53, guest_store(&guest))),
        GuestRefusal::Store(Refusal::GuestRetired)
    );
    // An interrupted deletion that left the control file keeps the reason.
    fs::remove_file(guest.directory.join("data.sqlite")).unwrap();
    retired(&runtime, &guest);
    // The host deletes the directory: the finish still says so.
    fs::remove_dir_all(&guest.directory).unwrap();
    assert_eq!(
        finish(&runtime, handle, store, 0x51),
        GuestTransferFinish::Retired
    );

    // A new guest starts empty in the same place, and is not the old one.
    fs::create_dir(&guest.directory).unwrap();
    let again = runtime.open(guest_config(&guest)).unwrap();
    let new = ready(&runtime, again);
    assert_ne!(new, report.guest);
    run(&runtime, again, new, 1, first_rows());
    assert!(shown(&runtime, again)[1].is_empty());
    assert_eq!(close(&runtime, again).report, CloseReport::Clean);
    assert_eq!(
        finish(&runtime, handle, store, 0x51),
        GuestTransferFinish::SourceChanged
    );
    let (told, answer) = transferred(&runtime, handle, transfer(store, 0x54, guest_store(&guest)));
    // Only the record was written.
    assert!(told.iter().all(|families| families.is_empty()), "{told:?}");
    assert!(matches!(answer, GuestTransferred::NothingToTransfer(_)));
    assert_eq!(
        finish(&runtime, handle, store, 0x54),
        GuestTransferFinish::Retired
    );
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

/// The mount of a retired guest, as the host reads it.
fn retired(runtime: &Runtime, guest: &Account) {
    for config in [guest_config(guest), {
        let mut config = guest_config(guest);
        config.no_legacy_source = None;
        config
    }] {
        let handle = runtime.open(config).unwrap();
        let event = next(runtime, handle);
        assert!(
            matches!(
                &event,
                Event::Mount(MountStatus::Unavailable(MountError::Store(
                    data::Error::GuestRetired
                )))
            ),
            "{event:?}"
        );
        let _ = runtime.join_close(handle, Some(WAIT)).unwrap();
    }
}

/// What a mount cannot take is refused with its reason, and nothing changes.
#[test]
fn a_transfer_that_the_mount_cannot_take_says_why() {
    let runtime = Runtime::new();
    let guest = closed_guest(&runtime);
    let (account, handle, store) = mounted_account(&runtime);
    let before = shown(&runtime, handle);

    // The guest named is the mounted store itself, however it is spelled.
    let own = GuestStore {
        identity: identity(),
        path: account.directory.join("data.sqlite"),
    };
    let mut spelled = own.clone();
    spelled.path = account
        .directory
        .join("..")
        .join(account.directory.file_name().unwrap())
        .join("data.sqlite");
    for named in [own, spelled] {
        assert_eq!(
            refused(&runtime, handle, transfer(store, 0x51, named)),
            GuestRefusal::GuestIsTarget
        );
    }
    // There is no store at the place.
    let nowhere = Account::new();
    assert_eq!(
        refused(
            &runtime,
            handle,
            transfer(store, 0x51, guest_store(&nowhere))
        ),
        GuestRefusal::Store(Refusal::GuestUnreadable)
    );
    // Another mount's store ID, for each work.
    let stale = StoreId::from_bytes([9; 16]);
    for work in [
        transfer(stale, 0x51, guest_store(&guest)),
        Work::GuestTransferStatus {
            store: stale,
            transfer: operation(0x51),
        },
        Work::GuestTransferMappings {
            store: stale,
            transfer: operation(0x51),
            offset: 0,
            limit: 0,
        },
        Work::FinishGuestTransfer {
            store: stale,
            transfer: operation(0x51),
        },
    ] {
        let answered = answer(&runtime, handle, work);
        assert!(
            matches!(answered, (_, Completion::Failed(data::Error::StaleSession))),
            "{answered:?}"
        );
    }
    // The ID names an operation of this store already.
    let answered = answer(&runtime, handle, transfer(store, 1, guest_store(&guest)));
    assert!(
        matches!(
            answered,
            (_, Completion::Failed(data::Error::OperationIdConflict))
        ),
        "{answered:?}"
    );
    assert_eq!(shown(&runtime, handle), before);

    // A store without its first rows, and then with them.
    let young = Account::new();
    let empty = runtime.open(young.fresh()).unwrap();
    let new = ready(&runtime, empty);
    assert_eq!(
        refused(&runtime, empty, transfer(new, 0x51, guest_store(&guest))),
        GuestRefusal::Store(Refusal::TargetNotReady)
    );
    run(&runtime, empty, new, 1, first_rows());
    assert!(matches!(
        transferred(&runtime, empty, transfer(new, 0x51, guest_store(&guest))).1,
        GuestTransferred::Committed(_)
    ));
    assert_eq!(close(&runtime, empty).report, CloseReport::Clean);

    // A guest session after the transfer and before the finish: neither the
    // finish nor another transfer takes what is new.
    let session = runtime.open(guest_config(&guest)).unwrap();
    let guest_id = again(&runtime, session);
    new_space(&runtime, session, guest_id, 9, "Later");
    // A guest's store is never the target.
    let other = closed_guest(&runtime);
    assert_eq!(
        refused(
            &runtime,
            session,
            transfer(guest_id, 0x51, guest_store(&other))
        ),
        GuestRefusal::TargetIsGuest
    );
    let empty = runtime.open(young.config()).unwrap();
    assert_eq!(again(&runtime, empty), new);
    assert_eq!(
        finish(&runtime, empty, new, 0x51),
        GuestTransferFinish::Refused(GuestRefusal::Store(Refusal::GuestBusy))
    );
    assert_eq!(close(&runtime, session).report, CloseReport::Clean);
    assert_eq!(
        finish(&runtime, empty, new, 0x51),
        GuestTransferFinish::SourceChanged
    );
    assert_eq!(
        refused(&runtime, empty, transfer(new, 0x52, guest_store(&guest))),
        GuestRefusal::Store(Refusal::SourceChangedAfterTransfer)
    );
    assert_eq!(close(&runtime, empty).report, CloseReport::Clean);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);

    // A migration session mounts no store.
    let importing = Account::new();
    let mut config = importing.config();
    config.migration = true;
    let session = runtime.open(config).unwrap();
    assert!(matches!(
        next(&runtime, session),
        Event::Mount(MountStatus::Migration(_))
    ));
    assert_eq!(
        refused(
            &runtime,
            session,
            transfer(store, 0x51, guest_store(&guest))
        ),
        GuestRefusal::MigrationSession
    );
    assert_eq!(
        finish(&runtime, session, store, 0x51),
        GuestTransferFinish::Refused(GuestRefusal::MigrationSession)
    );
    assert_eq!(close(&runtime, session).report, CloseReport::NotMounted);
}

/// A change of the Pin scope that the follower has not applied holds the
/// transfer, which goes on after it.
#[test]
fn a_transfer_waits_for_an_open_change_of_the_pin_scope() {
    let runtime = Runtime::new();
    let guest = closed_guest(&runtime);
    let (_account, handle, store) = mounted_account(&runtime);
    // Both are accepted before the worker's next turn, in which the follower
    // applies the choice.
    let change = runtime
        .submit(
            handle,
            Work::Execute(Box::new(Request {
                operation: operation(0x31),
                store,
                expected_revision: None,
                command: Command::ChangePinScope(pins::scope::ChangeScope {
                    source: Scope::Profile,
                    target: Scope::Space,
                    generation: Generation::new(0).unwrap(),
                    preferred_profile: None,
                    preferred_space: None,
                }),
            })),
        )
        .unwrap();
    let held = runtime
        .submit(handle, transfer(store, 0x51, guest_store(&guest)))
        .unwrap();
    let mut answers = Vec::new();
    while answers.len() < 2 {
        if let Event::Completed { ticket, completion } = next(&runtime, handle) {
            answers.push((ticket, completion));
        }
    }
    assert!(
        matches!(&answers[..], [(first, Completion::Outcome(Outcome::PinScopeRequested { .. })), (second, Completion::GuestTransferred(GuestTransferred::Refused(GuestRefusal::Store(Refusal::TargetScopeChangePending))))] if *first == change && *second == held),
        "{answers:?}"
    );
    loop {
        if let Event::PinScopeApplied { .. } = next(&runtime, handle) {
            break;
        }
    }
    assert!(matches!(
        transferred(&runtime, handle, transfer(store, 0x51, guest_store(&guest))).1,
        GuestTransferred::Committed(_)
    ));
    // The guest's Profile Pin is in each Space of the Profile.
    assert_eq!(shown(&runtime, handle)[2], ["p", "p"]);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

/// The scan of the guest has the deadline of a mount's: a transfer that
/// meets it writes nothing, and a repeat goes on.
#[test]
fn a_transfer_that_runs_out_of_time_can_be_repeated() {
    let runtime = Runtime::new();
    let guest = closed_guest(&runtime);
    let (account, handle, store) = mounted_account(&runtime);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
    let mut config = account.config();
    config.probe.guest_scan = Some(Duration::ZERO);
    let handle = runtime.open(config).unwrap();
    assert_eq!(again(&runtime, handle), store);
    let (told, answered) = answer(&runtime, handle, transfer(store, 0x51, guest_store(&guest)));
    assert!(told.is_empty(), "{told:?}");
    assert!(
        matches!(
            answered,
            Completion::Failed(data::Error::VerificationIncomplete(
                snapshot::Incomplete::Deadline
            ))
        ),
        "{answered:?}"
    );
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
    let handle = runtime.open(account.config()).unwrap();
    assert_eq!(again(&runtime, handle), store);
    assert_eq!(status(&runtime, handle, store, 0x51), None);
    assert!(matches!(
        transferred(&runtime, handle, transfer(store, 0x51, guest_store(&guest))).1,
        GuestTransferred::Committed(_)
    ));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

fn tab(text: String) -> LocalTabId {
    LocalTabId::new(text).unwrap()
}
/// A mapping of a Pin of a full split in a Space, with IDs of this length.
fn wide(ordinal: usize, length: usize) -> Mapping {
    let id = |pane: usize| tab(format!("{ordinal:08}-{pane}-{}", "x".repeat(length)));
    Mapping::Pin {
        from: id(9),
        to: id(0),
        owner: PinOwner::Space {
            profile: LocalProfileId::new("p".repeat(length)).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new("s".repeat(length)).unwrap()),
        },
        merged: true,
        dormant: true,
        panes: (0..4).map(id).collect(),
    }
}
/// The answer that hands out these mappings, as the host reads it.
fn encoded(mappings: Vec<Mapping>) -> usize {
    let event = Event::Completed {
        ticket: Ticket(u64::MAX),
        completion: Completion::GuestTransferMappings(GuestMappings {
            found: true,
            offset: u64::MAX,
            total: u64::MAX,
            mappings,
        }),
    };
    let bytes = convert::event(event);
    <HostEvent as wire::Message>::decode(&bytes).unwrap();
    bytes.len()
}

/// No answer comes near the message limit, for a guest of the most rows whose
/// every row is the widest mapping there is, in more than one owner: every
/// page is bounded by its bytes, holds at least one mapping, and the pages
/// are the whole list.
#[test]
fn no_page_of_the_mappings_exceeds_a_message() {
    // IDs of the core and of the clients have 36 characters; a page is
    // bounded whatever their length is.
    for (rows, length) in [
        (phi_store::data::guest_transfer::MAX_ROWS * 2, 27),
        (2_000, 5_000),
    ] {
        let all: Vec<Mapping> = (0..rows).map(|ordinal| wide(ordinal, length)).collect();
        let mut offset = 0;
        let mut pages = 0;
        while offset < rows {
            let taken = page(all[offset..].to_vec(), 0);
            assert!(!taken.is_empty());
            assert_eq!(taken[..], all[offset..offset + taken.len()]);
            offset += taken.len();
            pages += 1;
            let size = encoded(taken);
            assert!(size <= PAGE_BYTES + 64, "{size}");
            assert!(size < wire::MAX_MESSAGE_BYTES / 2);
        }
        assert_eq!(offset, rows);
        assert!(pages > 1);
    }
    // A page is as full as it can be: one more would not have fitted.
    let all: Vec<Mapping> = (0..30_000).map(|ordinal| wide(ordinal, 27)).collect();
    let bound = |mappings: &[Mapping]| {
        mappings
            .iter()
            .map(crate::worker::guest_transfer::encoded_bound)
            .sum::<usize>()
    };
    let first = page(all.clone(), 0).len();
    assert!(first < all.len());
    assert!(bound(&all[..first]) <= PAGE_BYTES && bound(&all[..=first]) > PAGE_BYTES);
    // The host's limit holds as well, and a mapping larger than a page goes
    // alone.
    assert_eq!(page(all.clone(), 7).len(), 7);
    assert_eq!(page(all, usize::MAX).len(), first);
    let huge = vec![wide(0, PAGE_BYTES / 7), wide(1, 1)];
    assert_eq!(page(huge, 0).len(), 1);
    assert_eq!(page(Vec::new(), 0).len(), 0);
}

/// The bound of a mapping is no less than what it takes, for every kind.
#[test]
fn the_bound_of_a_mapping_covers_its_bytes() {
    let profile = LocalProfileId::new("Default".into()).unwrap();
    let space = |text: &str| LocalSpaceId::new(text.into()).unwrap();
    let pin = |owner, panes: usize| Mapping::Pin {
        from: tab("a".into()),
        to: tab("b".into()),
        owner,
        merged: true,
        dormant: true,
        panes: (0..panes).map(|pane| tab(format!("pane {pane}"))).collect(),
    };
    let empty = encoded(Vec::new());
    for mapping in [
        Mapping::Profile {
            from: profile.clone(),
            to: profile.clone(),
        },
        Mapping::Space {
            from: space("a"),
            to: space("b"),
        },
        Mapping::Bookmark {
            from: tab("a".into()),
            to: tab("b".repeat(300)),
        },
        pin(PinOwner::App, 0),
        pin(PinOwner::Profile(profile.clone()), 2),
        pin(
            PinOwner::Space {
                profile: profile.clone(),
                space: SpaceRef::Default,
            },
            4,
        ),
        pin(
            PinOwner::Space {
                profile,
                space: SpaceRef::Space(space(&"s".repeat(70_000))),
            },
            4,
        ),
    ] {
        let bound = crate::worker::guest_transfer::encoded_bound(&mapping);
        let many = encoded(vec![mapping.clone(); 100]) - empty;
        assert!(many <= bound * 100 + 8, "{mapping:?}: {many} > {bound}00");
    }
}

/// The last stage of the measurement of a large guest
/// (`docs/guest-transfer.md`, slice 5; `scripts/measure_guest_transfer.py`):
/// a mount of the account that holds the moved rows, every page of the
/// mappings, and the finish. Without the script it does nothing.
#[test]
#[ignore = "a measurement, by scripts/measure_guest_transfer.py"]
fn measure_the_read_and_the_finish() {
    let Some(directory) = std::env::var_os("PHI_GUEST_MEASURE") else {
        return;
    };
    let directory = PathBuf::from(directory).canonicalize().unwrap();
    // The script deletes the stores.
    let account = std::mem::ManuallyDrop::new(Account {
        directory: directory.join("account"),
    });
    let runtime = Runtime::new();
    let began = std::time::Instant::now();
    let handle = runtime.open(account.config()).unwrap();
    let store = again(&runtime, handle);
    println!("ms mount {}", began.elapsed().as_millis());
    let began = std::time::Instant::now();
    let (mut offset, mut pages) = (0, 0);
    loop {
        let page = mappings(&runtime, handle, store, 1, offset, 0);
        offset += page.mappings.len() as u64;
        pages += 1;
        if offset >= page.total {
            break;
        }
    }
    println!("ms mappings {}", began.elapsed().as_millis());
    println!("mappings {offset} in {pages} pages");
    let began = std::time::Instant::now();
    assert_eq!(
        finish(&runtime, handle, store, 1),
        GuestTransferFinish::Retired
    );
    println!("ms finish {}", began.elapsed().as_millis());
}
