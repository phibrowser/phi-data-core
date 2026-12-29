//! Interruptions, repeats, the finish and the refusals of a guest's transfer.
//! What a setup of the sync does with a store that holds the record is in
//! `data_sync_guest_transfer_replica_tests.rs`.
use super::*;
use crate::data::guest_transfer::{LIMIT, MAX_ROWS};

pub(in crate::data::tests) fn id(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
pub(in crate::data::tests) fn plain_guest() -> Side {
    let guest = guest(&["Default"]);
    guest.run(|store| {
        let own = in_default("Default");
        let inside = folder(store, &own, None, "f");
        bookmark(store, &own, Some(&inside), "a");
        let work = space(store, "Default", "Work");
        dress(store, &work, "ocean", "#0000ff");
        bookmark(store, &in_space("Default", &work), None, "b");
        pin(store, of_profile("Default"), &["p"], None);
        rule(store, Target::Space(work), "r.test", None, false);
    });
    guest
}
pub(in crate::data::tests) fn status(account: &Side, n: u8) -> Option<Report> {
    account.run(|store| store.guest_transfer_status(store.token(), id(n)).unwrap())
}
pub(in crate::data::tests) fn finish(account: &Side, n: u8) -> Finish {
    account.run(|store| {
        store
            .finish_guest_transfer(store.token(), id(n), &snapshot::Control::default())
            .unwrap()
    })
}
fn mount(side: &Side) -> Result<(), Error> {
    let mut lock = locking::AccountLock::acquire(&side.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &side.identity).unwrap();
    Store::open(&mut control, &side.path).map(drop)
}

/// Only a guest's store that is certainly not there counts as deleted by the
/// host. A finish that cannot look at the place fails, records nothing and
/// keeps the mappings; the next one that can answers. A transfer from such a
/// place fails as well.
#[cfg(unix)]
#[test]
fn a_finish_that_cannot_look_at_the_guest_answers_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let (guest, account) = (plain_guest(), account(&["Default"]));
    moved(&account, &guest, 1);
    let kept = mappings(&account, 1);
    assert!(!kept.is_empty());
    let lock = |mode| {
        std::fs::set_permissions(&guest.dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    lock(0o000);
    let answers = account.run(|store| {
        let finished =
            store.finish_guest_transfer(store.token(), id(1), &snapshot::Control::default());
        // The store goes on after it.
        assert!(store.ready(store.token()).is_ok());
        (finished, start(store, &guest, 2))
    });
    lock(0o700);
    use std::io::ErrorKind::PermissionDenied;
    assert!(
        matches!(
            answers.0,
            Err(Error::Control(control::Error::Io(PermissionDenied)))
        ),
        "{:?}",
        answers.0
    );
    assert!(
        matches!(
            answers.1,
            Err(Error::Control(control::Error::Io(PermissionDenied)))
        ),
        "{:?}",
        answers.1
    );
    assert_eq!(mappings(&account, 1), kept);
    mount(&guest).unwrap();
    assert_eq!(finish(&account, 1), Finish::Retired);
    assert!(mappings(&account, 1).is_empty());
    // A certain absence.
    std::fs::remove_dir_all(&guest.dir).unwrap();
    assert_eq!(finish(&account, 1), Finish::Retired);
}

/// An interruption before the commit leaves the account as it was, wherever
/// it comes; the same transfer then goes through and makes the same rows.
#[test]
fn an_interruption_before_the_commit_leaves_nothing() {
    let guest = plain_guest();
    let reference = account(&["Default"]);
    moved(&reference, &guest, 1);
    let rows = |side: &Side| side.run(|store| (tree(store), grid(store), bookmarks(store).len()));
    let account = account(&["Default"]);
    let before = account.digest();
    let mut part = 0;
    loop {
        let failed = account.run(|store| {
            store.failure = Some(Failure::GuestPart(part));
            let result = start(store, &guest, 1);
            store.failure = None;
            // The store goes on after it.
            assert!(store.ready(store.token()).is_ok());
            assert!(store.db.is_autocommit());
            result
        });
        match failed {
            Err(Error::Storage(None)) => assert_eq!(account.digest(), before, "part {part}"),
            Ok(Transferred::Committed(_)) => break,
            other => panic!("{other:?}"),
        }
        part += 1;
    }
    // The Space, its theme and opacity, the folder, the trees, two for the
    // Pins' identities, the Pins and the rules.
    assert_eq!(part, 9);
    assert_eq!(rows(&account), rows(&reference));
    let ids = |side: &Side| mappings(side, 1);
    assert_eq!(ids(&account), ids(&reference), "the new IDs are planned");

    let record = Side::new("staging", 0x72);
    record.run(|store| first_rows(store, &["Default"]));
    let before = record.digest();
    record.run(|store| {
        store.failure = Some(Failure::GuestRecord);
        assert!(matches!(start(store, &guest, 1), Err(Error::Storage(None))));
    });
    assert_eq!(record.digest(), before);
    assert_eq!(status(&record, 1), None);
}

/// A lost answer after the commit: the store is fenced, and the next mount
/// answers from the record.
#[test]
fn a_lost_answer_is_found_in_the_record() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    account.run(|store| {
        store.failure = Some(Failure::Commit);
        assert!(matches!(
            start(store, &guest, 1),
            Err(Error::CommitOutcomeUnknown)
        ));
        assert!(store.ready(store.token()).is_err());
    });
    let report = status(&account, 1).unwrap();
    assert!(report.moved && !report.finished);
    assert_eq!(report.guest, StoreId::from_bytes(guest.uuid));
    let maps = mappings(&account, 1);
    assert_eq!(maps.len(), report.mappings);
    let page = |offset, limit| {
        account.run(|store| {
            store
                .guest_transfer_mappings(store.token(), id(1), offset, limit)
                .unwrap()
        })
    };
    assert_eq!(page(2, 3), maps[2..5]);
    assert!(page(maps.len(), 3).is_empty());
    assert_eq!(status(&account, 2), None);
}

/// The record decides a repeat: the same ID gets the stored answer, another
/// ID for the same guest its report, and a guest written afterwards nothing.
#[test]
fn a_repeat_writes_nothing() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    let report = moved(&account, &guest, 1);
    let after = account.digest();
    assert_eq!(
        account.run(|store| start(store, &guest, 1).unwrap()),
        Transferred::Committed(report.clone())
    );
    assert_eq!(
        account.run(|store| start(store, &guest, 2).unwrap()),
        Transferred::AlreadyTransferred(report.clone())
    );
    guest.run(|store| {
        bookmark(store, &in_default("Default"), None, "later");
    });
    // The stored answer does not look at the guest at all.
    assert_eq!(
        account.run(|store| start(store, &guest, 1).unwrap()),
        Transferred::Committed(report)
    );
    assert_eq!(
        account.run(|store| start(store, &guest, 3).unwrap()),
        Transferred::Refused(Refusal::SourceChangedAfterTransfer)
    );
    assert_eq!(finish(&account, 1), Finish::SourceChanged);
    assert_eq!(account.digest(), after);
    mount(&guest).unwrap();
    // A transfer ID stands for one guest.
    let other = Side::new("windows", 0x61);
    account.run(|store| {
        assert!(matches!(
            start(store, &other, 1),
            Err(Error::OperationIdConflict)
        ));
    });
}

/// An ID that the store used is refused, whether as the transfer's own or as
/// one that the transfer derives.
#[test]
fn an_operation_id_of_the_store_is_no_transfer() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    account.run(|store| {
        let used = Request {
            operation: id(9),
            ..request(
                store,
                Command::CreateFolder(CreateFolder {
                    title: "x".into(),
                    destination: Destination {
                        owner: in_default("Default"),
                        parent: Parent::UseRoot,
                    },
                    index: None,
                }),
            )
        };
        store.execute_at(store.token(), &used, date()).unwrap();
        assert!(matches!(
            start(store, &guest, 9),
            Err(Error::OperationIdConflict)
        ));
        let derived = Request {
            operation: phi_core::ids::generate_guest_transfer_operation(
                store.token.store,
                id(1),
                3,
            ),
            ..used.clone()
        };
        store.execute_at(store.token(), &derived, date()).unwrap();
        assert!(matches!(
            start(store, &guest, 1),
            Err(Error::OperationIdConflict)
        ));
        assert_eq!(tree(store).len(), 2, "nothing of the guest");
        // The other way round: the transfer's own ID and those of its parts.
        assert!(matches!(
            start(store, &guest, 2).unwrap(),
            Transferred::Committed(_)
        ));
        for operation in [
            id(2),
            phi_core::ids::generate_guest_transfer_operation(store.token.store, id(2), 0),
        ] {
            let late = Request {
                operation,
                ..used.clone()
            };
            assert!(matches!(
                store.execute_at(store.token(), &late, date()),
                Err(Error::OperationIdConflict)
            ));
        }
    });
}

/// A part that the Store refuses ends the transfer with its reason.
#[test]
fn a_refused_part_keeps_its_reason() {
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    guest.run(|store| {
        bookmark(store, &in_default("Default"), None, "a");
        rule(store, Target::Default, "new.test", None, false);
    });
    account.run(|store| {
        rule(store, Target::Default, "own.test", None, false);
        let rank =
            phi_core::rank::StoredRank::from_wire(phi_core::wire::SettingValue::string("!", 0));
        store
            .db
            .execute(
                "UPDATE url_rules SET rank=?",
                [crate::values::RankValue(rank)],
            )
            .unwrap();
        assert!(matches!(
            start(store, &guest, 1),
            Err(Error::GuestTransferRejected(Rejection::InvalidRank))
        ));
        assert!(tree(store).is_empty());
    });
    assert_eq!(status(&account, 1), None);
}

/// The finish retires the guest: it does not mount again, says so, and the
/// record keeps the numbers without the mappings.
#[test]
fn the_finish_retires_the_guest() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    assert_eq!(finish(&account, 1), Finish::Unknown);
    let report = moved(&account, &guest, 1);
    // Busy: nothing happens.
    let held = locking::AccountLock::acquire(&guest.dir).unwrap();
    assert_eq!(finish(&account, 1), Finish::Refused(Refusal::GuestBusy));
    drop(held);
    // Interrupted between the two stores: the guest is retired, the record
    // is not finished, and a repeat completes it.
    account.run(|store| {
        store.failure = Some(Failure::GuestRetired);
        assert!(
            store
                .finish_guest_transfer(store.token(), id(1), &snapshot::Control::default())
                .is_err()
        );
    });
    assert!(matches!(mount(&guest), Err(Error::GuestRetired)));
    assert!(!status(&account, 1).unwrap().finished);
    let data = guest.digest();
    assert_eq!(finish(&account, 1), Finish::Retired);
    assert_eq!(finish(&account, 1), Finish::Retired);
    assert_eq!(guest.digest(), data, "the data file is not touched");
    let finished = status(&account, 1).unwrap();
    assert_eq!(
        finished,
        Report {
            finished: true,
            mappings: 0,
            ..report.clone()
        }
    );
    assert!(mappings(&account, 1).is_empty());
    assert_eq!(
        account.run(|store| start(store, &guest, 1).unwrap()),
        Transferred::Committed(finished)
    );
    // Another account cannot take a retired guest, nor this one again.
    assert_eq!(
        account.run(|store| start(store, &guest, 2).unwrap()),
        Transferred::Refused(Refusal::GuestRetired)
    );
    // The host deleted the directory; a new guest's store is another one.
    fs::remove_dir_all(&guest.dir).unwrap();
    assert_eq!(finish(&account, 1), Finish::Retired);
    let fresh = Side::new("local", 0x65);
    fresh.run(|store| {
        first_rows(store, &["Default"]);
        bookmark(store, &in_default("Default"), None, "new");
    });
    moved(&account, &fresh, 3);
}

/// Two accounts moved the same guest: the first finish retires it, and the
/// second finds what it wants to retire retired.
#[test]
fn a_guest_that_two_accounts_moved_is_retired_once() {
    let guest = plain_guest();
    let (first, second) = (account(&["Default"]), Side::new("staging", 0x75));
    second.run(|store| first_rows(store, &["Default"]));
    moved(&first, &guest, 1);
    moved(&second, &guest, 2);
    assert_eq!(finish(&first, 1), Finish::Retired);
    assert_eq!(finish(&second, 2), Finish::Retired);
    assert!(status(&second, 2).unwrap().finished);
}

/// A guest that no build of this schema opened yet is read as it stands and
/// not migrated by the transfer.
#[test]
fn a_guest_of_the_schema_before_is_read_and_retired_without_a_migration() {
    let older = super::super::migration_v13_tests::recorded();
    let bytes = || fs::read(&older.path).unwrap();
    let before = bytes();
    let profiles: Vec<String> = Connection::open(&older.path)
        .unwrap()
        .prepare("SELECT local_id FROM profiles ORDER BY local_id<>'Default',local_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let names: Vec<&str> = profiles.iter().map(String::as_str).collect();
    let account = account(&names);
    account.run(|store| {
        let moving = Transfer {
            id: id(1),
            guest: GuestStore {
                identity: older.identity.clone(),
                path: older.path.clone(),
            },
            folder_title: FOLDER.into(),
        };
        let result = store.transfer_guest_at(
            store.token(),
            &moving,
            &snapshot::Control::default(),
            date(),
        );
        let Ok(Transferred::Committed(report)) = result else {
            panic!("{result:?}")
        };
        assert!(count(&report, Kind::Bookmark, Fate::Moved) > 0);
        assert!(!tree(store).is_empty());
    });
    assert_eq!(finish(&account, 1), Finish::Retired);
    assert!(bytes() == before, "the data file is not migrated");
    let mut lock = locking::AccountLock::acquire(&older.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &older.identity).unwrap();
    assert!(matches!(
        Store::open(&mut control, &older.path),
        Err(Error::GuestRetired)
    ));
}

/// Another store at the guest's place is never retired.
#[test]
fn the_finish_leaves_another_store_alone() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    moved(&account, &guest, 1);
    let other = Side::new("local", 0x66);
    for name in ["data.sqlite", "control.sqlite"] {
        fs::copy(other.dir.join(name), guest.dir.join(name)).unwrap();
    }
    assert_eq!(finish(&account, 1), Finish::SourceChanged);
    mount(&guest).unwrap();
    assert!(!status(&account, 1).unwrap().finished);
}

/// An empty guest writes only its record and is retired like any other. It
/// does not stand in the way of what that guest makes later.
#[test]
fn an_empty_guest_has_nothing_to_transfer() {
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    let before = account.run(|store| (strip(store), tree(store)));
    let report = match account.run(|store| start(store, &guest, 1).unwrap()) {
        Transferred::NothingToTransfer(report) => report,
        other => panic!("{other:?}"),
    };
    assert_eq!(account.run(|store| (strip(store), tree(store))), before);
    assert_eq!(
        account.run(|store| start(store, &guest, 1).unwrap()),
        Transferred::NothingToTransfer(report)
    );
    guest.run(|store| {
        bookmark(store, &in_default("Default"), None, "later");
    });
    assert_eq!(finish(&account, 1), Finish::SourceChanged);
    moved(&account, &guest, 2);
    assert_eq!(finish(&account, 2), Finish::Retired);
    assert!(matches!(mount(&guest), Err(Error::GuestRetired)));
    // A deletion of the directory that took the data file and then stopped.
    fs::remove_file(&guest.path).unwrap();
    assert!(matches!(mount(&guest), Err(Error::GuestRetired)));
}

/// Every refusal is typed, writes nothing, and leaves the guest usable.
#[test]
fn a_refusal_writes_nothing() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    let before = account.digest();
    let refused = |side: &Side, guest: &Side| match side.run(|store| start(store, guest, 1)) {
        Ok(Transferred::Refused(refusal)) => refusal,
        other => panic!("{other:?}"),
    };
    {
        let _held = locking::AccountLock::acquire(&guest.dir).unwrap();
        assert_eq!(refused(&account, &guest), Refusal::GuestBusy);
    }
    // The account's own store is mounted, so it is busy as a guest.
    let own = account.run(|store| {
        store.transfer_guest_at(
            store.token(),
            &transfer(&account, 1),
            &snapshot::Control::default(),
            date(),
        )
    });
    assert!(matches!(own, Ok(Transferred::Refused(Refusal::GuestBusy))));
    let empty = Side::new("staging", 0x73);
    assert_eq!(refused(&empty, &guest), Refusal::TargetNotReady);

    let mut stranger = transfer(&guest, 1);
    stranger.guest.identity = control::Identity::new("local".into(), "someone".into()).unwrap();
    let mut missing = transfer(&guest, 1);
    missing.guest.path = guest.dir.join("none").join("data.sqlite");
    for wrong in [stranger, missing] {
        let result = account.run(|store| {
            store.transfer_guest_at(store.token(), &wrong, &snapshot::Control::default(), date())
        });
        assert!(
            matches!(result, Ok(Transferred::Refused(Refusal::GuestUnreadable))),
            "{result:?}"
        );
    }
    assert!(!guest.dir.join("none").exists());

    let newer = plain_guest();
    Connection::open(&newer.path)
        .unwrap()
        .execute_batch("PRAGMA user_version=99")
        .unwrap();
    assert_eq!(refused(&account, &newer), Refusal::GuestNewer);
    let damaged = plain_guest();
    fs::write(&damaged.path, b"not a store").unwrap();
    assert_eq!(refused(&account, &damaged), Refusal::GuestUnreadable);
    let gone = plain_guest();
    fs::remove_file(&gone.path).unwrap();
    assert_eq!(refused(&account, &gone), Refusal::GuestUnreadable);

    // A cancelled call is no verdict on the guest.
    let cancelled = snapshot::Control::default();
    cancelled.cancel();
    account.run(|store| {
        let result =
            store.transfer_guest_at(store.token(), &transfer(&guest, 1), &cancelled, date());
        assert!(
            matches!(result, Err(Error::VerificationIncomplete(_))),
            "{result:?}"
        );
    });
    assert_eq!(account.digest(), before);
    moved(&account, &guest, 1);
}

/// An open Pin scope choice of the account holds the transfer until it ends.
#[test]
fn an_open_scope_choice_of_the_account_is_waited_for() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    account.run(|store| {
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let choice = request(
            store,
            Command::ChangePinScope(pins::scope::ChangeScope {
                source: state.actual,
                target: Scope::App,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        );
        let chosen = store.execute_at(store.token(), &choice, date()).unwrap();
        assert_eq!(
            start(store, &guest, 1).unwrap(),
            Transferred::Refused(Refusal::TargetScopeChangePending)
        );
        exec(
            store,
            Command::ApplyPinScope(pins::scope::ApplyScope {
                transition: choice.operation,
                desired_revision: chosen.revision(),
            }),
        );
        assert!(matches!(
            start(store, &guest, 1).unwrap(),
            Transferred::Committed(_)
        ));
        assert_eq!(grid(store), ["app|p"]);
    });
}

/// A record that does not read back stops the mount.
#[test]
fn a_changed_record_is_refused_at_the_mount() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    moved(&account, &guest, 1);
    let db = Connection::open(&account.path).unwrap();
    for sql in [
        "UPDATE lifecycle_journals SET stage=2 WHERE kind=44",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence||x'00' AS BLOB) WHERE kind=44",
        "UPDATE lifecycle_journals SET enrollment_epoch=1 WHERE kind=44",
    ] {
        db.execute_batch("SAVEPOINT one").unwrap();
        let bytes = fs::read(&account.path).unwrap();
        db.execute_batch(sql).unwrap();
        db.execute_batch(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1; RELEASE one",
        )
        .unwrap();
        assert!(mount(&account).is_err(), "{sql}");
        fs::write(&account.path, bytes).unwrap();
    }
}

/// A guest whose store is an imported legacy store, with the marks of its
/// import and the rows that only an import writes.
#[test]
fn an_imported_guest_is_moved_like_any_other() {
    use crate::{
        migration::tests::{Account, FIRST, identity},
        migration_activate::tests::mountable,
        migration_import::tests::Codec,
    };
    let imported = Account::new();
    let digest = imported.verified(&Codec::default(), mountable());
    crate::migration_activate::activate(
        &mut imported.lock(),
        &identity(),
        &imported.data(),
        FIRST,
        digest,
        &snapshot::Control::default(),
    )
    .unwrap();
    let (spaces, rows, pins, rules, profiles) = {
        let mut lock = imported.lock();
        let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
        let mut store = Store::open(&mut control, &imported.data()).unwrap();
        // The reference has no Pin of its actual scope.
        let owner = {
            let space = strip(&store).remove(0);
            match store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .actual
            {
                Scope::App => PinOwner::App,
                Scope::Profile => PinOwner::Profile(space.profile),
                Scope::Space => of_space(space.profile.as_str(), &space.id),
            }
        };
        pin(&mut store, owner, &["later", "beside"], None);
        assert!(number(&store, "SELECT count(*) FROM legacy_extensions") > 0);
        let profiles: Vec<String> = store
            .db
            .prepare("SELECT local_id FROM profiles ORDER BY local_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        (
            strip(&store).len(),
            tree(&store).len(),
            grid(&store).len(),
            live_rules(&store).len(),
            profiles,
        )
    };
    assert!(rows > 0 && pins > 0 && rules > 0, "{rows} {pins} {rules}");
    let names: Vec<&str> = profiles.iter().map(String::as_str).collect();
    let account = account(&names);
    account.run(|store| {
        let scope = {
            let mut lock = imported.lock();
            let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
            let guest = Store::open(&mut control, &imported.data()).unwrap();
            guest
                .inspect_pin_scope(guest.token())
                .unwrap()
                .unwrap()
                .actual
        };
        set_scope(store, scope);
        let own = (strip(store).len(), tree(store).len());
        let result = store
            .transfer_guest_at(
                store.token(),
                &Transfer {
                    id: id(1),
                    guest: GuestStore {
                        identity: identity(),
                        path: imported.data(),
                    },
                    folder_title: FOLDER.into(),
                },
                &snapshot::Control::default(),
                date(),
            )
            .unwrap();
        let Transferred::Committed(report) = result else {
            panic!("{result:?}")
        };
        let moved = |kind| count(&report, kind, Fate::Moved) as usize;
        let merged = |kind| count(&report, kind, Fate::Merged) as usize;
        assert_eq!(moved(Kind::Space) + merged(Kind::Space), spaces);
        assert_eq!(strip(store).len(), own.0 + moved(Kind::Space));
        assert_eq!(moved(Kind::Folder) + moved(Kind::Bookmark), rows);
        let folder = tree(store)
            .iter()
            .filter(|line| line.ends_with(FOLDER))
            .count();
        assert_eq!(tree(store).len(), own.1 + rows + folder);
        // The import left a dormant Pin of the Profile, which stays dormant.
        assert_eq!(grid(store).len(), pins);
        assert_eq!(moved(Kind::Pin), pins + 1);
        assert_eq!(
            number(store, "SELECT count(*) FROM tab_rows WHERE pin_dormant=1"),
            1
        );
        assert_eq!(moved(Kind::Rule), rules);
    });
    account.run(|_| {});
}

/// The limit on the size refuses a guest whole.
#[test]
fn a_guest_beyond_the_limit_is_refused_whole() {
    let (guest, account) = (plain_guest(), account(&["Default"]));
    let before = account.digest();
    LIMIT.with(|limit| limit.set(4));
    let result = account.run(|store| start(store, &guest, 1).unwrap());
    LIMIT.with(|limit| limit.set(MAX_ROWS));
    assert_eq!(result, Transferred::Refused(Refusal::TooLarge));
    assert_eq!(account.digest(), before);
    moved(&account, &guest, 1);
}
