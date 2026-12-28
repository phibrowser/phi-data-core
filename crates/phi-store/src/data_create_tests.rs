use super::*;
use crate::values::RankValue;
use phi_core::bookmarks::{
    creation::CreateFolder,
    movement::{Destination, Owner, Parent},
};
fn command(parent: Parent) -> Request {
    Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::CreateFolder(CreateFolder {
            title: "folder\0é".into(),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent,
            },
            index: Some(0),
        }),
    }
}
#[test]
fn created_id_dates_position_and_receipt_are_durable_and_retry_does_not_duplicate() {
    for lost in [false, true] {
        let fixture = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let request = command(Parent::UseRoot);
        let token = store.token();
        if lost {
            store.failure = Some(Failure::Commit);
        }
        let result = store.execute_at(token, &request, date());
        if lost {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        } else {
            assert!(matches!(result, Ok(Outcome::Created { .. })));
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        let Outcome::Created { revision, ids } = outcome else {
            panic!()
        };
        assert_eq!(revision.get(), 1);
        assert_eq!(ids.len(), 1);
        type CreatedRow = (
            String,
            String,
            String,
            i64,
            TimestampValue,
            TimestampValue,
            i64,
            i64,
            RankValue,
            Option<Vec<u8>>,
        );
        let row:CreatedRow=store.db.query_row("SELECT title,url,parent_id,local_index,created_at,updated_at,content_stamp,location_stamp,rank,sync_uuid FROM tab_rows WHERE local_id=?",[ids[0].as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).unwrap();
        assert_eq!(
            (&row.0, &row.1, &row.2, row.3),
            (
                &"folder\0é".into(),
                &"https://bookmark.phi/folder".into(),
                &"root".into(),
                0
            )
        );
        assert_eq!(
            (row.4, row.5, row.6, row.7),
            (TimestampValue(date()), TimestampValue(date()), 1123, 0)
        );
        assert_eq!(row.8.0.legal_value(), Some("I"));
        assert_eq!(row.8.0.stamp(), 0);
        assert!(row.9.is_none());
        assert_eq!(header(&store.db).unwrap(), (1, 2));
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            3
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT local_index FROM tab_rows WHERE local_id='a'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT updated_at FROM tab_rows WHERE local_id='a'",
                    [],
                    |r| r.get::<_, TimestampValue>(0)
                )
                .unwrap(),
            TimestampValue(LocalTimestamp::from_unix_milliseconds(10))
        );
        let mut conflict = request;
        let Command::CreateFolder(folder) = &mut conflict.command else {
            panic!()
        };
        folder.title = "other".into();
        assert_eq!(
            store.execute_at(store.token(), &conflict, date()),
            Err(Error::OperationIdConflict)
        );
    }
}
#[test]
fn create_and_neighbor_changes_roll_back_together_at_every_transaction_stage() {
    for point in [
        Failure::Reservation,
        Failure::Row,
        Failure::MoveRow(0),
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = Fixture::new();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let request = command(Parent::UseRoot);
        store.failure = Some(point);
        assert_eq!(
            store.execute_at(store.token(), &request, date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        assert_eq!(fixture.scan().digest(), before);
        store.failure = None;
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Created { .. }
        ));
    }
}
#[test]
fn invalid_explicit_parent_and_wrong_owner_never_fall_back_to_root() {
    for (parent, expected) in [
        ("missing", Rejection::InvalidParent),
        ("a", Rejection::InvalidParent),
        ("other-root", Rejection::WrongOwner),
    ] {
        let fixture = super::movement::fixture();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let request = command(Parent::Explicit(LocalTabId::new(parent.into()).unwrap()));
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(0).unwrap(),
                reason: expected
            }
        );
        assert_eq!(header(&store.db).unwrap(), (0, 3));
        assert_eq!(store.control.state().unwrap().high_water, 50);
    }
}
#[test]
fn deriving_a_previously_unranked_neighbor_is_not_a_user_edit() {
    let fixture = Fixture::new();
    let db = fixture.connection();
    db.execute_batch("UPDATE tab_rows SET sync_uuid=NULL WHERE local_id='a'; DELETE FROM entity_cursors; UPDATE store_meta SET storage_commit_sequence=2").unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store
        .execute_at(store.token(), &command(Parent::UseRoot), date())
        .unwrap();
    let (rank, date, content, location): (RankValue, TimestampValue, i64, i64) = store
        .db
        .query_row(
            "SELECT rank,updated_at,content_stamp,location_stamp FROM tab_rows WHERE local_id='a'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(rank.0.stamp(), 0);
    assert_eq!(
        date,
        TimestampValue(LocalTimestamp::from_unix_milliseconds(10))
    );
    assert_eq!((content, location), (40, 30));
}

#[test]
fn unavailable_profiles_and_hidden_spaces_reject_every_bookmark_mutation_without_restamping() {
    use phi_core::bookmarks::{
        deletion::DeleteRequest,
        movement::{MoveRequest, Selection},
    };
    for (availability, visibility) in [(1, 0), (2, 0), (0, 1), (0, 2), (0, 3)] {
        let fixture = Fixture::new();
        let db = fixture.connection();
        let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
        db.execute(
            "INSERT INTO spaces VALUES('work','Default','Work','','',0,0,?,?,?,0)",
            params![date, date, visibility],
        )
        .unwrap();
        db.execute("UPDATE profiles SET availability=?", [availability])
            .unwrap();
        db.execute_batch("UPDATE tab_rows SET space_ref_kind=1,space_id='work'; UPDATE bookmark_roots SET space_ref_kind=1,space_ref_id='work'; UPDATE store_meta SET storage_commit_sequence=2").unwrap();
        drop(db);
        let owner = Owner {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
        };
        let selection = Selection::new(vec![LocalTabId::new("a".into()).unwrap()]).unwrap();
        let mut bookmark = super::bookmark_creation::command().command;
        let Command::CreateBookmark(c) = &mut bookmark else {
            panic!()
        };
        c.destination.owner = owner.clone();
        let mut edit = super::editing::command().command;
        let Command::EditBookmark(c) = &mut edit else {
            panic!()
        };
        c.owner = owner.clone();
        let commands = [
            bookmark,
            edit,
            Command::RenameBookmark(RenameBookmark {
                id: LocalTabId::new("a".into()).unwrap(),
                profile: owner.profile.clone(),
                space: owner.space.clone(),
                title: "new".into(),
                empty_title: EmptyTitle::Preserve,
            }),
            Command::MoveBookmarks(MoveRequest {
                selection: selection.clone(),
                source: owner.clone(),
                destination: Destination {
                    owner: owner.clone(),
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
            Command::DeleteBookmarks(DeleteRequest {
                selection,
                owner: owner.clone(),
            }),
            Command::CreateFolder(CreateFolder {
                title: "new".into(),
                destination: Destination {
                    owner,
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
        ];
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        for (i, command) in commands.into_iter().enumerate() {
            let request = Request {
                operation: OperationId::from_bytes([40 + i as u8; 16]),
                store: StoreId::from_bytes([2; 16]),
                expected_revision: None,
                command,
            };
            let outcome = store
                .execute_at(store.token(), &request, super::date())
                .unwrap();
            assert!(
                matches!(
                    outcome,
                    Outcome::Rejected {
                        reason: Rejection::UnavailableOwner,
                        ..
                    }
                ),
                "{availability}/{visibility}/{i}: {outcome:?}"
            );
        }
        assert_eq!(header(&store.db).unwrap(), (0, 8));
        assert_eq!(store.control.state().unwrap().high_water, 50);
    }
}
