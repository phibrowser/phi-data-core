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

#[test]
fn guest_plan_is_atomic_bound_and_recoverable() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let token = store.token();
    let first = command(Parent::UseRoot);
    let mut second = first.clone();
    second.operation = OperationId::from_bytes([8; 16]);
    second.expected_revision = Some(StoreRevision::new(1).unwrap());
    let plan = [first, second];
    store.db.execute_batch("CREATE TEMP TRIGGER stop_second BEFORE INSERT ON command_receipts WHEN NEW.committed_revision=2 BEGIN SELECT RAISE(ABORT,'injected'); END").unwrap();
    assert!(store.apply_guest_plan(token, [5;32], &plan).is_err());
    assert_eq!(header(&store.db).unwrap(),(0,1));
    assert!(store.receipt(token,plan[0].operation).unwrap().is_none());
    store.db.execute_batch("DROP TRIGGER stop_second").unwrap();
    assert!(store.lookup_guest_plan(token,[5;32],&plan).unwrap().is_none());
    let done=store.apply_guest_plan(token,[5;32],&plan).unwrap();
    assert_eq!(done.len(),2);
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let token=store.token();
    assert_eq!(store.lookup_guest_plan(token,[5;32],&plan).unwrap().as_ref(), Some(&done));
    assert_eq!(store.apply_guest_plan(token,[5;32],&plan).unwrap(),done);
    assert!(store.apply_guest_plan(token,[6;32],&plan).is_err());
    assert!(store.apply_guest_plan(token,[5;32],&plan[..1]).is_err());
    assert_eq!(header(&store.db).unwrap(),(2,3));
}

#[test]
fn guest_default_tree_commit_preserves_source_and_regenerates_ids() {
    use crate::windows_guest::GuestMergeSession;
    let guest = Fixture::new_replica("default-account-id", [9; 16]);
    guest.connection().execute_batch("DELETE FROM entity_cursors;UPDATE tab_rows SET sync_uuid=NULL").unwrap();
    let original = guest.scan().digest();
    let dest = Fixture::new();
    let session = GuestMergeSession::acquire(&guest.dir,&dest.dir,"backend","account").unwrap();
    let requests = session.guest_plan("From Guest").unwrap();
    assert_eq!(requests.len(), 2);
    assert!(session.resolve(&requests).unwrap().is_none());
    let session = GuestMergeSession::acquire(&guest.dir,&dest.dir,"backend","account").unwrap();
    let outcomes = session.commit("From Guest",&requests).unwrap();
    let reopened = GuestMergeSession::acquire(&guest.dir,&dest.dir,"backend","account").unwrap();
    assert_eq!(reopened.resolve(&requests).unwrap().unwrap(),outcomes);
    assert_eq!(outcomes.len(), 2);
    let db = dest.connection();
    let count:i64=db.query_row("SELECT count(*) FROM tab_rows c JOIN tab_rows p ON c.parent_id=p.local_id WHERE p.title='From Guest' AND c.local_id!='a' AND c.url='https://example.test/'",[],|r|r.get(0)).unwrap();
    assert_eq!(count,1);
    assert_eq!(guest.scan().digest(),original);
}

#[test]
fn guest_mixed_tree_preserves_relations_and_local_assets() {
    for scope in [0,1,2] { mixed_guest(scope); }
}
fn mixed_guest(scope:i64) {
    use crate::windows_guest::GuestMergeSession;
    let guest = Fixture::new_replica("default-account-id", [9; 16]);
    let dest = Fixture::new();
    let db=guest.connection();
    fixture_pin_scope(&db,1).unwrap();
    fixture_pin_scope(&dest.connection(),scope).unwrap();
    dest.connection().execute_batch("UPDATE store_meta SET storage_commit_sequence=2").unwrap();
    db.execute_batch("DELETE FROM entity_cursors;
    UPDATE tab_rows SET sync_uuid=NULL;
    UPDATE tab_rows SET secondary_url='https://second.test/',secondary_title='two',layout='vertical',pane3_url='https://third.test/' WHERE local_id='a';
    INSERT INTO tab_assets VALUES('a',0,0,x'010203',NULL,NULL);
    INSERT INTO spaces SELECT 'work','Default','Work','#123','work',1,1,created_at,updated_at,0,0 FROM tab_rows WHERE local_id='a';
    INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,content_stamp,location_stamp,revision)
    SELECT 'work-root',2,3,'Work bookmarks',url,0,created_at,updated_at,0,'default',0,0,0,'Default',1,'work',0,0,0,0 FROM tab_rows WHERE local_id='root';
    INSERT INTO bookmark_roots VALUES('Default',1,'work','work-root');
    INSERT INTO url_rules(local_id,host,target_kind,space_id,ask,sort_order,created_at,content_stamp,target_stamp,pending_local_edit,revision)
    SELECT 'rule','work.test',1,'work',0,0,created_at,0,0,0,0 FROM tab_rows WHERE local_id='a';
    INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,content_stamp,location_stamp,pin_owner_kind,pin_owner_id,revision)
    SELECT 'pin',3,1,'Pin','https://pin.test/',0,created_at,updated_at,0,'default',0,0,0,'Default',CAST('00000000-0000-0000-0000-000000000000' AS BLOB),0,0,0,1,'Default',0 FROM tab_rows WHERE local_id='a'").unwrap();
    db.execute_batch("UPDATE tab_rows SET source=2,icon='phi:star',override_title='Guest local',last_seen=created_at WHERE local_id IN ('a','pin')").unwrap();
    drop(db);
    let start=||GuestMergeSession::acquire(&guest.dir,&dest.dir,"backend","account").unwrap();
    let session=start();
    let (plan,bindings)=session.mapped_plan("Imported").unwrap();
    assert_eq!(plan.len(),if scope==2 {6}else{5});
    assert!(bindings.iter().any(|(k,v)|k=="pin" && k!=v));
    let done=session.commit("Imported",&plan).unwrap();
    assert_eq!(start().mapped_plan("Imported").unwrap().1,bindings);
    assert_eq!(start().resolve(&plan).unwrap().unwrap(),done);
    let db=dest.connection();
    assert_eq!(db.query_row("SELECT count(*) FROM tab_rows WHERE source=2 AND icon='phi:star' AND override_title='Guest local' AND last_seen IS NOT NULL",[],|r|r.get::<_,i64>(0)).unwrap(),if scope==2 {3}else{2});
    for sql in ["SELECT count(*) FROM url_rules r JOIN spaces s ON r.space_id=s.local_id WHERE r.host='work.test' AND s.name='Work' AND s.local_id!='work'",
    "SELECT count(*) FROM tab_rows b JOIN tab_assets a ON b.local_id=a.tab_id WHERE b.pane3_url='https://third.test/' AND a.bytes=x'010203'",
    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND url='https://pin.test/'"]{
        assert_eq!(db.query_row(sql,[],|r|r.get::<_,i64>(0)).unwrap(),if scope==2 && sql.contains("row_kind=3"){2}else{1});
    }
}

#[test]
fn guest_profile_rename_requires_unique_native_identity(){
    use crate::windows_guest::GuestMergeSession;
    let guest=Fixture::new_replica("default-account-id",[9;16]);
    let target=Fixture::new();
    guest.connection().execute_batch("DELETE FROM entity_cursors;UPDATE tab_rows SET sync_uuid=NULL;
    INSERT INTO profiles VALUES('Cache','AAAAAAAA-0000-4000-8000-000000000001',NULL,NULL,NULL,0,0,0);
    INSERT INTO profiles VALUES('Old','aaaaaaaa-0000-4000-8000-000000000001',NULL,NULL,NULL,0,0,0);
    UPDATE tab_rows SET profile_id='Old';UPDATE bookmark_roots SET profile_id='Old';").unwrap();
    let start=||GuestMergeSession::acquire(&guest.dir,&target.dir,"backend","account").unwrap();
    assert!(start().guest_plan("Imported").is_err());
    target.connection().execute_batch("INSERT INTO profiles VALUES('New','aaaaaaaa-0000-4000-8000-000000000001',NULL,NULL,NULL,0,0,0); UPDATE store_meta SET storage_commit_sequence=2").unwrap();
    let plan=start().guest_plan("Imported").unwrap();
    target.connection().execute_batch("INSERT INTO profiles VALUES('Another','AAAAAAAA-0000-4000-8000-000000000001',NULL,NULL,NULL,0,0,0)").unwrap();
    assert!(start().guest_plan("Imported").is_err());
    assert!(matches!(&plan[0].command,Command::CreateSpace(_)));
    assert!(matches!(&plan[1].command,Command::CreateFolder(f) if f.destination.owner.profile.as_str()=="New"));
}


#[test]
fn guest_renamed_profile_keeps_default_pin_with_imported_bookmarks() {
    use crate::windows_guest::GuestMergeSession;
    let guest = Fixture::new_replica("default-account-id", [9;16]);
    let dest = Fixture::new();
    fixture_pin_scope(&guest.connection(), 2).unwrap();
    fixture_pin_scope(&dest.connection(), 2).unwrap();
    guest.connection().execute_batch("DELETE FROM entity_cursors; UPDATE tab_rows SET sync_uuid=NULL;
        INSERT INTO profiles VALUES('Old','FFFFFFFF-0000-4000-8000-000000000001',NULL,NULL,NULL,0,0,0);
        UPDATE tab_rows SET profile_id='Old'; UPDATE bookmark_roots SET profile_id='Old';
        INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,pin_lineage,pin_dormant,content_stamp,location_stamp,pin_owner_kind,pin_owner_id,revision)
        SELECT 'pin',3,1,'Pin','https://pin.test/',0,created_at,updated_at,0,'default',0,0,0,'Old',0,CAST('00000000-0000-0000-0000-000000000001' AS BLOB),0,0,0,2,'default-space',0 FROM tab_rows WHERE local_id='a'").unwrap();
    dest.connection().execute_batch("INSERT INTO profiles VALUES('New','ffffffff-0000-4000-8000-000000000001',NULL,NULL,NULL,0,0,0);
        UPDATE store_meta SET storage_commit_sequence=2").unwrap();
    let start = || GuestMergeSession::acquire(&guest.dir,&dest.dir,"backend","account").unwrap();
    let session = start();
    let (plan, bindings) = session.mapped_plan("Imported").unwrap();
    let done = session.commit("Imported", &plan).unwrap();
    assert_eq!(start().mapped_plan("Imported").unwrap().1, bindings);
    assert_eq!(start().resolve(&plan).unwrap().unwrap(),done);
    assert_eq!(dest.connection().query_row("SELECT count(*) FROM tab_rows p JOIN tab_rows b ON p.space_id=b.space_id AND p.profile_id=b.profile_id WHERE p.row_kind=3 AND b.row_kind=1 AND p.profile_id='New' AND p.pin_owner_id=p.space_id",[],|r|r.get::<_,i64>(0)).unwrap(),1);
}
