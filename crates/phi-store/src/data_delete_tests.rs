use super::*;
use phi_core::bookmarks::{
    deletion::DeleteRequest,
    movement::{Owner, Selection},
};

fn command(ids: &[&str]) -> Request {
    Request {
        operation: OperationId::from_bytes([9; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::DeleteBookmarks(DeleteRequest {
            selection: Selection::new(
                ids.iter()
                    .map(|i| LocalTabId::new((*i).into()).unwrap())
                    .collect(),
            )
            .unwrap(),
            owner: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
        }),
    }
}
fn fixture() -> Fixture {
    let fixture = super::movement::fixture();
    let db = fixture.connection();
    let bytes = wire::PhiEntity {
        kind: Some(wire::EntityKind::Bookmark(wire::BookmarkEntity {
            bookmark_uuid: BookmarkUuid::from_uuid_bytes([8; 16]).as_str().to_owned(),
            title: Some(wire::SettingValue::string("row", 40)),
            url: Some(wire::SettingValue::string("https://example.test/", 40)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode();
    db.execute(
        "UPDATE tab_rows SET sync_uuid=? WHERE local_id='c'",
        [BookmarkUuid::from_uuid_bytes([8; 16]).as_bytes()],
    )
    .unwrap();
    db.execute("INSERT INTO entity_cursors(kind,identity,server_version,pending_outbound,comparison_version,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(3,?,0,?,1,'c',0,0,0,0,0,0,0,0,0)",params![BookmarkUuid::from_uuid_bytes([8;16]).as_bytes(),bytes]).unwrap();
    db.execute_batch("INSERT INTO tab_assets VALUES('c',0,0,x'001122',NULL,NULL); INSERT INTO tab_assets VALUES('a',0,1,x'334455',1,1); UPDATE tab_rows SET split_partner='c' WHERE local_id='z'").unwrap();
    fixture
}
#[test]
fn recursive_deletion_receipts_and_published_or_never_sent_intents_commit_together() {
    let fixture = fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let server: Vec<u8> = store
        .db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE local_claim='a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let request = command(&["f", "c", "a", "f"]);
    let token = store.token();
    let outcome = store.execute_at(token, &request, date()).unwrap();
    assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
    assert_eq!(header(&store.db).unwrap(), (1, 3));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE local_id IN ('a','c','f')",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let surviving:(i64,Option<String>,TimestampValue,i64,i64)=store.db.query_row("SELECT local_index,split_partner,updated_at,content_stamp,location_stamp FROM tab_rows WHERE local_id='z'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    assert_eq!(
        surviving,
        (
            0,
            None,
            TimestampValue(LocalTimestamp::from_unix_milliseconds(10)),
            40,
            30
        )
    );
    let published:(Option<String>,i64,i64,Option<i64>,Vec<u8>,String,i64)=store.db.query_row("SELECT local_claim,pending_delete,delete_decided_at,deleted_at_ms,server_payload,server_id,server_version FROM entity_cursors WHERE identity=?",[BookmarkUuid::from_uuid_bytes([3;16]).as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).unwrap();
    assert_eq!(
        published,
        (None, 1, 1123, None, server, "server-a".into(), 1)
    );
    let fresh:(i64,i64,i64,Option<Vec<u8>>)=store.db.query_row("SELECT pending_delete,deleted_before_publish,delete_decided_at,pending_outbound FROM entity_cursors WHERE identity=?",[BookmarkUuid::from_uuid_bytes([8;16]).as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(fresh, (0, 1, 1123, None));
    assert_eq!(store.execute_at(token, &request, date()).unwrap(), outcome);
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(store.control.state().unwrap().high_water, 1123);
}

#[test]
fn local_bookmark_deletion_before_enrollment_does_not_block_first_pairing() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let request = command(&["a"]);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=20",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    super::sync_tests::paired(&mut store);
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();
}
#[test]
fn deletion_interruption_restores_rows_assets_cursors_links_order_and_receipt() {
    for point in [
        Failure::Reservation,
        Failure::DeleteRow(0),
        Failure::DeleteRow(1),
        Failure::DeleteRow(2),
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = fixture();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let request = command(&["f", "a"]);
        store.failure = Some(point);
        assert_eq!(
            store.execute_at(store.token(), &request, date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        assert_eq!(fixture.scan().digest(), before, "{point:?}");
        assert!(
            store
                .receipt(store.token(), request.operation)
                .unwrap()
                .is_none()
        );
        store.failure = None;
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
    }
}
#[test]
fn deletion_rejections_are_durable_without_deleting_valid_members() {
    for ids in [&["f", "missing"][..], &["f", "root"][..], &["f", "q"][..]] {
        let fixture = fixture();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        assert!(matches!(
            store
                .execute_at(store.token(), &command(ids), date())
                .unwrap(),
            Outcome::Rejected { .. }
        ));
        assert_eq!(header(&store.db).unwrap(), (0, 3));
        assert_eq!(store.control.state().unwrap().high_water, 50);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}
#[test]
fn baseline_without_server_id_still_retains_a_deletion_and_malformed_intent_refuses_mount() {
    let fixture = fixture();
    fixture
        .connection()
        .execute_batch(
            "UPDATE entity_cursors SET server_id=NULL,server_version=0 WHERE local_claim='a'",
        )
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store
        .execute_at(store.token(), &command(&["a"]), date())
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT pending_delete FROM entity_cursors WHERE identity=?",
                [BookmarkUuid::from_uuid_bytes([3; 16]).as_bytes()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    drop(control);
    fixture.connection().execute_batch("UPDATE entity_cursors SET delete_decided_at=NULL WHERE pending_delete=1; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    assert!(matches!(
        Store::open(&mut control, &fixture.path),
        Err(Error::InvalidData)
    ));
}
