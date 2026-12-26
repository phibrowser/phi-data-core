use super::*;
use phi_core::bookmarks::{
    creation::{CreateBookmark, LocalAsset, SecondaryBookmark, UrlInput},
    movement::{Destination, Owner, Parent},
};

pub(super) fn command() -> Request {
    Request {
        operation: OperationId::from_bytes([8; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("HTTP://EXAMPLE.test:80/a/../b".into()),
            title: Some(String::new()),
            empty_title: EmptyTitle::Preserve,
            secondary: Some(SecondaryBookmark {
                url: UrlInput::UserText(" second.test/a b ".into()),
                title: Some("Second\0é".into()),
                layout: Some("vertical".into()),
            }),
            assets: [
                Some(LocalAsset::Encoded(vec![0, 255, 0, 255])),
                Some(LocalAsset::Bgra {
                    bytes: vec![1, 2, 3, 4],
                    width: 1,
                    height: 1,
                }),
            ],
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
            index: Some(0),
        }),
    }
}

#[test]
fn request_bound_receipt_lookup_is_read_only_and_survives_reopen() {
    let fixture = Fixture::new();
    let request = command();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(store.receipt_for_request(store.token(), &request).unwrap(), None);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(store.receipt_for_request(store.token(), &request).unwrap(), Some(outcome));
    let mut changed = request.clone();
    let Command::CreateBookmark(c) = &mut changed.command else { panic!() };
    c.assets[0] = Some(LocalAsset::Encoded(vec![]));
    assert_eq!(store.receipt_for_request(store.token(), &changed), Err(Error::OperationIdConflict));
    changed.store = StoreId::from_bytes([3; 16]);
    assert_eq!(store.receipt_for_request(store.token(), &changed), Err(Error::StaleSession));
}

#[test]
fn bookmark_content_assets_order_and_receipt_survive_a_lost_response_and_reopen() {
    let fixture = Fixture::new();
    let request = command();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(store.token(), &request, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    let Outcome::Created { revision, ids } = &outcome else {
        panic!()
    };
    assert_eq!(revision.get(), 1);
    assert_eq!(ids.len(), 1);
    let row=store.db.query_row("SELECT row_kind,source_type,title,url,secondary_url,secondary_title,layout,parent_id,local_index,content_stamp,location_stamp,created_at,sync_uuid FROM tab_rows WHERE local_id=?",[ids[0].as_str()],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,String>(7)?,r.get::<_,i64>(8)?,r.get::<_,i64>(9)?,r.get::<_,i64>(10)?,r.get::<_,TimestampValue>(11)?,r.get::<_,Option<Vec<u8>>>(12)?))).unwrap();
    assert_eq!((row.0, row.1), (1, 2));
    assert_eq!(row.2, "");
    assert_eq!(row.3, "HTTP://EXAMPLE.test:80/a/../b");
    assert_eq!(
        (row.4.as_str(), row.5.as_str(), row.6.as_str()),
        ("https://second.test/a%20b", "Second\0é", "vertical")
    );
    assert_eq!((row.7.as_str(), row.8, row.9, row.10), ("root", 0, 1123, 0));
    assert_eq!(row.11, TimestampValue(date()));
    assert_eq!(row.12, None);
    let assets = store
        .db
        .prepare(
            "SELECT pane,format,bytes,width,height FROM tab_assets WHERE tab_id=? ORDER BY pane",
        )
        .unwrap()
        .query_map([ids[0].as_str()], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, Option<i64>>(4)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        assets,
        vec![
            (0, 0, vec![0, 255, 0, 255], None, None),
            (1, 1, vec![1, 2, 3, 4], Some(1), Some(1))
        ]
    );
    assert_eq!(header(&store.db).unwrap(), (1, 2));
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    let mut changed = request.clone();
    let Command::CreateBookmark(c) = &mut changed.command else {
        panic!()
    };
    c.assets[0] = Some(LocalAsset::Encoded(vec![]));
    assert_eq!(
        store.execute_at(store.token(), &changed, date()),
        Err(Error::OperationIdConflict)
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
}

#[test]
fn every_asset_and_creation_stage_rolls_back_the_complete_data_snapshot() {
    for point in [
        Failure::Reservation,
        Failure::Asset(0),
        Failure::Asset(1),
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
        let request = command();
        store.failure = Some(point);
        assert_eq!(
            store.execute_at(store.token(), &request, date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        assert_eq!(fixture.scan().digest(), before, "{point:?}");
        store.failure = None;
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Created { .. }
        ));
    }
}

#[test]
fn invalid_input_and_assets_save_only_a_rejection_receipt() {
    for invalid in 0..4 {
        let fixture = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let mut request = command();
        let Command::CreateBookmark(c) = &mut request.command else {
            panic!()
        };
        match invalid {
            0 => c.url = UrlInput::Serialized("https://a/a b".into()),
            1 => c.secondary.as_mut().unwrap().url = UrlInput::UserText(" \n".into()),
            2 => {
                c.assets[0] = Some(LocalAsset::Bgra {
                    bytes: vec![],
                    width: 1,
                    height: 1,
                })
            }
            _ => c.secondary = None,
        }
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert_eq!(
            outcome,
            Outcome::Rejected {
                revision: StoreRevision::new(0).unwrap(),
                reason: if invalid < 2 {
                    Rejection::InvalidUrl
                } else {
                    Rejection::InvalidAsset
                }
            }
        );
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome
        );
        assert_eq!(header(&store.db).unwrap(), (0, 2));
        assert_eq!(store.control.state().unwrap().high_water, 50);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
