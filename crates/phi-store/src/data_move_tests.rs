use super::*;
use crate::values::RankValue;
use phi_core::bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection};
use phi_core::rank::StoredRank;

fn owner(profile: &str) -> Owner {
    Owner {
        profile: LocalProfileId::new(profile.into()).unwrap(),
        space: SpaceRef::Default,
    }
}
fn id(id: &str) -> LocalTabId {
    LocalTabId::new(id.into()).unwrap()
}
pub(super) fn fixture() -> Fixture {
    let fixture = Fixture::new();
    let db = fixture.connection();
    db.execute_batch("INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)")
        .unwrap();
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    for (id, kind, parent, profile, index, rank) in [
        ("f", 2, Some("root"), "Default", 0, Some("V")),
        ("c", 1, Some("f"), "Default", 0, Some("V")),
        ("z", 1, Some("root"), "Default", 2, Some("s")),
        ("other-root", 2, None, "Other", 0, None),
        ("q", 1, Some("other-root"), "Other", 0, Some("V")),
    ] {
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,pin_dormant,content_stamp,location_stamp,parent_id,rank,revision) VALUES(?,?,0,'row','https://example.test/',?,?,?,0,'',0,0,0,?,0,0,40,30,?,?,0)",params![id,kind,index,date,date,profile,parent,rank.map(|rank|RankValue(StoredRank::new(rank.into(),20).unwrap()))]).unwrap();
    }
    db.execute(
        "UPDATE tab_rows SET local_index=1,rank=? WHERE local_id='a'",
        params![RankValue(StoredRank::new("k".into(), 20).unwrap())],
    )
    .unwrap();
    db.execute_batch("INSERT INTO bookmark_roots VALUES('Other',0,'','other-root'); UPDATE store_meta SET storage_commit_sequence=2").unwrap();
    fixture
}
fn command(ids: &[&str], destination: &str, index: Option<i64>) -> Request {
    Request {
        operation: OperationId::from_bytes([4; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::MoveBookmarks(MoveRequest {
            selection: Selection::new(ids.iter().map(|v| id(v)).collect()).unwrap(),
            source: owner("Default"),
            destination: Destination {
                owner: owner(destination),
                parent: Parent::UseRoot,
            },
            index,
        }),
    }
}
#[test]
fn subtree_move_commits_all_owners_positions_stamps_and_one_receipt() {
    let fixture = fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let request = command(&["c", "f", "f"], "Other", Some(0));
    let token = store.token();
    let outcome = store.execute_at(token, &request, date()).unwrap();
    assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
    assert_eq!(header(&store.db).unwrap(), (1, 3));
    for id in ["f", "c"] {
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT profile_id FROM tab_rows WHERE local_id=?",
                    [id],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "Other"
        );
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT location_stamp FROM tab_rows WHERE local_id='f'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1123
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT location_stamp FROM tab_rows WHERE local_id='c'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        30
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT content_stamp FROM tab_rows WHERE local_id='f'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        40
    );
    let rank: RankValue = store
        .db
        .query_row("SELECT rank FROM tab_rows WHERE local_id='f'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(rank.0.legal_value(), Some("F"));
    assert_eq!(rank.0.stamp(), 1123);
    for id in ["a", "q"] {
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT updated_at FROM tab_rows WHERE local_id=?",
                    [id],
                    |r| r.get::<_, TimestampValue>(0)
                )
                .unwrap()
                .0,
            LocalTimestamp::from_unix_milliseconds(10)
        );
    }
    assert_eq!(store.execute_at(token, &request, date()).unwrap(), outcome);
    assert_eq!(header(&store.db).unwrap(), (1, 3));
    assert_eq!(
        store.execute_at(token, &super::request(4, "conflict"), date()),
        Err(Error::OperationIdConflict)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), request.operation).unwrap(),
        Some(outcome)
    );
}
#[test]
fn reorder_only_stamps_rank_while_noop_and_invalid_batch_only_write_receipts() {
    for (ids, index, expected) in [
        (&["a"][..], Some(0), 0),
        (&["a"][..], Some(2), 1),
        (&["f", "missing"][..], None, 2),
    ] {
        let fixture = fixture();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let request = command(ids, "Default", index);
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        match expected {
            0 => {
                assert!(matches!(outcome, Outcome::Changed(_)));
                let rank: RankValue = store
                    .db
                    .query_row("SELECT rank FROM tab_rows WHERE local_id='a'", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(rank.0.stamp(), 1123);
                assert_eq!(rank.0.legal_value(), Some("F"));
            }
            1 => assert!(matches!(outcome, Outcome::Unchanged(_))),
            _ => assert!(matches!(
                outcome,
                Outcome::Rejected {
                    reason: Rejection::NotFound,
                    ..
                }
            )),
        }
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT location_stamp FROM tab_rows WHERE local_id='a'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            30
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT content_stamp FROM tab_rows WHERE local_id='a'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            40
        );
        if expected != 0 {
            assert_eq!(store.control.state().unwrap().high_water, 50);
            assert_eq!(header(&store.db).unwrap(), (0, 3));
        }
    }
}
#[test]
fn interruption_after_each_moved_or_reindexed_row_rolls_back_the_complete_batch() {
    for point in (0..5).map(Failure::MoveRow).chain([
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ]) {
        let fixture = fixture();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let request = command(&["f"], "Other", Some(0));
        store.failure = Some(point);
        assert_eq!(
            store.execute_at(store.token(), &request, date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        assert_eq!(fixture.scan().digest(), before);
        assert_eq!(
            store.receipt(store.token(), request.operation).unwrap(),
            None
        );
        assert!(store.db.is_autocommit());
        store.failure = None;
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
    }
}
#[test]
fn lost_batch_result_is_recovered_without_a_second_move() {
    let fixture = fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let request = command(&["f"], "Other", Some(0));
    store.failure = Some(Failure::Commit);
    let old_token = store.token();
    assert_eq!(
        store.execute_at(old_token, &request, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(store);
    let before = fixture.scan().digest();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.execute_at(old_token, &request, date()),
        Err(Error::StaleSession)
    );
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(fixture.scan().digest(), before);
}
