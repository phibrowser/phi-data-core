use super::*;
use phi_core::bookmarks::{
    creation::{LocalAsset, UrlInput},
    editing::{EditBookmark, Patch},
    movement::Owner,
};
#[path = "data_bookmark_wide_edit_tests.rs"]
mod wide;

fn fixture() -> Fixture {
    let fixture = Fixture::new();
    let db = fixture.connection();
    let bytes: Vec<u8> = db
        .query_row("SELECT server_payload FROM entity_cursors", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut server = wire::PhiEntity::decode(&bytes).unwrap();
    let Some(wire::EntityKind::Bookmark(b)) = &mut server.kind else {
        panic!()
    };
    b.secondary_url = Some(wire::SettingValue::string("https://s/", 35));
    b.secondary_url.as_mut().unwrap().unknown = vec![0x78, 17];
    b.secondary_title = Some(wire::SettingValue::string("Second", 36));
    b.secondary_title.as_mut().unwrap().unknown = vec![0x78, 18];
    let mut pending = server.clone();
    pending.unknown = vec![0xa0, 6, 99];
    let Some(wire::EntityKind::Bookmark(b)) = &mut pending.kind else {
        panic!()
    };
    b.url = Some(wire::SettingValue::string("https://offline.test/", 60));
    db.execute(
        "UPDATE entity_cursors SET server_payload=?,reconciled_payload=?,pending_outbound=?",
        params![server.encode(), server.encode(), pending.encode()],
    )
    .unwrap();
    db.execute_batch("UPDATE tab_rows SET url='https://offline.test/',secondary_url='https://s/',secondary_title='Second',layout='vertical' WHERE local_id='a'; INSERT INTO tab_assets VALUES('a',0,0,x'00ff',NULL,NULL); INSERT INTO tab_assets VALUES('a',1,1,x'01020304',1,1); UPDATE store_meta SET storage_commit_sequence=2").unwrap();
    drop(db);
    fixture
}
pub(super) fn command() -> Request {
    Request {
        operation: OperationId::from_bytes([11; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::EditBookmark(EditBookmark {
            extra_panes: phi_core::bookmarks::editing::Patch::Keep,
            id: LocalTabId::new("a".into()).unwrap(),
            owner: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
            title: Some("New".into()),
            url: None,
            empty_title: EmptyTitle::Preserve,
            secondary_url: Patch::Clear,
            secondary_title: Patch::Keep,
            layout: Patch::Keep,
            icon: None,
            assets: [Patch::Set(LocalAsset::Encoded(vec![8, 9])), Patch::Keep],
        }),
    }
}
fn pending(db: &Connection) -> Vec<u8> {
    db.query_row("SELECT pending_outbound FROM entity_cursors", [], |r| {
        r.get(0)
    })
    .unwrap()
}

/// Schema 11, wider splits: clearing the secondary URL also clears panes 3
/// and 4 (the CHECK requires a second pane for them); an edit that keeps the
/// secondary URL keeps them.
#[test]
fn clearing_the_secondary_url_also_clears_panes_three_and_four() {
    let panes = |db: &Connection| -> Vec<Option<String>> {
        db.query_row(
            "SELECT pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE local_id='a'",
            [],
            |r| Ok(vec![r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
        )
        .unwrap()
    };
    for clear in [false, true] {
        let fixture = fixture();
        fixture.connection().execute("UPDATE tab_rows SET pane3_url='https://three.test/',pane3_title='Three',pane4_url='https://four.test/',pane4_title='Four' WHERE local_id='a'",[]).unwrap();
        let mut request = command();
        if !clear {
            let Command::EditBookmark(c) = &mut request.command else {
                unreachable!()
            };
            c.secondary_url = Patch::Keep;
        }
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let kept = panes(&store.db);
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(StoreRevision::new(1).unwrap())
        );
        if clear {
            assert_eq!(panes(&store.db), [None, None, None, None]);
        } else {
            assert_eq!(panes(&store.db), kept);
        }
        drop(store);
        Store::open(&mut control, &fixture.path).unwrap();
    }
}

#[test]
fn grouped_edit_keeps_other_pending_stamps_unknowns_and_identity_through_lost_commit_result() {
    let fixture = fixture();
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
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    let payload = wire::PhiEntity::decode(&pending(&store.db)).unwrap();
    assert_eq!(payload.unknown, vec![0xa0, 6, 1]);
    let Some(wire::EntityKind::Bookmark(b)) = payload.kind else {
        panic!()
    };
    assert_eq!(
        b.bookmark_uuid,
        phi_core::ids::BookmarkUuid::from_uuid_bytes([3; 16])
            .as_str()
            .to_owned()
    );
    assert_eq!(b.unknown, vec![0x60, 7]);
    assert_eq!(
        (
            wire::value(&b.title).str(),
            wire::value(&b.title).updated_at_ms
        ),
        ("New", 1123)
    );
    assert_eq!(wire::value(&b.title).unknown, vec![0x78, 9]);
    assert_eq!(
        (wire::value(&b.url).str(), wire::value(&b.url).updated_at_ms),
        ("https://offline.test/", 60)
    );
    assert_eq!(wire::value(&b.rank).updated_at_ms, 20);
    for (field, unknown) in [(b.secondary_url, 17), (b.secondary_title, 18)] {
        let field = field.unwrap();
        assert_eq!(field.str(), "");
        assert_eq!(field.updated_at_ms, 1123);
        assert_eq!(field.unknown, vec![0x78, unknown]);
    }
    let cleared:bool=store.db.query_row("SELECT secondary_url IS NULL AND secondary_title IS NULL AND layout IS NULL FROM tab_rows WHERE local_id='a'",[],|r|r.get(0)).unwrap();
    assert!(cleared);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT bytes FROM tab_assets WHERE pane=0", [], |r| r
                .get::<_, Vec<u8>>(0))
            .unwrap(),
        vec![8, 9]
    );
    assert_eq!(header(&store.db).unwrap(), (1, 3));
}

#[test]
fn metadata_edits_and_noops_do_not_reserve_or_replace_sync_intent() {
    let fixture = fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let baseline = pending(&store.db);
    let before: Option<TimestampValue> = store
        .db
        .query_row(
            "SELECT content_edited_at FROM tab_rows WHERE local_id='a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let high = store.control.state().unwrap().high_water;
    let mut request = command();
    let Command::EditBookmark(c) = &mut request.command else {
        panic!()
    };
    c.title = Some("e\u{301}".into());
    c.secondary_url = Patch::Keep;
    // Slice 6: `horizontal` is the synced `split_layout` now; `vertical` is the
    // wire's default as none is, so this edit stays metadata (was `horizontal`).
    c.layout = Patch::Set("vertical".into());
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert_eq!(pending(&store.db), baseline);
    let row = store
        .db
        .query_row(
            "SELECT content_stamp,content_edited_at,title,layout FROM tab_rows WHERE local_id='a'",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<TimestampValue>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(row, (40, before, "é".into(), "vertical".into()));
    request.operation = OperationId::from_bytes([12; 16]);
    request.expected_revision = Some(StoreRevision::new(1).unwrap());
    assert_eq!(
        store
            .execute_at(
                store.token(),
                &request,
                LocalTimestamp::from_unix_milliseconds(9000)
            )
            .unwrap(),
        Outcome::Unchanged(StoreRevision::new(1).unwrap())
    );
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert_eq!(pending(&store.db), baseline);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT updated_at FROM tab_rows WHERE local_id='a'",
                [],
                |r| r.get::<_, TimestampValue>(0)
            )
            .unwrap(),
        TimestampValue(date())
    );
    assert_eq!(header(&store.db).unwrap(), (1, 4));
}

#[test]
fn sync_and_local_edits_both_rollback_at_every_asset_and_receipt_boundary() {
    for local_only in [false, true] {
        for point in [
            Failure::Reservation,
            Failure::Asset(0),
            Failure::Asset(1),
            Failure::Row,
            Failure::Intent,
            Failure::Sequence,
            Failure::Receipt,
        ] {
            let fixture = fixture();
            let before = fixture.scan().digest();
            let mut request = command();
            if local_only {
                let Command::EditBookmark(c) = &mut request.command else {
                    panic!()
                };
                c.title = None;
                c.secondary_url = Patch::Keep;
                c.assets[1] = Patch::Clear;
            }
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let high = store.control.state().unwrap().high_water;
            store.failure = Some(point);
            assert_eq!(
                store.execute_at(store.token(), &request, date()),
                Err(Error::Storage(None)),
                "{local_only}/{point:?}"
            );
            assert_eq!(fixture.scan().digest(), before);
            if local_only {
                assert_eq!(store.control.state().unwrap().high_water, high);
            }
            store.failure = None;
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Changed(_)
            ));
        }
    }
}

#[test]
fn rejected_secondary_url_does_not_partially_edit_title_or_assets() {
    let fixture = fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let bytes = pending(&store.db);
    let high = store.control.state().unwrap().high_water;
    let mut request = command();
    let Command::EditBookmark(c) = &mut request.command else {
        panic!()
    };
    c.secondary_url = Patch::Set(UrlInput::UserText("1a:bad".into()));
    let expected = Outcome::Rejected {
        revision: StoreRevision::new(0).unwrap(),
        reason: Rejection::InvalidUrl,
    };
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        expected
    );
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        expected
    );
    assert_eq!(title(&store.db), "é");
    assert_eq!(pending(&store.db), bytes);
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert_eq!(
        store
            .db
            .query_row("SELECT bytes FROM tab_assets WHERE pane=0", [], |r| r
                .get::<_, Vec<u8>>(0))
            .unwrap(),
        vec![0, 255]
    );
    assert_eq!(header(&store.db).unwrap(), (0, 3));
}

#[test]
fn clearing_an_already_empty_pane_keeps_field_presence_and_stamps_in_pending_bytes() {
    let fixture = fixture();
    let db = fixture.connection();
    for column in ["server_payload", "reconciled_payload", "pending_outbound"] {
        let raw: Vec<u8> = db
            .query_row(&format!("SELECT {column} FROM entity_cursors"), [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut payload = wire::PhiEntity::decode(&raw).unwrap();
        let Some(wire::EntityKind::Bookmark(b)) = &mut payload.kind else {
            panic!()
        };
        for field in [&mut b.secondary_url, &mut b.secondary_title] {
            field.as_mut().unwrap().value = Some(wire::Scalar::String(String::new()));
        }
        db.execute(
            &format!("UPDATE entity_cursors SET {column}=?"),
            [payload.encode()],
        )
        .unwrap();
    }
    db.execute_batch(
        "UPDATE tab_rows SET secondary_url=NULL,secondary_title='' WHERE local_id='a'",
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let bytes = pending(&store.db);
    let high = store.control.state().unwrap().high_water;
    let mut request = command();
    let Command::EditBookmark(c) = &mut request.command else {
        panic!()
    };
    c.title = None;
    c.assets = [Patch::Keep, Patch::Keep];
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)));
    assert_eq!(pending(&store.db), bytes);
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_assets WHERE pane=1", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(pending(&store.db), bytes);
    assert_eq!(store.control.state().unwrap().high_water, high);
}

#[test]
fn folder_icon_changes_are_local_metadata_without_false_content_edits() {
    let fixture = fixture();
    let db = fixture.connection();
    for column in ["server_payload", "reconciled_payload", "pending_outbound"] {
        let raw: Vec<u8> = db
            .query_row(&format!("SELECT {column} FROM entity_cursors"), [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut payload = wire::PhiEntity::decode(&raw).unwrap();
        let Some(wire::EntityKind::Bookmark(b)) = &mut payload.kind else {
            panic!()
        };
        b.is_folder = true;
        db.execute(
            &format!("UPDATE entity_cursors SET {column}=?"),
            [payload.encode()],
        )
        .unwrap();
    }
    db.execute_batch("UPDATE tab_rows SET row_kind=2,source_type=3 WHERE local_id='a'")
        .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let before = pending(&store.db);
    let high = store.control.state().unwrap().high_water;
    let mut request = command();
    let Command::EditBookmark(c) = &mut request.command else {
        panic!()
    };
    c.title = None;
    c.secondary_url = Patch::Keep;
    c.assets = [Patch::Keep, Patch::Keep];
    c.icon = Some("custom".into());
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let row = store
        .db
        .query_row(
            "SELECT icon,content_stamp,location_stamp FROM tab_rows WHERE local_id='a'",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(row, ("custom".into(), 40, 30));
    assert_eq!(pending(&store.db), before);
    assert_eq!(store.control.state().unwrap().high_water, high);
}
