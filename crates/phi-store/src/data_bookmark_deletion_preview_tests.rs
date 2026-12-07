//! M5 O32: the preview of a bookmark deletion counts exactly what the
//! deletion then removes, and its count of rows on the account is what
//! reaches the other replica.
use super::*;
use phi_core::bookmarks::{
    creation::SecondaryBookmark,
    deletion::DeleteRequest,
    movement::{Owner, Selection},
};

fn owner() -> Owner {
    Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    }
}
fn request(ids: &[&LocalTabId]) -> DeleteRequest {
    DeleteRequest {
        selection: Selection::new(ids.iter().map(|id| (*id).clone()).collect()).unwrap(),
        owner: owner(),
    }
}
fn bookmark(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    parent: Parent,
    secondary: bool,
) -> LocalTabId {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            title: Some("preview".into()),
            url: UrlInput::Serialized("https://replica.test/preview".into()),
            destination: Destination {
                owner: owner(),
                parent,
            },
            index: None,
            empty_title: phi_core::commands::EmptyTitle::UseUrl,
            secondary: secondary.then(|| SecondaryBookmark {
                url: UrlInput::Serialized("https://replica.test/second".into()),
                title: None,
                layout: None,
            }),
            assets: [None, None],
        }),
    };
    let Outcome::Created { ids, .. } = store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(1_500_000),
        )
        .unwrap()
    else {
        panic!()
    };
    ids[0].clone()
}
fn rows(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind IN (1,2)",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
type Counts = (u64, u64, u64, u64, u64, u64);
fn counts(preview: &crate::data::bookmark_deletion_preview::BookmarkDeletionPreview) -> Counts {
    assert!(preview.refused.is_none(), "{preview:?}");
    (
        preview.roots,
        preview.folder_roots,
        preview.bookmarks,
        preview.folders,
        preview.splits,
        preview.on_account,
    )
}

#[test]
fn a_preview_counts_what_the_deletion_removes_and_what_reaches_the_other_replica() {
    let fa = Fixture::new_replica("account", [83; 16]);
    let fb = Fixture::new_replica("account", [84; 16]);
    for fixture in [&fa, &fb] {
        fixture.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
    }
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = initialize(&mut a, 113);
    let kb = initialize(&mut b, 114);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    let (folder, inner) = tree(&mut a, &mut ops);
    // Never sent: the deletion would stay on this device.
    let unsent = a
        .preview_bookmark_deletion(a.token(), &request(&[&folder]))
        .unwrap();
    assert_eq!(counts(&unsent), (1, 1, 1, 1, 0, 0));
    settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    assert_eq!(entities(&b).len(), 2);
    let sent = a
        .preview_bookmark_deletion(a.token(), &request(&[&folder]))
        .unwrap();
    assert_eq!(counts(&sent), (1, 1, 1, 1, 0, 2));

    // A split bookmark at the root and one inside the folder, both unsent.
    let split = bookmark(&mut a, &mut ops, Parent::UseRoot, true);
    let nested = bookmark(&mut a, &mut ops, Parent::Explicit(folder.clone()), false);
    // Their create is prepared and its answer lost: each has a sync identity
    // and a claiming cursor, and the account holds neither.
    let h = pull(&mut a, &ka, &server, 25);
    let lost = next(&mut a, &h, &ka, &mut ops).unwrap();
    assert_eq!(
        commits::Request::restore(lost.body())
            .unwrap()
            .entries()
            .len(),
        2
    );
    drop(lost);
    assert_eq!(
        a.db.query_row(
            "SELECT count(*) FROM tab_rows t JOIN entity_cursors c ON c.kind=3 AND c.identity=t.sync_uuid AND c.local_claim=t.local_id WHERE t.local_id IN (?,?)",
            [split.as_str(), nested.as_str()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    let selection = request(&[&inner, &folder, &split]);
    let preview = a.preview_bookmark_deletion(a.token(), &selection).unwrap();
    // The folder contains `inner`, so two roots; the folder takes `nested`.
    assert_eq!(counts(&preview), (2, 1, 3, 1, 1, 2));
    assert_eq!(preview.revision, a.revision(a.token()).unwrap());
    assert_eq!(preview.store, a.token().store());

    // A refusal carries the deletion's own rejection and no count.
    let root: String =
        a.db.query_row(
            "SELECT parent_id FROM tab_rows WHERE local_id=?",
            [folder.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let root = LocalTabId::new(root).unwrap();
    let missing = LocalTabId::new("no-such-row".into()).unwrap();
    for (ids, rejection) in [
        (vec![&root], Rejection::ProtectedRoot),
        (vec![&split, &missing], Rejection::NotFound),
    ] {
        let refused = a
            .preview_bookmark_deletion(a.token(), &request(&ids))
            .unwrap();
        assert_eq!(refused.refused, Some(rejection));
        assert_eq!(
            (
                refused.roots,
                refused.bookmarks,
                refused.folders,
                refused.on_account
            ),
            (0, 0, 0, 0)
        );
    }
    let before = rows(&a);
    assert_eq!(
        preview.revision,
        a.revision(a.token()).unwrap(),
        "a preview writes nothing"
    );

    // The deletion at the preview's revision removes exactly what it counted.
    let outcome = a
        .execute_at(
            a.token(),
            &Request {
                store: a.token.store,
                operation: ops.next(),
                expected_revision: Some(preview.revision),
                command: Command::DeleteBookmarks(selection.clone()),
            },
            LocalTimestamp::from_unix_milliseconds(2_000_000),
        )
        .unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    assert_eq!(before - rows(&a), 4);
    for id in [&folder, &inner, &split, &nested] {
        assert!(
            !a.db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [id.as_str()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
    }
    // A deletion sent with an older preview's revision is refused.
    let stale = a
        .execute_at(
            a.token(),
            &Request {
                store: a.token.store,
                operation: ops.next(),
                expected_revision: Some(preview.revision),
                command: Command::DeleteBookmarks(request(&[&folder])),
            },
            LocalTimestamp::from_unix_milliseconds(2_000_001),
        )
        .unwrap();
    assert!(matches!(
        stale,
        Outcome::Rejected {
            reason: Rejection::StaleRevision,
            ..
        }
    ));
    // The two rows on the account reach the other replica; the others never
    // left this device.
    settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    assert!(server.entities(commits::Kind::Bookmark).is_empty());
    assert!(entities(&b).is_empty());
    assert!(entities(&a).is_empty());
}
