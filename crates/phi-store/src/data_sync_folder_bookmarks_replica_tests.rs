//! A folder with its bookmarks writes and publishes what `CreateFolder`
//! followed by one `CreateBookmark` for each bookmark writes and publishes.
//! Two accounts, each with its own synthetic service: one takes the single
//! commands, the other the one command, at the same date.
use super::replica_harness::*;
use super::*;
use phi_core::{
    bookmarks::{
        creation::{
            CreateBookmark, CreateFolder, CreateFolderWithBookmarks, FolderBookmark, LocalAsset,
            SecondaryBookmark, UrlInput,
        },
        movement::{Destination, Owner, Parent},
    },
    commands::SpaceRef,
    ids::LocalProfileId,
    wire::commits,
};
use std::collections::BTreeMap;

fn root() -> Destination {
    Destination {
        owner: Owner {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
        },
        parent: Parent::UseRoot,
    }
}

fn folder() -> CreateFolderWithBookmarks {
    let plain = |url: &str| FolderBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::UserText(url.into()),
        title: None,
        empty_title: EmptyTitle::UseUrl,
        secondary: None,
        assets: [None, None],
    };
    CreateFolderWithBookmarks {
        folder: CreateFolder {
            title: "Saved tabs".into(),
            destination: root(),
            index: Some(0),
        },
        bookmarks: vec![
            plain("first.test"),
            FolderBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized("https://split.test/a".into()),
                title: Some("Split".into()),
                empty_title: EmptyTitle::Preserve,
                secondary: Some(SecondaryBookmark {
                    url: UrlInput::UserText("second.test".into()),
                    title: Some("Second".into()),
                    layout: Some("vertical".into()),
                }),
                assets: [Some(LocalAsset::Encoded(vec![7, 8])), None],
            },
            FolderBookmark {
                title: Some(String::new()),
                ..plain("third.test/x")
            },
            plain("first.test"),
        ],
    }
}

/// A replica account without the fixture's legacy row, as the bookmark
/// replica witnesses start.
fn replica(uuid: u8) -> Fixture {
    let fixture = Fixture::new_replica("account", [uuid; 16]);
    fixture.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
    fixture
}

fn created(outcome: Outcome) -> Vec<LocalTabId> {
    match outcome {
        Outcome::Created { ids, .. } => ids,
        other => panic!("{other:?}"),
    }
}

/// Everything a replica holds for the named rows after the creation, by name:
/// every column of the row except its local ID, parent, revision, content
/// stamp and sync identity, which become the parent's name and whether the
/// content stamp is that of the row's own command; and the row's assets.
type Image = BTreeMap<String, (Vec<String>, Vec<Vec<rusqlite::types::Value>>)>;

fn image(
    store: &Store<'_, '_>,
    names: &BTreeMap<String, String>,
    own: &BTreeMap<String, i64>,
) -> Image {
    let mut statement = store
        .db
        .prepare("SELECT * FROM tab_rows WHERE local_id=?")
        .unwrap();
    let columns: Vec<String> = statement
        .column_names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    names
        .iter()
        .map(|(id, name)| {
            let row: Vec<String> = statement
                .query_row([id], |r| {
                    (0..columns.len())
                        .map(|i| r.get::<_, rusqlite::types::Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .into_iter()
                .zip(&columns)
                .filter_map(|(value, column)| match column.as_str() {
                    "local_id" | "revision" | "sync_uuid" => None,
                    "parent_id" => Some(format!(
                        "parent={}",
                        match value {
                            rusqlite::types::Value::Text(parent) => names.get(&parent).cloned().unwrap_or(parent),
                            other => format!("{other:?}"),
                        }
                    )),
                    "content_stamp" => Some(format!(
                        "own stamp={}",
                        value == rusqlite::types::Value::Integer(own[id])
                    )),
                    _ => Some(format!("{column}={value:?}")),
                })
                .collect();
            let assets = store
                .db
                .prepare("SELECT pane,format,bytes,width,height FROM tab_assets WHERE tab_id=? ORDER BY pane")
                .unwrap()
                .query_map([id], |r| (0..5).map(|i| r.get(i)).collect())
                .unwrap()
                .map(Result::unwrap)
                .collect();
            (name.clone(), (row, assets))
        })
        .collect()
}

/// What the service holds for the named rows, by name. Each sync identity is
/// replaced by its row's name, and each stamp by whose command it is: the
/// row's own (`OWN`) or the folder's (`FOLDER`).
fn published(
    store: &Store<'_, '_>,
    server: &Service,
    names: &BTreeMap<String, String>,
    own: &BTreeMap<String, i64>,
) -> BTreeMap<String, String> {
    let identity: BTreeMap<String, String> = names
        .iter()
        .map(|(id, name)| {
            let uuid: Vec<u8> = store
                .db
                .query_row(
                    "SELECT sync_uuid FROM tab_rows WHERE local_id=?",
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            (String::from_utf8(uuid).unwrap(), name.clone())
        })
        .collect();
    let by_name: BTreeMap<&String, &String> = names.iter().map(|(id, name)| (name, id)).collect();
    let folder_stamp = own[by_name[&"F".to_owned()]];
    let mut out = BTreeMap::new();
    for entity in server.entities(commits::Kind::Bookmark) {
        let Some(wire::EntityKind::Bookmark(bookmark)) = &entity.kind else {
            panic!()
        };
        let Some(name) = identity.get(&bookmark.bookmark_uuid) else {
            continue;
        };
        let own_stamp = own[by_name[name]];
        let mut text = format!("{entity:?}");
        for (uuid, other) in &identity {
            text = text.replace(uuid, other);
        }
        text = text.replace(
            &format!("updated_at_ms: {own_stamp},"),
            "updated_at_ms: OWN,",
        );
        text = text.replace(
            &format!("updated_at_ms: {folder_stamp},"),
            "updated_at_ms: FOLDER,",
        );
        out.insert(name.clone(), text);
    }
    out
}

#[test]
fn a_folder_with_its_bookmarks_writes_and_publishes_what_the_single_commands_do() {
    let date = LocalTimestamp::from_unix_milliseconds(1_000_000);
    let (fa, fb) = (replica(81), replica(82));
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = initialize(&mut a, 111);
    let kb = initialize(&mut b, 112);
    let (mut sa, mut sb) = (Service::default(), Service::default());
    for (server, store) in [(&mut sa, &a), (&mut sb, &b)] {
        server.seed_profile(store);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
    }
    let (mut oa, mut ob) = (Operations::default(), Operations::default());
    let run = |store: &mut Store<'_, '_>, ops: &mut Operations, command: Command| {
        let request = Request {
            store: store.token.store,
            operation: ops.next(),
            expected_revision: None,
            command,
        };
        let outcome = store.execute_at(store.token(), &request, date).unwrap();
        let stamp = store.control.state().unwrap().high_water;
        (created(outcome), stamp)
    };
    // A bookmark that was there before, which the folder moves to index 1.
    let existing = || {
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::UserText("existing.test".into()),
            title: Some("Existing".into()),
            empty_title: EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
            destination: root(),
            index: None,
        })
    };
    let mut names_a = BTreeMap::new();
    let mut names_b = BTreeMap::new();
    let mut own_a = BTreeMap::new();
    let mut own_b = BTreeMap::new();
    for (store, ops, names, own) in [
        (&mut a, &mut oa, &mut names_a, &mut own_a),
        (&mut b, &mut ob, &mut names_b, &mut own_b),
    ] {
        let (ids, stamp) = run(store, ops, existing());
        names.insert(ids[0].as_str().to_owned(), "E".to_owned());
        own.insert(ids[0].as_str().to_owned(), stamp);
    }

    // The single commands on the first account.
    let command = folder();
    let (ids, stamp) = run(
        &mut a,
        &mut oa,
        Command::CreateFolder(command.folder.clone()),
    );
    let folder_a = ids[0].clone();
    names_a.insert(folder_a.as_str().to_owned(), "F".to_owned());
    own_a.insert(folder_a.as_str().to_owned(), stamp);
    for (n, bookmark) in command.bookmarks.iter().enumerate() {
        let (ids, stamp) = run(
            &mut a,
            &mut oa,
            Command::CreateBookmark(
                bookmark.appended_to(&command.folder.destination.owner, &folder_a),
            ),
        );
        names_a.insert(ids[0].as_str().to_owned(), format!("B{n}"));
        own_a.insert(ids[0].as_str().to_owned(), stamp);
    }
    // The one command on the second.
    let (ids, stamp) = run(
        &mut b,
        &mut ob,
        Command::CreateFolderWithBookmarks(command.clone()),
    );
    assert_eq!(ids.len(), command.bookmarks.len() + 1);
    for (n, id) in ids.iter().enumerate() {
        let name = if n == 0 {
            "F".to_owned()
        } else {
            format!("B{}", n - 1)
        };
        names_b.insert(id.as_str().to_owned(), name);
        own_b.insert(id.as_str().to_owned(), stamp);
    }
    // The single commands took one stamp each, the one command one in all.
    assert_eq!(
        own_a
            .values()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        6
    );
    assert_eq!(
        own_b
            .values()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        2
    );

    // The same rows and assets, and nothing pending in either.
    let rows_a = image(&a, &names_a, &own_a);
    assert_eq!(rows_a.len(), 6);
    assert_eq!(rows_a, image(&b, &names_b, &own_b));
    let pending = |store: &Store<'_, '_>| {
        store
            .db
            .prepare("SELECT kind,count(*) FROM entity_cursors GROUP BY kind ORDER BY kind")
            .unwrap()
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    assert_eq!(pending(&a), pending(&b));

    // One round each: the same entities reach the service.
    round(&mut a, &ka, &mut sa, &mut oa, 25);
    round(&mut b, &kb, &mut sb, &mut ob, 25);
    let published_a = published(&a, &sa, &names_a, &own_a);
    assert_eq!(published_a.len(), 6, "{published_a:?}");
    assert_eq!(published_a, published(&b, &sb, &names_b, &own_b));
    assert_eq!(
        sa.entities(commits::Kind::Bookmark).len(),
        sb.entities(commits::Kind::Bookmark).len()
    );
    // After the round both hold the same rows again, now with sync identities.
    assert_eq!(image(&a, &names_a, &own_a), image(&b, &names_b, &own_b));
    assert_eq!(pending(&a), pending(&b));
}
