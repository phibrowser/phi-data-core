//! An imported chunk writes and publishes what `CreateFolder` and
//! `CreateBookmark` write and publish for its kept rows, but for `source`;
//! and the imported `source` is published and lands on another device of the
//! account.
use super::replica_harness::*;
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, CreateFolder, SecondaryBookmark, UrlInput},
        import::{ImportBookmarks, ImportedBookmark, ImportedMembers, ImportedRow},
        movement::{Destination, Owner, Parent},
    },
    commands::SpaceRef,
    ids::LocalProfileId,
    wire::commits,
};
use rusqlite::types::Value;
use std::collections::{BTreeMap, BTreeSet};

const REFUSED: &str = "https://a/a b";

fn owner() -> Owner {
    Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    }
}
fn folder(parent: Option<u32>, title: &str, source: i64) -> ImportedRow {
    ImportedRow {
        parent,
        members: ImportedMembers::Folder {
            title: title.into(),
        },
        source,
    }
}
fn bookmark(
    parent: Option<u32>,
    title: &str,
    url: &str,
    second: Option<&str>,
    source: i64,
) -> ImportedRow {
    ImportedRow {
        parent,
        members: ImportedMembers::Bookmark(ImportedBookmark {
            url: UrlInput::Serialized(url.into()),
            title: Some(title.into()),
            empty_title: EmptyTitle::UseUrl,
            secondary: second.map(|url| SecondaryBookmark {
                url: UrlInput::Serialized(url.into()),
                title: Some("Second".into()),
                layout: Some("vertical".into()),
            }),
        }),
        source,
    }
}
/// Landing folders with a split bookmark, a refused bookmark, a dropped second
/// pane and a nested folder; a Chromium bookmark at the destination.
fn chunk() -> Vec<ImportedRow> {
    vec![
        folder(None, "Imported From Arc", 3),
        folder(Some(0), "Space", 3),
        bookmark(
            Some(1),
            "One",
            "https://one.test/",
            Some("https://one-b.test/"),
            3,
        ),
        bookmark(Some(1), "Bad", REFUSED, None, 3),
        bookmark(Some(1), "Split", "https://two.test/", Some(REFUSED), 3),
        folder(Some(1), "Nested", 3),
        bookmark(Some(5), "Deep", "https://deep.test/", None, 3),
        bookmark(Some(1), "After", "https://after.test/", None, 3),
        bookmark(None, "Top", "https://top.test/", None, 1),
    ]
}
const NAMES: [&str; 8] = [
    "Arc", "Space", "One", "Split", "Nested", "Deep", "After", "Top",
];

struct Side<'c, 'l> {
    store: Store<'c, 'l>,
    key: DevicePrivateKey,
    server: Service,
    ops: Operations,
    names: BTreeMap<String, String>,
    stamps: BTreeSet<i64>,
    space: Option<String>,
    space_root: Option<String>,
}
impl Side<'_, '_> {
    fn run(&mut self, command: Command) -> Vec<LocalTabId> {
        let request = Request {
            store: self.store.token.store,
            operation: self.ops.next(),
            expected_revision: None,
            command,
        };
        match self
            .store
            .execute_at(
                self.store.token(),
                &request,
                LocalTimestamp::from_unix_milliseconds(2_000_000),
            )
            .unwrap()
        {
            Outcome::Created { ids, .. } => ids,
            other => panic!("{other:?}"),
        }
    }
    fn name(&mut self, ids: &[LocalTabId], names: &[&str]) {
        for (id, name) in ids.iter().zip(names) {
            self.names
                .insert(id.as_str().to_owned(), (*name).to_owned());
        }
    }
    fn round(&mut self) {
        for _ in 0..8 {
            if round(
                &mut self.store,
                &self.key,
                &mut self.server,
                &mut self.ops,
                25,
            ) == 0
            {
                return;
            }
        }
        panic!("rounds did not drain");
    }
    /// Every column of each named row but its local ID, revision, content
    /// stamp, sync identity and `source`; parents by name; and its assets.
    fn rows(&self) -> BTreeMap<String, (Vec<String>, Vec<Vec<Value>>)> {
        let mut statement = self
            .store
            .db
            .prepare("SELECT * FROM tab_rows WHERE local_id=?")
            .unwrap();
        let columns: Vec<String> = statement
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let skipped = [
            "local_id",
            "revision",
            "content_stamp",
            "sync_uuid",
            &["sour", "ce"].concat(),
        ];
        self.names
            .iter()
            .map(|(id, name)| {
                let row = statement
                    .query_row([id], |r| (0..columns.len()).map(|i| r.get::<_, Value>(i)).collect::<Result<Vec<_>, _>>())
                    .unwrap()
                    .into_iter()
                    .zip(&columns)
                    .filter(|(_, c)| !skipped.contains(&c.as_str()))
                    .map(|(value, column)| match (column.as_str(), value) {
                        ("space_id", Value::Text(id)) if Some(&id) == self.space.as_ref() => {
                            "space_id=SPACE".to_owned()
                        }
                        ("parent_id", Value::Text(id)) if Some(&id) == self.space_root.as_ref() => {
                            "parent=SPACE ROOT".to_owned()
                        }
                        ("parent_id", Value::Text(id)) => format!("parent={}", self.names.get(&id).cloned().unwrap_or(id)),
                        (_, value) => format!("{column}={value:?}"),
                    })
                    .collect();
                let assets = self
                    .store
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
    /// The live entities of the named rows, identities by name, the
    /// commands' stamps as `NEW`, and the published source apart.
    fn published(&self) -> BTreeMap<String, (String, i32)> {
        let identities: BTreeMap<String, String> = self
            .names
            .iter()
            .map(|(id, name)| {
                let uuid: Vec<u8> = self
                    .store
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
        let mut out = BTreeMap::new();
        for entity in self.server.entities(commits::Kind::Bookmark) {
            let Some(wire::EntityKind::Bookmark(bookmark)) = &entity.kind else {
                panic!()
            };
            let Some(name) = identities.get(&bookmark.bookmark_uuid) else {
                continue;
            };
            let mut plain = bookmark.clone();
            plain.source = 0;
            let mut text = format!("{plain:?}");
            for (identity, other) in &identities {
                text = text.replace(identity.as_str(), other);
            }
            for stamp in &self.stamps {
                text = text.replace(&format!("updated_at_ms: {stamp},"), "updated_at_ms: NEW,");
            }
            if let Some(space) = bookmark.space_uuid.as_ref().and_then(|v| match &v.value {
                Some(wire::Scalar::String(uuid)) if uuid != "default-space" => Some(uuid.clone()),
                _ => None,
            }) {
                text = text.replace(&space, "SPACE");
            }
            out.insert(name.clone(), (text, bookmark.source));
        }
        out
    }
}
fn away(s: &Side<'_, '_>) -> Owner {
    Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Space(phi_core::ids::LocalSpaceId::new(s.space.clone().unwrap()).unwrap()),
    }
}
fn replica(uuid: u8) -> Fixture {
    let fixture = Fixture::new_replica("account", [uuid; 16]);
    fixture.connection().execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1").unwrap();
    fixture
}
fn side<'c, 'l>(mut store: Store<'c, 'l>, key: u8) -> Side<'c, 'l> {
    let key = initialize(&mut store, key);
    let mut server = Service::default();
    server.seed_profile(&store);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    Side {
        store,
        key,
        server,
        ops: Operations::default(),
        names: BTreeMap::new(),
        stamps: BTreeSet::new(),
        space: None,
        space_root: None,
    }
}

#[test]
fn an_import_writes_and_publishes_what_the_single_creation_commands_do_but_its_source() {
    equality(false);
}

/// The import into the root of another Space of the Profile, before a
/// bookmark that the Space holds: its entities name that Space.
#[test]
fn an_import_into_another_space_writes_and_publishes_what_the_single_creation_commands_do() {
    equality(true);
}

fn equality(other_space: bool) {
    let (fa, fb) = if other_space {
        (replica(93), replica(94))
    } else {
        (replica(91), replica(92))
    };
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = side(Store::open(&mut ca, &fa.path).unwrap(), 121);
    let mut b = side(Store::open(&mut cb, &fb.path).unwrap(), 122);
    // The same published tree on both: a bookmark `X` at the root.
    for s in [&mut a, &mut b] {
        let x = s.run(Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("https://x.test/".into()),
            title: Some("X".into()),
            empty_title: EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
            destination: Destination {
                owner: owner(),
                parent: Parent::UseRoot,
            },
            index: None,
        }));
        s.name(&x, &["X"]);
        if other_space {
            let request = Request {
                store: s.store.token.store,
                operation: s.ops.next(),
                expected_revision: None,
                command: Command::CreateSpace(phi_core::commands::CreateSpace {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    name: "Away".into(),
                    color_hex: "#123456".into(),
                    icon_name: "phi:test".into(),
                    root_title: "Bookmarks".into(),
                    after: None,
                }),
            };
            let Outcome::SpaceCreated { id, root, .. } = s
                .store
                .execute_at(
                    s.store.token(),
                    &request,
                    LocalTimestamp::from_unix_milliseconds(2_000_000),
                )
                .unwrap()
            else {
                panic!()
            };
            s.space = Some(id.as_str().to_owned());
            s.space_root = Some(root.as_str().to_owned());
            let w = s.run(Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized("https://w.test/".into()),
                title: Some("W".into()),
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
                destination: Destination {
                    owner: away(s),
                    parent: Parent::UseRoot,
                },
                index: None,
            }));
            s.name(&w, &["W"]);
        }
        s.round();
    }
    let destination = |s: &Side<'_, '_>| Destination {
        owner: if other_space { away(s) } else { owner() },
        parent: Parent::UseRoot,
    };
    let index = other_space.then_some(0);
    // The single commands on the first, for the kept rows in list order.
    let command = ImportBookmarks {
        rows: chunk(),
        destination: destination(&a),
        index,
    };
    let fates = command.fates();
    let mut made: Vec<Option<LocalTabId>> = Vec::new();
    let mut placed = 0;
    for (n, row) in command.rows.iter().enumerate() {
        if fates[n].skipped {
            made.push(None);
            continue;
        }
        let (destination, index) = match row.parent {
            Some(p) => (
                Destination {
                    owner: command.destination.owner.clone(),
                    parent: Parent::Explicit(made[p as usize].clone().unwrap()),
                },
                None,
            ),
            None => {
                let i = index.map(|i| i + placed);
                placed += 1;
                (command.destination.clone(), i)
            }
        };
        let ids = a.run(match &row.members {
            ImportedMembers::Folder { title } => Command::CreateFolder(CreateFolder {
                title: title.clone(),
                destination,
                index,
            }),
            ImportedMembers::Bookmark(bookmark) => Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: bookmark.url.clone(),
                title: bookmark.title.clone(),
                empty_title: bookmark.empty_title,
                secondary: if fates[n].second_pane_dropped {
                    None
                } else {
                    bookmark.secondary.clone()
                },
                assets: [None, None],
                destination,
                index,
            }),
        });
        a.stamps.insert(a.store.control.state().unwrap().high_water);
        made.push(Some(ids[0].clone()));
    }
    let kept: Vec<LocalTabId> = made.into_iter().flatten().collect();
    a.name(&kept, &NAMES);
    // The import on the second.
    let imported = b.run(Command::ImportBookmarks(ImportBookmarks {
        destination: destination(&b),
        ..command.clone()
    }));
    b.stamps.insert(b.store.control.state().unwrap().high_water);
    b.name(&imported, &NAMES);
    assert_eq!((a.stamps.len(), b.stamps.len()), (8, 1));

    let named = if other_space { 10 } else { 9 };
    let rows = a.rows();
    assert_eq!(rows.len(), named);
    assert_eq!(rows, b.rows());
    a.round();
    b.round();
    let mine = a.published();
    let theirs = b.published();
    assert_eq!(mine.len(), named, "{mine:?}");
    for (name, (text, source)) in &mine {
        assert_eq!(text, &theirs[name].0, "{name}");
        // The single commands publish source 0, the import its source.
        assert_eq!(*source, 0, "{name}");
        let expected = match name.as_str() {
            "X" | "W" => 0,
            "Top" => 1,
            _ => 3,
        };
        assert_eq!(theirs[name].1, expected, "{name}");
    }
    assert_eq!(mine["Arc"].0.contains("SPACE"), other_space);
    assert_eq!(a.rows(), b.rows());
}

#[test]
fn the_imported_source_lands_on_another_device_of_the_account() {
    let fa = replica(95);
    let fb = replica(96);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = initialize(&mut a, 123);
    let kb = initialize(&mut b, 124);
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let request = Request {
        store: a.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ImportBookmarks(ImportBookmarks {
            rows: chunk(),
            destination: Destination {
                owner: owner(),
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    };
    let Outcome::Created { ids, .. } = a
        .execute_at(
            a.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(2_000_000),
        )
        .unwrap()
    else {
        panic!()
    };
    settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    // On the service, and on the other device by identity: each title with
    // its source.
    let by_title = |store: &Store<'_, '_>| -> BTreeMap<String, i64> {
        store
            .db
            .prepare(&format!(
                "SELECT title,{} FROM tab_rows WHERE row_kind IN (1,2) AND sync_uuid IS NOT NULL AND parent_id IS NOT NULL",
                ["sour", "ce"].concat()
            ))
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let expected: BTreeMap<String, i64> = [
        ("Imported From Arc", 3),
        ("Space", 3),
        ("One", 3),
        ("Split", 3),
        ("Nested", 3),
        ("Deep", 3),
        ("After", 3),
        ("Top", 1),
    ]
    .into_iter()
    .map(|(t, s)| (t.to_owned(), s))
    .collect();
    assert_eq!(by_title(&a), expected);
    assert_eq!(by_title(&b), expected);
    let published: BTreeMap<String, i32> = server
        .entities(commits::Kind::Bookmark)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(wire::EntityKind::Bookmark(bookmark)) => Some((
                match bookmark.title.and_then(|t| t.value) {
                    Some(wire::Scalar::String(title)) => title,
                    other => panic!("{other:?}"),
                },
                bookmark.source,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        published,
        expected
            .iter()
            .map(|(t, s)| (t.clone(), *s as i32))
            .collect::<BTreeMap<_, _>>()
    );
    assert_eq!(ids.len(), 8);
}
