//! A copy of bookmark rows writes and publishes what `CreateFolder` and
//! `CreateBookmark` write and publish for the same members. Two accounts,
//! each with its own synthetic service and the same published source tree:
//! one takes the single commands, the other the copy, at the same date.
use super::replica_harness::*;
use super::*;
use phi_core::{
    bookmarks::{
        cloning::{CloneBookmarks, ClonedRow},
        creation::{CreateBookmark, CreateFolder, LocalAsset, SecondaryBookmark, UrlInput},
        movement::{Destination, Owner, Parent},
    },
    commands::SpaceRef,
    ids::LocalProfileId,
    wire::commits,
};
use rusqlite::types::Value;
use std::collections::{BTreeMap, BTreeSet};

fn owner() -> Owner {
    Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    }
}
fn into(parent: Parent, index: Option<i64>) -> (Destination, Option<i64>) {
    into_owner(owner(), parent, index)
}
fn into_owner(owner: Owner, parent: Parent, index: Option<i64>) -> (Destination, Option<i64>) {
    (Destination { owner, parent }, index)
}
fn folder(title: &str, (destination, index): (Destination, Option<i64>)) -> Command {
    Command::CreateFolder(CreateFolder {
        title: title.into(),
        destination,
        index,
    })
}
fn bookmark(
    title: &str,
    url: &str,
    second: Option<&str>,
    (destination, index): (Destination, Option<i64>),
) -> Command {
    Command::CreateBookmark(CreateBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::Serialized(url.into()),
        title: Some(title.into()),
        empty_title: EmptyTitle::UseUrl,
        secondary: second.map(|url| SecondaryBookmark {
            url: UrlInput::Serialized(url.into()),
            title: Some("Second".into()),
            layout: Some("vertical".into()),
        }),
        assets: [second.map(|_| LocalAsset::Encoded(vec![5, 5])), None],
        destination,
        index,
    })
}

struct Side<'c, 'l> {
    store: Store<'c, 'l>,
    key: DevicePrivateKey,
    server: Service,
    ops: Operations,
    names: BTreeMap<String, String>,
    stamps: BTreeSet<i64>,
    /// The local IDs of the destination Space and its root, which differ by
    /// store.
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
    fn id(&self, name: &str) -> LocalTabId {
        LocalTabId::new(
            self.names
                .iter()
                .find(|(_, n)| *n == name)
                .unwrap()
                .0
                .clone(),
        )
        .unwrap()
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
    /// stamp and sync identity; parents by name; and its assets.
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
        self.names
            .iter()
            .map(|(id, name)| {
                let row = statement
                    .query_row([id], |r| (0..columns.len()).map(|i| r.get::<_, Value>(i)).collect::<Result<Vec<_>, _>>())
                    .unwrap()
                    .into_iter()
                    .zip(&columns)
                    .filter(|(_, c)| !matches!(c.as_str(), "local_id" | "revision" | "content_stamp" | "sync_uuid"))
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
    /// The live entities of the named rows, identities by name and the copy's
    /// stamps as `NEW`.
    fn published(&self) -> BTreeMap<String, String> {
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
            let mut text = format!("{entity:?}");
            for (identity, other) in &identities {
                text = text.replace(identity.as_str(), other);
            }
            for stamp in &self.stamps {
                text = text.replace(&format!("updated_at_ms: {stamp},"), "updated_at_ms: NEW,");
            }
            // The destination Space's account identity differs by store.
            if let Some(space) = bookmark.space_uuid.as_ref().and_then(|v| match &v.value {
                Some(wire::Scalar::String(uuid)) if uuid != "default-space" => Some(uuid.clone()),
                _ => None,
            }) {
                text = text.replace(&space, "SPACE");
            }
            out.insert(name.clone(), text);
        }
        out
    }
}
/// The destination Space of a side.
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
fn a_copy_writes_and_publishes_what_the_single_creation_commands_do() {
    equality(false);
}

/// The copy into the root of another Space of the Profile, before a bookmark
/// that the Space holds: its entities name that Space.
#[test]
fn a_copy_into_another_space_writes_and_publishes_what_the_single_creation_commands_do() {
    equality(true);
}

fn equality(other_space: bool) {
    let (fa, fb) = if other_space {
        (replica(89), replica(90))
    } else {
        (replica(87), replica(88))
    };
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = side(Store::open(&mut ca, &fa.path).unwrap(), 117);
    let mut b = side(Store::open(&mut cb, &fb.path).unwrap(), 118);
    // The same published source tree on both.
    for s in [&mut a, &mut b] {
        let f = s.run(folder("F", into(Parent::UseRoot, None)));
        let b1 = s.run(bookmark(
            "One",
            "https://one.test/",
            Some("https://one-b.test/"),
            into(Parent::Explicit(f[0].clone()), None),
        ));
        let g = s.run(folder("G", into(Parent::Explicit(f[0].clone()), None)));
        let g1 = s.run(bookmark(
            "",
            "https://g-one.test/",
            None,
            into(Parent::Explicit(g[0].clone()), None),
        ));
        let x = s.run(bookmark(
            "X",
            "https://x.test/",
            None,
            into(Parent::UseRoot, None),
        ));
        s.name(
            &[
                f[0].clone(),
                b1[0].clone(),
                g[0].clone(),
                g1[0].clone(),
                x[0].clone(),
            ],
            &["F", "B1", "G", "G1", "X"],
        );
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
            let w = s.run(bookmark(
                "W",
                "https://w.test/",
                None,
                into_owner(away(s), Parent::UseRoot, None),
            ));
            s.name(&w, &["W"]);
        }
        s.round();
    }
    // The single commands on the first: the copies in list order, each with
    // its source's members, at the end of the root.
    let at_destination = |s: &Side<'_, '_>| {
        if other_space {
            into_owner(away(s), Parent::UseRoot, Some(0))
        } else {
            into(Parent::UseRoot, None)
        }
    };
    let below = |s: &Side<'_, '_>, parent: &LocalTabId| {
        into_owner(
            if other_space { away(s) } else { owner() },
            Parent::Explicit(parent.clone()),
            None,
        )
    };
    let f = a.run(folder("F", at_destination(&a)));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    let b1 = a.run(bookmark(
        "One",
        "https://one.test/",
        Some("https://one-b.test/"),
        below(&a, &f[0]),
    ));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    let g = a.run(folder("G", below(&a, &f[0])));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    let g1 = a.run(bookmark("", "https://g-one.test/", None, below(&a, &g[0])));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    let x = a.run(bookmark(
        "X",
        "https://x.test/",
        None,
        if other_space {
            into_owner(away(&a), Parent::UseRoot, Some(1))
        } else {
            into(Parent::UseRoot, None)
        },
    ));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    a.name(
        &[
            f[0].clone(),
            b1[0].clone(),
            g[0].clone(),
            g1[0].clone(),
            x[0].clone(),
        ],
        &["F'", "B1'", "G'", "G1'", "X'"],
    );
    // The copy on the second.
    let rows: Vec<ClonedRow> = [
        ("F", true),
        ("B1", false),
        ("G", true),
        ("G1", false),
        ("X", false),
    ]
    .iter()
    .map(|(name, whole)| ClonedRow {
        id: b.id(name),
        whole: *whole,
    })
    .collect();
    let copies = b.run(Command::CloneBookmarks(CloneBookmarks {
        rows,
        source: owner(),
        destination: Destination {
            owner: if other_space { away(&b) } else { owner() },
            parent: Parent::UseRoot,
        },
        index: other_space.then_some(0),
    }));
    b.stamps.insert(b.store.control.state().unwrap().high_water);
    b.name(&copies, &["F'", "B1'", "G'", "G1'", "X'"]);
    assert_eq!((a.stamps.len(), b.stamps.len()), (5, 1));

    let named = if other_space { 11 } else { 10 };
    let rows = a.rows();
    assert_eq!(rows.len(), named);
    let other = b.rows();
    for (name, row) in &rows {
        let theirs = &other[name];
        for (mine, them) in row.0.iter().zip(&theirs.0) {
            assert_eq!(mine, them, "{name}");
        }
        assert_eq!(row, theirs, "{name}");
    }
    a.round();
    b.round();
    let published = a.published();
    assert_eq!(published.len(), named, "{published:?}");
    assert_eq!(published, b.published());
    // The copies name the destination Space, the sources the default one.
    assert_eq!(published["F'"].contains("SPACE"), other_space);
    assert!(!published["F"].contains("SPACE"));
    assert_eq!(a.rows(), b.rows());
}
