//! A conversion between bookmarks and Pins writes and publishes what its two
//! single commands write and publish: `CreatePins` and `DeleteBookmarks`, or
//! `CreateBookmark` and `DeletePin`. Two accounts, each with its own synthetic
//! service, in the App scope: one takes the single commands, the other the
//! conversion, at the same date; both published their rows before.
use super::replica_harness::*;
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, ExtraPane, SecondaryBookmark, UrlInput},
        deletion::DeleteRequest,
        movement::{Destination, Owner, Parent, Selection},
    },
    commands::SpaceRef,
    ids::{Generation, LocalProfileId},
    pins::{
        self,
        conversion::{BookmarksToPins, FromBookmark, PinToBookmark},
    },
    wire::commits,
};
use rusqlite::types::Value;
use std::collections::{BTreeMap, BTreeSet};

fn root() -> Destination {
    Destination {
        owner: Owner {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
        },
        parent: Parent::UseRoot,
    }
}
fn bookmark(title: &str, url: &str, second: Option<(&str, &str)>) -> Command {
    Command::CreateBookmark(CreateBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::Serialized(url.into()),
        title: Some(title.into()),
        empty_title: EmptyTitle::Preserve,
        secondary: second.map(|(url, title)| SecondaryBookmark {
            url: UrlInput::Serialized(url.into()),
            title: Some(title.into()),
            layout: Some("vertical".into()),
        }),
        assets: [None, None],
        destination: root(),
        index: None,
    })
}
fn pins_of(entries: &[(&str, &str, Option<usize>)], layout: &str) -> Command {
    Command::CreatePins(pins::Create {
        owner: pins::Owner::App,
        scope_generation: Generation::new(0).unwrap(),
        entries: entries
            .iter()
            .map(|(title, url, partner)| pins::NewPin {
                panes: Vec::new(),
                title: (*title).into(),
                url: UrlInput::Serialized((*url).into()),
                partner: *partner,
                layout: partner.map(|_| layout.to_owned()),
            })
            .collect(),
        index: None,
    })
}

/// One replica: its store, key, service, operations and the names of rows.
struct Side<'c, 'l> {
    store: Store<'c, 'l>,
    key: DevicePrivateKey,
    server: Service,
    ops: Operations,
    /// Local ID to name, for every row that a witness compares.
    names: BTreeMap<String, String>,
    /// The stamps of the conversion, or of its two single commands.
    stamps: BTreeSet<i64>,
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
            Outcome::Changed(_) => Vec::new(),
            other => panic!("{other:?}"),
        }
    }
    fn name(&mut self, ids: &[LocalTabId], names: &[&str]) {
        for (id, name) in ids.iter().zip(names) {
            self.names
                .insert(id.as_str().to_owned(), (*name).to_owned());
        }
    }
    /// Rounds until one sends nothing.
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
    /// Every column of each named row that still exists, but its local ID,
    /// revision, content stamp, rank and intents (whose stamps the published
    /// entities show) and its identities, which become names; and its assets.
    fn rows(&self) -> BTreeMap<String, Vec<String>> {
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
        let mut out = BTreeMap::new();
        for (id, name) in &self.names {
            let Some(values) = statement
                .query_row([id], |r| {
                    (0..columns.len())
                        .map(|i| r.get::<_, Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .optional()
                .unwrap()
            else {
                continue;
            };
            let row = values
                .into_iter()
                .zip(&columns)
                .filter(|(_, c)| {
                    !matches!(
                        c.as_str(),
                        "local_id"
                            | "revision"
                            | "content_stamp"
                            | "rank"
                            | "content_intent"
                            | "sync_uuid"
                            | "pin_lineage"
                            | "pin_projection_seed"
                    )
                })
                .map(|(value, column)| match (column.as_str(), value) {
                    ("parent_id" | "split_partner" | "split_anchor", Value::Text(id)) => {
                        format!("{column}={}", self.names.get(&id).cloned().unwrap_or(id))
                    }
                    (_, value) => format!("{column}={value:?}"),
                })
                .collect();
            out.insert(name.clone(), row);
        }
        out
    }
    /// The live entities of the named rows on the service, with identities as
    /// names and the conversion's stamps as `NEW`; and the names whose entity
    /// the service holds as deleted.
    fn published(&self) -> (BTreeMap<String, String>, BTreeSet<String>) {
        let mut identities = BTreeMap::new();
        for (id, name) in &self.names {
            let (sync, lineage): (Option<Vec<u8>>, Option<Vec<u8>>) = self
                .store
                .db
                .query_row(
                    "SELECT sync_uuid,pin_lineage FROM tab_rows WHERE local_id=?",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .unwrap()
                .unwrap_or((None, None));
            for identity in sync.into_iter().chain(lineage) {
                let identity = String::from_utf8(identity).unwrap();
                identities.insert(identity.to_lowercase(), name.clone());
                identities.insert(identity, name.clone());
            }
        }
        let mut live = BTreeMap::new();
        for kind in [commits::Kind::Bookmark, commits::Kind::Pin] {
            for entity in self.server.entities(kind) {
                let own = match &entity.kind {
                    Some(wire::EntityKind::Bookmark(e)) => e.bookmark_uuid.clone(),
                    Some(wire::EntityKind::PinTab(e)) => e.pin_uuid.clone(),
                    other => panic!("{other:?}"),
                };
                let Some(name) = identities.get(&own).cloned() else {
                    continue;
                };
                let mut text = format!("{entity:?}");
                for (identity, other) in &identities {
                    text = text.replace(identity.as_str(), other);
                }
                for stamp in &self.stamps {
                    text = text.replace(&format!("updated_at_ms: {stamp},"), "updated_at_ms: NEW,");
                }
                live.insert(format!("{name}/{}", kind.name()), text);
            }
        }
        let deleted = self.server.rows.values().filter(|r| r.deleted).count();
        (live, (0..deleted).map(|n| n.to_string()).collect())
    }
}

fn side<'c, 'l>(store: Store<'c, 'l>, key: u8) -> Side<'c, 'l> {
    let mut store = store;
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
    }
}
fn replica(uuid: u8) -> Fixture {
    let fixture = Fixture::new_replica("account", [uuid; 16]);
    let db = fixture.connection();
    db.execute_batch(
        "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
    )
    .unwrap();
    fixture_pin_scope(&db, 0).unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    fixture
}

#[test]
fn bookmarks_to_pins_writes_and_publishes_what_create_pins_and_delete_bookmarks_do() {
    let (fa, fb) = (replica(83), replica(84));
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = side(Store::open(&mut ca, &fa.path).unwrap(), 113);
    let mut b = side(Store::open(&mut cb, &fb.path).unwrap(), 114);
    // The same published state on both: three bookmarks and a Pin.
    for s in [&mut a, &mut b] {
        let one = s.run(bookmark("One", "https://one.test/", None));
        let two = s.run(bookmark(
            "Two",
            "https://two.test/",
            Some(("https://two-b.test/", "Two B")),
        ));
        let three = s.run(bookmark("Three", "https://three.test/", None));
        let pin = s.run(pins_of(&[("Zero", "https://zero.test/", None)], ""));
        s.name(
            &[
                one[0].clone(),
                two[0].clone(),
                three[0].clone(),
                pin[0].clone(),
            ],
            &["B1", "B2", "B3", "P0"],
        );
        s.round();
    }
    let bookmarks = |s: &Side<'_, '_>| -> Vec<LocalTabId> {
        let mut ids: Vec<_> = s
            .names
            .iter()
            .filter(|(_, n)| *n == "B1" || *n == "B2")
            .map(|(id, n)| (n.clone(), LocalTabId::new(id.clone()).unwrap()))
            .collect();
        ids.sort();
        ids.into_iter().map(|(_, id)| id).collect()
    };
    // The single commands on the first.
    let ids = bookmarks(&a);
    let created = a.run(pins_of(
        &[
            ("One", "https://one.test/", None),
            ("Two", "https://two.test/", Some(2)),
            ("Two B", "https://two-b.test/", Some(1)),
        ],
        "vertical",
    ));
    // `CreatePins` puts the Pins at the end here; the conversion asks for the
    // same place.
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    a.run(Command::DeleteBookmarks(DeleteRequest {
        selection: Selection::new(ids).unwrap(),
        owner: root().owner,
    }));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    a.name(&created, &["N0", "N1", "N2"]);
    // The conversion on the second.
    let ids = bookmarks(&b);
    let created = b.run(Command::ConvertBookmarksToPins(BookmarksToPins {
        bookmarks: ids
            .iter()
            .zip([false, true])
            .map(|(id, split)| FromBookmark {
                extra_panes: 0,
                id: id.clone(),
                split,
            })
            .collect(),
        source: root().owner,
        target: pins::Owner::App,
        scope_generation: Generation::new(0).unwrap(),
        index: None,
    }));
    b.stamps.insert(b.store.control.state().unwrap().high_water);
    b.name(&created, &["N0", "N1", "N2"]);
    assert_eq!(a.stamps.len(), 2);
    assert_eq!(b.stamps.len(), 1);

    let rows = a.rows();
    assert_eq!(rows.len(), 5, "{rows:?}");
    assert_eq!(rows, b.rows());
    a.round();
    b.round();
    let (live_a, deleted_a) = a.published();
    assert_eq!(live_a.len(), 5, "{live_a:?}");
    assert_eq!((live_a, deleted_a), b.published());
    assert_eq!(a.rows(), b.rows());
}

#[test]
fn a_pin_to_a_bookmark_writes_and_publishes_what_create_bookmark_and_delete_pin_do() {
    let (fa, fb) = (replica(85), replica(86));
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = side(Store::open(&mut ca, &fa.path).unwrap(), 115);
    let mut b = side(Store::open(&mut cb, &fb.path).unwrap(), 116);
    for s in [&mut a, &mut b] {
        let existing = s.run(bookmark("Existing", "https://existing.test/", None));
        let pair = s.run(pins_of(
            &[
                ("Left", "https://left.test/", Some(1)),
                ("Right", "https://right.test/", Some(0)),
            ],
            "horizontal",
        ));
        let other = s.run(pins_of(&[("Other", "https://other.test/", None)], ""));
        s.name(
            &[
                existing[0].clone(),
                pair[0].clone(),
                pair[1].clone(),
                other[0].clone(),
            ],
            &["E", "L", "R", "O"],
        );
        s.round();
    }
    let left = |s: &Side<'_, '_>| -> LocalTabId {
        LocalTabId::new(s.names.iter().find(|(_, n)| *n == "L").unwrap().0.clone()).unwrap()
    };
    let pin = left(&a);
    let created = a.run(Command::CreateBookmark(CreateBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::Serialized("https://left.test/".into()),
        title: Some("Left".into()),
        empty_title: EmptyTitle::UseUrl,
        secondary: Some(SecondaryBookmark {
            url: UrlInput::Serialized("https://right.test/".into()),
            title: Some("Right".into()),
            layout: Some("horizontal".into()),
        }),
        assets: [None, None],
        destination: root(),
        index: Some(0),
    }));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    a.run(Command::DeletePin(pins::Delete {
        only_this_pane: false,
        id: pin,
        owner: pins::Owner::App,
        scope_generation: Generation::new(0).unwrap(),
    }));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    a.name(&created, &["N"]);
    let pin = left(&b);
    let created = b.run(Command::ConvertPinToBookmark(PinToBookmark {
        pin,
        owner: pins::Owner::App,
        scope_generation: Generation::new(0).unwrap(),
        destination: root(),
        index: Some(0),
    }));
    b.stamps.insert(b.store.control.state().unwrap().high_water);
    b.name(&created, &["N"]);

    let rows = a.rows();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows, b.rows());
    a.round();
    b.round();
    let (live_a, deleted_a) = a.published();
    assert_eq!(live_a.len(), 3, "{live_a:?}");
    assert_eq!((live_a, deleted_a), b.published());
    assert_eq!(a.rows(), b.rows());
}

/// A split bookmark with panes 3 and 4 (wider splits, slice 5).
fn wide_bookmark(title: &str, url: &str, panes: &[(&str, Option<&str>)]) -> Command {
    let Command::CreateBookmark(mut create) = bookmark(
        title,
        url,
        Some((&format!("{url}b"), &format!("{title} B"))),
    ) else {
        unreachable!()
    };
    create.extra_panes = panes
        .iter()
        .map(|(url, title)| ExtraPane {
            url: UrlInput::Serialized((*url).into()),
            title: title.map(str::to_owned),
        })
        .collect();
    Command::CreateBookmark(create)
}
/// One unit of three or four Pins in pane order, as `CreatePins` creates it.
fn unit_of(entries: &[(&str, &str)], start: usize, layout: &str) -> Vec<pins::NewPin> {
    let panes: Vec<usize> = (start..start + entries.len()).collect();
    entries
        .iter()
        .map(|(title, url)| pins::NewPin {
            panes: panes.clone(),
            title: (*title).into(),
            url: UrlInput::Serialized((*url).into()),
            partner: None,
            layout: Some(layout.into()),
        })
        .collect()
}

/// Wider splits (slice 5): bookmarks of four and three panes become the
/// units that `CreatePins` creates for their panes in pane order, and the
/// bookmarks are deleted as `DeleteBookmarks` deletes them; rows and what a
/// round publishes are those of the single commands (target A: the members
/// publish as solo Pins and the bookmarks' panes 3 and 4 never reach the
/// wire).
#[test]
fn wide_bookmarks_to_pins_write_and_publish_what_create_pins_and_delete_bookmarks_do() {
    let (fa, fb) = (replica(87), replica(88));
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = side(Store::open(&mut ca, &fa.path).unwrap(), 117);
    let mut b = side(Store::open(&mut cb, &fb.path).unwrap(), 118);
    for s in [&mut a, &mut b] {
        let four = s.run(wide_bookmark(
            "Four",
            "https://four.test/",
            &[
                ("https://four-c.test/", Some("Four C")),
                ("https://four-d.test/", None),
            ],
        ));
        let three = s.run(wide_bookmark(
            "Three",
            "https://three.test/",
            &[("https://three-c.test/", None)],
        ));
        s.name(&[four[0].clone(), three[0].clone()], &["B4", "B3"]);
        s.round();
    }
    let ids = |s: &Side<'_, '_>| -> Vec<LocalTabId> {
        ["B4", "B3"]
            .iter()
            .map(|name| {
                LocalTabId::new(s.names.iter().find(|(_, n)| n == name).unwrap().0.clone()).unwrap()
            })
            .collect()
    };
    let bookmarks = ids(&a);
    let mut entries = unit_of(
        &[
            ("Four", "https://four.test/"),
            ("Four B", "https://four.test/b"),
            ("Four C", "https://four-c.test/"),
            ("Four", "https://four-d.test/"),
        ],
        0,
        "vertical",
    );
    entries.extend(unit_of(
        &[
            ("Three", "https://three.test/"),
            ("Three B", "https://three.test/b"),
            ("Three", "https://three-c.test/"),
        ],
        4,
        "vertical",
    ));
    let created = a.run(Command::CreatePins(pins::Create {
        owner: pins::Owner::App,
        scope_generation: Generation::new(0).unwrap(),
        entries,
        index: None,
    }));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    a.run(Command::DeleteBookmarks(DeleteRequest {
        selection: Selection::new(bookmarks).unwrap(),
        owner: root().owner,
    }));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    let names = ["N0", "N1", "N2", "N3", "N4", "N5", "N6"];
    a.name(&created, &names);
    let request = BookmarksToPins {
        bookmarks: ids(&b)
            .into_iter()
            .zip([2, 1])
            .map(|(id, extra_panes)| FromBookmark {
                extra_panes,
                id,
                split: true,
            })
            .collect(),
        source: root().owner,
        target: pins::Owner::App,
        scope_generation: Generation::new(0).unwrap(),
        index: None,
    };
    assert_eq!(request.pin_count(), 7);
    let created = b.run(Command::ConvertBookmarksToPins(request));
    b.stamps.insert(b.store.control.state().unwrap().high_water);
    b.name(&created, &names);

    let rows = a.rows();
    assert_eq!(rows.len(), 7, "{rows:?}");
    assert!(rows["N5"].contains(&"split_anchor=N4".to_owned()));
    assert!(rows["N5"].contains(&"split_slot=Integer(1)".to_owned()));
    assert_eq!(rows, b.rows());
    a.round();
    b.round();
    let (live_a, deleted_a) = a.published();
    assert_eq!(live_a.len(), 7, "{live_a:?}");
    assert_eq!((live_a, deleted_a), b.published());
    assert_eq!(a.rows(), b.rows());
}

/// Wider splits (slice 5): a unit of three Pins becomes the bookmark that
/// `CreateBookmark` creates for its panes in grid order, and the unit is
/// deleted as `DeletePin` deletes it; rows and what a round publishes are
/// those of the single commands.
#[test]
fn a_wide_unit_to_a_bookmark_writes_and_publishes_what_create_bookmark_and_delete_pin_do() {
    let (fa, fb) = (replica(89), replica(90));
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = side(Store::open(&mut ca, &fa.path).unwrap(), 119);
    let mut b = side(Store::open(&mut cb, &fb.path).unwrap(), 120);
    for s in [&mut a, &mut b] {
        let existing = s.run(bookmark("Existing", "https://existing.test/", None));
        // Grid order U0, U1, U2; pane order U2, U0, U1.
        let mut entries = unit_of(
            &[
                ("U0", "https://u0.test/"),
                ("U1", "https://u1.test/"),
                ("", "https://u2.test/"),
            ],
            0,
            "horizontal",
        );
        for entry in &mut entries {
            entry.panes = vec![2, 0, 1];
        }
        let unit = s.run(Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: Generation::new(0).unwrap(),
            entries,
            index: None,
        }));
        s.name(
            &[
                existing[0].clone(),
                unit[0].clone(),
                unit[1].clone(),
                unit[2].clone(),
            ],
            &["E", "U0", "U1", "U2"],
        );
        s.round();
    }
    let named = |s: &Side<'_, '_>, name: &str| -> LocalTabId {
        LocalTabId::new(s.names.iter().find(|(_, n)| *n == name).unwrap().0.clone()).unwrap()
    };
    let pin = named(&a, "U1");
    let created = a.run(Command::CreateBookmark(CreateBookmark {
        url: UrlInput::Serialized("https://u0.test/".into()),
        title: Some("U0".into()),
        empty_title: EmptyTitle::UseUrl,
        secondary: Some(SecondaryBookmark {
            url: UrlInput::Serialized("https://u1.test/".into()),
            title: Some("U1".into()),
            layout: Some("horizontal".into()),
        }),
        // The empty Pin title is no pane title.
        extra_panes: vec![ExtraPane {
            url: UrlInput::Serialized("https://u2.test/".into()),
            title: None,
        }],
        assets: [None, None],
        destination: root(),
        index: Some(0),
    }));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    a.run(Command::DeletePin(pins::Delete {
        only_this_pane: false,
        id: pin,
        owner: pins::Owner::App,
        scope_generation: Generation::new(0).unwrap(),
    }));
    a.stamps.insert(a.store.control.state().unwrap().high_water);
    a.name(&created, &["N"]);
    let pin = named(&b, "U1");
    let created = b.run(Command::ConvertPinToBookmark(PinToBookmark {
        pin,
        owner: pins::Owner::App,
        scope_generation: Generation::new(0).unwrap(),
        destination: root(),
        index: Some(0),
    }));
    b.stamps.insert(b.store.control.state().unwrap().high_water);
    b.name(&created, &["N"]);

    let rows = a.rows();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows["N"].contains(&"pane3_url=Text(\"https://u2.test/\")".to_owned()));
    assert!(rows["N"].contains(&"pane3_title=Null".to_owned()));
    assert_eq!(rows, b.rows());
    a.round();
    b.round();
    let (live_a, deleted_a) = a.published();
    assert_eq!(live_a.len(), 2, "{live_a:?}");
    assert_eq!((live_a, deleted_a), b.published());
    assert_eq!(a.rows(), b.rows());
}
