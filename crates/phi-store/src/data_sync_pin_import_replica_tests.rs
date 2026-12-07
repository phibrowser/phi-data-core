//! A Pin import writes and publishes what one `CreatePins` for each listed
//! owner writes and publishes, but the lineages: the import's copies of an
//! entry share one, the single commands mint one for each copy. Two accounts,
//! each with its own synthetic service, in the Space scope with the default
//! Space and a new Space: one takes the single commands, the other the
//! import, at the same date.
use super::replica_harness::*;
use super::*;
use phi_core::{
    bookmarks::creation::UrlInput,
    commands::SpaceRef,
    ids::LocalProfileId,
    pins::{
        self,
        import::{CopyOwner, ImportPins, ImportedPin, SecondPage},
    },
    wire::commits,
};
use rusqlite::types::Value;
use std::collections::{BTreeMap, BTreeSet};

fn entries() -> Vec<ImportedPin> {
    let entry = |title: &str, url: &str, second: Option<(&str, &str)>| ImportedPin {
        title: title.into(),
        url: UrlInput::Serialized(url.into()),
        layout: second.map(|_| "vertical".into()),
        second: second.map(|(title, url)| SecondPage {
            title: title.into(),
            url: UrlInput::Serialized(url.into()),
        }),
    };
    vec![
        entry("A", "https://a.test/", None),
        entry("Bad", "https://a/a b", None),
        entry(
            "B",
            "https://b.test/",
            Some(("B second", "https://b-two.test/")),
        ),
    ]
}

struct Side<'c, 'l> {
    store: Store<'c, 'l>,
    key: DevicePrivateKey,
    server: Service,
    ops: Operations,
    names: BTreeMap<String, String>,
    stamps: BTreeSet<i64>,
    /// The new Space's local ID, which differs by store.
    space: Option<String>,
}
impl Side<'_, '_> {
    fn execute(&mut self, command: Command) -> Outcome {
        let request = Request {
            store: self.store.token.store,
            operation: self.ops.next(),
            expected_revision: None,
            command,
        };
        self.store
            .execute_at(
                self.store.token(),
                &request,
                LocalTimestamp::from_unix_milliseconds(2_000_000),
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
    fn owners(&self) -> Vec<pins::Owner> {
        let profile = LocalProfileId::new("Default".into()).unwrap();
        vec![
            pins::Owner::Space {
                profile: profile.clone(),
                space: SpaceRef::Default,
            },
            pins::Owner::Space {
                profile,
                space: SpaceRef::Space(
                    phi_core::ids::LocalSpaceId::new(self.space.clone().unwrap()).unwrap(),
                ),
            },
        ]
    }
    /// Every column of each named row but its local ID, revision, content
    /// stamp, intents, rank seeds, sync identity and lineage; partners by
    /// name.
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
        self.names
            .iter()
            .map(|(id, name)| {
                let row = statement
                    .query_row([id], |r| {
                        (0..columns.len())
                            .map(|i| r.get::<_, Value>(i))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .unwrap()
                    .into_iter()
                    .zip(&columns)
                    .filter(|(_, c)| {
                        !matches!(
                            c.as_str(),
                            "local_id"
                                | "revision"
                                | "content_stamp"
                                | "content_intent"
                                | "sync_uuid"
                                | "pin_lineage"
                                | "pin_projection_seed"
                        )
                    })
                    .map(|(value, column)| match (column.as_str(), value) {
                        ("space_id" | "pin_owner_id", Value::Text(id))
                            if Some(&id) == self.space.as_ref() =>
                        {
                            format!("{column}=SPACE")
                        }
                        ("split_partner", Value::Text(id)) => {
                            format!("{column}={}", self.names.get(&id).cloned().unwrap_or(id))
                        }
                        (_, value) => format!("{column}={value:?}"),
                    })
                    .collect();
                (name.clone(), row)
            })
            .collect()
    }
    /// The named rows' lineages, by name.
    fn lineages(&self) -> BTreeMap<String, String> {
        self.names
            .iter()
            .map(|(id, name)| {
                let lineage: Vec<u8> = self
                    .store
                    .db
                    .query_row(
                        "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                        [id],
                        |r| r.get(0),
                    )
                    .unwrap();
                (name.clone(), String::from_utf8(lineage).unwrap())
            })
            .collect()
    }
    /// The live Pin entities on the service with each identity replaced by
    /// the names whose lineage it is (`A@0+A@1` for a shared one), the
    /// Space's account identity as `SPACE` and the commands' stamps as `NEW`.
    fn published(&self) -> BTreeSet<String> {
        let lineages = self.lineages();
        let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, lineage) in &lineages {
            names.entry(lineage.clone()).or_default().push(name.clone());
        }
        let mut out = BTreeSet::new();
        for entity in self.server.entities(commits::Kind::Pin) {
            let mut text = format!("{entity:?}");
            for (lineage, named) in &names {
                text = text.replace(lineage.as_str(), &named.join("+"));
                text = text.replace(&lineage.to_lowercase(), &named.join("+"));
            }
            if let Some(wire::EntityKind::PinTab(pin)) = &entity.kind
                && let wire::PinOwner::Space(space) = &pin.owner
                && space != "default-space"
            {
                text = text.replace(space.as_str(), "SPACE");
            }
            for stamp in &self.stamps {
                text = text.replace(&format!("updated_at_ms: {stamp},"), "updated_at_ms: NEW,");
            }
            out.insert(text);
        }
        out
    }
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
    }
}
fn replica(uuid: u8) -> Fixture {
    let fixture = Fixture::new_replica("account", [uuid; 16]);
    let db = fixture.connection();
    db.execute_batch(
        "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
    )
    .unwrap();
    fixture_pin_scope(&db, 2).unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    fixture
}

#[test]
fn a_pin_import_writes_and_publishes_what_one_create_pins_for_each_owner_does_but_the_lineages() {
    let (fa, fb) = (replica(97), replica(98));
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = side(Store::open(&mut ca, &fa.path).unwrap(), 125);
    let mut b = side(Store::open(&mut cb, &fb.path).unwrap(), 126);
    // The same published state on both: a new Space of the Profile.
    for s in [&mut a, &mut b] {
        let Outcome::SpaceCreated { id, .. } =
            s.execute(Command::CreateSpace(phi_core::commands::CreateSpace {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                name: "Away".into(),
                color_hex: "#123456".into(),
                icon_name: "phi:test".into(),
                root_title: "Bookmarks".into(),
                after: None,
            }))
        else {
            panic!()
        };
        s.space = Some(id.as_str().to_owned());
        s.round();
    }
    let generation = |s: &Side<'_, '_>| {
        s.store
            .inspect_pin_scope(s.store.token())
            .unwrap()
            .unwrap()
            .generation
    };
    let command = |s: &Side<'_, '_>| ImportPins {
        entries: entries(),
        owners: s
            .owners()
            .into_iter()
            .map(|owner| CopyOwner {
                owner,
                scope_generation: generation(s),
                index: None,
            })
            .collect(),
    };
    // One `CreatePins` for each owner on the first.
    let names = |owner: usize| {
        ["A", "B", "B second"]
            .iter()
            .map(|n| format!("{n}@{owner}"))
            .collect::<Vec<_>>()
    };
    let single = command(&a);
    for copies in single.creates() {
        let Outcome::Created { ids, .. } = a.execute(Command::CreatePins(copies.create)) else {
            panic!()
        };
        a.stamps.insert(a.store.control.state().unwrap().high_water);
        for (id, name) in ids.iter().zip(names(copies.owner)) {
            a.names.insert(id.as_str().to_owned(), name);
        }
    }
    // The import on the second; its answer goes entry by entry, owner by
    // owner.
    let Outcome::Created { ids, .. } = b.execute(Command::ImportPins(command(&b))) else {
        panic!()
    };
    b.stamps.insert(b.store.control.state().unwrap().high_water);
    for (id, name) in ids
        .iter()
        .zip(["A@0", "A@1", "B@0", "B second@0", "B@1", "B second@1"])
    {
        b.names.insert(id.as_str().to_owned(), name.to_owned());
    }
    assert_eq!((a.stamps.len(), b.stamps.len()), (2, 1));
    assert_eq!(a.rows(), b.rows());
    // The lineages: one for each copy against one for each entry and page.
    let theirs = b.lineages();
    assert_eq!(a.lineages().values().collect::<BTreeSet<_>>().len(), 6);
    assert_eq!(theirs.values().collect::<BTreeSet<_>>().len(), 3);
    for page in ["A", "B", "B second"] {
        assert_eq!(theirs[&format!("{page}@0")], theirs[&format!("{page}@1")]);
    }
    a.round();
    b.round();
    // The service holds one entity for each copy on both: six Pins, each
    // with its owner. With the shared lineages the identity of both copies of
    // an entry is the same, with its owner apart.
    let mine = a.published();
    let published = b.published();
    assert_eq!((mine.len(), published.len()), (6, 6), "{published:?}");
    // Every imported entity names a shared identity (its own, or its split
    // partner's), no single command's does.
    let shared = |text: &String| text.contains("@0+");
    assert!(published.iter().all(shared), "{published:?}");
    assert!(!mine.iter().any(shared));
    // But for the identities, the entities are the same.
    let plain = |set: &BTreeSet<String>| -> BTreeSet<String> {
        set.iter()
            .map(|t| {
                let mut t = t.clone();
                for (from, to) in [
                    ("A@0+A@1", "A"),
                    ("B second@0+B second@1", "B second"),
                    ("B@0+B@1", "B"),
                    ("B second@0", "B second"),
                    ("B second@1", "B second"),
                    ("A@0", "A"),
                    ("A@1", "A"),
                    ("B@0", "B"),
                    ("B@1", "B"),
                ] {
                    t = t.replace(from, to);
                }
                t
            })
            .collect()
    };
    assert_eq!(plain(&mine), plain(&published));
    assert_eq!(a.rows(), b.rows());
}
