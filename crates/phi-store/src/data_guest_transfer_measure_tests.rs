//! What a transfer of a large guest costs (`docs/guest-transfer.md`, slice 5).
//! Run by hand, in the release profile, by `scripts/measure_guest_transfer.py`,
//! which gives each stage a process of its own, so that the peak memory of the
//! process is the stage's. The stages share two stores in the directory of
//! `PHI_GUEST_MEASURE`, which the script deletes; without that variable the
//! tests do nothing.
use super::*;
use crate::data::{
    guest_transfer::{LIMIT, laps},
    sync::capacity,
};
use phi_core::{
    bookmarks::import::{ImportBookmarks, ImportedBookmark, ImportedMembers, ImportedRow},
    commands::EmptyTitle,
    rank::StoredRank,
};
use std::{mem::ManuallyDrop, time::Instant};

/// What the account holds before.
const HELD: usize = 10_000;

pub(in crate::data::tests) fn directory() -> Option<PathBuf> {
    std::env::var_os("PHI_GUEST_MEASURE").map(PathBuf::from)
}
/// A store of the measurement, which outlives the process.
fn side(name: &str, uuid: u8, new: bool) -> ManuallyDrop<Side> {
    let dir = directory().unwrap().canonicalize().unwrap().join(name);
    let (backend, account) = match name {
        "guest" => ("local", "guest"),
        _ => ("backend", "account"),
    };
    let side = ManuallyDrop::new(Side {
        path: dir.join("data.sqlite"),
        dir,
        identity: control::Identity::new(backend.into(), account.into()).unwrap(),
        uuid: [uuid; 16],
    });
    if new {
        fs::create_dir(&side.dir).unwrap();
        let mut lock = locking::AccountLock::acquire(&side.dir).unwrap();
        activation::activate_empty_account(
            &mut lock,
            &side.identity,
            &side.path,
            side.uuid,
            NoLegacySource::attested_by_host_discovery(),
            &snapshot::Control::default(),
        )
        .unwrap();
        drop(lock);
        side.run(|store| first_rows(store, &["Default"]));
    }
    side
}
pub(in crate::data::tests) fn measured_account() -> ManuallyDrop<Side> {
    side("account", 0x70, false)
}

/// About the length of a real bookmark: 45 bytes of title, 75 of address.
fn page(n: usize) -> ImportedMembers {
    ImportedMembers::Bookmark(ImportedBookmark {
        url: UrlInput::Serialized(format!(
            "https://www.example-{:03}.test/articles/2026/a-page-with-a-name/{n:06}?ref=list",
            n % 997
        )),
        title: Some(format!("A page with a title of common length, {n:06}")),
        empty_title: EmptyTitle::Preserve,
        secondary: None,
    })
}
fn import_rows(
    store: &mut Store<'_, '_>,
    owner: &Owner,
    parent: &LocalTabId,
    rows: Vec<ImportedMembers>,
) -> Vec<LocalTabId> {
    let outcome = exec(
        store,
        Command::ImportBookmarks(ImportBookmarks {
            rows: rows
                .into_iter()
                .map(|members| ImportedRow {
                    parent: None,
                    members,
                    source: 1,
                })
                .collect(),
            destination: Destination {
                owner: owner.clone(),
                parent: Parent::Explicit(parent.clone()),
            },
            index: None,
        }),
    );
    match outcome {
        Outcome::Created { ids, .. } => ids,
        other => panic!("{other:?}"),
    }
}
/// Makes the rows of a [`tree_of`] children of one folder, each ranked after
/// the one before it as an append ranks it. Fifty commands of a thousand rows
/// would come to the same rows after hours.
fn flatten(side: &Side) {
    let db = Connection::open(&side.path).unwrap();
    db.execute_batch("PRAGMA cache_size=-262144; BEGIN")
        .unwrap();
    let rows: Vec<String> = db
        .prepare("SELECT local_id FROM tab_rows WHERE row_kind IN(1,2) AND parent_id IS NOT NULL ORDER BY title")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let top = &rows
        .iter()
        .find(|id| {
            db.query_row(
                "SELECT title='Bookmarks bar' FROM tab_rows WHERE local_id=?",
                [id],
                |r| r.get(0),
            )
            .unwrap()
        })
        .unwrap()
        .clone();
    let mut last: Option<String> = None;
    for (index, id) in rows.iter().filter(|id| *id != top).enumerate() {
        let rank = phi_core::rank::between(last.as_deref(), None).unwrap();
        db.execute(
            "UPDATE tab_rows SET parent_id=?,local_index=?,rank=? WHERE local_id=?",
            params![
                top,
                index as i64,
                StoredRank::new(rank.clone(), 0).unwrap().encode(),
                id
            ],
        )
        .unwrap();
        last = Some(rank);
    }
    db.execute_batch(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1; COMMIT",
    )
    .unwrap();
}
/// Folders of up to 200 entries, a tenth of them folders again.
fn tree_of(store: &mut Store<'_, '_>, owner: &Owner, rows: usize) {
    const ENTRIES: usize = 200;
    let mut queue = std::collections::VecDeque::from([folder(store, owner, None, "Bookmarks bar")]);
    let mut made = 1;
    while made < rows {
        let parent = queue.pop_front().unwrap();
        let count = ENTRIES.min(rows - made);
        let entry = |n: usize| match n % 10 {
            0 => ImportedMembers::Folder {
                title: format!("Folder {:06}", made + n),
            },
            _ => page(made + n),
        };
        let ids = import_rows(store, owner, &parent, (0..count).map(entry).collect());
        queue.extend(ids.into_iter().step_by(10));
        made += count;
    }
}
/// Folders inside each other, 200 deep, with the rows spread over them.
fn deep(store: &mut Store<'_, '_>, owner: &Owner, rows: usize) {
    const DEPTH: usize = 200;
    let mut parent = None;
    for level in 0..DEPTH {
        let at = folder(store, owner, parent.as_ref(), &format!("Level {level}"));
        let count = rows / DEPTH - 1;
        import_rows(
            store,
            owner,
            &at,
            (0..count).map(|n| page(level * count + n)).collect(),
        );
        parent = Some(at);
    }
}

#[test]
#[ignore = "a measurement, by scripts/measure_guest_transfer.py"]
fn measure_build() {
    let Some(_) = directory() else { return };
    let shape = std::env::var("PHI_GUEST_SHAPE").unwrap();
    let (shape, rows) = shape.split_once(':').unwrap();
    let rows: usize = rows.parse().unwrap();
    side("account", 0x70, true).run(|store| tree_of(store, &in_default("Default"), HELD));
    let guest = side("guest", 0x60, true);
    guest.run(|store| {
        let own = in_default("Default");
        match shape {
            "tree" | "wide" => tree_of(store, &own, rows),
            "deep" => deep(store, &own, rows),
            "spaces" => {
                for n in 0..50 {
                    let at = space(store, "Default", &format!("Space {n}"));
                    tree_of(store, &in_space("Default", &at), rows / 50);
                }
            }
            "mixed" => {
                tree_of(store, &own, rows);
                for n in 0..60 {
                    let names: Vec<_> = (0..50).map(|i| format!("pin-{n}-{i}")).collect();
                    let names: Vec<_> = names.iter().map(String::as_str).collect();
                    pins_alone(store, of_profile("Default"), &names);
                }
                for n in 0..3_000 {
                    rule(
                        store,
                        Target::Default,
                        &format!("host-{n}.test"),
                        None,
                        false,
                    );
                }
            }
            other => panic!("{other}"),
        }
    });
    if shape == "wide" {
        flatten(&guest);
    }
}

/// The memory that the process holds now, in MiB.
fn resident() -> u64 {
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    let kib: u64 = String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    kib / 1024
}

#[test]
#[ignore = "a measurement, by scripts/measure_guest_transfer.py"]
fn measure_transfer() {
    let Some(_) = directory() else { return };
    let (guest, account) = (side("guest", 0x60, false), measured_account());
    let size = |side: &Side| fs::metadata(&side.path).unwrap().len();
    println!("guest file {}", size(&guest));
    println!("account file before {}", size(&account));
    let began = Instant::now();
    account.run(|store| {
        println!("ms mount {}", began.elapsed().as_millis());
        println!("MiB mounted {}", resident());
        // Sizes beyond the limit, and longer than a mount's deadline.
        LIMIT.set(usize::MAX);
        capacity::LIMIT.set(usize::MAX);
        let began = Instant::now();
        laps::start();
        let outcome = store
            .transfer_guest(
                store.token(),
                &transfer(&guest, 1),
                &snapshot::Control::with_deadline(
                    Instant::now() + std::time::Duration::from_secs(900),
                ),
            )
            .unwrap();
        println!("ms transfer {}", began.elapsed().as_millis());
        for (name, spent) in laps::take() {
            println!("ms - {name} {}", spent.as_millis());
        }
        let Transferred::Committed(report) = outcome else {
            panic!("{outcome:?}")
        };
        println!("mappings {}", report.mappings);
        println!(
            "record {}",
            number(
                store,
                "SELECT sum(length(evidence)) FROM lifecycle_journals WHERE kind=44"
            )
        );
        ranks(store);
        let began = std::time::Instant::now();
        let bytes = capacity::bookmarks(&store.db).unwrap();
        println!("ms to charge the bookmarks {}", began.elapsed().as_millis());
        println!(
            "bookmark bytes of the sync's bound {}, of {}",
            match bytes {
                Some(bytes) => bytes.to_string(),
                None => "more than there are".to_owned(),
            },
            phi_core::bookmarks::landing::MAX_INPUT_BYTES,
        );
        println!(
            "pins {:?}, rules {:?}, spaces {:?}",
            capacity::pins(&store.db).unwrap(),
            capacity::rules(&store.db).unwrap(),
            capacity::spaces(&store.db).unwrap()
        );
    });
    println!("account file after {}", size(&account));
}
fn ranks(store: &Store<'_, '_>) {
    let (mut longest, mut total) = (0, 0);
    let mut query = store
        .db
        .prepare("SELECT rank FROM tab_rows WHERE row_kind IN(1,2) AND rank IS NOT NULL")
        .unwrap();
    let mut rows = query.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        let bytes: Vec<u8> = row.get(0).unwrap();
        let length = StoredRank::decode(&bytes)
            .unwrap()
            .legal_value()
            .unwrap()
            .len();
        longest = longest.max(length);
        total += length;
    }
    println!("longest rank {longest}");
    println!("all ranks {total}");
}
