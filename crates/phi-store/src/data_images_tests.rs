//! The device-local images of bookmarks and Pins on the Pin fixture in the
//! Profile scope: the bookmark `a` (no image), the Pin `pin-a` (an encoded
//! image in pane 0) and the folder `root`.
use super::*;
#[path = "data_images_legacy_tests.rs"]
mod legacy;
use crate::data::{
    images::{
        ImageOutcome, ImageWrite, ImagesRead, MAX_ANSWER_IMAGE_BYTES, MAX_IMAGE_ROWS,
        MAX_IMAGE_WRITES, MAX_SENT_IMAGE_BYTES, MAX_WRITTEN_IMAGE_BYTES, PaneImage, RowImages,
    },
    read::{Content, Family},
};
use phi_core::bookmarks::creation::{CreateBookmark, LocalAsset};

fn tab(id: &str) -> LocalTabId {
    LocalTabId::new(id.into()).unwrap()
}
fn set(row: &str, pane: u32, image: Option<LocalAsset>) -> ImageWrite {
    ImageWrite {
        row: tab(row),
        pane,
        image,
        only_if_missing: false,
        expected_url: None,
    }
}
fn encoded(bytes: &[u8]) -> Option<LocalAsset> {
    Some(LocalAsset::Encoded(bytes.to_vec()))
}
fn write_date() -> LocalTimestamp {
    LocalTimestamp::from_unix_milliseconds(9_000)
}
fn revision_of(db: &Connection, id: &str) -> (i64, TimestampValue) {
    db.query_row(
        "SELECT revision,updated_at FROM tab_rows WHERE local_id=?",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}
fn panes(db: &Connection, id: &str) -> Vec<(i64, i64, Vec<u8>)> {
    db.prepare("SELECT pane,format,bytes FROM tab_assets WHERE tab_id=? ORDER BY pane")
        .unwrap()
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
/// What sync and receipts depend on: rows' content columns, every entity
/// cursor, the receipts and the control high water.
fn untouched(store: &Store<'_, '_>) -> (Vec<Vec<rusqlite::types::Value>>, i64, i64) {
    let rows = store
        .db
        .prepare("SELECT local_id,title,url,content_stamp,content_intent,content_edited_at,location_stamp,sync_uuid FROM tab_rows ORDER BY local_id")
        .unwrap()
        .query_map([], |r| (0..r.as_ref().column_count()).map(|i| r.get(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .chain(
            store
                .db
                .prepare("SELECT * FROM entity_cursors ORDER BY kind,identity")
                .unwrap()
                .query_map([], |r| (0..r.as_ref().column_count()).map(|i| r.get(i)).collect())
                .unwrap()
                .map(Result::unwrap),
        )
        .collect();
    let receipts = store
        .db
        .query_row("SELECT count(*) FROM command_receipts", [], |r| r.get(0))
        .unwrap();
    (rows, receipts, store.control.state().unwrap().high_water)
}
fn opened(fixture: &Fixture) -> (locking::AccountLock, PathBuf) {
    (
        locking::AccountLock::acquire(&fixture.dir).unwrap(),
        fixture.path.clone(),
    )
}

#[test]
fn a_batch_answers_each_write_and_commits_its_changes_once() {
    let fixture = fixture(1);
    let (mut lock, path) = opened(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let before = untouched(&store);
    let (view, sequence) = header(&store.db).unwrap();
    let pin_before = revision_of(&store.db, "pin-a");
    let bgra = Some(LocalAsset::Bgra {
        bytes: vec![1, 2, 3, 4],
        width: 1,
        height: 1,
    });
    let writes = vec![
        set("a", 0, encoded(&[1, 2])),
        set("a", 1, bgra.clone()),
        set("pin-a", 0, encoded(&[0, 255, 1])),
        set("pin-a", 1, encoded(&[9])),
        set("missing", 0, encoded(&[9])),
        set("root", 0, encoded(&[9])),
        ImageWrite {
            only_if_missing: true,
            ..set("a", 0, encoded(&[3]))
        },
        ImageWrite {
            expected_url: Some("https://other.test/".into()),
            ..set("a", 0, encoded(&[4]))
        },
        set(
            "a",
            0,
            Some(LocalAsset::Encoded(vec![7; MAX_WRITTEN_IMAGE_BYTES + 1])),
        ),
        set(
            "a",
            0,
            Some(LocalAsset::Bgra {
                bytes: vec![1],
                width: 1,
                height: 1,
            }),
        ),
        set("a", 2, encoded(&[9])),
        ImageWrite {
            expected_url: Some("https://example.test/".into()),
            ..set("a", 0, encoded(&[5]))
        },
    ];
    let written = store
        .set_row_images_at(store.token(), &writes, write_date())
        .unwrap();
    use ImageOutcome::*;
    assert_eq!(
        written.outcomes,
        [
            Changed,
            Changed,
            Unchanged,
            Refused(Rejection::InvalidState),
            Refused(Rejection::NotFound),
            Refused(Rejection::NotFound),
            Unchanged,
            UrlMismatch,
            Refused(Rejection::InvalidAsset),
            Refused(Rejection::InvalidAsset),
            Refused(Rejection::InvalidState),
            Changed,
        ]
    );
    assert_eq!(written.revision.get(), view + 1);
    assert!(written.bookmarks && !written.pins);
    // One commit: the view and the changed row moved once, at the date.
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    assert_eq!(
        revision_of(&store.db, "a"),
        (view + 1, TimestampValue(write_date()))
    );
    assert_eq!(revision_of(&store.db, "pin-a"), pin_before);
    // The last write of a pane wins; a later write saw the earlier one.
    assert_eq!(
        panes(&store.db, "a"),
        [(0, 0, vec![5]), (1, 1, vec![1, 2, 3, 4])]
    );
    // Nothing that sync or receipts depend on changed.
    assert_eq!(untouched(&store), before);
    // The read model shows the presence and the revision.
    let Content::Bookmarks(rows) = store
        .read(store.token(), Family::Bookmarks)
        .unwrap()
        .content
    else {
        panic!()
    };
    let a = rows.iter().find(|r| r.id.as_str() == "a").unwrap();
    assert_eq!((a.images, a.revision), ([true, true], view + 1));
    // The images survive a new mount.
    drop(store);
    let store = Store::open(&mut control, &path).unwrap();
    assert_eq!(
        panes(&store.db, "a"),
        [(0, 0, vec![5]), (1, 1, vec![1, 2, 3, 4])]
    );
}

#[test]
fn a_batch_that_changes_nothing_commits_nothing_and_a_clear_changes_a_pin() {
    let fixture = fixture(1);
    let (mut lock, path) = opened(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let (view, sequence) = header(&store.db).unwrap();
    let pin_before = revision_of(&store.db, "pin-a");
    // The same bytes, a clear of an empty pane, an image only if missing.
    let silent = [
        set("pin-a", 0, encoded(&[0, 255, 1])),
        set("a", 0, None),
        ImageWrite {
            only_if_missing: true,
            ..set("pin-a", 0, encoded(&[1]))
        },
    ];
    let written = store
        .set_row_images_at(store.token(), &silent, write_date())
        .unwrap();
    assert_eq!(written.outcomes, vec![ImageOutcome::Unchanged; 3]);
    assert_eq!(written.revision.get(), view);
    assert!(!written.bookmarks && !written.pins);
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
    assert_eq!(revision_of(&store.db, "pin-a"), pin_before);
    // A clear of the Pin's image changes the Pin.
    let written = store
        .set_row_images_at(store.token(), &[set("pin-a", 0, None)], write_date())
        .unwrap();
    assert_eq!(written.outcomes, [ImageOutcome::Changed]);
    assert!(written.pins && !written.bookmarks);
    assert!(panes(&store.db, "pin-a").is_empty());
    assert_eq!(revision_of(&store.db, "pin-a").0, view + 1);
    let Content::Pins { pins, .. } = store.read(store.token(), Family::Pins).unwrap().content
    else {
        panic!()
    };
    assert_eq!(
        (pins[0].images, pins[0].revision),
        ([false, false], view + 1)
    );
    // An image of exactly the bound is taken.
    let written = store
        .set_row_images_at(
            store.token(),
            &[set(
                "a",
                0,
                Some(LocalAsset::Encoded(vec![1; MAX_WRITTEN_IMAGE_BYTES])),
            )],
            write_date(),
        )
        .unwrap();
    assert_eq!(written.outcomes, [ImageOutcome::Changed]);
    // An empty batch and one over the bound are not batches.
    assert_eq!(
        store.set_row_images_at(store.token(), &[], write_date()),
        Err(Error::UnsupportedState)
    );
    assert_eq!(
        store.set_row_images_at(
            store.token(),
            &vec![set("a", 0, None); MAX_IMAGE_WRITES + 1],
            write_date()
        ),
        Err(Error::UnsupportedState)
    );
}

#[test]
fn each_write_has_the_gates_of_its_row_s_family() {
    let fixture = fixture(1);
    let (mut lock, path) = opened(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let (view, sequence) = header(&store.db).unwrap();
    store
        .db
        .execute(
            "UPDATE profiles SET availability=1 WHERE local_id='Default'",
            [],
        )
        .unwrap();
    let written = store
        .set_row_images_at(
            store.token(),
            &[set("a", 0, encoded(&[1])), set("pin-a", 0, encoded(&[1]))],
            write_date(),
        )
        .unwrap();
    assert_eq!(
        written.outcomes,
        [
            ImageOutcome::Refused(Rejection::UnavailableOwner),
            ImageOutcome::Refused(Rejection::UnavailableOwner)
        ]
    );
    store
        .db
        .execute(
            "UPDATE profiles SET availability=0 WHERE local_id='Default'",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_dormant=1 WHERE local_id='pin-a'",
            [],
        )
        .unwrap();
    let written = store
        .set_row_images_at(
            store.token(),
            &[set("pin-a", 0, encoded(&[1]))],
            write_date(),
        )
        .unwrap();
    assert_eq!(
        written.outcomes,
        [ImageOutcome::Refused(Rejection::InvalidState)]
    );
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
}

#[test]
fn a_pending_scope_choice_refuses_a_pin_image_and_not_a_bookmark_image() {
    let fixture = fixture(0);
    let (mut lock, path) = opened(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let mut choice = request(62, "unused");
    choice.expected_revision = None;
    choice.command = Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
        source: Scope::App,
        target: Scope::Profile,
        generation: Generation::new(4).unwrap(),
        preferred_profile: Some(LocalProfileId::new("Default".into()).unwrap()),
        preferred_space: Some(LocalSpaceId::new("work".into()).unwrap()),
    });
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
    let written = store
        .set_row_images_at(
            store.token(),
            &[set("pin-a", 0, encoded(&[1])), set("a", 0, encoded(&[1]))],
            write_date(),
        )
        .unwrap();
    assert_eq!(
        written.outcomes,
        [
            ImageOutcome::Refused(Rejection::StaleScope),
            ImageOutcome::Changed
        ]
    );
}

#[test]
fn every_stage_of_a_write_rolls_back_the_complete_data_snapshot() {
    for point in [
        Failure::Asset(0),
        Failure::Asset(1),
        Failure::Row,
        Failure::Sequence,
    ] {
        let fixture = fixture(1);
        let before = fixture.scan().digest();
        let (mut lock, path) = opened(&fixture);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &path).unwrap();
        store.failure = Some(point);
        let writes = [set("a", 0, encoded(&[1])), set("pin-a", 0, None)];
        assert_eq!(
            store.set_row_images_at(store.token(), &writes, write_date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        assert_eq!(fixture.scan().digest(), before, "{point:?}");
        store.failure = None;
        assert_eq!(
            store
                .set_row_images_at(store.token(), &writes, write_date())
                .unwrap()
                .outcomes,
            vec![ImageOutcome::Changed; 2]
        );
    }
}

#[test]
fn a_read_answers_each_row_in_order() {
    let fixture = fixture(1);
    let (mut lock, path) = opened(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    store
        .set_row_images_at(store.token(), &[set("a", 1, encoded(&[4]))], write_date())
        .unwrap();
    let (view, _) = header(&store.db).unwrap();
    let pin_revision = revision_of(&store.db, "pin-a").0;
    let read = store
        .read_row_images(
            store.token(),
            &[tab("a"), tab("pin-a"), tab("missing"), tab("root")],
        )
        .unwrap();
    assert_eq!(
        read,
        ImagesRead {
            revision: StoreRevision::new(view).unwrap(),
            rows: vec![
                RowImages::Found {
                    revision: view,
                    panes: [
                        PaneImage::Absent,
                        PaneImage::Image(LocalAsset::Encoded(vec![4]))
                    ],
                },
                RowImages::Found {
                    revision: pin_revision,
                    panes: [
                        PaneImage::Image(LocalAsset::Encoded(vec![0, 255, 1])),
                        PaneImage::Absent
                    ],
                },
                RowImages::NotFound,
                RowImages::NotFound,
            ],
            complete: true,
        }
    );
    assert_eq!(
        store.read_row_images(store.token(), &[]),
        Err(Error::UnsupportedState)
    );
    assert_eq!(
        store.read_row_images(store.token(), &vec![tab("a"); MAX_IMAGE_ROWS + 1]),
        Err(Error::UnsupportedState)
    );
}

#[test]
fn a_read_sends_no_image_over_1_mib_and_answers_the_longest_prefix_within_8_mib() {
    let fixture = fixture(1);
    let (mut lock, path) = opened(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    // Six bookmarks; the Store already holds images of any size (creation
    // commands have no cap), here written directly.
    let mut ids = Vec::new();
    for n in 0..6_u8 {
        let request = Request {
            operation: OperationId::from_bytes([30 + n; 16]),
            store: StoreId::from_bytes([2; 16]),
            expected_revision: None,
            command: Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                    "https://{n}.test/"
                )),
                title: None,
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
                destination: phi_core::bookmarks::movement::Destination {
                    owner: phi_core::bookmarks::movement::Owner {
                        profile: LocalProfileId::new("Default".into()).unwrap(),
                        space: SpaceRef::Default,
                    },
                    parent: phi_core::bookmarks::movement::Parent::UseRoot,
                },
                index: None,
            }),
        };
        let Outcome::Created { ids: created, .. } =
            store.execute_at(store.token(), &request, date()).unwrap()
        else {
            panic!()
        };
        ids.push(created[0].clone());
    }
    let insert = |db: &Connection, id: &LocalTabId, pane: i64, len: usize| {
        db.execute(
            "INSERT INTO tab_assets VALUES(?,?,0,?,NULL,NULL)",
            params![id.as_str(), pane, vec![1_u8; len]],
        )
        .unwrap();
    };
    // Row 0: one image of exactly 1 MiB and one just over it.
    insert(&store.db, &ids[0], 0, MAX_SENT_IMAGE_BYTES);
    insert(&store.db, &ids[0], 1, MAX_SENT_IMAGE_BYTES + 1);
    // Rows 1 to 5: two images of 1 MiB each.
    for id in &ids[1..] {
        insert(&store.db, id, 0, MAX_SENT_IMAGE_BYTES);
        insert(&store.db, id, 1, MAX_SENT_IMAGE_BYTES);
    }
    let read = store.read_row_images(store.token(), &ids).unwrap();
    // 1 MiB, then 2 MiB a row: the prefix of four rows is 7 MiB, a fifth
    // would be 9.
    assert_eq!(read.rows.len(), 4);
    assert!(!read.complete);
    let RowImages::Found { panes, .. } = &read.rows[0] else {
        panic!()
    };
    assert!(
        matches!(&panes[0], PaneImage::Image(LocalAsset::Encoded(b)) if b.len() == MAX_SENT_IMAGE_BYTES)
    );
    assert_eq!(panes[1], PaneImage::TooLarge);
    let sent: usize = read
        .rows
        .iter()
        .flat_map(|row| match row {
            RowImages::Found { panes, .. } => panes.iter().collect::<Vec<_>>(),
            RowImages::NotFound => Vec::new(),
        })
        .map(|pane| match pane {
            PaneImage::Image(LocalAsset::Encoded(bytes)) => bytes.len(),
            _ => 0,
        })
        .sum();
    assert!(sent <= MAX_ANSWER_IMAGE_BYTES);
    // The host asks for the rest.
    let rest = store.read_row_images(store.token(), &ids[4..]).unwrap();
    assert_eq!(rest.rows.len(), 2);
    assert!(rest.complete);
    // One row of two 1 MiB images always fits.
    let one = store.read_row_images(store.token(), &ids[5..]).unwrap();
    assert_eq!((one.rows.len(), one.complete), (1, true));
}
