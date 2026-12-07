//! The device-local images of bookmarks and Pins through the runtime, on a
//! mount that has no sync: the batch write, its answer, the read, the
//! snapshot members, and what the host is told.
use super::*;
use phi_core::{
    bookmarks::creation::{LocalAsset, UrlInput},
    commands::Rejection,
    ids::{Generation, LocalTabId, StoreRevision},
    pins::{self, Owner},
};
use phi_store::data::images::{
    ImageOutcome, ImageWrite, ImagesRead, ImagesWritten, PaneImage, RowImages,
};

/// A change that the host was told: its revision and its families.
type Change = (i64, Vec<Family>);
/// A row's image presence and revision in its snapshot.
type Tagged = ([bool; 2], i64);

/// A mounted store without sync, with its first rows, one bookmark and one
/// Pin.
struct Images {
    _account: Account,
    runtime: Runtime,
    handle: Handle,
    store: StoreId,
    bookmark: LocalTabId,
    pin: LocalTabId,
    next: u8,
    /// One message each time the worker starts a read.
    reads: std::sync::mpsc::Receiver<()>,
}

fn image(bytes: &[u8]) -> Option<LocalAsset> {
    Some(LocalAsset::Encoded(bytes.to_vec()))
}
fn write(row: &LocalTabId, pane: u32, image: Option<LocalAsset>) -> ImageWrite {
    ImageWrite {
        row: row.clone(),
        pane,
        image,
        only_if_missing: false,
        expected_url: None,
    }
}

impl Images {
    fn new() -> Self {
        let account = Account::new();
        let runtime = Runtime::new();
        let mut config = account.fresh();
        let (started, reads) = std::sync::mpsc::channel();
        let started = std::sync::Mutex::new(started);
        config.probe.hook = Some(Arc::new(move |work: &Work| {
            if matches!(work, Work::Read(_)) {
                let _ = started.lock().unwrap().send(());
            }
        }));
        let handle = runtime.open(config).unwrap();
        let store = ready(&runtime, handle);
        assert!(matches!(
            run(&runtime, handle, store, 1, first_rows()),
            Outcome::Changed(_)
        ));
        let created = run(
            &runtime,
            handle,
            store,
            2,
            Command::CreatePins(pins::Create {
                owner: Owner::Profile(default_profile()),
                scope_generation: Generation::new(0).unwrap(),
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: "A".into(),
                    url: UrlInput::UserText("a.test".into()),
                    partner: None,
                    layout: None,
                }],
                index: None,
            }),
        );
        let Outcome::Created { ids: pins, .. } = created else {
            panic!("{created:?}")
        };
        let created = run(
            &runtime,
            handle,
            store,
            3,
            Command::CreateBookmark(phi_core::bookmarks::creation::CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::UserText("b.test".into()),
                title: Some("B".into()),
                empty_title: phi_core::commands::EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
                destination: phi_core::bookmarks::movement::Destination {
                    owner: phi_core::bookmarks::movement::Owner {
                        profile: default_profile(),
                        space: SpaceRef::Default,
                    },
                    parent: phi_core::bookmarks::movement::Parent::UseRoot,
                },
                index: None,
            }),
        );
        let Outcome::Created { ids: bookmarks, .. } = created else {
            panic!("{created:?}")
        };
        // The changes of the setup are not this witness's.
        while polled(&runtime, handle, Duration::from_millis(100)).is_some() {}
        Self {
            _account: account,
            runtime,
            handle,
            store,
            bookmark: bookmarks[0].clone(),
            pin: pins[0].clone(),
            next: 10,
            reads,
        }
    }

    fn set(&self, writes: Vec<ImageWrite>) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::SetRowImages {
                    store: self.store,
                    writes,
                },
            )
            .unwrap()
    }

    /// The events up to the answer to `ticket`, and the answer.
    fn answer(&self, ticket: Ticket) -> (Vec<Change>, Completion) {
        let mut changes = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Changed { revision, families } => changes.push((revision.get(), families)),
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => return (changes, completion),
                other => panic!("{other:?}"),
            }
        }
    }

    fn written(&self, writes: Vec<ImageWrite>) -> (Vec<Change>, ImagesWritten) {
        match self.answer(self.set(writes)) {
            (changes, Completion::RowImagesWritten(written)) => (changes, written),
            other => panic!("{other:?}"),
        }
    }

    fn read(&self, rows: &[LocalTabId]) -> ImagesRead {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::ReadRowImages {
                    store: self.store,
                    rows: rows.to_vec(),
                },
            )
            .unwrap();
        match self.answer(ticket) {
            (changes, Completion::RowImages(read)) if changes.is_empty() => read,
            other => panic!("{other:?}"),
        }
    }

    /// The view revision, and the bookmark's and the Pin's image presence and
    /// revision in their snapshots.
    fn snapshots(&self) -> (i64, Tagged, Tagged) {
        let bookmarks = self
            .runtime
            .submit(self.handle, Work::Read(Family::Bookmarks))
            .unwrap();
        let bookmark = match self.answer(bookmarks).1 {
            Completion::Snapshot(snapshot) => match snapshot.content {
                Content::Bookmarks(rows) => {
                    let row = rows.into_iter().find(|r| r.id == self.bookmark).unwrap();
                    (row.images, row.revision)
                }
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        };
        let pins = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        match self.answer(pins).1 {
            Completion::Snapshot(snapshot) => match snapshot.content {
                Content::Pins { pins, .. } => {
                    let pin = pins.into_iter().find(|p| p.id == self.pin).unwrap();
                    (
                        snapshot.revision.get(),
                        bookmark,
                        (pin.images, pin.revision),
                    )
                }
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    /// Waits until the worker has run every work submitted so far, without
    /// taking an event: a read submitted now starts only after them. Gives
    /// the ticket of that read, whose answer is the host's to take.
    fn settled(&self) -> Ticket {
        while self.reads.try_recv().is_ok() {}
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        self.reads.recv_timeout(Duration::from_secs(30)).unwrap();
        ticket
    }

    /// Takes every event that waits, the changes and the tickets of the
    /// answers; the answer to `read` is left out.
    fn drained(&self, read: Ticket) -> (Vec<Change>, Vec<(Ticket, Completion)>) {
        let mut changes = Vec::new();
        let mut answers = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Changed { revision, families } => changes.push((revision.get(), families)),
                Event::Completed { ticket, .. } if ticket == read => return (changes, answers),
                Event::Completed { ticket, completion } => answers.push((ticket, completion)),
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn a_batch_answers_each_write_names_each_family_once_and_the_read_has_the_bytes() {
    let mut host = Images::new();
    let (before, (bookmark_images, bookmark_revision), (pin_images, pin_revision)) =
        host.snapshots();
    assert_eq!((bookmark_images, pin_images), ([false; 2], [false; 2]));
    // Two panes of the bookmark, the Pin's pane, a refused pane and an
    // unknown row: one change names both families before the answer.
    let missing = LocalTabId::new("missing".into()).unwrap();
    let (changes, written) = host.written(vec![
        write(&host.bookmark, 0, image(&[1])),
        write(&host.bookmark, 1, image(&[2])),
        write(&host.pin, 0, image(&[3])),
        write(&host.pin, 1, image(&[4])),
        write(&missing, 0, image(&[5])),
    ]);
    let after = StoreRevision::new(before + 1).unwrap();
    assert_eq!(
        written,
        ImagesWritten {
            revision: after,
            outcomes: vec![
                ImageOutcome::Changed,
                ImageOutcome::Changed,
                ImageOutcome::Changed,
                ImageOutcome::Refused(Rejection::InvalidState),
                ImageOutcome::Refused(Rejection::NotFound),
            ],
            bookmarks: true,
            pins: true,
        }
    );
    assert_eq!(
        changes,
        [(before + 1, vec![Family::Bookmarks, Family::Pins])]
    );
    // The snapshots show the presence, and each row's revision, its image
    // tag, moved.
    let (view, bookmark, pin) = host.snapshots();
    assert_eq!(view, before + 1);
    assert_eq!(bookmark, ([true, true], before + 1));
    assert_eq!(pin, ([true, false], before + 1));
    assert!(bookmark.1 > bookmark_revision && pin.1 > pin_revision);
    // The read after the write has the bytes.
    assert_eq!(
        host.read(&[host.pin.clone(), host.bookmark.clone(), missing]),
        ImagesRead {
            revision: after,
            rows: vec![
                RowImages::Found {
                    revision: before + 1,
                    panes: [
                        PaneImage::Image(LocalAsset::Encoded(vec![3])),
                        PaneImage::Absent
                    ],
                },
                RowImages::Found {
                    revision: before + 1,
                    panes: [
                        PaneImage::Image(LocalAsset::Encoded(vec![1])),
                        PaneImage::Image(LocalAsset::Encoded(vec![2]))
                    ],
                },
                RowImages::NotFound,
            ],
            complete: true,
        }
    );
    // A batch that changes nothing tells nothing and moves nothing.
    let (changes, written) = host.written(vec![
        write(&host.pin, 0, image(&[3])),
        ImageWrite {
            only_if_missing: true,
            ..write(&host.bookmark, 0, image(&[9]))
        },
        ImageWrite {
            expected_url: Some("https://other.test/".into()),
            ..write(&host.bookmark, 1, image(&[9]))
        },
    ]);
    assert!(changes.is_empty(), "{changes:?}");
    assert_eq!(written.revision, after);
    assert_eq!(
        written.outcomes,
        [
            ImageOutcome::Unchanged,
            ImageOutcome::Unchanged,
            ImageOutcome::UrlMismatch
        ]
    );
    // Another store fails the work.
    let other = host
        .runtime
        .submit(
            host.handle,
            Work::SetRowImages {
                store: StoreId::from_bytes([7; 16]),
                writes: vec![write(&host.pin, 0, None)],
            },
        )
        .unwrap();
    assert!(matches!(
        host.answer(other).1,
        Completion::Failed(phi_store::data::Error::StaleSession)
    ));
    // What it costs a host: a command prepared against the revision before
    // an image write is stale.
    host.next += 1;
    let stale = host
        .runtime
        .submit(
            host.handle,
            Work::Execute(Box::new(Request {
                operation: operation(host.next),
                store: host.store,
                expected_revision: Some(StoreRevision::new(before).unwrap()),
                command: Command::EditPin(pins::Edit {
                    id: host.pin.clone(),
                    owner: Owner::Profile(default_profile()),
                    scope_generation: Generation::new(0).unwrap(),
                    title: Some("B".into()),
                    url: None,
                }),
            })),
        )
        .unwrap();
    match host.answer(stale).1 {
        Completion::Outcome(Outcome::Rejected { reason, .. }) => {
            assert_eq!(reason, Rejection::StaleRevision)
        }
        other => panic!("{other:?}"),
    }
    // Any other edit of the row moves its tag too: the app fetches again.
    let edited = run(
        &host.runtime,
        host.handle,
        host.store,
        host.next + 1,
        Command::EditPin(pins::Edit {
            id: host.pin.clone(),
            owner: Owner::Profile(default_profile()),
            scope_generation: Generation::new(0).unwrap(),
            title: Some("B".into()),
            url: None,
        }),
    );
    assert!(matches!(edited, Outcome::Changed(_)), "{edited:?}");
    while polled(&host.runtime, host.handle, Duration::from_millis(100)).is_some() {}
    let (_, _, (images, revision)) = host.snapshots();
    assert_eq!(images, [true, false]);
    assert!(revision > before + 1);
}

#[test]
fn image_writes_and_marks_that_no_poll_takes_are_one_change() {
    let host = Images::new();
    let (before, ..) = host.snapshots();
    // A mark of the bookmark, then image batches of the Pin, nothing polled.
    let mark = host
        .runtime
        .submit(
            host.handle,
            Work::MarkRowSeen {
                store: host.store,
                row: host.bookmark.clone(),
                seen_ms: 1_000,
            },
        )
        .unwrap();
    let batches: Vec<_> = (1..=20_u8)
        .map(|n| host.set(vec![write(&host.pin, 0, image(&[n]))]))
        .collect();
    let read = host.settled();
    let (changes, answers) = host.drained(read);
    assert_eq!(answers.len(), 21);
    assert_eq!(answers[0].0, mark);
    for (n, (ticket, answer)) in answers[1..].iter().enumerate() {
        assert_eq!(*ticket, batches[n]);
        match answer {
            Completion::RowImagesWritten(written) => {
                assert_eq!(written.revision.get(), before + 2 + n as i64);
                assert_eq!(written.outcomes, [ImageOutcome::Changed]);
            }
            other => panic!("{other:?}"),
        }
    }
    // One change, and it still names the Bookmarks of the mark.
    assert_eq!(
        changes,
        [(before + 21, vec![Family::Bookmarks, Family::Pins])]
    );
}

#[test]
fn a_deleted_row_takes_its_images_with_it() {
    let host = Images::new();
    let (changes, written) = host.written(vec![write(&host.bookmark, 0, image(&[1]))]);
    assert_eq!(written.outcomes, [ImageOutcome::Changed]);
    assert_eq!(changes.len(), 1);
    let deleted = run(
        &host.runtime,
        host.handle,
        host.store,
        host.next,
        Command::DeleteBookmarks(phi_core::bookmarks::deletion::DeleteRequest {
            selection: phi_core::bookmarks::movement::Selection::new(vec![host.bookmark.clone()])
                .unwrap(),
            owner: phi_core::bookmarks::movement::Owner {
                profile: default_profile(),
                space: SpaceRef::Default,
            },
        }),
    );
    assert!(matches!(deleted, Outcome::Changed(_)), "{deleted:?}");
    while polled(&host.runtime, host.handle, Duration::from_millis(100)).is_some() {}
    assert_eq!(
        host.read(std::slice::from_ref(&host.bookmark)).rows,
        [RowImages::NotFound]
    );
    let (_, written) = host.written(vec![write(&host.bookmark, 0, image(&[1]))]);
    assert_eq!(
        written.outcomes,
        [ImageOutcome::Refused(Rejection::NotFound)]
    );
}
