//! Measurements behind the size and queue limits and for asset-heavy stores
//! (M5 W3 and W11; design §6: "Final size/queue limits are a measured
//! acceptance gate"; A17). Ignored by default, because they build large
//! synthetic stores. Run them alone, in release:
//!
//! ```text
//! cargo test --release --locked -p phi-runtime --lib measurement -- \
//!     --ignored --nocapture --test-threads=1
//! ```
//!
//! Each test prints `MEASURE <name>=<value>` lines and asserts the
//! thresholds that docs/testing.md records. The thresholds are gates on this
//! machine class, with a wide margin over what was measured; they are not
//! performance promises. Everything is synthetic and in a temporary
//! directory.
use super::*;
use crate::host::wire::MAX_MESSAGE_BYTES;
use crate::tests::bookmark_import::{bookmark_row, folder_row};
use crate::tests::pin_conversion::root;
use phi_core::{
    bookmarks::{creation::LocalAsset, import::ImportBookmarks},
    ids::LocalTabId,
};
use phi_store::data::images::{ImageOutcome, ImageWrite};
use std::time::Instant;

/// The largest image that one write takes (`SetRowImages`).
const IMAGE_BYTES: usize = 262_144;
/// Images per `SetRowImages` batch here: the batch stays under the host
/// message bound (60 × 256 KiB = 15 MiB).
const IMAGES_PER_BATCH: usize = 60;

struct Mounted {
    runtime: Runtime,
    handle: Handle,
    store: StoreId,
}

fn op(n: u64) -> OperationId {
    let mut bytes = [0xA7; 16];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    OperationId::from_bytes(bytes)
}

/// Opens the account's store and waits for `Ready`; the time is from the
/// call of `open` to the `Ready` event, verification included.
fn mount(account: &Account) -> (Mounted, Duration) {
    let runtime = Runtime::new();
    let started = Instant::now();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = loop {
        match next(&runtime, handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => break store,
            Event::Changed { .. } => {}
            other => panic!("{other:?}"),
        }
    };
    let elapsed = started.elapsed();
    (
        Mounted {
            runtime,
            handle,
            store,
        },
        elapsed,
    )
}

fn finish(m: &Mounted, work: Work) -> Completion {
    let ticket = m.runtime.submit(m.handle, work).unwrap();
    loop {
        match next(&m.runtime, m.handle) {
            Event::Changed { .. } => {}
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => return completion,
            other => panic!("{other:?}"),
        }
    }
}

fn execute(m: &Mounted, n: u64, command: Command) -> Completion {
    finish(
        m,
        Work::Execute(Box::new(Request {
            operation: op(n),
            store: m.store,
            expected_revision: None,
            command,
        })),
    )
}

fn close_timed(m: Mounted) -> Duration {
    let started = Instant::now();
    m.runtime.begin_close(m.handle, None).unwrap();
    let closed = m.runtime.join_close(m.handle, Some(WAIT)).unwrap().unwrap();
    assert_eq!(closed.report, CloseReport::Clean);
    started.elapsed()
}

/// Imports `count` bookmarks in chunks of 1,000 rows (one folder and 999
/// bookmarks each) and answers the bookmarks' IDs.
fn populate(m: &Mounted, count: usize, first_operation: u64) -> Vec<LocalTabId> {
    let mut ids = Vec::with_capacity(count);
    let mut written = 0;
    let mut chunk = 0;
    while written < count {
        let take = (count - written).min(999);
        let mut rows = vec![folder_row(None, &format!("Measured folder {chunk}"))];
        for i in 0..take {
            let n = written + i;
            rows.push(bookmark_row(
                Some(0),
                &format!("Bookmark number {n} of the measurement"),
                &format!("https://example-{n}.test/path/to/a/page/{n}?query=measurement"),
                None,
            ));
        }
        let command = Command::ImportBookmarks(ImportBookmarks {
            rows,
            destination: root(),
            index: None,
        });
        match execute(m, first_operation + chunk, command) {
            Completion::BookmarksImported(answer) => {
                assert!(matches!(answer.outcome, Outcome::Created { .. }));
                ids.extend(answer.rows.into_iter().skip(1).filter_map(|row| row.id));
            }
            other => panic!("{other:?}"),
        }
        written += take;
        chunk += 1;
    }
    assert_eq!(ids.len(), count);
    ids
}

/// The encoded size of the Bookmarks snapshot as the host receives it, and
/// the time of the read.
fn bookmark_snapshot(m: &Mounted) -> (usize, Duration) {
    let started = Instant::now();
    let completion = finish(m, Work::Read(Family::Bookmarks));
    let elapsed = started.elapsed();
    assert!(matches!(completion, Completion::Snapshot(_)));
    let bytes = crate::host::convert::event(Event::Completed {
        ticket: Ticket(1),
        completion,
    })
    .len();
    (bytes, elapsed)
}

fn file_bytes(account: &Account) -> u64 {
    fs::metadata(account.directory.join("data.sqlite"))
        .unwrap()
        .len()
}

fn ms(duration: Duration) -> u128 {
    duration.as_millis()
}

/// Stores of 1,000, 10,000 and 50,000 bookmarks: the time to write them, the
/// size of the family's snapshot against the host message bound, and the
/// mount and close times.
#[test]
#[ignore = "builds large synthetic stores; run in release, alone"]
fn measurement_bookmark_stores_against_the_message_bound() {
    let mut per_row = 0.0_f64;
    for count in [1_000_usize, 10_000, 50_000] {
        let account = Account::new();
        let (m, first_mount) = mount(&account);
        assert!(matches!(
            execute(&m, 0, first_rows()),
            Completion::Outcome(Outcome::Changed(_))
        ));
        let started = Instant::now();
        populate(&m, count, 1);
        let populate_ms = ms(started.elapsed());
        let (snapshot_bytes, read) = bookmark_snapshot(&m);
        let close = close_timed(m);
        let (m, remount) = mount(&account);
        let (again_bytes, read_after_mount) = bookmark_snapshot(&m);
        assert_eq!(again_bytes, snapshot_bytes);
        let close_again = close_timed(m);
        per_row = snapshot_bytes as f64 / count as f64;
        println!(
            "MEASURE bookmarks={count} empty_mount_ms={}",
            ms(first_mount)
        );
        println!("MEASURE bookmarks={count} populate_ms={populate_ms}");
        println!(
            "MEASURE bookmarks={count} file_bytes={}",
            file_bytes(&account)
        );
        println!("MEASURE bookmarks={count} snapshot_bytes={snapshot_bytes}");
        println!("MEASURE bookmarks={count} snapshot_bytes_per_row={per_row:.1}");
        println!("MEASURE bookmarks={count} snapshot_read_ms={}", ms(read));
        println!("MEASURE bookmarks={count} close_ms={}", ms(close));
        println!("MEASURE bookmarks={count} remount_ms={}", ms(remount));
        println!(
            "MEASURE bookmarks={count} snapshot_read_after_mount_ms={}",
            ms(read_after_mount)
        );
        println!(
            "MEASURE bookmarks={count} close_again_ms={}",
            ms(close_again)
        );
        // The gates (docs/testing.md, "the measured limits").
        assert!(
            snapshot_bytes < MAX_MESSAGE_BYTES,
            "a snapshot of {count} bookmarks does not fit one host message"
        );
        assert!(
            remount < Duration::from_secs(10),
            "mount of {count} bookmarks"
        );
        assert!(
            close < Duration::from_secs(10),
            "close of {count} bookmarks"
        );
        assert!(
            read < Duration::from_secs(5),
            "snapshot of {count} bookmarks"
        );
    }
    let rows_at_bound = (MAX_MESSAGE_BYTES as f64 / per_row) as u64;
    println!("MEASURE snapshot_rows_at_message_bound={rows_at_bound}");
    // The snapshot of a family is one host message. At about 230 bytes for
    // a bookmark of this shape the 16 MiB bound is reached near 72,000
    // bookmarks; the gate is that 50,000 fit (asserted above) and that the
    // bound stays above 60,000 rows of this shape.
    assert!(rows_at_bound > 60_000, "{rows_at_bound}");
}

/// A store of 1,000 bookmarks with 200 and then 800 images of the largest
/// admitted size (256 KiB each): the write, the file, the mount (its
/// verification scans the asset bytes), the close and a read of images.
#[test]
#[ignore = "builds a store of about 200 MiB; run in release, alone"]
fn measurement_asset_heavy_store() {
    let account = Account::new();
    let (mut m, _) = mount(&account);
    assert!(matches!(
        execute(&m, 0, first_rows()),
        Completion::Outcome(Outcome::Changed(_))
    ));
    let rows = populate(&m, 1_000, 1);
    let mut imaged = 0_usize;
    for target in [200_usize, 800] {
        let started = Instant::now();
        while imaged < target {
            let take = (target - imaged).min(IMAGES_PER_BATCH);
            let writes: Vec<ImageWrite> = (imaged..imaged + take)
                .map(|n| {
                    // Distinct bytes per image, so that no two are equal.
                    let mut bytes = vec![(n % 251) as u8; IMAGE_BYTES];
                    bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
                    ImageWrite {
                        row: rows[n].clone(),
                        pane: 0,
                        image: Some(LocalAsset::Encoded(bytes)),
                        only_if_missing: false,
                        expected_url: None,
                    }
                })
                .collect();
            match finish(
                &m,
                Work::SetRowImages {
                    store: m.store,
                    writes,
                },
            ) {
                Completion::RowImagesWritten(written) => {
                    assert!(written.outcomes.iter().all(|o| *o == ImageOutcome::Changed));
                }
                other => panic!("{other:?}"),
            }
            imaged += take;
        }
        let write_ms = ms(started.elapsed());
        let (snapshot_bytes, read) = bookmark_snapshot(&m);
        let started = Instant::now();
        let images = match finish(
            &m,
            Work::ReadRowImages {
                store: m.store,
                rows: rows[..100].to_vec(),
            },
        ) {
            Completion::RowImages(read) => read,
            other => panic!("{other:?}"),
        };
        let images_ms = ms(started.elapsed());
        let close = close_timed(m);
        let (again, remount) = mount(&account);
        m = again;
        // The same read again on the new mount, three times: the first pays
        // for pages that the mount did not read, the next ones do not.
        let again_ms: Vec<u128> = (0..3).map(|_| ms(bookmark_snapshot(&m).1)).collect();
        println!("MEASURE images={target} snapshot_read_after_mount_ms={again_ms:?}");
        println!("MEASURE images={target} write_ms={write_ms}");
        println!(
            "MEASURE images={target} file_bytes={}",
            file_bytes(&account)
        );
        println!("MEASURE images={target} snapshot_bytes={snapshot_bytes}");
        println!("MEASURE images={target} snapshot_read_ms={}", ms(read));
        println!(
            "MEASURE images={target} read_100_rows_ms={images_ms} rows_answered={} complete={}",
            images.rows.len(),
            images.complete
        );
        println!("MEASURE images={target} close_ms={}", ms(close));
        println!("MEASURE images={target} remount_ms={}", ms(remount));
        // The images are not in the snapshot: it stays the size of the rows,
        // and its read does not cost with their bytes (it took 0.7 to 0.9 s
        // here before the one-pass read of the asset keys).
        assert!(snapshot_bytes < MAX_MESSAGE_BYTES / 8);
        assert!(read < Duration::from_millis(200), "{read:?}");
        // A read of 100 rows answers a prefix under its 8 MiB bound.
        assert!(!images.rows.is_empty() && images.rows.len() <= 100);
        assert!(
            remount < Duration::from_secs(30),
            "mount with {target} images"
        );
        assert!(
            close < Duration::from_secs(30),
            "close with {target} images"
        );
    }
    close_timed(m);
}

/// Icons of ordinary sizes: 5,000 bookmarks, each with an image of 8 KiB
/// and then of 32 KiB. The snapshot carries only the presence of an image,
/// but `tab_assets` is a `WITHOUT ROWID` table, where SQLite reads a whole
/// row to compare its key once the row overflows its page, so the presence
/// check of every row costs in proportion to the image's size.
#[test]
#[ignore = "a measurement; run in release, alone"]
fn measurement_snapshot_read_with_ordinary_icons() {
    for size in [8_usize * 1024, 32 * 1024] {
        let account = Account::new();
        let (m, _) = mount(&account);
        assert!(matches!(
            execute(&m, 0, first_rows()),
            Completion::Outcome(Outcome::Changed(_))
        ));
        let rows = populate(&m, 5_000, 1);
        let (_, without) = bookmark_snapshot(&m);
        for (batch, chunk) in rows.chunks(100).enumerate() {
            let writes: Vec<ImageWrite> = chunk
                .iter()
                .enumerate()
                .map(|(i, row)| {
                    let n = batch * 100 + i;
                    let mut bytes = vec![(n % 251) as u8; size];
                    bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
                    ImageWrite {
                        row: row.clone(),
                        pane: 0,
                        image: Some(LocalAsset::Encoded(bytes)),
                        only_if_missing: false,
                        expected_url: None,
                    }
                })
                .collect();
            assert!(matches!(
                finish(
                    &m,
                    Work::SetRowImages {
                        store: m.store,
                        writes
                    }
                ),
                Completion::RowImagesWritten(_)
            ));
        }
        let reads: Vec<u128> = (0..3).map(|_| ms(bookmark_snapshot(&m).1)).collect();
        println!(
            "MEASURE icons=5000 icon_bytes={size} snapshot_read_without_ms={} snapshot_read_ms={reads:?} file_bytes={}",
            ms(without),
            file_bytes(&account)
        );
        // The gate: an icon on every one of 5,000 bookmarks does not make a
        // read of the family cost with the icons' bytes. Before the presence
        // of images was read in one pass over the asset keys, these reads
        // took about 210 ms at 8 KiB and 760 ms at 32 KiB, against 10 ms
        // without icons.
        let bound = ms(without) * 5 + 20;
        assert!(
            reads.iter().all(|read| *read <= bound),
            "{reads:?} > {bound}"
        );
        close_timed(m);
    }
}

/// The mailbox: a burst of reads beyond its bound is refused, not queued
/// without limit, and what was accepted is all answered.
#[test]
#[ignore = "a measurement; run in release, alone"]
fn measurement_queue_pressure() {
    let account = Account::new();
    let (m, _) = mount(&account);
    assert!(matches!(
        execute(&m, 0, first_rows()),
        Completion::Outcome(Outcome::Changed(_))
    ));
    populate(&m, 1_000, 1);
    let bound = Config::new(identity(), account.directory.clone(), "data.sqlite".into())
        .policy
        .mailbox;
    let started = Instant::now();
    let mut accepted = Vec::new();
    let mut refused = 0_usize;
    for _ in 0..(bound * 8) {
        match m.runtime.submit(m.handle, Work::Read(Family::Bookmarks)) {
            Ok(ticket) => accepted.push(ticket),
            Err(_) => refused += 1,
        }
    }
    let submit_ms = ms(started.elapsed());
    let mut answered = 0_usize;
    while answered < accepted.len() {
        match next(&m.runtime, m.handle) {
            Event::Completed {
                completion: Completion::Snapshot(_),
                ..
            } => answered += 1,
            Event::Changed { .. } => {}
            other => panic!("{other:?}"),
        }
    }
    let drain_ms = ms(started.elapsed());
    println!("MEASURE mailbox_bound={bound}");
    println!(
        "MEASURE burst={} accepted={} refused={refused}",
        bound * 8,
        accepted.len()
    );
    println!("MEASURE burst_submit_ms={submit_ms} burst_drain_ms={drain_ms}");
    // Nothing is accepted beyond the bound at one time, so a burst of eight
    // times the bound cannot all be queued; every accepted read is answered.
    assert!(accepted.len() + refused == bound * 8);
    assert!(
        refused > 0,
        "a burst of eight times the bound was queued whole"
    );
    assert_eq!(answered, accepted.len());
    close_timed(m);
}
