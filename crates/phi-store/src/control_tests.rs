use super::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-control-fault-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn identity() -> Identity {
    Identity::new("backend".into(), "account".into()).unwrap()
}

#[test]
fn write_and_commit_failures_do_not_expose_reserved_ticks_and_commit_errors_fence() {
    for before_write in [true, false] {
        let directory = Directory::new();
        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        let mut control =
            ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 100).unwrap();
        let error: Result<(), Error> = control.write(|tx| {
            if !before_write {
                tx.execute("UPDATE control_meta SET high_water=999", [])?;
            }
            Err(Error::Storage(None))
        });
        assert_eq!(error, Err(Error::Storage(None)));
        assert_eq!(control.state().unwrap().high_water, 100);
        assert_eq!(control.state().unwrap().control_sequence, 0);
    }
    let directory = Directory::new();
    let mut lock = AccountLock::acquire(&directory.0).unwrap();
    let mut control = ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 100).unwrap();
    // Real SQLite COMMIT abort, after all UPDATE statements have executed.
    control.db.commit_hook(Some(|| true)).unwrap();
    assert_eq!(control.reserve(200, 0), Err(Error::CommitOutcomeUnknown));
    assert_eq!(control.reserve(300, 0), Err(Error::Fenced));
    assert_eq!(control.state(), Err(Error::Fenced));
    drop(control);
    let mut reopened = ControlStore::open(&mut lock, &identity()).unwrap();
    assert_eq!(reopened.state().unwrap().high_water, 100);
    assert_eq!(reopened.state().unwrap().control_sequence, 0);
    assert_eq!(reopened.reserve(200, 0).unwrap(), 200);
}

#[test]
fn contention_and_sequence_exhaustion_never_partially_advance_clock() {
    let directory = Directory::new();
    let mut lock = AccountLock::acquire(&directory.0).unwrap();
    let mut control = ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 100).unwrap();
    let other = Connection::open(directory.0.join("control.sqlite")).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(control.reserve(200, 0), Err(Error::Busy));
    other.execute_batch("ROLLBACK").unwrap();
    assert_eq!(control.reserve(200, 0).unwrap(), 200);
    control
        .db
        .execute("UPDATE control_meta SET control_sequence=?", [i64::MAX])
        .unwrap();
    assert_eq!(control.reserve(300, 0), Err(Error::Exhausted));
    assert_eq!(control.state().unwrap().high_water, 200);
    assert_eq!(control.state().unwrap().control_sequence, i64::MAX);
}

fn data(directory: &Directory) -> (PathBuf, Connection) {
    let path = directory.0.join("data.sqlite");
    let mut db = Connection::open(&path).unwrap();
    crate::schema::create_data(&mut db).unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',13,13,NULL,0,1,NULL,1,7,1)",
        [&[2_u8; 16][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO schema_history VALUES(13,?,0)",
        [&crate::schema::definition_digest()[..]],
    )
    .unwrap();
    (path, db)
}

#[test]
fn checkpoint_requires_core_authority_and_preserves_complete_previous_tuple_on_failure() {
    let directory = Directory::new();
    let mut lock = AccountLock::acquire(&directory.0).unwrap();
    let mut control = ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 100).unwrap();
    let (path, data) = data(&directory);
    let scan =
        || crate::verification::scan(&path, &crate::snapshot::Control::default(), |_| {}).unwrap();
    let first = scan();
    assert_eq!(
        control.save_checkpoint(&first),
        Err(Error::NotCoreAuthority)
    );
    assert!(control.checkpoint().unwrap().is_none());
    // Test-only authority fixture. No public activation API exists yet; this is
    // not migration evidence or permission to skip the M6 activation journal.
    control.db.execute("UPDATE control_meta SET authority_kind=1,store_uuid=?,data_schema=13,activation_sequence=7",[&[2_u8;16][..]]).unwrap();
    control.save_checkpoint(&first).unwrap();
    assert_eq!(
        control.checkpoint().unwrap(),
        Some(Checkpoint::from_snapshot(&first))
    );
    let committed_sequence = control.state().unwrap().control_sequence;
    data.execute_batch("INSERT INTO allocator_state VALUES('change',1)")
        .unwrap();
    assert_eq!(
        control.save_checkpoint(&scan()),
        Err(Error::CheckpointConflict)
    );
    assert_eq!(
        control.state().unwrap().control_sequence,
        committed_sequence
    );
    data.execute_batch("UPDATE store_meta SET storage_commit_sequence=2")
        .unwrap();
    let second = scan();
    control.db.commit_hook(Some(|| true)).unwrap();
    assert_eq!(
        control.save_checkpoint(&second),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(control);
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    assert_eq!(
        control.checkpoint().unwrap(),
        Some(Checkpoint::from_snapshot(&first))
    );
    control.save_checkpoint(&second).unwrap();
    drop(control);
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    assert_eq!(
        control.checkpoint().unwrap(),
        Some(Checkpoint::from_snapshot(&second))
    );
    assert_eq!(
        control.save_checkpoint(&first),
        Err(Error::CheckpointConflict)
    );
    assert_eq!(control.state().unwrap().high_water, 100);
}

#[test]
fn data_rollback_does_not_roll_back_external_clock_reservation() {
    let directory = Directory::new();
    let mut lock = AccountLock::acquire(&directory.0).unwrap();
    let mut control = ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 100).unwrap();
    let (_path, mut data) = data(&directory);
    let reserved = control.reserve(200, 0).unwrap();
    let tx = data.transaction().unwrap();
    tx.execute(
        "INSERT INTO allocator_state VALUES('failed-operation',?)",
        [reserved],
    )
    .unwrap();
    tx.rollback().unwrap();
    drop(control);
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    assert_eq!(
        data.query_row("SELECT count(*) FROM allocator_state", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(control.reserve(0, 0).unwrap(), 201);
}

/// The mark of a retired guest beside the migration journal that an imported
/// store has: each is optional, both are checked, and nothing else is let in.
#[test]
fn the_mark_of_a_retired_guest_is_written_once_and_read_without_a_mount() {
    let mark = Retirement {
        transfer: [3; 16],
        target: [4; 16],
        storage_commit_sequence: 9,
        digest: [5; 32],
    };
    for journal in [false, true] {
        let directory = Directory::new();
        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        let mut control =
            ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 100).unwrap();
        // Only a store of the core can be retired.
        assert_eq!(control.retire_guest(&mark), Err(Error::NotCoreAuthority));
        control
            .write(|tx| {
                tx.execute(
                    "UPDATE control_meta SET authority_kind=1,store_uuid=zeroblob(16),data_schema=13,activation_sequence=1",
                    [],
                )?;
                if journal {
                    tx.execute_batch(JOURNAL_DDL)?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(control.retirement(), Ok(None));
        control.retire_guest(&mark).unwrap();
        control.retire_guest(&mark).unwrap();
        assert_eq!(
            control.retire_guest(&Retirement {
                transfer: [6; 16],
                ..mark
            }),
            Err(Error::JournalConflict)
        );
        drop(control);
        drop(lock);

        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        let seen = |lock: &AccountLock| inspect(lock, &identity()).map(|view| view.retirement);
        assert_eq!(seen(&lock), Ok(Some(mark)));
        let control = ControlStore::open(&mut lock, &identity()).unwrap();
        assert_eq!(control.retirement(), Ok(Some(mark)));
        drop(control);

        let path = directory.0.join("control.sqlite");
        let edit = |sql: &str| Connection::open(&path).unwrap().execute_batch(sql).unwrap();
        // A newer format is told from a damaged file.
        edit("PRAGMA user_version=2");
        assert_eq!(seen(&lock), Err(Error::UnsupportedFormat));
        edit("PRAGMA user_version=1; DELETE FROM guest_retirement");
        assert_eq!(seen(&lock), Err(Error::InvalidControl));
    }
}
