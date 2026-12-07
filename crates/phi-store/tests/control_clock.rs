use phi_store::{
    control::{ControlStore, Error, Identity},
    locking::AccountLock,
};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-control-{}-{}",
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
fn durable_reservations_survive_reopen_gaps_remote_observation_and_wall_rewind() {
    let dir = Directory::new();
    let mut lock = AccountLock::acquire(&dir.0).unwrap();
    let mut control = ControlStore::bootstrap_legacy(&mut lock, &identity(), [7; 32], 500).unwrap();
    assert_eq!(control.reserve(100, 10).unwrap(), 501);
    // Reserved but no data write: the unused tick is a safe durable gap.
    drop(control);
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    assert_eq!(control.state().unwrap().high_water, 501);
    assert_eq!(control.reserve(-1000, 4000).unwrap(), 4001);
    assert_eq!(control.observe(9000).unwrap(), 9000);
    assert_eq!(control.observe(-1).unwrap(), 9000);
    assert_eq!(control.reserve(0, 0).unwrap(), 9001);
    control.observe(i64::MAX).unwrap();
    assert_eq!(control.reserve(i64::MIN, i64::MAX).unwrap(), i64::MAX);
    drop(control);
    assert_eq!(
        ControlStore::open(&mut lock, &identity())
            .unwrap()
            .state()
            .unwrap()
            .high_water,
        i64::MAX
    );
}

#[test]
fn correction_is_persisted_with_measurement_without_lowering_the_clock() {
    let dir = Directory::new();
    let mut lock = AccountLock::acquire(&dir.0).unwrap();
    let mut control = ControlStore::bootstrap_legacy(&mut lock, &identity(), [7; 32], 0).unwrap();
    control.set_measurement(900_000, 100_000).unwrap();
    assert_eq!(control.reserve(100_000, 0).unwrap(), 900_000);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    let state = control.state().unwrap();
    assert_eq!(state.wall_offset, 800_000);
    assert_eq!(state.measurement, Some((900_000, 100_000)));
    control.set_measurement(0, 400_000).unwrap();
    assert_eq!(control.reserve(0, 0).unwrap(), 900_001);
    control.set_measurement(300_000, 0).unwrap();
    assert_eq!(control.state().unwrap().wall_offset, 0);
}

#[test]
fn missing_existing_and_wrong_account_control_never_initialize_over_evidence() {
    let dir = Directory::new();
    let mut lock = AccountLock::acquire(&dir.0).unwrap();
    assert!(matches!(
        ControlStore::open(&mut lock, &identity()),
        Err(Error::Missing)
    ));
    assert!(!dir.0.join("control.sqlite").exists());
    let control = ControlStore::bootstrap_legacy(&mut lock, &identity(), [7; 32], 123).unwrap();
    drop(control);
    assert!(matches!(
        ControlStore::bootstrap_legacy(&mut lock, &identity(), [9; 32], 0),
        Err(Error::AlreadyExists)
    ));
    let other = Identity::new("backend".into(), "other".into()).unwrap();
    assert!(matches!(
        ControlStore::open(&mut lock, &other),
        Err(Error::AccountMismatch)
    ));
    assert_eq!(
        ControlStore::open(&mut lock, &identity())
            .unwrap()
            .state()
            .unwrap()
            .high_water,
        123
    );
}

#[test]
fn unknown_format_and_schema_changes_refuse_open_without_repairing_control() {
    for change in [
        "PRAGMA user_version=2",
        "PRAGMA application_id=0",
        "CREATE TABLE extra(value TEXT)",
        "UPDATE control_meta SET format_version=2",
    ] {
        let dir = Directory::new();
        let mut lock = AccountLock::acquire(&dir.0).unwrap();
        drop(ControlStore::bootstrap_legacy(&mut lock, &identity(), [7; 32], 0).unwrap());
        let db = rusqlite::Connection::open(dir.0.join("control.sqlite")).unwrap();
        db.execute_batch(change).unwrap();
        drop(db);
        assert!(
            ControlStore::open(&mut lock, &identity()).is_err(),
            "{change}"
        );
    }
}

#[test]
fn leftover_journals_are_evidence_not_a_new_empty_database() {
    for name in [
        "control.sqlite-wal",
        "control.sqlite-shm",
        "control.sqlite-journal",
    ] {
        let dir = Directory::new();
        let mut lock = AccountLock::acquire(&dir.0).unwrap();
        fs::write(dir.0.join(name), b"evidence").unwrap();
        assert!(matches!(
            ControlStore::bootstrap_legacy(&mut lock, &identity(), [7; 32], 0),
            Err(Error::AlreadyExists)
        ));
        assert!(!dir.0.join("control.sqlite").exists());
        assert_eq!(fs::read(dir.0.join(name)).unwrap(), b"evidence");
    }
}

#[cfg(unix)]
#[test]
fn broken_sidecar_symlinks_are_rejected_before_sqlite_can_follow_them() {
    use std::os::unix::fs::symlink;
    let dir = Directory::new();
    let mut lock = AccountLock::acquire(&dir.0).unwrap();
    let target = dir.0.join("must-not-be-created");
    symlink(&target, dir.0.join("control.sqlite-wal")).unwrap();
    assert!(matches!(
        ControlStore::bootstrap_legacy(&mut lock, &identity(), [7; 32], 0),
        Err(Error::InvalidPath)
    ));
    assert!(!target.exists());
    assert!(!dir.0.join("control.sqlite").exists());
}
