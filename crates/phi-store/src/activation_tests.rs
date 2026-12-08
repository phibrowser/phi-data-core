use super::*;
use crate::{
    data::{self, Store},
    verification::Comparison,
};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
const FIRST: [u8; 16] = [7; 16];
const SECOND: [u8; 16] = [9; 16];

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-activation-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn data(&self) -> PathBuf {
        self.0.join("data.sqlite")
    }
    fn building(&self) -> PathBuf {
        self.0.join("data.sqlite.building")
    }
    fn activate(&self, store_uuid: [u8; 16]) -> Result<Outcome, Error> {
        let mut lock = AccountLock::acquire(&self.0).unwrap();
        activate_empty_account(
            &mut lock,
            &identity(),
            &self.data(),
            store_uuid,
            NoLegacySource::attested_by_host_discovery(),
            &snapshot::Control::default(),
        )
    }
    fn halt(&self, store_uuid: [u8; 16], step: Step) {
        let mut lock = AccountLock::acquire(&self.0).unwrap();
        let result = run(
            &mut lock,
            &identity(),
            &self.data(),
            store_uuid,
            NoLegacySource::attested_by_host_discovery(),
            &snapshot::Control::default(),
            Some(step),
        );
        assert!(matches!(result, Err(Error::Halted)), "{step:?}: {result:?}");
    }
    fn authority(&self) -> Authority {
        let mut lock = AccountLock::acquire(&self.0).unwrap();
        ControlStore::open(&mut lock, &identity())
            .unwrap()
            .state()
            .unwrap()
            .authority
    }
    fn scan(&self) -> StoreSnapshot {
        verification::scan(&self.data(), &snapshot::Control::default(), |_| {}).unwrap()
    }
    fn open(&self) -> Result<(), data::Error> {
        let mut lock = AccountLock::acquire(&self.0).unwrap();
        let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
        Store::open(&mut control, &self.data())?.close(&snapshot::Control::default(), |_| {})
    }
    fn tamper(&self, sql: &str) {
        Connection::open(self.data())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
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
fn core(store_uuid: [u8; 16]) -> Authority {
    Authority::Core {
        store_uuid,
        schema: schema::DATA_VERSION,
        activation_sequence: 1,
    }
}
fn activation(store_uuid: [u8; 16]) -> Activation {
    Activation {
        store_uuid,
        activation_sequence: 1,
    }
}

#[test]
fn an_empty_account_activates_then_mounts_and_closes_cleanly() {
    let directory = Directory::new();
    assert_eq!(
        directory.activate(FIRST).unwrap(),
        Outcome::Activated(activation(FIRST))
    );
    assert_eq!(directory.authority(), core(FIRST));
    assert!(!directory.building().exists());
    let prepared = directory.scan();
    assert_eq!(prepared.state(), DataState::Prepared);
    assert_eq!(
        (prepared.view_revision(), prepared.storage_commit_sequence()),
        (0, 1)
    );
    {
        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        let control = ControlStore::open(&mut lock, &identity()).unwrap();
        let checkpoint = control.checkpoint().unwrap().unwrap();
        assert_eq!(checkpoint.compare(&prepared), Comparison::Equal);
    }

    // The first mount marks the header active in its own data commit.
    directory.open().unwrap();
    let active = directory.scan();
    assert_eq!(active.state(), DataState::Active);
    assert_eq!(
        (active.view_revision(), active.storage_commit_sequence()),
        (0, 2)
    );
    assert_eq!(active.store_uuid(), FIRST);
    {
        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        let control = ControlStore::open(&mut lock, &identity()).unwrap();
        let checkpoint = control.checkpoint().unwrap().unwrap();
        assert_eq!(checkpoint.compare(&active), Comparison::Equal);
    }
    directory.open().unwrap();
    assert_eq!(directory.scan(), active);

    // A repeated request never builds or changes anything.
    for store_uuid in [FIRST, SECOND] {
        assert_eq!(
            directory.activate(store_uuid).unwrap(),
            Outcome::AlreadyActive(activation(FIRST))
        );
    }
    assert_eq!(directory.scan(), active);
}

#[test]
fn every_interruption_resumes_to_one_activation() {
    for (step, survivor) in [
        (Step::Control, SECOND),
        (Step::BuildingFile, SECOND),
        (Step::Schema, SECOND),
        (Step::Header, SECOND),
        // After the rename the first build is complete and is the one activated.
        (Step::Rename, FIRST),
        (Step::Scan, FIRST),
    ] {
        let directory = Directory::new();
        directory.halt(FIRST, step);
        assert_eq!(directory.authority(), Authority::Legacy, "{step:?}");
        assert_eq!(
            directory.data().exists(),
            matches!(step, Step::Rename | Step::Scan),
            "{step:?}"
        );
        assert_eq!(
            directory.activate(SECOND).unwrap(),
            Outcome::Activated(activation(survivor)),
            "{step:?}"
        );
        assert_eq!(directory.authority(), core(survivor), "{step:?}");
        assert!(!directory.building().exists(), "{step:?}");
        directory.open().unwrap();
        assert_eq!(directory.scan().store_uuid(), survivor, "{step:?}");
    }
}

#[test]
fn an_interrupted_first_mount_is_repeated_or_already_done() {
    let directory = Directory::new();
    directory.activate(FIRST).unwrap();
    {
        // Unclean: the store is dropped after the mark, without a close checkpoint.
        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
        drop(Store::open(&mut control, &directory.data()).unwrap());
    }
    assert_eq!(directory.scan().state(), DataState::Active);
    directory.open().unwrap();
    assert_eq!(directory.scan().storage_commit_sequence(), 2);
}

#[test]
fn a_legacy_source_or_unexplained_artifacts_are_refused_without_changes() {
    // A real legacy source: only the import journal may activate it.
    let directory = Directory::new();
    {
        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 50).unwrap();
    }
    assert!(matches!(
        directory.activate(FIRST),
        Err(Error::LegacySource)
    ));
    assert_eq!(directory.authority(), Authority::Legacy);
    assert!(!directory.data().exists() && !directory.building().exists());

    // Files without control are evidence, never a starting point.
    for stray in ["data.sqlite", "data.sqlite.building", "data.sqlite-wal"] {
        let directory = Directory::new();
        fs::write(directory.0.join(stray), b"evidence").unwrap();
        assert!(
            matches!(directory.activate(FIRST), Err(Error::RecoveryRequired)),
            "{stray}"
        );
        assert_eq!(fs::read(directory.0.join(stray)).unwrap(), b"evidence");
        assert!(!directory.0.join("control.sqlite").exists(), "{stray}");
    }

    // Another account's control.
    let directory = Directory::new();
    {
        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        let other = Identity::new("backend".into(), "other".into()).unwrap();
        ControlStore::bootstrap_legacy(&mut lock, &other, control::empty_source_digest(), 0)
            .unwrap();
    }
    assert!(matches!(
        directory.activate(FIRST),
        Err(Error::Control(control::Error::AccountMismatch))
    ));
    assert!(!directory.data().exists());
}

#[test]
fn a_target_that_is_not_this_accounts_untouched_build_is_never_activated() {
    for change in [
        "INSERT INTO profiles VALUES('Default','guid',NULL,NULL,NULL,0,0,0)",
        "UPDATE store_meta SET state=1",
        "UPDATE store_meta SET state=2",
        "UPDATE store_meta SET account_storage_id='other'",
        "UPDATE store_meta SET storage_commit_sequence=2",
        "UPDATE store_meta SET activation_sequence=2",
        "UPDATE store_meta SET view_revision=1",
    ] {
        let directory = Directory::new();
        directory.halt(FIRST, Step::Rename);
        directory.tamper(change);
        let before = directory.scan();
        assert!(
            matches!(directory.activate(SECOND), Err(Error::RecoveryRequired)),
            "{change}"
        );
        assert_eq!(directory.authority(), Authority::Legacy, "{change}");
        assert_eq!(directory.scan(), before, "{change}");
    }
}

#[test]
fn invalid_requests_are_refused_before_any_file_exists() {
    let directory = Directory::new();
    let nested = directory.0.join("stores");
    fs::create_dir(&nested).unwrap();
    for path in [
        nested.join("data.sqlite"),
        PathBuf::from("data.sqlite"),
        directory.0.join("control.sqlite"),
        directory.0.join("account.lock"),
        directory.0.join("data.sqlite.building"),
        directory.0.clone(),
    ] {
        let mut lock = AccountLock::acquire(&directory.0).unwrap();
        let result = activate_empty_account(
            &mut lock,
            &identity(),
            &path,
            FIRST,
            NoLegacySource::attested_by_host_discovery(),
            &snapshot::Control::default(),
        );
        assert!(matches!(result, Err(Error::InvalidPath)), "{path:?}");
    }
    assert!(matches!(
        directory.activate([0; 16]),
        Err(Error::InvalidStoreId)
    ));
    assert!(!directory.0.join("control.sqlite").exists());
    assert!(!directory.data().exists());
}

#[test]
fn the_first_mount_needs_core_authority_and_the_checkpointed_prepared_snapshot() {
    // A complete prepared target is not mountable while control says Legacy.
    let directory = Directory::new();
    directory.halt(FIRST, Step::Scan);
    let before = directory.scan();
    assert_eq!(directory.open(), Err(data::Error::RecoveryRequired));
    assert_eq!(directory.scan(), before);

    // After activation, a prepared header that differs from the checkpoint is
    // never marked active.
    for change in [
        "UPDATE store_meta SET storage_commit_sequence=5",
        "INSERT INTO profiles VALUES('Default','guid',NULL,NULL,NULL,0,0,0)",
        "UPDATE store_meta SET activation_sequence=3",
    ] {
        let directory = Directory::new();
        directory.activate(FIRST).unwrap();
        directory.tamper(change);
        let before = directory.scan();
        assert_eq!(before.state(), DataState::Prepared, "{change}");
        assert_eq!(
            directory.open(),
            Err(data::Error::RecoveryRequired),
            "{change}"
        );
        assert_eq!(directory.scan(), before, "{change}");
    }
}
