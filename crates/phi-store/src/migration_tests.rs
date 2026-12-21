use super::*;
use crate::{activation::NoLegacySource, snapshot};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
pub(crate) const FIRST: [u8; 16] = [3; 16];
pub(crate) const SECOND: [u8; 16] = [4; 16];

/// A temporary account directory, its control directory `store/` and a
/// synthetic legacy source beside it (`localDB/`), as a Mac account holds it.
pub(crate) struct Account(pub(crate) PathBuf);
impl Account {
    pub(crate) fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-migration-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(path.join("store")).unwrap();
        fs::create_dir_all(path.join("localDB")).unwrap();
        fs::write(
            path.join("localDB/LocalStore.sqlite"),
            b"synthetic legacy rows",
        )
        .unwrap();
        fs::write(path.join("localDB/LocalStore.sqlite-wal"), b"synthetic wal").unwrap();
        Self(path)
    }
    pub(crate) fn control_directory(&self) -> PathBuf {
        self.0.join("store")
    }
    pub(crate) fn data(&self) -> PathBuf {
        self.control_directory().join("data.sqlite")
    }
    pub(crate) fn lock(&self) -> AccountLock {
        AccountLock::acquire(&self.control_directory()).unwrap()
    }
    pub(crate) fn begin(&self, migration: [u8; 16], source: Source) -> Result<Status, Error> {
        begin(
            &mut self.lock(),
            &identity(),
            &self.data(),
            migration,
            source,
        )
    }
    fn halt(&self, migration: [u8; 16], source: Source, step: Step) {
        let result = run_begin(
            &mut self.lock(),
            &identity(),
            &self.data(),
            migration,
            source,
            Some(step),
        );
        assert_eq!(result, Err(Error::Halted), "{step:?}");
    }
    pub(crate) fn status(&self) -> Status {
        status(&mut self.lock(), &identity(), &self.data()).unwrap()
    }
    pub(crate) fn abort(&self, migration: [u8; 16]) -> Result<Status, Error> {
        abort(&mut self.lock(), &identity(), &self.data(), migration)
    }
    pub(crate) fn state(&self) -> (control::State, [u8; 32]) {
        let mut lock = self.lock();
        let control = ControlStore::open(&mut lock, &identity()).unwrap();
        (control.state().unwrap(), control.source_digest().unwrap())
    }
    /// SHA-256 of every file of the legacy source, by path.
    pub(crate) fn legacy_digests(&self) -> BTreeMap<String, [u8; 32]> {
        fs::read_dir(self.0.join("localDB"))
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let bytes = fs::read(&path).unwrap();
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    Sha256::digest(bytes).into(),
                )
            })
            .collect()
    }
    /// The data file, its build file and any sidecar of either: never there
    /// before activation.
    pub(crate) fn no_target(&self) -> bool {
        let names = ["data.sqlite", "data.sqlite.building"];
        names.iter().all(|name| {
            ["", "-wal", "-shm", "-journal"].iter().all(|suffix| {
                !self
                    .control_directory()
                    .join(format!("{name}{suffix}"))
                    .exists()
            })
        })
    }
}
impl Drop for Account {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn identity() -> Identity {
    Identity::new("backend".into(), "account".into()).unwrap()
}
pub(crate) fn mac(digest: u8) -> Source {
    Source {
        digest: [digest; 32],
        kind: SourceKind::Mac,
        schema_version: 14,
    }
}
pub(crate) fn quiescing(migration: [u8; 16], ordinal: i64, source: Source) -> Attempt {
    Attempt {
        migration,
        ordinal,
        source,
        stage: Stage::Quiescing,
        prior_stage: None,
        blocked: None,
        abandoned: false,
        export_digest: None,
        target_uuid: None,
        verification_digest: None,
        refusals: Vec::new(),
        refusal_detail: Vec::new(),
        dispositions: Vec::new(),
        shown: None,
    }
}
pub(crate) fn legacy(attempt: Option<Attempt>) -> Status {
    Status {
        authority: Some(AuthorityKind::Legacy),
        legacy_source: true,
        attempt,
        export: None,
        build: None,
    }
}

#[test]
fn a_begin_records_its_attempt_at_quiescing_and_touches_no_legacy_or_data_file() {
    let account = Account::new();
    let before = account.legacy_digests();
    assert_eq!(
        account.status(),
        Status {
            authority: None,
            legacy_source: false,
            attempt: None,
            export: None,
            build: None,
        }
    );
    // A status creates nothing.
    assert!(!account.control_directory().join("control.sqlite").exists());
    let status = account.begin(FIRST, mac(1)).unwrap();
    assert_eq!(status, legacy(Some(quiescing(FIRST, 1, mac(1)))));
    assert_eq!(account.status(), status);
    let (state, source) = account.state();
    assert_eq!(state.authority, Authority::Legacy);
    assert_eq!(source, [1; 32]);
    assert!(account.no_target());
    assert_eq!(account.legacy_digests(), before);
}

#[test]
fn every_interruption_of_a_begin_resumes_to_one_attempt() {
    // After control was created and before the attempt: control alone, then
    // the same begin records the attempt.
    let account = Account::new();
    account.halt(FIRST, mac(1), Step::Control);
    assert_eq!(account.status(), legacy(None));
    assert_eq!(account.state().0.authority, Authority::Legacy);
    assert_eq!(
        account.begin(FIRST, mac(1)).unwrap(),
        legacy(Some(quiescing(FIRST, 1, mac(1))))
    );

    // After the attempt was recorded, the answer lost: the same begin and a
    // status both answer it, and no second attempt is recorded.
    let account = Account::new();
    account.halt(FIRST, mac(1), Step::Journal);
    let expected = legacy(Some(quiescing(FIRST, 1, mac(1))));
    assert_eq!(account.status(), expected);
    assert_eq!(account.begin(FIRST, mac(1)).unwrap(), expected);
    assert_eq!(account.begin(FIRST, mac(1)).unwrap(), expected);
    let mut lock = account.lock();
    let control = ControlStore::open(&mut lock, &identity()).unwrap();
    assert_eq!(control.attempts().unwrap().len(), 1);
    assert_eq!(control.state().unwrap().authority, Authority::Legacy);
    drop(control);
    drop(lock);
    assert!(account.no_target());

    // A begin into an existing control file, interrupted after the attempt.
    let account = Account::new();
    {
        let mut lock = account.lock();
        ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 70).unwrap();
    }
    account.halt(FIRST, mac(1), Step::Journal);
    assert_eq!(account.status(), expected);
    assert_eq!(account.state().0.high_water, 70);

    // A begin into a control that names an earlier source, interrupted after
    // the attempt: the attempt and the control's legacy source were written
    // in one transaction, so the control names the attempt's source (the
    // coordinator's ruling of 2026-12-02); interrupted before, neither is.
    let account = Account::new();
    {
        let mut lock = account.lock();
        ControlStore::bootstrap_legacy(&mut lock, &identity(), [7; 32], 0).unwrap();
    }
    account.halt(FIRST, mac(1), Step::Control);
    assert_eq!(
        (account.status().attempt, account.state().1),
        (None, [7; 32])
    );
    account.halt(FIRST, mac(1), Step::Journal);
    assert_eq!(account.status(), expected);
    assert_eq!(account.state().1, [1; 32]);
}

#[test]
fn stale_foreign_and_conflicting_capabilities_are_refused_without_changes() {
    let account = Account::new();
    let current = account.begin(FIRST, mac(1)).unwrap();
    let state = account.state();

    // The same attempt for another source.
    assert_eq!(
        account.begin(FIRST, mac(2)),
        Err(Error::Refused(Refusal::SourceMismatch))
    );
    // Another attempt while this one is current.
    assert_eq!(
        account.begin(SECOND, mac(1)),
        Err(Error::Refused(Refusal::AttemptInProgress))
    );
    // An abort of an attempt that this account never had.
    assert_eq!(account.abort(SECOND), Err(Error::Refused(Refusal::Stale)));
    // The capability of another account: its control directory is this
    // one's, and its identity is not.
    let other = Identity::new("backend".into(), "other".into()).unwrap();
    assert_eq!(
        abort(&mut account.lock(), &other, &account.data(), FIRST),
        Err(Error::Control(control::Error::AccountMismatch))
    );
    assert_eq!(
        begin(&mut account.lock(), &other, &account.data(), FIRST, mac(1)),
        Err(Error::Control(control::Error::AccountMismatch))
    );
    assert_eq!(account.status(), current);
    assert_eq!(account.state(), state);

    // Requests that name nothing.
    for (migration, source) in [
        ([0; 16], mac(1)),
        (SECOND, mac(0)),
        (
            SECOND,
            Source {
                digest: control::empty_source_digest(),
                ..mac(1)
            },
        ),
        (
            SECOND,
            Source {
                schema_version: 0,
                ..mac(1)
            },
        ),
    ] {
        assert_eq!(account.begin(migration, source), Err(Error::InvalidRequest));
    }
    assert_eq!(account.state(), state);

    // An abort without control.
    let fresh = Account::new();
    assert_eq!(fresh.abort(FIRST), Err(Error::Refused(Refusal::Stale)));
    assert!(!fresh.control_directory().join("control.sqlite").exists());
}

#[test]
fn an_empty_account_a_core_account_and_unexplained_files_refuse_a_begin() {
    // Control of an empty account: the host attested no legacy source.
    let account = Account::new();
    {
        let mut lock = account.lock();
        ControlStore::bootstrap_legacy(&mut lock, &identity(), control::empty_source_digest(), 0)
            .unwrap();
    }
    assert_eq!(
        account.begin(FIRST, mac(1)),
        Err(Error::Refused(Refusal::EmptyAccount))
    );
    assert_eq!(account.status().attempt, None);
    assert!(!account.status().legacy_source);

    // A store that the core owns.
    let account = Account::new();
    {
        let mut lock = account.lock();
        activation::activate_empty_account(
            &mut lock,
            &identity(),
            &account.data(),
            [9; 16],
            NoLegacySource::attested_by_host_discovery(),
            &snapshot::Control::default(),
        )
        .unwrap();
    }
    let state = account.state();
    assert_eq!(
        account.begin(FIRST, mac(1)),
        Err(Error::Refused(Refusal::AlreadyCore))
    );
    assert_eq!(
        account.abort(FIRST),
        Err(Error::Refused(Refusal::AlreadyCore))
    );
    assert_eq!(account.status().authority, Some(AuthorityKind::Core));
    assert_eq!(account.state(), state);

    // Core files without control are evidence, never a starting point.
    for stray in ["data.sqlite", "data.sqlite.building", "data.sqlite-wal"] {
        let account = Account::new();
        fs::write(account.control_directory().join(stray), b"evidence").unwrap();
        assert_eq!(account.begin(FIRST, mac(1)), Err(Error::RecoveryRequired));
        assert_eq!(
            fs::read(account.control_directory().join(stray)).unwrap(),
            b"evidence"
        );
        assert!(!account.control_directory().join("control.sqlite").exists());
    }
}

#[test]
fn an_abort_blocks_the_attempt_for_good_and_leaves_source_and_control_as_before() {
    for control_before in [false, true] {
        let account = Account::new();
        if control_before {
            let mut lock = account.lock();
            ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 70).unwrap();
        }
        let legacy_before = account.legacy_digests();
        account.begin(FIRST, mac(1)).unwrap();
        let (before, digest_before) = account.state();
        let aborted = account.abort(FIRST).unwrap();
        let blocked = Attempt {
            stage: Stage::Blocked,
            prior_stage: Some(Stage::Quiescing),
            blocked: Some(BlockedReason::Cancelled),
            abandoned: true,
            ..quiescing(FIRST, 1, mac(1))
        };
        assert_eq!(aborted, legacy(Some(blocked.clone())));
        // The legacy source is byte for byte as it was before the begin.
        assert_eq!(account.legacy_digests(), legacy_before);
        // Control: authority, source, clock, generations and checkpoint are
        // those of the begin; only the journal's sequence moved.
        let (after, digest_after) = account.state();
        assert_eq!(digest_after, digest_before);
        assert_eq!(
            (
                &after.authority,
                after.high_water,
                after.wall_offset,
                after.mount_generation,
                after.security_generation
            ),
            (
                &before.authority,
                before.high_water,
                before.wall_offset,
                before.mount_generation,
                before.security_generation
            )
        );
        assert_eq!(after.control_sequence, before.control_sequence + 1);
        assert!(account.no_target());

        // Repeated: the same answer, nothing written.
        assert_eq!(account.abort(FIRST).unwrap(), aborted);
        assert_eq!(account.state().0.control_sequence, after.control_sequence);
        // An abandoned attempt never resumes.
        assert_eq!(
            account.begin(FIRST, mac(1)),
            Err(Error::Refused(Refusal::Stale))
        );
        // A new attempt, also for a source that changed since.
        assert_eq!(
            account.begin(SECOND, mac(2)).unwrap(),
            legacy(Some(quiescing(SECOND, 2, mac(2))))
        );
        let mut lock = account.lock();
        let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
        // The journal's own write refuses to block an abandoned attempt again.
        let sequence = control.state().unwrap().control_sequence;
        assert_eq!(
            control.abandon_attempt(FIRST),
            Err(control::Error::JournalConflict)
        );
        assert_eq!(control.state().unwrap().control_sequence, sequence);
        assert_eq!(
            control.attempts().unwrap(),
            vec![blocked, quiescing(SECOND, 2, mac(2))]
        );
    }
}

#[test]
fn control_files_with_and_without_the_journal_open_and_a_broken_journal_does_not() {
    // Today's format, without the journal, opens and keeps opening.
    let account = Account::new();
    {
        let mut lock = account.lock();
        ControlStore::bootstrap_legacy(&mut lock, &identity(), [1; 32], 0).unwrap();
    }
    assert_eq!(account.status(), legacy(None));
    account.begin(FIRST, mac(1)).unwrap();
    assert_eq!(account.status().attempt.unwrap().stage, Stage::Quiescing);

    let tamper = |sql: &str| {
        let account = Account::new();
        account.begin(FIRST, mac(1)).unwrap();
        account.abort(FIRST).unwrap();
        account.begin(SECOND, mac(1)).unwrap();
        let db = Connection::open(account.control_directory().join("control.sqlite")).unwrap();
        db.execute_batch(sql).unwrap();
        drop(db);
        let mut lock = account.lock();
        ControlStore::open(&mut lock, &identity()).err()
    };
    // Two attempts that are not abandoned.
    assert_eq!(
        tamper(
            "UPDATE migration_journal SET abandoned=0, stage=1, prior_stage=NULL, blocked_reason=NULL WHERE ordinal=1"
        ),
        Some(control::Error::InvalidControl)
    );
    // An export digest before the attempt was sealed.
    assert_eq!(
        tamper("UPDATE migration_journal SET export_digest=zeroblob(32) WHERE ordinal=2"),
        Some(control::Error::InvalidControl)
    );
    // An object that neither format has.
    assert_eq!(
        tamper("CREATE TABLE stray(x INTEGER)"),
        Some(control::Error::InvalidControl)
    );
    // A blocked stage without its reason fails the table's own check.
    let account = Account::new();
    account.begin(FIRST, mac(1)).unwrap();
    let db = Connection::open(account.control_directory().join("control.sqlite")).unwrap();
    assert!(
        db.execute("UPDATE migration_journal SET stage=5", [])
            .is_err()
    );
}
