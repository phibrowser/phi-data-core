//! Offline import from the host's immutable, verified backup. The journal
//! seals the inputs by digest. No second export, key file or account tree
//! is kept in control. Only the shared activation can grant authority.
use crate::{
    activation,
    control::{ControlStore, Identity},
    locking::{self, AccountLock},
    migration::{self, Stage, Status, Step},
    migration_import as build, windows_legacy, windows_plan, windows_sync, windows_verify,
};
use phi_core::{
    legacy_export::{Body, DefaultEntry, FileEntry, Manifest, Record, SourceKind},
    legacy_import,
    legacy_normalize::{Disposition, SyncKept, normalize_keeping},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

#[derive(Debug)]
pub enum Error {
    Io(io::ErrorKind),
    Invalid,
    Unsupported,
    Unreadable,
    /// Unpublishable bookmarks, Pins, Spaces and rules, in that order.
    Unpublishable([u64; 4]),
    Migration(migration::Error),
    Verification(windows_verify::Error),
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}
impl From<migration::Error> for Error {
    fn from(e: migration::Error) -> Self {
        Self::Migration(e)
    }
}
impl From<crate::control::Error> for Error {
    fn from(e: crate::control::Error) -> Self {
        Self::Migration(e.into())
    }
}
impl From<activation::Error> for Error {
    fn from(e: activation::Error) -> Self {
        Self::Migration(e.into())
    }
}
impl From<locking::Error> for Error {
    fn from(e: locking::Error) -> Self {
        match e {
            locking::Error::Io(k) => Self::Io(k),
            _ => Self::Invalid,
        }
    }
}

pub struct AccountExport {
    source: windows_legacy::Source,
    account: String,
    digest: [u8; 32],
    records: Vec<Record>,
    dropped: Vec<Disposition>,
}

// Bind name, presence and exact bytes in a fixed order, including an explicit
// absent marker. Never enumerate unrelated profile data or follow a junction.
fn optional(path: &Path, hash: &mut Sha256) -> Result<Option<Vec<u8>>, Error> {
    match locking::validate_path(path, false) {
        Err(locking::Error::Io(io::ErrorKind::NotFound)) => {
            hash.update([0]);
            return Ok(None);
        }
        result => result?,
    }
    let mut file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Invalid);
    }
    hash.update([1]);
    hash.update(metadata.len().to_le_bytes());
    let mut bytes = Vec::new();
    file.by_ref()
        .take(metadata.len().saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(Error::Unreadable);
    }
    hash.update(&bytes);
    Ok(Some(bytes))
}

impl AccountExport {
    pub fn capture_user_data(
        lock: &AccountLock,
        payload: &Path,
        account: &str,
    ) -> Result<Self, Error> {
        if account.is_empty() {
            return Err(Error::Invalid);
        }
        locking::validate_path(payload, false)?;
        let name = account_folder(account);
        let user = payload.join("Phi/users").join(&name);
        let mut hash = Sha256::new();
        hash.update(b"phi-windows-backup-v1");
        hash.update((account.len() as u64).to_le_bytes());
        hash.update(account.as_bytes());
        let source =
            windows_legacy::capture(lock, &user.join("localDB/LocalStore.sqlite"), &mut hash)
                .map_err(|e| match e {
                    windows_legacy::Error::Io(e) => e.into(),
                    windows_legacy::Error::UnsupportedSchema => Error::Unsupported,
                    windows_legacy::Error::Sqlite(e)
                        if matches!(
                            e.sqlite_error_code(),
                            Some(
                                rusqlite::ErrorCode::DiskFull
                                    | rusqlite::ErrorCode::SystemIoFailure
                                    | rusqlite::ErrorCode::CannotOpen
                            )
                        ) =>
                    {
                        Error::Io(io::ErrorKind::Other)
                    }
                    _ => Error::Unreadable,
                })?;
        let mut records = windows_plan::account_records(&source).map_err(|_| Error::Unsupported)?;
        let mut dropped = vec![];
        for (root, relative) in [
            (&user as &Path, "sync/marker.json"),
            (&user, "sync/spaces.json"),
            (&user, "sync/bookmarks-cursors.json"),
            (&user, "sync/pins-cursors.json"),
            (&user, "sync/urlrules-cursors.json"),
            (&user, "sync/key_state.json"),
            (&user, "defaults/account_defaults.json"),
            (payload, &format!("Phi/syncstate/{name}.json")),
            (payload, "PhiPreferences.json"),
            (payload, "PhiSyncSidecars.json"),
        ] {
            hash.update((relative.len() as u64).to_le_bytes());
            hash.update(relative.as_bytes());
            let Some(bytes) = optional(&root.join(relative), &mut hash)? else {
                continue;
            };
            windows_sync::append(relative, account, bytes, &mut records, &mut dropped).map_err(
                |e| match e {
                    windows_sync::Error::FutureSpaceFormat => Error::Unsupported,
                    windows_sync::Error::Malformed | windows_sync::Error::UnknownKey => {
                        Error::Unreadable
                    }
                },
            )?;
        }
        Ok(Self {
            source,
            account: account.into(),
            digest: hash.finalize().into(),
            records,
            dropped,
        })
    }
    fn manifest(&self, attempt: [u8; 16]) -> Manifest {
        let mut m = Manifest {
            format: 1,
            migration: attempt,
            source_kind: SourceKind::Windows,
            source_schema: 13,
            source_digest: self.digest,
            chunks: vec![],
            counts: vec![],
            files: vec![],
            defaults: vec![],
        };
        for r in &self.records {
            match &r.body {
                Body::FilePart(f) => m.files.push(FileEntry {
                    kind: f.kind,
                    name: f.name.clone(),
                    size: f.content.len() as u64,
                    digest: Sha256::digest(&f.content).into(),
                }),
                Body::Default(d) => m.defaults.push(DefaultEntry {
                    domain: d.domain,
                    key: d.key.clone(),
                    digest: Sha256::digest(&d.value).into(),
                }),
                _ => (),
            }
        }
        m
    }
    pub fn converted_cells(&self) -> u64 {
        self.source.converted_cells
    }
    pub fn matches(&self, a: &migration::Attempt, attempt: [u8; 16]) -> bool {
        !a.abandoned
            && a.migration == attempt
            && a.source.kind == migration::SourceKind::Windows
            && a.source.schema_version == 13
            && a.source.digest == self.digest
            && a.export_digest == Some(self.digest)
    }
    pub fn prepare_kernel(
        &self,
        lock: &mut AccountLock,
        identity: &Identity,
        data: &Path,
        attempt: [u8; 16],
        target: [u8; 16],
        wall_ms: i64,
    ) -> Result<Status, Error> {
        self.prepare(lock, identity, data, attempt, target, wall_ms, None)
    }
    #[allow(clippy::too_many_arguments)]
    fn prepare(
        &self,
        lock: &mut AccountLock,
        identity: &Identity,
        data: &Path,
        attempt: [u8; 16],
        proposed: [u8; 16],
        wall_ms: i64,
        halt: Option<Step>,
    ) -> Result<Status, Error> {
        if identity.storage() != self.account
            || wall_ms <= 0
            || proposed == [0; 16]
            || attempt == [0; 16]
        {
            return Err(Error::Invalid);
        }
        let dir = lock.directory().to_owned();
        let building = activation::target_paths(&dir, data)?;
        let source = migration::Source {
            digest: self.digest,
            kind: migration::SourceKind::Windows,
            schema_version: 13,
        };
        let status = match migration::begin(lock, identity, data, attempt, source) {
            Err(migration::Error::Refused(migration::Refusal::AlreadyCore)) => {
                migration::status(lock, identity, data)?
            }
            other => other?,
        };
        let current = status.attempt.as_ref().ok_or(Error::Invalid)?;
        let mut control = ControlStore::open(lock, identity)?;
        if current.stage == Stage::Quiescing {
            control.seal_attempt(attempt, &self.digest, &self.digest)?;
            if halt == Some(Step::Sealed) {
                return Err(migration::interruption().into());
            }
        } else if !self.matches(current, attempt) {
            return Err(Error::Invalid);
        } else if !matches!(current.stage, Stage::Sealed | Stage::Building) {
            return Ok(status);
        }
        if activation::exists(data)? || activation::any_sidecar(data)? {
            return Err(migration::Error::RecoveryRequired.into());
        }
        let target = current.target_uuid.unwrap_or(proposed);
        let mut recorded = current.stage == Stage::Building;
        let complete = recorded && status.build.is_some_and(|b| b.complete);
        let security = control.state()?.security_generation;
        let manifest = self.manifest(attempt);
        let mut now = None;
        let mut mismatch = None;
        for kept in SyncKept::ALL {
            let normalized =
                normalize_keeping(&manifest, &self.records, Some(identity.storage()), kept);
            let records = &normalized.records;
            if !complete {
                let time = match now {
                    Some(n) => n,
                    None => *now.insert(control.reserve(wall_ms, 0)?),
                };
                let context = legacy_import::Context {
                    now: time,
                    account: Some(identity.storage()),
                };
                let mut plan = match legacy_import::plan_at(&normalized.manifest, records, context)
                {
                    Ok(plan) => plan,
                    Err(_) if kept != SyncKept::All => continue,
                    Err(_) if recorded => return Err(migration::Error::StagingCorrupt.into()),
                    Err(refusals) => {
                        let counts: Vec<_> = refusals
                            .classes
                            .iter()
                            .map(|(c, n)| (c.code(), *n as i64))
                            .collect();
                        control.refuse_build(attempt, &self.digest, &counts)?;
                        let mut status = migration::read_status(&control, &dir, Some(data))?;
                        if let Some(a) = status.attempt.as_mut() {
                            a.refusal_detail = refusals.detail;
                            a.dispositions = normalized.dispositions;
                            a.dispositions.extend_from_slice(&self.dropped);
                        }
                        return Ok(status);
                    }
                };
                windows_plan::assets(&self.source, &mut plan).map_err(|_| Error::Unsupported)?;
                if let Some(high) = plan.settings.high_water {
                    control.observe(high)?;
                }
                if !recorded {
                    control.start_build(attempt, &self.digest, target)?;
                    recorded = true;
                    if halt == Some(Step::BuildJournal) {
                        return Err(migration::interruption().into());
                    }
                }
                build::remove_target(&dir, &building)?;
                if !build::write(
                    &building,
                    identity,
                    target,
                    attempt,
                    &self.digest,
                    &plan,
                    security,
                    halt,
                )? {
                    if kept == SyncKept::Nothing {
                        return Err(Error::Unreadable);
                    }
                    continue;
                }
                if kept != SyncKept::Nothing && build::sync_refused(&building, records, security)? {
                    continue;
                }
            }
            // A complete build may be any of the normalized sync subsets.
            // Never rewrite one to hide a verification failure.
            if let Err(e) = windows_verify::verify_records(
                &self.source,
                records,
                self.digest,
                &building,
                identity,
                attempt,
                target,
                security,
            ) {
                if complete {
                    mismatch.get_or_insert(e);
                    continue;
                }
                return Err(Error::Verification(e));
            }
            let withheld = phi_core::legacy_verify::withheld_spaces(records);
            let counts = crate::data::import_gate::unpublishable(&building, &withheld)
                .map_err(|_| migration::Error::Target)?;
            if counts.iter().any(|&n| n != 0) {
                return Err(Error::Unpublishable(counts));
            }
            if !complete {
                build::accept(&dir, &building)?;
                if halt == Some(Step::TargetBuilt) {
                    return Err(migration::interruption().into());
                }
            }
            let scan =
                crate::verification::scan(&building, &crate::snapshot::Control::default(), |_| {})
                    .map_err(|_| migration::Error::Target)?;
            if scan.store_uuid() != target {
                return Err(migration::Error::RecoveryRequired.into());
            }
            let shown = crate::migration_activate::shown_differences(&building, &self.records);
            control.verify_build(attempt, target, &scan.digest())?;
            let mut status = migration::read_status(&control, &dir, Some(data))?;
            if let Some(a) = status.attempt.as_mut() {
                a.shown = shown.map(Box::new);
                a.dispositions = normalized.dispositions;
                a.dispositions.extend_from_slice(&self.dropped);
            }
            return Ok(status);
        }
        Err(mismatch.map_or(
            Error::Migration(migration::Error::Target),
            Error::Verification,
        ))
    }
}
// Matches PhiAccountDirName. This transform is not injective; the original
// account is sealed separately and must be proven by host account discovery.
fn account_folder(account: &str) -> String {
    let mut out: String = account
        .chars()
        .map(|c| {
            if c < ' ' || "/:|\\*?\"<>".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    while out.ends_with(['.', ' ']) {
        out.pop();
        out.push('_');
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    const ACCOUNT: &str = "synthetic|user";
    struct Fixture {
        root: std::path::PathBuf,
        identity: Identity,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }
    impl Fixture {
        fn new(index: usize) -> Self {
            let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "phi-full-account-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let account = "synthetic|user";
            let payload = root.join("payload");
            let user = payload.join("Phi/users/synthetic_user");
            fs::create_dir_all(user.join("localDB")).unwrap();
            fs::create_dir(user.join("sync")).unwrap();
            fs::create_dir_all(payload.join("Phi/syncstate")).unwrap();
            let mut db =
                rusqlite::Connection::open(user.join("localDB/LocalStore.sqlite")).unwrap();
            db.execute_batch("PRAGMA user_version=13").unwrap();
            let fixture = crate::windows_plan::tests::fixture(index);
            let tx = db.transaction().unwrap();
            for (name, table) in &fixture.tables {
                let columns = table
                    .columns
                    .iter()
                    .map(|c| format!("\"{c}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                tx.execute_batch(&format!("CREATE TABLE \"{name}\"({columns})"))
                    .unwrap();
                let marks = vec!["?"; table.columns.len()].join(",");
                for row in &table.rows {
                    tx.execute(
                        &format!("INSERT INTO \"{name}\" VALUES ({marks})"),
                        rusqlite::params_from_iter(row),
                    )
                    .unwrap();
                }
            }
            tx.commit().unwrap();
            drop(db);
            fs::write(user.join("sync/key_state.json"), br#"{"sync.pairingEnrollment":{"version":1,"deviceKeyID":"AAAAAAAAAAAAAAAAAAAAAA","paired":true,"recoveryConfirmationRequired":false},"sync.profileGlobalUuids":{"Default":"11111111-1111-4111-8111-111111111111"},"sync.spaceGlobalUuids":{}}"#).unwrap();
            fs::write(user.join("sync/spaces.json"), br#"{"formatVersion":2,"cursors":{},"drainInProgress":false,"hasDrainedFullReplay":true,"hadRecords":false,"spaceSectionEnabled":true,"markerMovedWhileGateShut":false,"didReplayForEmptyTable":true,"unreadableTagHashes":{},"replayedKinds":["bookmarks","pins"],"inboundAcceptanceVersion":1}"#).unwrap();
            let clock = payload.join("Phi/syncstate/synthetic_user.json");
            fs::write(
                &clock,
                br#"{"phi.sync.hlcMax":"42000","phi.sync.hasAdopted":"1"}"#,
            )
            .unwrap();
            fs::write(
                payload.join("PhiPreferences.json"),
                br#"{"alwaysShowURLPath":true,"layoutMode":"comfortable",
                     "restoreLastSession":true}"#,
            )
            .unwrap();
            // Windows SettingValue(true).Serialize() is 10 01; base64 EAE=.
            fs::write(
                payload.join("PhiSyncSidecars.json"),
                br#"{"alwaysShowURLPath.phiSyncTs":"50","alwaysShowURLPath.phiSyncVal":"EAE="}"#,
            )
            .unwrap();
            fs::create_dir(user.join("defaults")).unwrap();
            fs::write(user.join("defaults/account_defaults.json"),br#"{"defaultSpaceId":"work","spaceThemeIds":{"work":"pure"},"spaceOverlayOpacities":{"work":{"light":0.25,"dark":0.75}},"winSpaceSaturations":{"work":73},"profileCardStyle":{"palette":"blue"}}"#).unwrap();

            Self {
                root,
                identity: Identity::new("backend".into(), account.into()).unwrap(),
            }
        }
        fn lock(&self) -> AccountLock {
            AccountLock::acquire(&self.root).unwrap()
        }
        fn read(&self, lock: &AccountLock) -> AccountExport {
            AccountExport::capture_user_data(lock, &self.root.join("payload"), ACCOUNT).unwrap()
        }
        fn data(&self) -> std::path::PathBuf {
            self.root.join("data.sqlite")
        }
        fn building(&self) -> std::path::PathBuf {
            self.root.join("data.sqlite.building")
        }
    }

    #[test]
    fn all_recorded_windows_snapshots_prepare_and_mount() {
        for index in 0..42 {
            let f = Fixture::new(index);
            let mut lock = f.lock();
            let captured = f.read(&lock);
            let ready = captured
                .prepare_kernel(&mut lock, &f.identity, &f.data(), [1; 16], [2; 16], 1000)
                .unwrap_or_else(|e| panic!("snapshot {index}: {e:?}"));
            let a = ready.attempt.unwrap();
            assert_eq!(a.stage, Stage::Verified, "snapshot {index}: {a:?}");
            assert!(a.shown.is_some());
            if index < 2 {
                assert!(!a.dispositions.is_empty());
            }
            let scan = crate::snapshot::Control::default();
            crate::migration_activate::activate(
                &mut lock,
                &f.identity,
                &f.data(),
                [1; 16],
                a.verification_digest.unwrap(),
                &scan,
            )
            .unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            assert!(control.state().unwrap().high_water >= 42000);
            let store = crate::data::Store::open(&mut control, &f.data()).unwrap();
            store.close(&scan, |_| {}).unwrap();
            drop(control);
            let db = rusqlite::Connection::open(f.data()).unwrap();
            if index == 10 {
                assert_eq!(
                    db.query_row(
                        "SELECT count(*) FROM tab_assets WHERE format=1 AND width=1 AND height=1",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                    2
                );
            }
            if index == 4 {
                let setting:(i64,i64,i64)=db.query_row("SELECT bool_value,stamp,adoption_state FROM setting_values WHERE key='alwaysShowURLPath'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
                assert_eq!(setting, (1, 0, 0));
                let saturation:Vec<u8>=db.query_row("SELECT raw_number FROM space_preferences WHERE space_id='work' AND key='saturation.overlayLight'",[],|r|r.get(0)).unwrap();
                assert_eq!(&saturation[2..], &0.73f64.to_be_bytes());
                let name: String = db
                    .query_row("SELECT name FROM spaces WHERE local_id='work'", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(name, "Work 工作");
            }
        }
    }
    #[test]
    fn resumes_seal_empty_file_header_rows_and_accepted_build() {
        for step in [
            Step::Sealed,
            Step::BuildJournal,
            Step::TargetFile,
            Step::TargetRows,
            Step::TargetBuilt,
        ] {
            let f = Fixture::new(4);
            {
                let mut lock = f.lock();
                let captured = f.read(&lock);
                assert!(matches!(
                    captured.prepare(
                        &mut lock,
                        &f.identity,
                        &f.data(),
                        [1; 16],
                        [2; 16],
                        1000,
                        Some(step)
                    ),
                    Err(Error::Migration(migration::Error::Halted))
                ));
            }
            if step == Step::BuildJournal {
                fs::write(f.building(), []).unwrap();
                fs::write(f.root.join("data.sqlite.building-journal"), b"partial").unwrap();
            }
            let mut lock = f.lock();
            let a = f
                .read(&lock)
                .prepare_kernel(&mut lock, &f.identity, &f.data(), [1; 16], [3; 16], 999)
                .unwrap()
                .attempt
                .unwrap();
            assert_eq!(a.stage, Stage::Verified);
            assert_eq!(
                a.target_uuid,
                Some(if step == Step::Sealed {
                    [3; 16]
                } else {
                    [2; 16]
                })
            );
            assert!(!f.root.join("windows-export-v1.sqlite").exists());
            assert!(!f.root.join("windows-read-v1").exists());
        }
    }
    #[test]
    fn shared_normalizer_keeps_enrollment_when_key_state_has_unknown_fields() {
        let f = Fixture::new(7);
        let path = f
            .root
            .join("payload/Phi/users/synthetic_user/sync/key_state.json");
        fs::write(path,br#"{"sync.pairingEnrollment":{"version":1,"deviceKeyID":"AAAAAAAAAAAAAAAAAAAAAA","paired":true,"future":true},"sync.profileGlobalUuids":{"p":false}}"#).unwrap();
        let lock = f.lock();
        let captured = f.read(&lock);
        let normalized = normalize_keeping(
            &captured.manifest([1; 16]),
            &captured.records,
            Some(ACCOUNT),
            SyncKept::All,
        );
        let state = phi_core::legacy_sync::read(&normalized.records).unwrap();
        assert!(state.enrollment.unwrap().paired());
        assert!(state.profile_mappings.is_none_or(|m| !m.contains_key("p")));
        assert!(!normalized.dispositions.is_empty());
    }

    #[test]
    fn odd_cells_follow_windows_reader_conversions() {
        let f = Fixture::new(7);
        let user = f.root.join("payload/Phi/users/synthetic_user");
        rusqlite::Connection::open(user.join("localDB/LocalStore.sqlite"))
            .unwrap()
            .execute_batch(
                "UPDATE tab SET isOpenned=2, title=NULL, icon=NULL WHERE type=2;
             UPDATE space SET sortOrder=1.5;
             CREATE TABLE unused(value TEXT); INSERT INTO unused VALUES(CAST(x'ff' AS TEXT));",
            )
            .unwrap();
        let mut lock = f.lock();
        let captured = f.read(&lock);
        assert!(captured.converted_cells() >= 3);
        assert!(captured.records.iter().any(|r| matches!(&r.body,Body::MacTab(t) if t.kind==2 && t.is_openned && t.title.is_empty() && t.icon.is_empty())));
        let status = captured
            .prepare_kernel(&mut lock, &f.identity, &f.data(), [1; 16], [2; 16], 1000)
            .unwrap();
        assert_eq!(status.attempt.unwrap().stage, Stage::Verified);
    }

    #[test]
    fn unpublished_bookmark_is_counted_as_invalid_input() {
        let f = Fixture::new(7);
        rusqlite::Connection::open(
            f.root
                .join("payload/Phi/users/synthetic_user/localDB/LocalStore.sqlite"),
        )
        .unwrap()
        .execute("UPDATE tab SET url='' WHERE type=2", [])
        .unwrap();
        let mut lock = f.lock();
        let captured = f.read(&lock);
        let error = captured
            .prepare_kernel(&mut lock, &f.identity, &f.data(), [1; 16], [2; 16], 1000)
            .unwrap_err();
        assert!(
            matches!(error, Error::Unpublishable([1, 0, 0, 0])),
            "{error:?}"
        );
    }

    #[test]
    fn future_space_format_stops_capture_before_migration() {
        let f = Fixture::new(7);
        let payload = f.root.join("payload");
        let sync = payload.join("Phi/users/synthetic_user/sync");
        let lock = f.lock();
        for (name, contents) in [
            (
                "spaces.json",
                r#"{"formatVersion":3,"cursors":{"hidden":{"hidden":true}}}"#,
            ),
            (
                "spaces.json",
                r#"{"formatVersion":99,"unreadableTagHashes":false}"#,
            ),
            (
                "key_state.json",
                r#"{"sync.phiSpaces":{"formatVersion":3}}"#,
            ),
        ] {
            let path = sync.join(name);
            let original = fs::read(&path).unwrap();
            fs::write(&path, contents).unwrap();
            assert!(matches!(
                AccountExport::capture_user_data(&lock, &payload, ACCOUNT),
                Err(Error::Unsupported)
            ));
            assert_eq!(fs::read_to_string(&path).unwrap(), contents);
            assert!(!f.root.join("control.sqlite").exists());
            assert!(!f.building().exists() && !f.data().exists());
            fs::write(path, original).unwrap();
        }
        f.read(&lock);
    }

    #[test]
    fn unsupported_schema_is_distinct_from_a_missing_backup() {
        let f = Fixture::new(4);
        let lock = f.lock();
        let root = f.root.join("payload");
        let path = root.join("Phi/users/synthetic_user/localDB/LocalStore.sqlite");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version=14")
            .unwrap();
        assert!(matches!(
            AccountExport::capture_user_data(&lock, &root, ACCOUNT),
            Err(Error::Unsupported)
        ));
        fs::remove_file(path).unwrap();
        assert!(matches!(
            AccountExport::capture_user_data(&lock, &root, ACCOUNT),
            Err(Error::Io(io::ErrorKind::NotFound))
        ));
    }
    #[test]
    fn invalid_favicons_do_not_hide_tabs() {
        let f = Fixture::new(10);
        let mut lock = f.lock();
        let path = f
            .root
            .join("payload/Phi/users/synthetic_user/localDB/LocalStore.sqlite");
        let db = rusqlite::Connection::open(path).unwrap();
        db.execute_batch("UPDATE tab SET faviconWidth=0,secondaryFaviconHeight=999")
            .unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM tab", [], |r| r.get(0))
            .unwrap();
        drop(db);
        let a = f
            .read(&lock)
            .prepare_kernel(&mut lock, &f.identity, &f.data(), [1; 16], [2; 16], 1000)
            .unwrap()
            .attempt
            .unwrap();
        assert_eq!(a.stage, Stage::Verified);
        let db = rusqlite::Connection::open(f.building()).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM tab_rows", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            count
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM tab_assets", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    #[test]
    fn corrupt_complete_target_is_not_replaced() {
        let f = Fixture::new(10);
        let mut lock = f.lock();
        let captured = f.read(&lock);
        assert!(matches!(
            captured.prepare(
                &mut lock,
                &f.identity,
                &f.data(),
                [1; 16],
                [2; 16],
                1000,
                Some(Step::TargetBuilt)
            ),
            Err(Error::Migration(migration::Error::Halted))
        ));
        rusqlite::Connection::open(f.building()).unwrap().execute_batch("UPDATE tab_assets SET bytes=x'01020304' WHERE pane=1; UPDATE spaces SET name='corrupt'").unwrap();
        assert!(matches!(
            captured.prepare_kernel(&mut lock, &f.identity, &f.data(), [1; 16], [2; 16], 1000),
            Err(Error::Verification(_))
        ));
    }
    #[test]
    fn changed_backup_requires_new_attempt_after_abort() {
        let f = Fixture::new(4);
        let mut lock = f.lock();
        let captured = f.read(&lock);
        captured
            .prepare_kernel(&mut lock, &f.identity, &f.data(), [1; 16], [2; 16], 1000)
            .unwrap();
        let user = f.root.join("payload/Phi/users/synthetic_user");
        fs::File::create(user.join("@unrelated"))
            .unwrap()
            .set_len(300 * 1024 * 1024)
            .unwrap();
        assert_eq!(f.read(&lock).digest, captured.digest);
        fs::write(user.join("sync/key_state.json"), b"corrupt").unwrap();
        fs::write(user.join("sync/spaces.json"), b"corrupt").unwrap();
        fs::write(
            user.join("defaults/account_defaults.json"),
            br#"{"defaultSpaceId":"missing","spaceThemeIds":{"work":"pure"}}"#,
        )
        .unwrap();
        fs::write(
            f.root.join("payload/PhiPreferences.json"),
            br#"{"alwaysShowURLPath":true,"layoutMode":[]}"#,
        )
        .unwrap();
        let changed = f.read(&lock);
        assert!(
            changed
                .prepare_kernel(&mut lock, &f.identity, &f.data(), [1; 16], [2; 16], 1000)
                .is_err()
        );
        migration::abort(&mut lock, &f.identity, &f.data(), [1; 16]).unwrap();
        let a = changed
            .prepare_kernel(&mut lock, &f.identity, &f.data(), [3; 16], [4; 16], 1000)
            .unwrap()
            .attempt
            .unwrap();
        assert_eq!(a.stage, Stage::Verified);
        assert!(a.dispositions.iter().map(|d| d.count).sum::<u64>() >= 4);
        let db = rusqlite::Connection::open(f.building()).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT bool_value FROM setting_values WHERE key='alwaysShowURLPath'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }
    #[test]
    fn activation_retries_stay_bound_to_the_same_backup() {
        for halt in [
            Step::ActivationRenamed,
            Step::ActivationScanned,
            Step::Activated,
        ] {
            let f = Fixture::new(4);
            let mut lock = f.lock();
            let captured = f.read(&lock);
            let digest = captured
                .prepare_kernel(&mut lock, &f.identity, &f.data(), [31; 16], [32; 16], 1000)
                .unwrap()
                .attempt
                .unwrap()
                .verification_digest
                .unwrap();
            let scan = crate::snapshot::Control::default();
            assert!(matches!(
                crate::migration_activate::run_activate(
                    &mut lock,
                    &f.identity,
                    &f.data(),
                    [31; 16],
                    digest,
                    &scan,
                    Some(halt)
                ),
                Err(migration::Error::Halted)
            ));
            let retried = captured
                .prepare_kernel(&mut lock, &f.identity, &f.data(), [31; 16], [33; 16], 999)
                .unwrap();
            assert_eq!(retried.attempt.unwrap().target_uuid, Some([32; 16]));
            let active = crate::migration_activate::activate(
                &mut lock,
                &f.identity,
                &f.data(),
                [31; 16],
                digest,
                &scan,
            )
            .unwrap();
            assert_eq!(active.attempt.unwrap().stage, Stage::Retained);
        }
    }
}
