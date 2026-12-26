//! Account-wide, offline staging. Only run on a verified, fenced backup payload.
//! All account files and empty directories are retained as opaque bytes. This
//! does not interpret keys, start sync, grant authority or replace the backup.
use crate::windows_legacy::{Source, Table};
use rusqlite::types::Value;
use std::{collections::BTreeMap, fs, path::Path};
const INVENTORY: &str = "__phi_windows_account_inventory_v1";
const LIMIT: u64 = 256 * 1024 * 1024;
const ENTRIES: usize = 100_000;
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Invalid,
    Source,
    Export,
    Target(crate::windows_verify::Error),
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
pub struct AccountExport {
    source: Source,
    account: Option<String>,
}
fn walk(
    root: &Path,
    relative: &str,
    rows: &mut Vec<Vec<Value>>,
    budget: &mut u64,
) -> Result<(), Error> {
    let mut entries = fs::read_dir(root)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if rows.len() >= ENTRIES {
            return Err(Error::Invalid);
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid)?;
        if name.starts_with('@') || name.contains(['/', '\\', ':']) {
            return Err(Error::Invalid);
        }
        let path = if relative.is_empty() {
            name
        } else {
            format!("{relative}/{name}")
        };
        let meta = fs::symlink_metadata(entry.path())?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return Err(Error::Invalid);
            }
        }
        if meta.is_dir() {
            rows.push(vec![
                Value::Text(path.clone()),
                Value::Integer(0),
                Value::Null,
            ]);
            walk(&entry.path(), &path, rows, budget)?;
        } else if meta.is_file() {
            *budget = budget.checked_sub(meta.len()).ok_or(Error::Invalid)?;
            // Bound the actual read too, even if the file grows after stat.
            use std::io::Read;
            let mut bytes = Vec::new();
            fs::File::open(entry.path())?
                .take(meta.len() + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 != meta.len() {
                return Err(Error::Invalid);
            }
            rows.push(vec![
                Value::Text(path),
                Value::Integer(1),
                Value::Blob(bytes),
            ]);
        } else {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}
impl AccountExport {
    pub fn capture(backup_payload: &Path) -> Result<Self, Error> {
        crate::locking::validate_path(backup_payload, false).map_err(|_| Error::Invalid)?;
        let mut rows = Vec::new();
        let mut budget = LIMIT;
        walk(backup_payload, "", &mut rows, &mut budget)?;
        let mut source =
            crate::windows_legacy::capture(&backup_payload.join("localDB/LocalStore.sqlite"), 13)
                .map_err(|_| Error::Source)?;
        if source.tables.contains_key(INVENTORY) {
            return Err(Error::Invalid);
        }
        source.tables.insert(
            INVENTORY.into(),
            Table {
                columns: vec!["path".into(), "kind".into(), "bytes".into()],
                rows,
            },
        );
        Ok(Self {
            source,
            account: None,
        })
    }
    /// Capture from a complete verified user-data backup. The raw account comes
    /// from host authentication/discovery; sanitized directory names are never
    /// used to infer identity. External absence is an explicit sealed record.
    /// This is a source inventory, not a credential import or sync permission.
    pub fn capture_user_data(payload: &Path, account: &str) -> Result<Self, Error> {
        if account.is_empty() {
            return Err(Error::Invalid);
        }
        crate::locking::validate_path(payload, false).map_err(|_| Error::Invalid)?;
        let name = account_folder(account);
        let mut out = Self::capture(&payload.join("Phi/users").join(&name))?;
        let rows = &mut out.source.tables.get_mut(INVENTORY).unwrap().rows;
        // Reserve a namespace not reachable by relative account paths.
        rows.push(vec![
            Value::Text("@identity".into()),
            Value::Integer(3),
            Value::Blob(account.as_bytes().to_vec()),
        ]);
        let mut budget = LIMIT
            .checked_sub(
                rows.iter()
                    .filter_map(|r| match &r[2] {
                        Value::Blob(b) => Some(b.len() as u64),
                        _ => None,
                    })
                    .sum(),
            )
            .ok_or(Error::Invalid)?;
        for relative in [
            format!("Phi/syncstate/{name}.json"),
            "PhiSyncSidecars.json".into(),
            "PhiPreferences.json".into(),
            "PhiKnownProfiles.json".into(),
            "Local State".into(),
        ] {
            let path = payload.join(&relative);
            // Validate every ancestor even when the final optional file is absent.
            let mut ancestor = path.as_path();
            loop {
                match fs::symlink_metadata(ancestor) {
                    Ok(_) => {
                        crate::locking::validate_path(ancestor, false)
                            .map_err(|_| Error::Invalid)?;
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        ancestor = ancestor.parent().ok_or(Error::Invalid)?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            let bytes = match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Value::Null,
                Err(e) => return Err(e.into()),
                Ok(meta) => {
                    if !meta.is_file() {
                        return Err(Error::Invalid);
                    }
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        if meta.file_attributes() & 0x400 != 0 {
                            return Err(Error::Invalid);
                        }
                    }
                    budget = budget.checked_sub(meta.len()).ok_or(Error::Invalid)?;
                    use std::io::Read;
                    let mut bytes = Vec::new();
                    fs::File::open(&path)?
                        .take(meta.len() + 1)
                        .read_to_end(&mut bytes)?;
                    if bytes.len() as u64 != meta.len() {
                        return Err(Error::Invalid);
                    }
                    Value::Blob(bytes)
                }
            };
            rows.push(vec![
                Value::Text(format!("@device/{relative}")),
                Value::Integer(if bytes == Value::Null { 2 } else { 1 }),
                bytes,
            ]);
        }
        out.account = Some(account.into());
        Ok(out)
    }
    pub fn verify_user_data(
        payload: &Path,
        export: &Path,
        account: &str,
        attempt: [u8; 16],
    ) -> Result<(), Error> {
        let captured = Self::capture_user_data(payload, account)?;
        crate::windows_export::verify(&captured.source, export, account, &attempt)
            .map_err(|_| Error::Export)?;
        Ok(())
    }
    /// Verify without creating an export, returning the digest bound in control.
    pub fn verified_seal_digest(&self, export: &Path, account: &str, attempt: [u8;16]) -> Result<[u8;32],Error> {
        if self.account.as_deref() != Some(account) { return Err(Error::Invalid); }
        crate::windows_export::verify(&self.source,export,account,&attempt)
            .map_err(|_|Error::Export)?.try_into().map_err(|_|Error::Export)
    }
    pub fn seal(&self, destination: &Path, account: &str, attempt: [u8; 16]) -> Result<(), Error> {
        if self.account.as_deref().is_some_and(|a| a != account) {
            return Err(Error::Invalid);
        }
        crate::windows_export::seal(&self.source, destination, account, &attempt)
            .map_err(|_| Error::Export)?;
        Ok(())
    }
    /// Recapture from the immutable backup and independently check the seal;
    /// missing/extra files, including unknown future files, cannot be ignored.
    pub fn verify(
        backup_payload: &Path,
        export: &Path,
        account: &str,
        attempt: [u8; 16],
    ) -> Result<(), Error> {
        let captured = Self::capture(backup_payload)?;
        crate::windows_export::verify(&captured.source, export, account, &attempt)
            .map_err(|_| Error::Export)?;
        Ok(())
    }
    fn database(&self) -> Source {
        let mut source = self.source.clone();
        source.tables.remove(INVENTORY);
        source
    }
    fn target_records(&self, account: &str) -> Result<Vec<phi_core::legacy_export::Record>, Error> {
        if self.account.as_deref() != Some(account) {
            return Err(Error::Invalid);
        }
        let files = self.files();
        let mut records =
            crate::windows_plan::account_records(&self.database()).map_err(|_| Error::Source)?;
        records.extend(self.sync_records(account)?);
        if let Some(bytes) = files.get("defaults/account_defaults.json") {
            records.extend(
                crate::windows_sync::account_defaults_records(bytes).map_err(|_| Error::Source)?,
            );
        }

        records.extend(
            crate::windows_sync::settings_records(
                files
                    .get("@device/PhiPreferences.json")
                    .map(Vec::as_slice)
                    .unwrap_or(b"{}"),
                files
                    .get("@device/PhiSyncSidecars.json")
                    .map(Vec::as_slice)
                    .unwrap_or(b"{}"),
            )
            .map_err(|_| Error::Source)?,
        );
        Ok(records)
    }
    /// Windows sealed-export v1 kernel adapter. Caller holds the complete
    /// backup's writer fence as well as this account lock. This does not start
    /// sync or activate: only the shared activation transaction grants authority.
    pub fn prepare_kernel(
        &self,
        lock: &mut crate::locking::AccountLock,
        identity: &crate::control::Identity,
        data_path: &Path,
        attempt: [u8; 16],
        proposed_target: [u8; 16],
        wall_ms: i64,
    ) -> Result<crate::migration::Status, Error> {
        use crate::{control::ControlStore, migration::{self, Stage, Source, SourceKind}};
        if wall_ms <= 0 || proposed_target == [0; 16] {
            return Err(Error::Invalid);
        }
        let directory = lock.directory().to_owned();
        let building = crate::activation::target_paths(&directory, data_path)
            .map_err(|_| Error::Invalid)?;
        let export = directory.join("windows-export-v1.sqlite");
        self.seal(&export, identity.storage(), attempt)?;
        let digest: [u8; 32] = crate::windows_export::verify(
            &self.source, &export, identity.storage(), &attempt)
            .map_err(|_| Error::Export)?.try_into().map_err(|_| Error::Export)?;
        let source = Source { digest, kind: SourceKind::Windows, schema_version: 13 };
        // A separate Windows source contract; the Mac format-1 guard is intact.
        let needs_begin = if migration::control_missing(&directory).map_err(|_| Error::Invalid)? {
            true
        } else {
            let control = ControlStore::open(lock, identity).map_err(|_| Error::Invalid)?;
            matches!(control.state().map_err(|_| Error::Invalid)?.authority, crate::control::Authority::Legacy)
        };
        if needs_begin {
            migration::begin(lock, identity, data_path, attempt, source)
                .map_err(|_| Error::Invalid)?;
        }
        let mut control = ControlStore::open(lock, identity).map_err(|_| Error::Invalid)?;
        if control.state().map_err(|_| Error::Invalid)?.security_generation != 0 {
            return Err(Error::Invalid);
        }
        let mut current = control.attempts().map_err(|_| Error::Invalid)?
            .into_iter().find(|a| a.migration == attempt && !a.abandoned && a.source == source)
            .ok_or(Error::Invalid)?;
        if current.stage == Stage::Quiescing {
            control.seal_attempt(attempt, &digest, &digest).map_err(|_| Error::Invalid)?;
            current.stage = Stage::Sealed;
            current.export_digest = Some(digest);
        }
        if current.export_digest != Some(digest) { return Err(Error::Invalid); }
        if current.stage == Stage::Sealed {
            control.start_build(attempt, &digest, proposed_target).map_err(|_| Error::Invalid)?;
            current.stage = Stage::Building;
            current.target_uuid = Some(proposed_target);
        }
        if current.stage == Stage::Building {
            let target = current.target_uuid.ok_or(Error::Invalid)?;
            // Never replace a partial target. A complete target can be verified
            // again after interruption without generating new IDs or stamps.
            if !crate::activation::exists(&building).map_err(|_| Error::Invalid)? {
                let records = self.target_records(identity.storage())?;
                let plan = crate::windows_plan::plan_records(&self.database(), &records,
                    phi_core::legacy_import::Context { now: wall_ms, account: Some(identity.storage()) })
                    .map_err(|_| Error::Source)?;
                let now = control.reserve(wall_ms, plan.settings.high_water.unwrap_or(0))
                    .map_err(|_| Error::Invalid)?;
                self.build_target(&export, &building, identity, attempt, target, now)?;
            }
            self.verify_target(&export, &building, identity, attempt, target)?;
            let withheld = phi_core::legacy_verify::withheld_spaces(&self.target_records(identity.storage())?);
            let counts = crate::data::import_gate::unpublishable(&building, &withheld)
                .map_err(|_| Error::Invalid)?;
            if counts.iter().any(|n| *n > 0) { return Err(Error::Invalid); }
            crate::migration_import::accept(&directory, &building).map_err(|_| Error::Invalid)?;
            let scan = crate::verification::scan(&building, &crate::snapshot::Control::default(), |_| {})
                .map_err(|_| Error::Invalid)?;
            if scan.store_uuid() != target { return Err(Error::Invalid); }
            control.verify_build(attempt, target, &scan.digest()).map_err(|_| Error::Invalid)?;
        }
        migration::read_status(&control, &directory, Some(data_path)).map_err(|_| Error::Invalid)
    }

    /// Private signed-in target staging; never activates, unlocks or starts sync.
    /// Requires a full user-data capture bound to the authenticated raw account.
    /// Unsupported settings/replay states remain sealed and refuse conversion.
    pub fn build_target(
        &self,
        export: &Path,
        destination: &Path,
        identity: &crate::control::Identity,
        attempt: [u8; 16],
        target: [u8; 16],
        now: i64,
    ) -> Result<(), Error> {
        if target == [0; 16] || now <= 0 {
            return Err(Error::Invalid);
        }
        crate::locking::validate_path(destination, true).map_err(|_| Error::Invalid)?;
        let records = self.target_records(identity.storage())?;
        let digest: [u8; 32] =
            crate::windows_export::verify(&self.source, export, identity.storage(), &attempt)
                .map_err(|_| Error::Export)?
                .try_into()
                .map_err(|_| Error::Export)?;
        let source = self.database();
        let plan = crate::windows_plan::plan_records(
            &source,
            &records,
            phi_core::legacy_import::Context {
                now,
                account: Some(identity.storage()),
            },
        )
        .map_err(|_| Error::Source)?;
        if plan.settings.high_water.is_some_and(|high| now <= high) {
            return Err(Error::Invalid);
        }
        if !crate::migration_import::write(
            destination,
            identity,
            target,
            attempt,
            &digest,
            &plan,
            0,
            None,
        )
        .map_err(|_| Error::Source)?
        {
            return Err(Error::Source);
        }
        // Private staging only: reclassify preserved source bytes under the
        // Windows comparison encoding in one transaction before verification.
        let mut db = rusqlite::Connection::open(destination).map_err(|_| Error::Source)?;
        let tx = db.transaction().map_err(|_| Error::Source)?;
        tx.execute_batch("UPDATE entity_cursors SET server_provenance=CASE WHEN server_payload IS NULL THEN NULL ELSE 2 END,reconciled_provenance=CASE WHEN reconciled_payload IS NULL THEN NULL ELSE 2 END").map_err(|_| Error::Source)?;
        tx.commit().map_err(|_| Error::Source)?;
        drop(db);
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(destination)?
            .sync_all()?;
        crate::durability::sync_directory(destination.parent().ok_or(Error::Invalid)?)?;
        self.verify_target(export, destination, identity, attempt, target)
    }
    pub fn verify_target(
        &self,
        export: &Path,
        destination: &Path,
        identity: &crate::control::Identity,
        attempt: [u8; 16],
        target: [u8; 16],
    ) -> Result<(), Error> {
        let records = self.target_records(identity.storage())?;
        let digest: [u8; 32] =
            crate::windows_export::verify(&self.source, export, identity.storage(), &attempt)
                .map_err(|_| Error::Export)?
                .try_into()
                .map_err(|_| Error::Export)?;
        crate::windows_verify::verify_records(
            &self.database(),
            &records,
            digest,
            destination,
            identity,
            attempt,
            target,
        )
        .map_err(Error::Target)
    }
    pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
        self.source.tables[INVENTORY]
            .rows
            .iter()
            .filter_map(|r| match (&r[0], &r[2]) {
                (Value::Text(path), Value::Blob(bytes)) => Some((path.clone(), bytes.clone())),
                _ => None,
            })
            .collect()
    }
    /// Converts only reviewed sync files. Other account files stay sealed and
    /// require their own typed adapter; no absence/default is inferred here.
    pub fn sync_records(
        &self,
        account: &str,
    ) -> Result<Vec<phi_core::legacy_export::Record>, Error> {
        let files = self.files();
        let mut reviewed = BTreeMap::new();
        for name in [
            "marker.json",
            "spaces.json",
            "bookmarks-cursors.json",
            "pins-cursors.json",
            "urlrules-cursors.json",
        ] {
            if let Some(bytes) = files.get(&format!("sync/{name}")) {
                reviewed.insert(name.into(), bytes.clone());
            }
        }
        let converted = crate::windows_sync::convert_files(&reviewed).map_err(|_| Error::Source)?;
        // Coverage survives as a source extension. The target always resets
        // its marker and requires replay for every core kind; old coverage is
        // never a grant to skip the new runtime's replay.
        if account.is_empty() || self.account.as_deref().is_some_and(|a| a != account) {
            return Err(Error::Invalid);
        }
        let mut records = converted.records;
        if let Some(bytes) = files.get("sync/key_state.json") {
            records
                .extend(crate::windows_sync::key_state_records(bytes).map_err(|_| Error::Source)?);
        }
        if let Some(raw) = self.account.as_deref() {
            if let Some(bytes) = files.get(&format!(
                "@device/Phi/syncstate/{}.json",
                account_folder(raw)
            )) {
                records.extend(
                    crate::windows_sync::engine_json_records(raw, bytes)
                        .map_err(|_| Error::Source)?,
                );
            }
        }
        phi_core::legacy_sync::read(&records).map_err(|_| Error::Source)?;
        Ok(records)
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
    #[test]
    fn full_backup_binds_account_external_clocks_and_absent_files() {
        let root = std::env::temp_dir().join(format!(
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
        let mut db = rusqlite::Connection::open(user.join("localDB/LocalStore.sqlite")).unwrap();
        let fixture = crate::windows_plan::tests::fixture(4);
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
            br#"{"phi.sync.hlcMax":"42","phi.sync.hasAdopted":"1"}"#,
        )
        .unwrap();
        fs::write(
            payload.join("PhiPreferences.json"),
            br#"{"alwaysShowURLPath":true,"layoutMode":"comfortable","restoreLastSession":true}"#,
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
        let captured = AccountExport::capture_user_data(&payload, account).unwrap();
        let records = captured.sync_records(account).unwrap();
        assert!(
            phi_core::legacy_sync::read(&records)
                .unwrap()
                .enrollment
                .unwrap()
                .paired()
        );
        assert!(captured.sync_records("synthetic_user").is_err());
        let export = root.join("sealed.sqlite");
        captured.seal(&export, account, [3; 16]).unwrap();
        assert!(
            captured
                .seal(&root.join("wrong.sqlite"), "synthetic_user", [3; 16])
                .is_err()
        );
        AccountExport::verify_user_data(&payload, &export, account, [3; 16]).unwrap();
        let identity =
            crate::control::Identity::new("synthetic-backend".into(), account.into()).unwrap();
        for (index, halt) in [None, Some(crate::migration::Step::ActivationRenamed),
            Some(crate::migration::Step::ActivationScanned), Some(crate::migration::Step::Activated)].into_iter().enumerate() {
            let directory = root.join(format!("kernel-{index}"));
            fs::create_dir(&directory).unwrap();
            let data = directory.join("data.sqlite");
            let mut lock = crate::locking::AccountLock::acquire(&directory).unwrap();
            let ready = captured.prepare_kernel(&mut lock, &identity, &data, [31;16], [32;16], 1000).unwrap();
            assert_eq!(ready.authority, Some(crate::migration::AuthorityKind::Legacy));
            let digest = ready.attempt.unwrap().verification_digest.unwrap();
            let retried = captured.prepare_kernel(&mut lock, &identity, &data, [31;16], [33;16], 999).unwrap();
            assert_eq!(retried.attempt.unwrap().target_uuid, Some([32;16]));
            let scan = crate::snapshot::Control::default();
            if let Some(step) = halt {
                assert!(matches!(crate::migration_activate::run_activate(&mut lock, &identity, &data, [31;16], digest, &scan, Some(step)), Err(crate::migration::Error::Halted)));
            }
            captured.prepare_kernel(&mut lock, &identity, &data, [31;16], [34;16], 998).unwrap();
            let active = crate::migration_activate::activate(&mut lock, &identity, &data, [31;16], digest, &scan).unwrap();
            assert_eq!(active.authority, Some(crate::migration::AuthorityKind::Core));
            assert_eq!(active.attempt.unwrap().stage, crate::migration::Stage::Retained);
            assert!(directory.join("windows-export-v1.sqlite").exists());
            let mut control = crate::control::ControlStore::open(&mut lock, &identity).unwrap();
            let store = crate::data::Store::open(&mut control, &data).unwrap();
            drop(store); drop(control); drop(lock);
            AccountExport::verify_user_data(&payload, &export, account, [3;16]).unwrap();
        }
        let target = root.join("target.sqlite");
        let records = captured.target_records(account).unwrap();
        crate::windows_plan::plan_records(
            &captured.database(),
            &records,
            phi_core::legacy_import::Context {
                now: 1000,
                account: Some(account),
            },
        )
        .unwrap();
        assert!(
            captured
                .build_target(
                    &export,
                    &root.join("stale-clock.sqlite"),
                    &identity,
                    [3; 16],
                    [4; 16],
                    42
                )
                .is_err()
        );
        assert!(!root.join("stale-clock.sqlite").exists());
        captured
            .build_target(&export, &target, &identity, [3; 16], [4; 16], 1000)
            .unwrap();
        captured
            .verify_target(&export, &target, &identity, [3; 16], [4; 16])
            .unwrap();
        let db = rusqlite::Connection::open(&target).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT CAST(global_uuid AS TEXT) FROM profile_mappings WHERE local_id='Default'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "11111111-1111-4111-8111-111111111111"
        );
        assert_eq!(
            db.query_row(
                "SELECT text_value FROM space_preferences WHERE space_id='work' AND key='theme'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "pure"
        );
        let setting: (i64,i64,i64) = db.query_row("SELECT bool_value,stamp,adoption_state FROM setting_values WHERE key='alwaysShowURLPath'", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(setting, (1, 50, 3)); // unpublished edit retains its original stamp
        let replay: (Option<Vec<u8>>, i64, i64) = db
            .query_row(
                "SELECT marker,replay_in_progress,full_replay_complete FROM sync_state",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(replay, (None, 1, 0));
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM kind_sync_state WHERE replay_required=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            6
        );
        db.execute_batch("UPDATE profiles SET display_name='lost-work'")
            .unwrap();
        drop(db);
        assert!(
            captured
                .verify_target(&export, &target, &identity, [3; 16], [4; 16])
                .is_err()
        );
        // A real settings baseline now carries Windows provenance, preserving
        // the exact server bytes and independently checking comparison support.
        use phi_core::wire::{Message, Scalar, SettingEntity, SettingValue};
        let baseline = SettingEntity {
            values: [(
                "alwaysShowURLPath".into(),
                SettingValue {
                    updated_at_ms: 50,
                    value: Some(Scalar::Bool(true)),
                    ..Default::default()
                },
            )]
            .into(),
            ..Default::default()
        }
        .encode();
        let hex = baseline
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        fs::write(
            &clock,
            serde_json::to_vec(&serde_json::json!({"phi.sync.hlcMax":"50",
            "phi.sync.hasAdopted":"1", "phi.sync.lastEntity":hex,
            "phi.sync.entityId":"synthetic-settings", "phi.sync.version":"7"}))
            .unwrap(),
        )
        .unwrap();
        let synced = AccountExport::capture_user_data(&payload, account).unwrap();
        let synced_export = root.join("synced-export.sqlite");
        let synced_target = root.join("synced-target.sqlite");
        synced.seal(&synced_export, account, [8; 16]).unwrap();
        synced
            .build_target(
                &synced_export,
                &synced_target,
                &identity,
                [8; 16],
                [9; 16],
                1000,
            )
            .unwrap();
        synced
            .verify_target(&synced_export, &synced_target, &identity, [8; 16], [9; 16])
            .unwrap();
        let db = rusqlite::Connection::open(&synced_target).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT server_provenance FROM entity_cursors WHERE kind=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            2
        );
        db.execute_batch("UPDATE entity_cursors SET server_provenance=1 WHERE kind=1")
            .unwrap();
        drop(db);
        assert!(
            synced
                .verify_target(&synced_export, &synced_target, &identity, [8; 16], [9; 16])
                .is_err()
        );
        // Folder-name collisions never confer raw-account identity.
        assert!(
            AccountExport::verify_user_data(&payload, &export, "synthetic_user", [3; 16]).is_err()
        );
        fs::write(payload.join("PhiSyncSidecars.json"), b"{}").unwrap();
        assert!(AccountExport::verify_user_data(&payload, &export, account, [3; 16]).is_err());
        fs::remove_file(payload.join("PhiSyncSidecars.json")).unwrap();
        fs::remove_file(clock).unwrap();
        assert!(AccountExport::verify_user_data(&payload, &export, account, [3; 16]).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn seals_complete_account_and_detects_modified_or_missing_external_work() {
        let root = std::env::temp_dir().join(format!(
            "phi-account-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let payload = root.join("payload");
        fs::create_dir(&payload).unwrap();
        fs::create_dir(payload.join("localDB")).unwrap();
        fs::create_dir(payload.join("empty")).unwrap();
        fs::create_dir(payload.join("sync")).unwrap();
        let db = rusqlite::Connection::open(payload.join("localDB/LocalStore.sqlite")).unwrap();
        db.execute_batch("CREATE TABLE profile(id);CREATE TABLE space(id);CREATE TABLE tab(id);CREATE TABLE space_url_rule(id);CREATE TABLE browser_data_settings(id);").unwrap();
        drop(db);
        fs::write(payload.join("PhiRestore.json"), b"unsaved window state").unwrap();
        fs::write(
            payload.join("sync/marker.json"),
            br#"{"formatVersion":1,"storeBirthday":"synthetic","removalPending":true}"#,
        )
        .unwrap();
        let export = root.join("account.sqlite");
        let account = AccountExport::capture(&payload).unwrap();
        account.seal(&export, "test|account", [9; 16]).unwrap();
        AccountExport::verify(&payload, &export, "test|account", [9; 16]).unwrap();
        assert!(AccountExport::verify(&payload, &export, "other", [9; 16]).is_err());
        assert_eq!(
            phi_core::legacy_sync::read(&account.sync_records("test|account").unwrap())
                .unwrap()
                .marker
                .unwrap()
                .removal_pending,
            Some(true)
        );
        fs::write(payload.join("PhiRestore.json"), b"newer work").unwrap();
        assert!(AccountExport::verify(&payload, &export, "test|account", [9; 16]).is_err());
        assert!(account.seal(&export, "test|account", [9; 16]).is_ok()); // The original capture remains immutable.
        fs::remove_dir_all(root).unwrap();
    }
}
