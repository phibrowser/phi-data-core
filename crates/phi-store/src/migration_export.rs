//! The staging of a submitted legacy export (M6-2).
//!
//! A sealed export is staged before any target exists, as files of the
//! attempt in the account's control directory, following the layout of the
//! [migration design](../../../docs/migration-design.md), section 1:
//!
//! ```text
//! <control directory>/migrations/<migration UUID, hex>/export/manifest.bin
//! <control directory>/migrations/<migration UUID, hex>/export/chunk-00000.bin ...
//! <control directory>/migrations/<migration UUID, hex>/export/complete
//! ```
//!
//! Each file holds the bytes that the host submitted, exactly; `complete` is
//! empty and records that every chunk is staged and the whole export passed
//! its checks. The data schema's `import_staging` and `import_chunks` belong
//! to a target store, which `Building` creates (M6-3); this staging writes no
//! data file and changes no schema.
//!
//! Durable order of a manifest: the manifest file, then one control
//! transaction that seals the attempt (`Quiescing` to `Sealed`, binding the
//! export digest, the SHA-256 of the manifest's bytes). Of a chunk: the
//! checks, the file under a temporary name, its rename, and after the last
//! chunk the `complete` file. Every file is written under a temporary name,
//! flushed, renamed and its directory flushed, so a staged file is whole. A
//! step repeated after an interruption finds what is durable and goes on: the
//! status lists the staged chunks, and the host sends the missing ones.
use crate::{
    control::{Authority, ControlStore, Identity},
    locking::AccountLock,
    migration::{
        self, Attempt, Error, ExportProgress, Refusal, Stage, Status, Step, control_missing,
        interruption, read_status,
    },
};
use phi_core::legacy_export::{self as format, Chunk, Decoder, Invalid, Manifest, Totals};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(test)]
#[path = "migration_export_tests.rs"]
mod tests;

const MANIFEST: &str = "manifest.bin";
const COMPLETE: &str = "complete";

/// Submit the sealed manifest of attempt `migration`. At `Quiescing` a valid
/// manifest of this attempt and of its recorded source is staged and the
/// attempt is sealed with its digest. At `Sealed` the same bytes answer the
/// status, and other bytes are `ExportMismatch`.
pub fn submit_manifest(
    lock: &mut AccountLock,
    identity: &Identity,
    migration: [u8; 16],
    bytes: &[u8],
    decoder: &dyn Decoder,
) -> Result<Status, Error> {
    run_submit_manifest(lock, identity, migration, bytes, decoder, None)
}

pub(crate) fn run_submit_manifest(
    lock: &mut AccountLock,
    identity: &Identity,
    migration: [u8; 16],
    bytes: &[u8],
    decoder: &dyn Decoder,
    halt: Option<Step>,
) -> Result<Status, Error> {
    let directory = lock.directory().to_owned();
    let mut control = open(lock, identity)?;
    let attempt = current(&control, migration)?;
    let digest = sha256(bytes);
    match attempt.stage {
        Stage::Sealed if attempt.export_digest == Some(digest) => {
            staged_manifest(&directory, &attempt, decoder)?;
            return read_status(&control, &directory, None);
        }
        Stage::Sealed => return Err(Error::Refused(Refusal::ExportMismatch)),
        Stage::Quiescing => {}
        _ => return Err(Error::Refused(Refusal::WrongStage)),
    }
    let manifest = decoder.manifest(bytes).map_err(Error::InvalidExport)?;
    manifest.check().map_err(Error::InvalidExport)?;
    if manifest.migration != migration {
        return Err(Error::InvalidExport(Invalid::Entry));
    }
    if !same_source(&manifest, &attempt.source) {
        return Err(Error::Refused(Refusal::SourceMismatch));
    }
    let export = export_directory(&directory, migration, true)?;
    write_file(&export, MANIFEST, bytes, None)?;
    if halt == Some(Step::Manifest) {
        return Err(interruption());
    }
    control.seal_attempt(migration, &attempt.source.digest, &digest)?;
    if halt == Some(Step::Sealed) {
        return Err(interruption());
    }
    read_status(&control, &directory, None)
}

/// Submit chunk `index` of the export that attempt `migration` sealed with
/// `export_digest`. A chunk whose bytes are its manifest entry's and that
/// passes its checks is staged; one already staged answers the status. When
/// the last missing chunk would complete the export, the whole export is
/// checked first, and a failure refuses that chunk.
pub fn submit_chunk(
    lock: &mut AccountLock,
    identity: &Identity,
    migration: [u8; 16],
    export_digest: [u8; 32],
    index: u32,
    bytes: &[u8],
    decoder: &dyn Decoder,
) -> Result<Status, Error> {
    run_submit_chunk(
        lock,
        identity,
        migration,
        export_digest,
        index,
        bytes,
        decoder,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_submit_chunk(
    lock: &mut AccountLock,
    identity: &Identity,
    migration: [u8; 16],
    export_digest: [u8; 32],
    index: u32,
    bytes: &[u8],
    decoder: &dyn Decoder,
    halt: Option<Step>,
) -> Result<Status, Error> {
    let directory = lock.directory().to_owned();
    let control = open(lock, identity)?;
    let attempt = current(&control, migration)?;
    if attempt.stage != Stage::Sealed {
        return Err(Error::Refused(Refusal::WrongStage));
    }
    if attempt.export_digest != Some(export_digest) {
        return Err(Error::Refused(Refusal::ExportMismatch));
    }
    let manifest = staged_manifest(&directory, &attempt, decoder)?;
    let entry = usize::try_from(index)
        .ok()
        .and_then(|i| manifest.chunks.get(i))
        .ok_or(Error::InvalidExport(Invalid::Entry))?;
    if sha256(bytes) != entry.digest || bytes.len() as u64 != entry.size {
        return Err(Error::InvalidExport(Invalid::Digest));
    }
    let export = export_directory(&directory, migration, false)?;
    let progress = progress(&directory, migration)?;
    let count = manifest.chunks.len();
    if progress.staged.contains(&index) {
        // Staged before: its bytes are this entry's. A completion that an
        // interruption left unrecorded is recorded now.
        if progress.staged.len() == count && !progress.complete {
            complete(&export, &manifest, decoder, None)?;
        }
        return read_status(&control, &directory, None);
    }
    let chunk = decoder.chunk(bytes).map_err(Error::InvalidExport)?;
    chunk
        .check(&manifest, index)
        .map_err(Error::InvalidExport)?;
    let last = progress.staged.len() + 1 == count;
    if last {
        totals(&export, &manifest, decoder, Some((index, &chunk)))?;
    }
    write_file(&export, &chunk_name(index), bytes, halt)?;
    if last {
        if halt == Some(Step::ChunkStaged) {
            return Err(interruption());
        }
        write_file(&export, COMPLETE, &[], None)?;
    }
    read_status(&control, &directory, None)
}

/// The staged chunks of attempt `migration`, and whether its export is
/// complete. A sealed attempt whose manifest is not staged is corrupt.
pub(crate) fn progress(directory: &Path, migration: [u8; 16]) -> Result<ExportProgress, Error> {
    let export = export_directory(directory, migration, false)?;
    if !is_file(&export.join(MANIFEST))? {
        return Err(Error::StagingCorrupt);
    }
    let mut staged = Vec::new();
    let mut complete = false;
    for entry in fs::read_dir(&export)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name == COMPLETE {
            complete = true;
        } else if let Some(index) = chunk_index(name) {
            if !entry.file_type()?.is_file() {
                return Err(Error::StagingCorrupt);
            }
            staged.push(index);
        }
    }
    staged.sort_unstable();
    Ok(ExportProgress { staged, complete })
}

/// Removes the staged export of attempt `migration`, if any.
pub(crate) fn remove(directory: &Path, migration: [u8; 16]) -> Result<(), Error> {
    let root = directory.join("migrations");
    let attempt = root.join(hex(migration));
    match fs::symlink_metadata(&attempt) {
        Ok(metadata) if metadata.is_dir() => {
            fs::remove_dir_all(&attempt)?;
            crate::durability::sync_directory(&root)?;
            Ok(())
        }
        Ok(_) => Err(Error::InvalidPath),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Keeps the staged manifest of an activated attempt as evidence and
/// removes its chunks and completion mark (M6-5): the manifest names every
/// chunk by its digest and the journal keeps the export digest, while the
/// chunks repeat the account's data that the active store now holds.
pub(crate) fn retain(directory: &Path, migration: [u8; 16]) -> Result<(), Error> {
    let export = directory
        .join("migrations")
        .join(hex(migration))
        .join("export");
    let entries = match fs::read_dir(&export) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut removed = false;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str() != Some(MANIFEST) {
            if !entry.file_type()?.is_file() {
                return Err(Error::StagingCorrupt);
            }
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        crate::durability::sync_directory(&export)?;
    }
    Ok(())
}

pub(crate) fn open<'a>(
    lock: &'a mut AccountLock,
    identity: &Identity,
) -> Result<ControlStore<'a>, Error> {
    if control_missing(lock.directory())? {
        return Err(Error::Refused(Refusal::Stale));
    }
    Ok(ControlStore::open(lock, identity)?)
}

/// The attempt that `migration` names, when it may go on.
pub(crate) fn current(control: &ControlStore<'_>, migration: [u8; 16]) -> Result<Attempt, Error> {
    if matches!(control.state()?.authority, Authority::Core { .. }) {
        return Err(Error::Refused(Refusal::AlreadyCore));
    }
    match control
        .attempts()?
        .into_iter()
        .find(|a| a.migration == migration)
    {
        Some(attempt) if !attempt.abandoned => Ok(attempt),
        _ => Err(Error::Refused(Refusal::Stale)),
    }
}

fn same_source(manifest: &Manifest, source: &migration::Source) -> bool {
    let kind = match source.kind {
        migration::SourceKind::Mac => format::SourceKind::Mac,
        migration::SourceKind::Windows => format::SourceKind::Windows,
    };
    manifest.source_kind == kind
        && manifest.source_schema == source.schema_version
        && manifest.source_digest == source.digest
}

/// The staged manifest of a sealed attempt, checked against the bound digest.
fn staged_manifest(
    directory: &Path,
    attempt: &Attempt,
    decoder: &dyn Decoder,
) -> Result<Manifest, Error> {
    let export = export_directory(directory, attempt.migration, false)?;
    let bytes = read_file(&export.join(MANIFEST))?;
    if Some(sha256(&bytes)) != attempt.export_digest {
        return Err(Error::StagingCorrupt);
    }
    decoder.manifest(&bytes).map_err(|_| Error::StagingCorrupt)
}

/// The staged export of a sealed attempt, every chunk read again and checked
/// against the manifest that the journal bound, and its records in export
/// order (M6-3). Any staged file that is missing or changed is
/// `StagingCorrupt`.
pub(crate) fn staged_records(
    directory: &Path,
    attempt: &Attempt,
    decoder: &dyn Decoder,
) -> Result<(Manifest, Vec<format::Record>), Error> {
    let manifest = staged_manifest(directory, attempt, decoder)?;
    let export = export_directory(directory, attempt.migration, false)?;
    let mut totals = Totals::new(&manifest);
    let mut records = Vec::new();
    for (index, entry) in manifest.chunks.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| Error::StagingCorrupt)?;
        let bytes = read_file(&export.join(chunk_name(index)))?;
        if sha256(&bytes) != entry.digest {
            return Err(Error::StagingCorrupt);
        }
        let chunk = decoder.chunk(&bytes).map_err(|_| Error::StagingCorrupt)?;
        chunk
            .check(&manifest, index)
            .map_err(|_| Error::StagingCorrupt)?;
        totals.add(&chunk).map_err(|_| Error::StagingCorrupt)?;
        records.extend(chunk.records);
    }
    totals.finish().map_err(|_| Error::StagingCorrupt)?;
    Ok((manifest, records))
}

/// The checks of the whole export from the staged chunks, with `extra` in
/// place of the chunk that is not staged yet.
fn totals(
    export: &Path,
    manifest: &Manifest,
    decoder: &dyn Decoder,
    extra: Option<(u32, &Chunk)>,
) -> Result<(), Error> {
    let mut totals = Totals::new(manifest);
    for (index, entry) in manifest.chunks.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| Error::StagingCorrupt)?;
        match extra {
            Some((extra, chunk)) if extra == index => totals.add(chunk),
            _ => {
                let bytes = read_file(&export.join(chunk_name(index)))?;
                if sha256(&bytes) != entry.digest {
                    return Err(Error::StagingCorrupt);
                }
                let chunk = decoder.chunk(&bytes).map_err(|_| Error::StagingCorrupt)?;
                chunk
                    .check(manifest, index)
                    .map_err(|_| Error::StagingCorrupt)?;
                totals.add(&chunk)
            }
        }
        .map_err(Error::InvalidExport)?;
    }
    totals.finish().map_err(Error::InvalidExport)
}

fn complete(
    export: &Path,
    manifest: &Manifest,
    decoder: &dyn Decoder,
    extra: Option<(u32, &Chunk)>,
) -> Result<(), Error> {
    totals(export, manifest, decoder, extra)?;
    write_file(export, COMPLETE, &[], None)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex(bytes: [u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn chunk_name(index: u32) -> String {
    format!("chunk-{index:05}.bin")
}

fn chunk_index(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("chunk-")?.strip_suffix(".bin")?;
    let index: u32 = digits.parse().ok()?;
    (digits.len() == 5 && chunk_name(index) == name).then_some(index)
}

/// `<directory>/migrations/<hex>/export`, created when `create` is set. Each
/// part must be a directory, not a link.
fn export_directory(directory: &Path, migration: [u8; 16], create: bool) -> Result<PathBuf, Error> {
    let mut path = directory.to_owned();
    for part in ["migrations".to_owned(), hex(migration), "export".to_owned()] {
        let parent = path.clone();
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Err(Error::InvalidPath),
            Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
                fs::create_dir(&path)?;
                crate::durability::sync_directory(&parent)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Error::StagingCorrupt);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(path)
}

fn is_file(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(Error::StagingCorrupt),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
    if !is_file(path)? {
        return Err(Error::StagingCorrupt);
    }
    Ok(fs::read(path)?)
}

/// Writes `name` whole: a temporary file, flushed, renamed, and the
/// directory flushed. With `halt` at `ChunkWritten` it stops before the
/// rename.
fn write_file(directory: &Path, name: &str, bytes: &[u8], halt: Option<Step>) -> Result<(), Error> {
    let temporary = directory.join(format!("{name}.tmp"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if halt == Some(Step::ChunkWritten) {
        return Err(interruption());
    }
    fs::rename(&temporary, directory.join(name))?;
    crate::durability::sync_directory(directory)?;
    Ok(())
}
