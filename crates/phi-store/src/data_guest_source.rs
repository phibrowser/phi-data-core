//! The closed store of a guest, read without a mount and never written.
//!
//! The reader holds the guest's account lock, admits the data file as a mount
//! admits it (the control's authority, the identity, the last checkpoint and
//! a full scan), and then reads everything inside one read transaction. It
//! does not ask for the backend of the account: a guest's store has its own.
//! It takes a store of this build's schema and one of the version that a
//! mount migrates in place, which it reads as it stands.
//!
//! What the guest showed is read with the queries of `Store::read`; the rest
//! is counted, so that nothing is left out without a number.
use super::{Finish, GuestStore, Refusal, StoreSnapshot, record};
use crate::data::*;
use crate::{
    control::{Retirement, View},
    locking::AccountLock,
    schema::DATA_VERSION,
};
use phi_core::{bookmarks::creation::LocalAsset, ids::LocalTabId, pins::Scope};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// The members of a row that no list shows as a host reads them.
#[derive(Clone, Debug)]
pub(super) struct Device {
    pub override_title: Option<String>,
    pub source: i64,
    pub icon: String,
    pub last_seen: Option<TimestampValue>,
}

/// One Space row of the guest, shown or not.
pub(super) struct SpaceRow {
    pub profile: String,
    pub hidden: bool,
}

pub(super) struct Source {
    store: StoreId,
    snapshot: record::Snapshot,
    /// Every Profile row: available, and kept on this device only.
    pub profiles: BTreeMap<String, (bool, bool)>,
    pub spaces: BTreeMap<String, SpaceRow>,
    pub strip: Vec<read::Space>,
    pub scope: Scope,
    /// Every Pin row, also of other scopes and dormant.
    pub pins: Vec<pins::guest::Unit>,
    /// Every tree, each root followed by its subtree. The trees of hidden
    /// Spaces are not in it (`hidden_rows`).
    pub bookmarks: Vec<read::Bookmark>,
    /// Bookmarks and folders that no root of a visible Space reaches,
    /// without the roots: folders, bookmarks.
    pub hidden_rows: (u64, u64),
    pub rules: Vec<read::Rule>,
    device: BTreeMap<String, Device>,
    /// The panes that hold an image.
    images: BTreeSet<(String, i64)>,
    /// Reads inside one transaction until the source is dropped.
    db: Connection,
    /// Dropped last: no mount starts while the source is read.
    _lock: AccountLock,
}

impl Source {
    pub fn store(&self) -> StoreId {
        self.store
    }
    pub fn snapshot(&self) -> record::Snapshot {
        self.snapshot
    }
    /// The rows that a transfer could make.
    pub fn rows(&self) -> usize {
        self.bookmarks.len()
            + self
                .pins
                .iter()
                .map(|unit| unit.members.len())
                .sum::<usize>()
    }
    pub fn device(&self, id: &LocalTabId) -> Result<&Device, Error> {
        self.device.get(id.as_str()).ok_or(Error::InvalidData)
    }
    /// The images of a row's two panes.
    pub fn images(&self, id: &LocalTabId) -> Result<[Option<LocalAsset>; 2], Error> {
        let pane = |pane: i64| {
            if self.images.contains(&(id.as_str().to_owned(), pane)) {
                bookmark_cloning::asset(&self.db, id.as_str(), pane)
            } else {
                Ok(None)
            }
        };
        Ok([pane(0)?, pane(1)?])
    }
    /// For the copies of a Space's presentation, which are made verbatim.
    pub fn db(&self) -> &Connection {
        &self.db
    }
}

/// What is left of a guest's store on the disk, under its lock.
struct Found {
    lock: AccountLock,
    view: View,
}

/// Whether there is something at `path`. Only an answer that says so counts as
/// absence: a place that cannot be looked at (no permission, a failing disk)
/// may still hold the store.
fn present(path: &Path) -> Result<bool, Error> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::Control(control::Error::Io(error.kind()))),
    }
}

/// `Ok(Ok(None))`: there is no store at this place any more. An error is no
/// answer about the store.
fn find(
    path: &Path,
    identity: &control::Identity,
) -> Result<Result<Option<Found>, Refusal>, Error> {
    let Some(directory) = path.parent().filter(|_| path.is_absolute()) else {
        return Ok(Err(Refusal::GuestUnreadable));
    };
    // Looked at before the lock, which would make its file.
    if !present(&directory.join("control.sqlite"))? {
        return Ok(if present(path)? {
            Err(Refusal::GuestUnreadable)
        } else {
            Ok(None)
        });
    }
    let lock = match AccountLock::acquire(directory) {
        Ok(lock) => lock,
        Err(locking::Error::Busy) => return Ok(Err(Refusal::GuestBusy)),
        Err(_) => return Ok(Err(Refusal::GuestUnreadable)),
    };
    let view = match control::inspect(&lock, identity) {
        Ok(view) => view,
        Err(control::Error::Busy) => return Ok(Err(Refusal::GuestBusy)),
        Err(control::Error::UnsupportedFormat) => return Ok(Err(Refusal::GuestNewer)),
        Err(_) => return Ok(Err(Refusal::GuestUnreadable)),
    };
    Ok(Ok(Some(Found { lock, view })))
}

/// A read-only connection to the guest's data file.
fn connect(path: &Path) -> Result<Connection, rusqlite::Error> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )?;
    db.busy_timeout(std::time::Duration::ZERO)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    Ok(db)
}

/// Scans the data file against the layout of its version and admits it as a
/// mount does. An interrupted scan is an error that a repeat can answer, not
/// a verdict on the guest.
fn scan(
    path: &Path,
    identity: &control::Identity,
    view: &View,
    stop: &snapshot::Control,
) -> Result<Result<StoreSnapshot, Refusal>, Error> {
    let Authority::Core {
        store_uuid,
        schema,
        activation_sequence,
    } = view.state.authority
    else {
        return Ok(Err(Refusal::GuestUnreadable));
    };
    if schema > DATA_VERSION {
        return Ok(Err(Refusal::GuestNewer));
    }
    if locking::validate_path(path, false).is_err() {
        return Ok(Err(Refusal::GuestUnreadable));
    }
    let version = connect(path)
        .and_then(|db| db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0)));
    let scanned = match version {
        Ok(version) if version > i64::from(DATA_VERSION) => {
            return Ok(Err(Refusal::GuestNewer));
        }
        // The data file goes first when a mount migrates it, so the control
        // may still name the version before.
        Ok(version) if version == i64::from(migration_v13::FROM) => migration_v13::from_layout()
            .and_then(|layout| verification::scan_as(path, &layout, stop, |_| {})),
        Ok(_) => verification::scan(path, stop, |_| {}),
        Err(error) => Err(error.into()),
    };
    let observed = match scanned {
        Ok(observed) => observed,
        Err(snapshot::Error::Incomplete(snapshot::Incomplete::Busy)) => {
            return Ok(Err(Refusal::GuestBusy));
        }
        Err(snapshot::Error::Incomplete(cause)) => {
            return Err(Error::VerificationIncomplete(cause));
        }
        Err(_) => return Ok(Err(Refusal::GuestUnreadable)),
    };
    let admitted = observed.backend_identity() == identity.backend()
        && observed.account_storage_id() == identity.storage()
        && observed.store_uuid() == store_uuid
        && observed.activation_sequence() == activation_sequence
        && observed.state() != DataState::Abandoned
        && view.checkpoint.as_ref().is_some_and(|checkpoint| {
            matches!(
                checkpoint.compare(&observed),
                Comparison::Equal | Comparison::DataAhead
            )
        });
    Ok(if admitted {
        Ok(observed)
    } else {
        Err(Refusal::GuestUnreadable)
    })
}

/// Opens the closed store of a guest for one transfer.
pub(super) fn open(
    guest: &GuestStore,
    stop: &snapshot::Control,
) -> Result<Result<Source, Refusal>, Error> {
    let found = match find(&guest.path, &guest.identity)? {
        Ok(Some(found)) => found,
        Ok(None) => return Ok(Err(Refusal::GuestUnreadable)),
        Err(refusal) => return Ok(Err(refusal)),
    };
    if found.view.retirement.is_some() {
        return Ok(Err(Refusal::GuestRetired));
    }
    let observed = match scan(&guest.path, &guest.identity, &found.view, stop)? {
        Ok(observed) => observed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(match read(&guest.path, observed, found.lock) {
        Ok(source) => Ok(source),
        Err(Error::Busy) => Err(Refusal::GuestBusy),
        // The file passed its scan, so what fails here is what it holds.
        Err(_) => Err(Refusal::GuestUnreadable),
    })
}

fn read(path: &Path, observed: StoreSnapshot, lock: AccountLock) -> Result<Source, Error> {
    let db = connect(path)?;
    db.execute_batch("BEGIN DEFERRED")?;
    if header(&db)? != (observed.view_revision(), observed.storage_commit_sequence()) {
        return Err(Error::RecoveryRequired);
    }
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    // A version-12 Profile is an ordinary one.
    let device_only = if version == i64::from(DATA_VERSION) {
        "scope=1"
    } else {
        "0"
    };
    let profiles = db
        .prepare(&format!(
            "SELECT local_id,availability=0,{device_only} FROM profiles"
        ))?
        .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
        .collect::<Result<_, _>>()?;
    let spaces = db
        .prepare("SELECT local_id,profile_id,visibility<>0 FROM spaces")?
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                SpaceRow {
                    profile: r.get(1)?,
                    hidden: r.get(2)?,
                },
            ))
        })?
        .collect::<Result<_, _>>()?;
    let shown = read::shown_in(&db)?;
    let device = db
        .prepare("SELECT local_id,override_title,source,icon,last_seen FROM tab_rows")?
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                Device {
                    override_title: r.get(1)?,
                    source: r.get(2)?,
                    icon: r.get(3)?,
                    last_seen: r.get(4)?,
                },
            ))
        })?
        .collect::<Result<_, _>>()?;
    let images = db
        .prepare("SELECT tab_id,pane FROM tab_assets")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    // Every bookmark row, less the shown ones; no root is counted.
    let mut hidden: (i64, i64) = db.query_row(
        "SELECT count(*) FILTER(WHERE row_kind=2 AND local_id NOT IN (SELECT root_id FROM bookmark_roots)),count(*) FILTER(WHERE row_kind=1) FROM tab_rows WHERE row_kind IN (1,2)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    for row in shown.bookmarks.iter().filter(|row| row.parent.is_some()) {
        let count = if row.folder {
            &mut hidden.0
        } else {
            &mut hidden.1
        };
        *count -= 1;
    }
    let count = |rows: i64| u64::try_from(rows).map_err(|_| Error::InvalidData);
    Ok(Source {
        store: StoreId::from_bytes(observed.store_uuid()),
        snapshot: record::Snapshot {
            sequence: observed.storage_commit_sequence(),
            digest: observed.digest(),
        },
        profiles,
        spaces,
        strip: shown.strip,
        scope: shown.scope,
        pins: pins::guest::units(&db)?,
        bookmarks: shown.bookmarks,
        hidden_rows: (count(hidden.0)?, count(hidden.1)?),
        rules: shown.rules,
        device,
        images,
        db,
        _lock: lock,
    })
}

/// Retires the guest of a record; see `Store::finish_guest_transfer`.
pub(super) fn retire(
    stored: &record::Record,
    target: StoreId,
    stop: &snapshot::Control,
) -> Result<Finish, Error> {
    let mut found = match find(&stored.guest_path, &stored.guest_identity)? {
        Ok(Some(found)) => found,
        // The host deleted the directory already.
        Ok(None) => return Ok(Finish::Retired),
        // A new guest's store of another identity cannot be the recorded one.
        Err(refusal) => return Ok(Finish::Refused(refusal)),
    };
    let same = |uuid: [u8; 16], sequence: i64, digest: [u8; 32]| {
        StoreId::from_bytes(uuid) == stored.guest
            && record::Snapshot { sequence, digest } == stored.snapshot
    };
    let Authority::Core { store_uuid, .. } = found.view.state.authority else {
        return Ok(Finish::SourceChanged);
    };
    if let Some(mark) = found.view.retirement {
        // Retired by this transfer, or by one of another account that moved
        // the same snapshot.
        return Ok(
            if same(store_uuid, mark.storage_commit_sequence, mark.digest) {
                Finish::Retired
            } else {
                Finish::SourceChanged
            },
        );
    }
    if StoreId::from_bytes(store_uuid) != stored.guest {
        return Ok(Finish::SourceChanged);
    }
    let observed = match scan(
        &stored.guest_path,
        &stored.guest_identity,
        &found.view,
        stop,
    )? {
        Ok(observed) => observed,
        Err(refusal) => return Ok(Finish::Refused(refusal)),
    };
    if !same(
        observed.store_uuid(),
        observed.storage_commit_sequence(),
        observed.digest(),
    ) {
        return Ok(Finish::SourceChanged);
    }
    ControlStore::open(&mut found.lock, &stored.guest_identity)?.retire_guest(&Retirement {
        transfer: *stored.transfer.as_bytes(),
        target: *target.as_bytes(),
        storage_commit_sequence: stored.snapshot.sequence,
        digest: stored.snapshot.digest,
    })?;
    Ok(Finish::Retired)
}
