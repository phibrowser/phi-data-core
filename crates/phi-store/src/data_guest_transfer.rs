//! The transfer of a guest's data into the account at sign-in
//! (`docs/guest-transfer.md`). The account's mounted store reads the closed
//! store of the guest (`source`), plans every row by the rules of section 3
//! (`plan`), and writes all of it with a durable record (`record`) in one
//! transaction: everything is moved, or nothing.
//!
//! It is the one operation of the Store that reads a store while it writes
//! another. The guest's account lock is held for the read and for the finish;
//! the guest is never written before the finish, which puts a mark into its
//! control file and leaves its data as it is.
//!
//! The rows are made by the Store's own creations, each a part of the one
//! transaction with an operation and a receipt of its own
//! (`Store::write_planned`), so a transferred row is an ordinary row of the
//! account that has not been published yet.
use super::*;
use crate::verification::StoreSnapshot;
use phi_core::{ids::LocalTabId, pins::Owner as PinOwner};

#[path = "data_guest_plan.rs"]
mod plan;
#[path = "data_guest_record.rs"]
pub(super) mod record;
#[path = "data_guest_source.rs"]
mod source;

pub use record::{Count, Fate, Kind};

/// The most rows (bookmarks, folders and Pins) of a guest that one transfer
/// moves: a bound on the memory and the time of a transfer, asked before a row
/// is written. What an account can sync ends long before it, and the transfer
/// asks for that by the rows themselves (`sync::capacity`,
/// `docs/guest-transfer.md`, section 8, "The limit").
pub const MAX_ROWS: usize = 50_000;

#[cfg(test)]
thread_local! {
    /// A smaller limit for a witness.
    pub(super) static LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_ROWS) };
}

/// How long the steps of a transfer take, for the measurement by hand
/// (`data_guest_transfer_measure_tests.rs`). Nothing outside the tests.
#[cfg(test)]
pub(super) mod laps {
    use std::{
        cell::RefCell,
        time::{Duration, Instant},
    };
    pub(in crate::data) type Spent = Vec<(&'static str, Duration)>;
    thread_local! {
        static LAPS: RefCell<Option<(Instant, Spent)>> =
            const { RefCell::new(None) };
    }
    pub(in crate::data) fn start() {
        LAPS.set(Some((Instant::now(), vec![])));
    }
    /// The time since the last lap belongs to `name`.
    pub(in crate::data) fn lap(name: &'static str) {
        LAPS.with_borrow_mut(|laps| {
            if let Some((last, spent)) = laps {
                let took = last.elapsed();
                *last = Instant::now();
                match spent.iter_mut().find(|(n, _)| *n == name) {
                    Some((_, sum)) => *sum += took,
                    None => spent.push((name, took)),
                }
            }
        });
    }
    pub(in crate::data) fn take() -> Spent {
        LAPS.take().map_or_else(Vec::new, |(_, spent)| spent)
    }
}
#[cfg(not(test))]
mod laps {
    pub(super) fn lap(_: &'static str) {}
}

/// The guest's store as an open names it: its identity, and its data file
/// inside its private directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestStore {
    pub identity: control::Identity,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transfer {
    /// Chosen and stored by the host before the first call. The same ID gives
    /// the same answer for good.
    pub id: OperationId,
    pub guest: GuestStore,
    /// The localized title of the folder that takes the bookmarks of the
    /// guest's default Space.
    pub folder_title: String,
}

/// Why nothing was transferred or retired. Nothing was written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The guest is mounted or its lock is held. Try again later.
    GuestBusy,
    /// The guest's store cannot be read.
    GuestUnreadable,
    /// The guest's store was written by a newer build.
    GuestNewer,
    /// The guest was moved by another transfer and its store is retired.
    GuestRetired,
    /// The account's store has no first rows yet, its default Space takes no
    /// rows now, or it has not taken in a native Profile that the guest used.
    /// Try again later.
    TargetNotReady,
    /// A Pin scope choice is open in the account. Try again after it.
    TargetScopeChangePending,
    /// The guest was transferred before and written afterwards.
    SourceChangedAfterTransfer,
    /// The guest holds more than [`MAX_ROWS`] rows, or the account's rows
    /// with the guest's would be more than the sync reads
    /// (`sync::capacity`).
    TooLarge,
}

/// What the record of a transfer says.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub transfer: OperationId,
    pub guest: StoreId,
    /// False when the guest had nothing to transfer.
    pub moved: bool,
    /// The finish retired the guest; the mappings are gone.
    pub finished: bool,
    /// By kind and fate, without zeros.
    pub counts: Vec<Count>,
    /// How many mappings [`Store::guest_transfer_mappings`] reads.
    pub mappings: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Everything is in the account, by this call or an earlier one with the
    /// same transfer ID.
    Committed(Report),
    /// Another transfer moved exactly this guest; its report.
    AlreadyTransferred(Report),
    /// The guest showed nothing that the account does not have. The finish
    /// retires it like any other.
    NothingToTransfer(Report),
    Refused(Refusal),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finish {
    /// The guest's store is retired or gone: the host deletes its directory.
    Retired,
    /// The guest was written after the transfer, or another store is in its
    /// place. Nothing is retired; the host keeps the directory.
    SourceChanged,
    /// The store has no record of this transfer.
    Unknown,
    Refused(Refusal),
}

/// Where a row of the guest is in the account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Mapping {
    Profile {
        from: LocalProfileId,
        to: LocalProfileId,
    },
    Space {
        from: LocalSpaceId,
        to: LocalSpaceId,
    },
    /// A bookmark, a folder or the root of a Space. The root of the guest's
    /// default Space maps to the import folder.
    Bookmark { from: LocalTabId, to: LocalTabId },
    /// One Pin of the guest in one owner of the account.
    Pin {
        from: LocalTabId,
        to: LocalTabId,
        owner: PinOwner,
        /// An equal Pin of the owner took its place: one of the account, or
        /// one that another Pin of the guest became.
        merged: bool,
        /// The Pin is kept for its Profile, which has no place that shows it.
        dormant: bool,
        /// The Pins of the account's split in pane order, `to` included;
        /// empty for a Pin alone.
        panes: Vec<LocalTabId>,
    },
}

impl Store<'_, '_> {
    /// Moves the closed store of a guest into this one; see the module.
    pub fn transfer_guest(
        &mut self,
        token: MountToken,
        transfer: &Transfer,
        control: &snapshot::Control,
    ) -> Result<Outcome, Error> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(duration.as_secs()).map_err(|_| Error::Clock)?,
            duration.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        self.transfer_guest_at(token, transfer, control, date)
    }

    pub(super) fn transfer_guest_at(
        &mut self,
        token: MountToken,
        transfer: &Transfer,
        control: &snapshot::Control,
        date: LocalTimestamp,
    ) -> Result<Outcome, Error> {
        self.ready(token)?;
        // The stored answer, before anything of the guest is looked at.
        if let Some(stored) = record::find(&self.db, transfer.id)? {
            if stored.guest_identity != transfer.guest.identity {
                return Err(Error::OperationIdConflict);
            }
            let report = stored.report();
            return Ok(if report.moved {
                Outcome::Committed(report)
            } else {
                Outcome::NothingToTransfer(report)
            });
        }
        self.require_unused_transfer(transfer.id)?;
        if transfer.folder_title.is_empty()
            || transfer.folder_title.len() > wire::MAX_MESSAGE_BYTES
            || transfer.guest.path.to_str().is_none()
        {
            return Err(Error::InvalidData);
        }
        let guest = match source::open(&transfer.guest, control)? {
            Ok(guest) => guest,
            Err(refusal) => return Ok(Outcome::Refused(refusal)),
        };
        laps::lap("scan and read");
        // A record that moved something decides for the store that it names.
        let earlier = record::moved_from(&self.db, guest.store())?;
        if let Some(same) = earlier.iter().find(|r| r.snapshot == guest.snapshot()) {
            return Ok(Outcome::AlreadyTransferred(same.report()));
        }
        if !earlier.is_empty() {
            return Ok(Outcome::Refused(Refusal::SourceChangedAfterTransfer));
        }
        #[cfg(not(test))]
        let limit = MAX_ROWS;
        #[cfg(test)]
        let limit = LIMIT.with(std::cell::Cell::get);
        if guest.rows() > limit {
            return Ok(Outcome::Refused(Refusal::TooLarge));
        }
        self.write_transfer(transfer, &guest, control, date)
    }

    /// The one transaction. Nothing of a refusal or an error is left behind;
    /// an uncertain commit fences the store, and the record answers after the
    /// next mount.
    fn write_transfer(
        &mut self,
        transfer: &Transfer,
        guest: &source::Source,
        control: &snapshot::Control,
        date: LocalTimestamp,
    ) -> Result<Outcome, Error> {
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        let report = match self.plan_and_write(transfer, guest, control, date) {
            Ok(Ok(report)) => report,
            unwritten => {
                // SQLite may have rolled back by itself already.
                if !self.db.is_autocommit() && self.db.execute_batch("ROLLBACK").is_err() {
                    self.fenced = true;
                    return Err(Error::CommitOutcomeUnknown);
                }
                return match unwritten {
                    Ok(Err(refusal)) => Ok(Outcome::Refused(refusal)),
                    Err(error) => Err(error),
                    Ok(Ok(_)) => Err(Error::InvalidData),
                };
            }
        };
        if self.db.execute_batch("COMMIT").is_err() {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        laps::lap("commit");
        #[cfg(test)]
        if self.failure == Some(tests::Failure::Commit) {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        Ok(if report.moved {
            Outcome::Committed(report)
        } else {
            Outcome::NothingToTransfer(report)
        })
    }

    fn plan_and_write(
        &mut self,
        transfer: &Transfer,
        guest: &source::Source,
        control: &snapshot::Control,
        date: LocalTimestamp,
    ) -> Result<Result<Report, Refusal>, Error> {
        let planned = match plan::run(self, transfer, guest, control, date)? {
            Ok(planned) => planned,
            Err(refusal) => return Ok(Err(refusal)),
        };
        laps::lap("plan");
        // On the rows as they are now, before the commit, so that the answer
        // is the sync's own for them. A refusal takes all of it back.
        if planned.moved && !sync::capacity::fits(&self.db)? {
            return Ok(Err(Refusal::TooLarge));
        }
        laps::lap("room for the sync");
        #[cfg(test)]
        self.fail(tests::Failure::GuestRecord)?;
        let stored = record::Record {
            transfer: transfer.id,
            guest: guest.store(),
            snapshot: guest.snapshot(),
            moved: planned.moved,
            finished: false,
            guest_identity: transfer.guest.identity.clone(),
            guest_path: transfer.guest.path.clone(),
            counts: planned.counts,
            mappings: planned.mappings,
        };
        record::insert(&self.db, &stored)?;
        laps::lap("record");
        let (revision, sequence) = header(&self.db)?;
        self.db.execute(
            "UPDATE store_meta SET view_revision=?,storage_commit_sequence=? WHERE singleton=1",
            params![
                revision.checked_add(1).ok_or(Error::Exhausted)?,
                sequence.checked_add(1).ok_or(Error::Exhausted)?
            ],
        )?;
        // What the next mount will check, before it can be a store that does
        // not mount.
        validate_domain(&self.db, self.token.security)?;
        laps::lap("check as a mount");
        Ok(Ok(stored.report()))
    }

    /// The transfer ID is a key of the lifecycle journals: it names nothing
    /// else in the store.
    fn require_unused_transfer(&self, id: OperationId) -> Result<(), Error> {
        if enrollment::contains(&self.db, id)? || operation_used(&self.db, id)? {
            return Err(Error::OperationIdConflict);
        }
        scope_conversion::require_unused_operation(&self.db, id)
    }

    /// The answer of a transfer, or `None` when it did not commit.
    pub fn guest_transfer_status(
        &self,
        token: MountToken,
        transfer: OperationId,
    ) -> Result<Option<Report>, Error> {
        self.ready(token)?;
        Ok(record::find(&self.db, transfer)?.map(|stored| stored.report()))
    }

    /// The mappings of a transfer from `offset`, at most `limit`, in the
    /// order of the plan. Empty at the end, and after the finish.
    pub fn guest_transfer_mappings(
        &self,
        token: MountToken,
        transfer: OperationId,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Mapping>, Error> {
        self.ready(token)?;
        Ok(record::find(&self.db, transfer)?
            .map(|stored| stored.mappings)
            .unwrap_or_default()
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect())
    }

    /// Retires the guest's store of a transfer: checks that it is still the
    /// snapshot that was read, marks its control file so that no mount opens
    /// it again, and drops the mappings. A repeat gives the same answer.
    pub fn finish_guest_transfer(
        &mut self,
        token: MountToken,
        transfer: OperationId,
        control: &snapshot::Control,
    ) -> Result<Finish, Error> {
        self.ready(token)?;
        let Some(stored) = record::find(&self.db, transfer)? else {
            return Ok(Finish::Unknown);
        };
        match source::retire(&stored, self.token.store, control)? {
            Finish::Retired => {}
            other => return Ok(other),
        }
        #[cfg(test)]
        self.fail(tests::Failure::GuestRetired)?;
        if !stored.finished {
            self.commit_lifecycle_as(
                read::Families::NONE,
                |db| record::finish(db, &stored),
                |_| Ok(()),
            )?;
        }
        Ok(Finish::Retired)
    }
}

/// Whether an operation ID names a command, a host effect or a sync request.
fn operation_used(db: &Connection, id: OperationId) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE request_uuid=?1 OR batch_uuid=?1) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?1)",
        [id.as_bytes().as_slice()],
        |r| r.get(0),
    )?)
}
