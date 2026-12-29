//! The works that move a guest's data into the account of this mount
//! (ABI 1.73; `docs/guest-transfer.md`): the transfer, its status, the pages
//! of its ID mappings, and the finish that retires the guest's store.
//!
//! The Store does all of it (`phi_store::data::guest_transfer`): one call,
//! one transaction, one durable record. The runtime refuses what a mount
//! cannot take, tells the host the families that changed, and wakes the next
//! round. It asks for nothing about sync: a store before its first setup is
//! an ordinary target, and in a store that syncs the rows are local changes
//! like any other. The worker is serial, so a transfer stands between two
//! steps of a round, a setup or a cleanup, as a command does.
use super::Session;
use crate::{Completion, GuestMappings, GuestRefusal, GuestTransferFinish, GuestTransferred};
use phi_core::{
    commands::SpaceRef,
    ids::{OperationId, StoreId},
    pins::Owner,
};
use phi_store::{
    data::{
        self,
        guest_transfer::{Finish, Mapping, Outcome, Transfer},
        read::Family,
    },
    snapshot,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

/// What the mount knows of its own store.
pub(super) struct Place {
    /// The data file of the mounted store.
    pub path: PathBuf,
    /// The host opened the store as a guest's.
    pub guest: bool,
    /// How long a scan of the guest's store may take, as one of a mount.
    pub deadline: Duration,
}
impl Place {
    fn scan(&self) -> snapshot::Control {
        std::time::Instant::now()
            .checked_add(self.deadline)
            .map_or_else(snapshot::Control::default, snapshot::Control::with_deadline)
    }
    /// Whether `path` is the mounted store's data file, however it is spelled.
    fn is(&self, path: &Path) -> bool {
        path == self.path
            || match (path.canonicalize(), self.path.canonicalize()) {
                (Ok(named), Ok(mounted)) => named == mounted,
                _ => false,
            }
    }
}

/// What a transfer can change: the default Space's looks and new Spaces,
/// Pins, bookmarks and rules. The settings and the Profiles are never moved.
pub(super) const FAMILIES: [Family; 4] = [
    Family::Spaces,
    Family::Pins,
    Family::Bookmarks,
    Family::Rules,
];

/// The most bytes that the mappings of one page take in the answer. It keeps
/// an answer far below the message limit of the host schema, whatever a
/// guest holds; one mapping alone is bounded by the length of its IDs.
pub(crate) const PAGE_BYTES: usize = 4 * 1024 * 1024;

/// No less than what a mapping takes in the answer: its texts, with the most
/// that the tags and lengths around each text and the message can take.
pub(crate) fn encoded_bound(mapping: &Mapping) -> usize {
    const TEXT: usize = 12;
    const MESSAGE: usize = 48;
    let text = |text: &str| text.len() + TEXT;
    MESSAGE
        + match mapping {
            Mapping::Profile { from, to } => text(from.as_str()) + text(to.as_str()),
            Mapping::Space { from, to } => text(from.as_str()) + text(to.as_str()),
            Mapping::Bookmark { from, to } => text(from.as_str()) + text(to.as_str()),
            Mapping::Pin {
                from,
                to,
                owner,
                panes,
                ..
            } => {
                text(from.as_str())
                    + text(to.as_str())
                    + match owner {
                        Owner::App => 0,
                        Owner::Profile(profile) => text(profile.as_str()),
                        Owner::Space { profile, space } => {
                            text(profile.as_str())
                                + match space {
                                    SpaceRef::Default => 0,
                                    SpaceRef::Space(space) => text(space.as_str()),
                                }
                        }
                    }
                    + panes.iter().map(|pane| text(pane.as_str())).sum::<usize>()
            }
        }
}

/// The first mappings that one answer holds: at most `limit` (0 is no limit)
/// and at most [`PAGE_BYTES`], and never none while there is one.
pub(crate) fn page(mut mappings: Vec<Mapping>, limit: usize) -> Vec<Mapping> {
    let mut bytes = 0;
    let fits = mappings
        .iter()
        .take(if limit == 0 { usize::MAX } else { limit })
        .take_while(|mapping| {
            let before = bytes;
            bytes += encoded_bound(mapping);
            before == 0 || bytes <= PAGE_BYTES
        })
        .count();
    mappings.truncate(fits);
    mappings
}

impl Session<'_, '_, '_> {
    /// Moves a guest's closed store into this one; see
    /// [`crate::Work::TransferGuest`].
    pub(super) fn transfer_guest(&mut self, store: StoreId, transfer: &Transfer) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        if self.place.guest {
            return Completion::GuestTransferred(GuestTransferred::Refused(
                GuestRefusal::TargetIsGuest,
            ));
        }
        if self.place.is(&transfer.guest.path) {
            return Completion::GuestTransferred(GuestTransferred::Refused(
                GuestRefusal::GuestIsTarget,
            ));
        }
        let answer = match self
            .store
            .transfer_guest(self.token, transfer, &self.place.scan())
        {
            Ok(answer) => answer,
            Err(error) => return Completion::Failed(error),
        };
        Completion::GuestTransferred(match answer {
            Outcome::Committed(report) => {
                // The stored answer of an earlier call moved no view.
                let announced = self.announced;
                self.announce(&FAMILIES);
                if self.announced > announced {
                    self.local_edit();
                }
                GuestTransferred::Committed(report)
            }
            Outcome::NothingToTransfer(report) => {
                // The record alone.
                self.announce_revision();
                GuestTransferred::NothingToTransfer(report)
            }
            Outcome::AlreadyTransferred(report) => GuestTransferred::AlreadyTransferred(report),
            Outcome::Refused(refusal) => GuestTransferred::Refused(GuestRefusal::Store(refusal)),
        })
    }

    pub(super) fn guest_transfer_status(
        &mut self,
        store: StoreId,
        transfer: OperationId,
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        match self.store.guest_transfer_status(self.token, transfer) {
            Ok(report) => Completion::GuestTransferState(report),
            Err(error) => Completion::Failed(error),
        }
    }

    pub(super) fn guest_transfer_mappings(
        &mut self,
        store: StoreId,
        transfer: OperationId,
        offset: u64,
        limit: u32,
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        let report = match self.store.guest_transfer_status(self.token, transfer) {
            Ok(report) => report,
            Err(error) => return Completion::Failed(error),
        };
        let from = usize::try_from(offset).unwrap_or(usize::MAX);
        match self
            .store
            .guest_transfer_mappings(self.token, transfer, from, usize::MAX)
        {
            Ok(rest) => Completion::GuestTransferMappings(GuestMappings {
                found: report.is_some(),
                offset,
                total: report.map_or(0, |report| report.mappings as u64),
                mappings: page(rest, limit as usize),
            }),
            Err(error) => Completion::Failed(error),
        }
    }

    /// Retires the guest's store of a transfer.
    pub(super) fn finish_guest_transfer(
        &mut self,
        store: StoreId,
        transfer: OperationId,
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        let finish =
            match self
                .store
                .finish_guest_transfer(self.token, transfer, &self.place.scan())
            {
                Ok(finish) => finish,
                Err(error) => return Completion::Failed(error),
            };
        // The record changed, and no family.
        self.announce_revision();
        Completion::GuestTransferFinished(match finish {
            Finish::Retired => GuestTransferFinish::Retired,
            Finish::SourceChanged => GuestTransferFinish::SourceChanged,
            Finish::Unknown => GuestTransferFinish::Unknown,
            Finish::Refused(refusal) => GuestTransferFinish::Refused(GuestRefusal::Store(refusal)),
        })
    }
}
