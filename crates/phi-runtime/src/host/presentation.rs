//! What a host shows for an answer that is not a success (ABI 1.49; I-46,
//! obligation O33 of the M5 plan; the design is the implementer's). One
//! closed table from the core's rejection codes, store error codes, mount
//! failures and the three Completed results without a code to a
//! `Presentation` category. The table is stated in docs/architecture.md
//! ("Read models", row Presentation) and pinned by the reference case
//! `compatibility/host/v1/presentation_map`; the Swift binding's mapping is
//! tested against the same case. Every match is exhaustive, so a new code
//! fails to build until it is given a category. No text: each client
//! localizes its own words for a category.
use super::{
    schema::{
        MountFailure, MountFailurePresentation, Presentation, PresentationMap, RejectionCode,
        RejectionPresentation, StoreErrorCode, StoreErrorPresentation,
    },
    wire::Enumeration,
};

/// The category of a command's rejection.
pub fn rejection(code: RejectionCode) -> Presentation {
    use Presentation as P;
    use RejectionCode as C;
    match code {
        // Not a value the core sends.
        C::Unspecified => P::Unspecified,
        C::StaleRevision | C::StaleScope | C::StaleRepairEvidence => P::RefreshAndRetry,
        C::NotFound => P::Gone,
        C::WrongOwner
        | C::ProtectedRoot
        | C::InvalidState
        | C::WouldCycle
        | C::UnavailableOwner => P::NotAllowed,
        C::InvalidParent | C::InvalidTree | C::InvalidRank | C::InvalidRepairDecision => {
            P::HostDefect
        }
        C::InvalidUrl | C::InvalidAsset | C::InvalidSetting => P::InvalidInput,
        C::PinIdentityRepairRequired
        | C::RepairDecisionRequired
        | C::RepairApplicationBlocked
        | C::ScopeApplicationBlocked => P::DecisionRequired,
        C::RepairDecisionAlreadyRecorded | C::RepairAlreadyResolved => P::AlreadyDone,
    }
}

/// The category of a store failure.
pub fn store_error(code: StoreErrorCode) -> Presentation {
    use Presentation as P;
    use StoreErrorCode as C;
    match code {
        C::Unspecified => P::Unspecified,
        C::Control | C::UncleanClose | C::Fenced | C::Storage | C::Clock => P::RestartRequired,
        C::VerificationIncomplete | C::CleanupPending | C::Busy => P::TryLater,
        C::VerificationUnclassified
        | C::InvalidData
        | C::UnsupportedState
        | C::RecoveryRequired
        | C::Exhausted => P::DataNeedsRecovery,
        C::InvalidPath | C::OperationIdConflict => P::HostDefect,
        C::StaleSession => P::RefreshAndRetry,
        C::AccountDeleted => P::AccountDeleted,
        C::CommitOutcomeUnknown => P::OutcomeUnknown,
        // The guest is in the account already; the host deletes its directory.
        C::GuestRetired => P::AlreadyDone,
        C::GuestTransferRejected | C::Other => P::Failed,
    }
}

/// The category of a mount that is unavailable. `None` for
/// `MOUNT_FAILURE_STORE`: its nested store error is presented.
pub fn mount_failure(failure: MountFailure) -> Option<Presentation> {
    use MountFailure as F;
    use Presentation as P;
    Some(match failure {
        F::Unspecified => P::Unspecified,
        F::Store => return None,
        F::LockBusy => P::TryLater,
        F::LockInvalidPath => P::HostDefect,
        F::LockIo | F::Activation | F::Control | F::Entropy => P::RestartRequired,
        F::NotActivated | F::MigrationRequired => P::ImportRequired,
        F::Closed | F::Cancelled => P::Cancelled,
    })
}

/// `Completed.cancelled`: nothing was written.
pub const CANCELLED: Presentation = Presentation::Cancelled;
/// `Completed.interrupted`: the runtime was poisoned while it ran.
pub const INTERRUPTED: Presentation = Presentation::OutcomeUnknown;
/// `Completed.retired`: it never started because the runtime was poisoned.
pub const RETIRED: Presentation = Presentation::RestartRequired;

/// Every value of an enumeration of the schema but its unspecified zero, in
/// number order.
fn values<E: Enumeration>() -> Vec<E> {
    (1..).map_while(E::from_number).collect()
}

/// The whole table in the form of the reference case.
pub fn map() -> PresentationMap {
    PresentationMap {
        rejections: values::<RejectionCode>()
            .into_iter()
            .map(|code| RejectionPresentation {
                code,
                presentation: rejection(code),
            })
            .collect(),
        store_errors: values::<StoreErrorCode>()
            .into_iter()
            .map(|code| StoreErrorPresentation {
                code,
                presentation: store_error(code),
            })
            .collect(),
        mount_failures: values::<MountFailure>()
            .into_iter()
            .filter_map(|failure| {
                mount_failure(failure).map(|presentation| MountFailurePresentation {
                    failure,
                    presentation,
                })
            })
            .collect(),
        cancelled: CANCELLED,
        interrupted: INTERRUPTED,
        retired: RETIRED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::wire::Message;
    use std::{fs, path::Path};

    fn reference() -> Vec<u8> {
        fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../compatibility/host/v1/presentation_map.bin"),
        )
        .unwrap()
    }

    /// The table is the reference case, entry by entry and byte for byte.
    #[test]
    fn the_presentation_table_is_the_reference_case() {
        assert_eq!(PresentationMap::decode(&reference()).unwrap(), map());
        assert_eq!(map().encode(), reference());
    }

    /// The table is closed: every code but the unspecified zero has a
    /// category that is not unspecified, and only the store failure of a
    /// mount defers to its nested error.
    #[test]
    fn every_code_has_a_category() {
        let table = map();
        assert_eq!(table.rejections.len(), 22);
        assert_eq!(table.store_errors.len(), 21);
        assert_eq!(table.mount_failures.len(), 10);
        assert!(
            table
                .rejections
                .iter()
                .map(|r| r.presentation)
                .chain(table.store_errors.iter().map(|e| e.presentation))
                .chain(table.mount_failures.iter().map(|m| m.presentation))
                .chain([table.cancelled, table.interrupted, table.retired])
                .all(|p| p != Presentation::Unspecified)
        );
        assert_eq!(mount_failure(MountFailure::Store), None);
        // Every category but the unspecified zero is used.
        let used: std::collections::BTreeSet<u64> = table
            .rejections
            .iter()
            .map(|r| r.presentation)
            .chain(table.store_errors.iter().map(|e| e.presentation))
            .chain(table.mount_failures.iter().map(|m| m.presentation))
            .chain([table.cancelled, table.interrupted, table.retired])
            .map(Enumeration::number)
            .collect();
        assert_eq!(used, (1..=15).collect());
    }
}
