// What a host shows for an answer that is not a success (ABI 1.49; I-46,
// obligation O33 of the M5 plan; the design is the implementer's). The same
// closed table as the core's `host::presentation`, pinned by the reference
// case compatibility/host/v1/presentation_map that both are tested against.
// No text: the app localizes its own words for a category.

/// The category that the app presents for a rejection, a store failure, an
/// unavailable mount or a Completed result without a code.
public enum PhiPresentation {
    public static func of(_ code: Phi_Host_V1_RejectionCode) -> Phi_Host_V1_Presentation {
        switch code {
        case .staleRevision, .staleScope, .staleRepairEvidence: return .refreshAndRetry
        case .notFound: return .gone
        case .wrongOwner, .protectedRoot, .invalidState, .wouldCycle, .unavailableOwner:
            return .notAllowed
        case .invalidParent, .invalidTree, .invalidRank, .invalidRepairDecision: return .hostDefect
        case .invalidURL, .invalidAsset, .invalidSetting: return .invalidInput
        case .pinIdentityRepairRequired, .repairDecisionRequired, .repairApplicationBlocked,
            .scopeApplicationBlocked:
            return .decisionRequired
        case .repairDecisionAlreadyRecorded, .repairAlreadyResolved: return .alreadyDone
        case .unspecified, .UNRECOGNIZED: return .unspecified
        }
    }

    public static func of(_ code: Phi_Host_V1_StoreErrorCode) -> Phi_Host_V1_Presentation {
        switch code {
        case .control, .uncleanClose, .fenced, .storage, .clock: return .restartRequired
        case .verificationIncomplete, .cleanupPending, .busy: return .tryLater
        case .verificationUnclassified, .invalidData, .unsupportedState, .recoveryRequired,
            .exhausted:
            return .dataNeedsRecovery
        case .invalidPath, .operationIDConflict: return .hostDefect
        case .staleSession: return .refreshAndRetry
        case .accountDeleted: return .accountDeleted
        case .commitOutcomeUnknown: return .outcomeUnknown
        case .guestRetired: return .alreadyDone
        case .guestTransferRejected, .other: return .failed
        case .unspecified, .UNRECOGNIZED: return .unspecified
        }
    }

    /// `nil` for `.store`: present its nested store error.
    public static func of(_ failure: Phi_Host_V1_MountFailure) -> Phi_Host_V1_Presentation? {
        switch failure {
        case .store: return nil
        case .lockBusy: return .tryLater
        case .lockInvalidPath: return .hostDefect
        case .lockIo, .activation, .control, .entropy: return .restartRequired
        case .notActivated, .migrationRequired: return .importRequired
        case .closed, .cancelled: return .cancelled
        case .unspecified, .UNRECOGNIZED: return .unspecified
        }
    }

    /// `Completed.cancelled`: nothing was written.
    public static let cancelled = Phi_Host_V1_Presentation.cancelled
    /// `Completed.interrupted`: the runtime was poisoned while it ran.
    public static let interrupted = Phi_Host_V1_Presentation.outcomeUnknown
    /// `Completed.retired`: it never started because the runtime was poisoned.
    public static let retired = Phi_Host_V1_Presentation.restartRequired
}
