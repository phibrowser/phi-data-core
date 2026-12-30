//! Conversion between host messages and runtime values.
//!
//! Input is validated here. A message that decodes but leaves a oneof unset,
//! names an identifier of the wrong length or holds a value the domain types
//! refuse never reaches the runtime. Output conversion is total.
use super::{
    schema as pb,
    wire::{DecodeError, Double, Enumeration, MAX_MESSAGE_BYTES, Message},
};
use crate::LocalProfileDeletion;
use crate::{
    AccountDataDeletion, AccountDataItem, ArtifactStep, CleanupMode, CleanupOutcome,
    DeviceKeyRemovalState, DeviceKeyRemovalStep, RotationState, RotationStep, SyncArtifact,
    SyncArtifactsState,
};
use crate::{AccountDeviceStatus, AccountDevices};
use crate::{
    AccountKeys, AccountProfileChoice, CloseReport, Closed, Completion, Config, DeviceRegistration,
    Effect, EffectResult, EffectToken, Event, HttpAnswer, Join, MountError, MountStatus, Pairing,
    PairingCancellation, PairingChoices, PairingEvaluation, PairingOptions, PairingReview,
    PairingSpaceField, PairingSpaceValue, PairingView, ProfileChoice, ProfileCreation,
    ProfileNames, ProfileNamesCompared, Recovery, SpaceChoice, SpaceDeletion, SyncDemand,
    SyncRequest, SyncStatus, UnlockStart, Work,
};
use crate::{ChromiumInvalidation, ChromiumPassphrase, StreamDelivery, StreamHead};
use crate::{GuestRefusal, GuestTransferFinish, GuestTransferred};
use crate::{
    JoinApproval, JoinCancellation, JoinRequestDecision, JoinRequests, SetupStage, SetupState,
    StartOverState,
};
use crate::{
    LocalProfileRename, PendingProfileAdditions, ProfileAddition, ProfileObservation,
    ProfileRename, RowSeen,
};
use crate::{LocalReplacement, ReplaceAdmission, ReplacePlan, ReplacePreview};
use crate::{MigrationAnswer, MigrationOutcome, MigrationWork};
use phi_core::sync::invalidation;
use phi_core::{
    bookmarks::{
        creation::{
            CreateBookmark, CreateFolder, CreateFolderWithBookmarks, ExtraPane, FolderBookmark,
            LocalAsset, SecondaryBookmark, UrlInput,
        },
        deletion::DeleteRequest,
        editing::{EditBookmark, Patch},
        movement::{Destination, MoveRequest, Owner, Parent, Selection},
        selection,
    },
    commands::{
        Command, CreateSpace, EditSpace, EditSpaceOpacity, EmptyTitle, InitializeAccount,
        NativeProfileName, Outcome, PaletteHarmony, PlannedIds, RebindSpace, Rejection,
        RenameBookmark, Request, SetSpacePresentation, SetSpaceTheme, SpacePresentation, SpaceRef,
        SpaceTheme, ThemePalette,
    },
    ids::{
        Generation, LocalProfileId, LocalRuleId, LocalSpaceId, LocalTabId, OperationId,
        ProfileUuid, SpaceUuid, StoreId, StoreRevision,
    },
    keys::{SecretText, http},
    numeric::FiniteReal,
    pins::{self, Scope},
    rules, settings,
    sync::http as transport,
    wire::Scalar,
};
use phi_store::data::profile_deletion::NativeResult;
use phi_store::data::profile_deletion::user::{OpenDeletion, OpenStage, Refusal as UserRefusal};
use phi_store::{
    activation::NoLegacySource,
    control::Identity,
    data::{
        self, guest_transfer,
        read::{Appearance, Content, Family, Number, Snapshot},
        space_deletion,
    },
    locking, migration, schema, snapshot,
};
use std::path::{Component, Path, PathBuf};

pub const ABI_MAJOR: u32 = 1;
/// Minor 1 adds the account runtime calls to the stateless helpers of 1.0.
/// Minor 2 adds the planned IDs of a command.
/// Minor 3 adds effects and their completion.
/// Minor 4 adds the unlock of sync with its status, the HTTP effect and the
/// secret answer of the device key effect.
/// Minor 5 adds the command of the sync protocol to the HTTP effect: `POST`,
/// the content type of a body, and the two header fields of an answer.
/// Minor 6 adds the host's request for a round of sync.
/// Minor 7 adds the creation of the account's keys: a submission with a
/// secret beside it, a secret that the host takes, and the effect that has
/// the host create the device key.
/// Minor 8 adds the registration of the device with the account.
/// Minor 9 adds the pairing in which nothing is to choose.
/// Minor 10 adds the join of an account with its recovery code.
/// Minor 11 adds the view of a pairing review and the choices of its
/// confirmation.
/// Minor 12 adds the native Profiles that a pairing makes.
/// Minor 13 adds the cancellation of a staged pairing.
/// Minor 14 adds the evaluation of the choices of a pairing.
/// Minor 15 adds the replace of the device's data by the account's.
/// Minor 16 adds where a setup stands and the cancellation of a join.
/// Minor 17 adds the creation of a Profile, and that a Profile which a
/// creation made is gone.
/// Minor 18 adds no message: a change can name no family.
/// Minor 19 adds the comparison of Profile names.
/// Minor 20 adds the HTTP method PATCH.
/// Minor 21 adds the rename of a native Profile, and a Profile whose own
/// name a check of names does not count.
/// Minor 22 adds the observation and the deletion of a native Profile.
/// Minor 23 adds the invalidation stream.
/// Minor 24 adds the routing of its hints to Chromium's own sync.
/// Minor 34 adds no message: every mount asks for the native Profile list,
/// and the store follows it.
/// Minor 35 adds the members of the wider splits (Pin splits of three or four
/// panes, bookmark panes 3 and 4), the source and the dates of the rows, the
/// read of the Pin IDs that a scope conversion changed and the event of the
/// follower's own application.
/// Minor 39 adds the Chromium passphrase of a Profile: its read, whose
/// answer announces a secret for `phi_core_take_secret_v1`, and the event
/// that the passphrases a host may hold changed.
/// Minor 40 adds the reduced status of sync: the event `sync_report`.
/// Minor 41 adds the eleventh synced setting, `SETTING_KEY_NEW_TABS_AT_TOP`,
/// which every `InitializeAccount` names (wider splits slice 6).
/// Minor 42 adds the account's list of devices: `ListAccountDevices` and
/// its answer `AccountDevices`.
/// Minor 43 adds the removal of this device, the deletion of the account's
/// sync data and the reconfiguration, their three effects (the barrier, the
/// host's sync artifacts, the replacement of the device key) and the new
/// device key as the fifth secret.
/// Minor 44 changes the replace of the device's data: it ends with a fresh
/// default Space, and its work deletes the native Profiles that it removed
/// through `ObserveProfile` and `DeleteProfile` effects before it answers,
/// with the new answer `PROFILES_REMAIN`.
/// Minor 45 adds the user's deletion of a Profile: its preview, its work, the
/// listing of open deletions, and the agent of a Profile's observation.
/// Minor 53 adds the migration journal (M6-1): the migration session of
/// `OpenRequest.migration`, its `MigrationRequest` steps begin, status and
/// abort with `MigrationAnswer`, the event `MigrationSession`, and the
/// account's `MigrationStatus` beside `MOUNT_FAILURE_MIGRATION_REQUIRED`.
/// Minor 54 adds the legacy export, format 1, and its staging (M6-2): the
/// steps `SubmitSealedManifest` and `ImportChunk`, the outcomes
/// `EXPORT_MISMATCH`, `WRONG_STAGE`, `INVALID_EXPORT` and `STAGING_CORRUPT`
/// with `LegacyExportProblem`, the attempt's export digest, the status's
/// `MigrationExport`, and the export's own messages `LegacyExportManifest`
/// and `LegacyExportChunk`; the abort also removes the staged export.
/// Minor 55 adds the build of the target (M6-3): the step `BuildTarget`, the
/// status's `MigrationBuild`, the attempt's target UUID and refusal counts
/// (`MigrationRefusalCount`, `MigrationRefusalClass`), the blocked reason
/// `REFUSED`, and the outcomes `EXPORT_INCOMPLETE` and `TARGET_FAILED`; the
/// abort also removes the target.
/// Minor 56 adds verification and activation (M6-5): the steps
/// `VerifyTarget` and `ActivateTarget`, the attempt's verification digest,
/// the answer's `mismatches` (`MigrationMismatch`) and `mount_refusal`
/// (`MigrationMountRefusal`), and the outcomes `VERIFICATION_FAILED`,
/// `TARGET_NOT_MOUNTABLE`, `BUILD_INCOMPLETE` and `VERIFICATION_MISMATCH`.
/// Minor 67 adds the third answer to `read_device_key` and
/// `create_device_key`, `device_key_unavailable` (the host's secret store
/// cannot be read now), with `SYNC_STATUS_DEVICE_KEY_UNAVAILABLE`,
/// `SYNC_PROBLEM_DEVICE_KEY_UNAVAILABLE` and a `DEVICE_KEY_UNAVAILABLE` value
/// beside each setup answer's `DEVICE_KEY_MISSING`.
/// Minor 68 adds the stateless call that answers the public key of a device
/// private key.
/// Minor 69 adds the detail of a refused build: the attempt's
/// `refusal_details` (`MigrationRefusalDetail`, with the enumerations
/// `MigrationRefusalReason` and `MigrationRecordKind`), only in the status
/// that answers the build which refused.
/// Minor 70 adds what the import's normalization did (import as shown): the
/// attempt's `dispositions` (`MigrationDisposition`, with the enumeration
/// `MigrationDispositionAction` and three reasons that only a disposition
/// names), only in the status that answers the build; and the attempt's
/// `shown_comparison` (`MigrationShownComparison`), only in the status that
/// answers the verification. `PinRow.override_title` is the Pin's override
/// title, as a bookmark row has it.
/// Minor 71 adds the command that makes a Profile device-only and takes one
/// in the account out of it, `MakeProfileDeviceOnly` with its answer
/// `ProfileDeviceOnly`, and the fields `in_account` and `leaving_account` of
/// `ProfileRow`.
/// Minor 72 adds one value of `MigrationRefusalReason`: a deleted URL rule
/// without a sync identity (109), which the import's normalization drops as
/// not shown.
/// Minor 73 adds the transfer of a guest's data into an account
/// (`docs/guest-transfer.md`): `TransferGuest` with its answer
/// `GuestTransferred`, `GuestTransferStatus` with `GuestTransferState`,
/// `ReadGuestTransferMappings` with `GuestTransferMappings`, and
/// `FinishGuestTransfer` with `GuestTransferFinished`; the member
/// `OpenRequest.guest`; and the store errors `GUEST_RETIRED` and
/// `GUEST_TRANSFER_REJECTED`, the second with `StoreError.rejection`.
/// Minor 74 adds the custom icons of folders, bookmarks and splits:
/// `SetRowIcons` with its answer `RowIconsSet`, `PinRow.split_icon`, and
/// `BookmarkRow.folder_color`, `pane_icons` and `split_icon`. A conversion
/// between bookmarks and Pins carries the icons.
pub const ABI_MINOR: u32 = 74;
pub const HOST_SCHEMA: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The bytes are not a message of the schema.
    Malformed(DecodeError),
    /// The message decodes, but a member is missing or out of range.
    Invalid,
}
impl From<DecodeError> for Refusal {
    fn from(error: DecodeError) -> Self {
        Self::Malformed(error)
    }
}

pub fn core_info() -> Vec<u8> {
    pb::CoreInfo {
        abi_major: ABI_MAJOR,
        abi_minor: ABI_MINOR,
        core_version: env!("CARGO_PKG_VERSION").into(),
        host_schema: HOST_SCHEMA,
        data_schema: schema::DATA_VERSION,
        max_message_bytes: MAX_MESSAGE_BYTES as u64,
    }
    .encode()
}

/// The mount configuration of an `OpenRequest`. The directory must be absolute
/// and the data file a single file name; the account lock validates the rest.
pub fn open_request(bytes: &[u8]) -> Result<Config, Refusal> {
    let message = pb::OpenRequest::decode(bytes)?;
    let (identity, directory) = named_store(
        message.backend_identity,
        message.account_storage_id,
        message.control_directory,
        &message.data_file,
    )?;
    let mut config = Config::new(identity, directory, message.data_file);
    // A migration session belongs to an account with a legacy source.
    if message.no_legacy_source && message.migration {
        return Err(Refusal::Invalid);
    }
    if message.no_legacy_source {
        config.no_legacy_source = Some(NoLegacySource::attested_by_host_discovery());
    }
    config.migration = message.migration;
    config.guest = message.guest;
    config.policy.start_over_requests = message.start_over_requests;
    Ok(config)
}

/// The identity and the directory of a store that a host names. The data
/// file is a name inside the directory.
fn named_store(
    backend: String,
    storage: String,
    directory: String,
    data_file: &str,
) -> Result<(Identity, PathBuf), Refusal> {
    let identity = Identity::new(backend, storage).map_err(|_| Refusal::Invalid)?;
    let directory = PathBuf::from(directory);
    if !directory.is_absolute() {
        return Err(Refusal::Invalid);
    }
    let mut components = Path::new(data_file).components();
    let single_name = matches!(components.next(), Some(Component::Normal(name)) if name == data_file)
        && components.next().is_none();
    if !single_name {
        return Err(Refusal::Invalid);
    }
    Ok((identity, directory))
}

/// The transfer of a guest (ABI 1.73).
fn guest_transfer_work(message: pb::TransferGuest) -> Result<Work, Refusal> {
    let guest = message.guest.ok_or(Refusal::Invalid)?;
    let (identity, directory) = named_store(
        guest.backend_identity,
        guest.account_storage_id,
        guest.control_directory,
        &guest.data_file,
    )?;
    if message.folder_title.is_empty() {
        return Err(Refusal::Invalid);
    }
    Ok(Work::TransferGuest {
        store: StoreId::from_bytes(identifier(&message.store)?),
        transfer: Box::new(guest_transfer::Transfer {
            id: OperationId::from_bytes(identifier(&message.transfer)?),
            guest: guest_transfer::GuestStore {
                identity,
                path: directory.join(guest.data_file),
            },
            folder_title: message.folder_title,
        }),
    })
}

fn guest_refusal(refusal: GuestRefusal) -> pb::GuestTransferRefusal {
    use guest_transfer::Refusal as Store;
    use pb::GuestTransferRefusal as R;
    match refusal {
        GuestRefusal::Store(refusal) => match refusal {
            Store::GuestBusy => R::GuestBusy,
            Store::GuestUnreadable => R::GuestUnreadable,
            Store::GuestNewer => R::GuestNewer,
            Store::GuestRetired => R::GuestRetired,
            Store::TargetNotReady => R::TargetNotReady,
            Store::TargetScopeChangePending => R::TargetScopeChangePending,
            Store::SourceChangedAfterTransfer => R::SourceChangedAfterTransfer,
            Store::TooLarge => R::TooLarge,
        },
        GuestRefusal::TargetIsGuest => R::TargetIsGuest,
        GuestRefusal::GuestIsTarget => R::GuestIsTarget,
        GuestRefusal::MigrationSession => R::MigrationSession,
    }
}

fn guest_report(report: guest_transfer::Report) -> pb::GuestTransferReport {
    use guest_transfer::{Fate, Kind};
    pb::GuestTransferReport {
        transfer: report.transfer.as_bytes().to_vec(),
        guest_store: report.guest.as_bytes().to_vec(),
        moved: report.moved,
        finished: report.finished,
        counts: report
            .counts
            .into_iter()
            .map(|count| pb::GuestTransferCount {
                kind: match count.kind {
                    Kind::Space => pb::GuestTransferKind::Space,
                    Kind::Folder => pb::GuestTransferKind::Folder,
                    Kind::Bookmark => pb::GuestTransferKind::Bookmark,
                    Kind::Pin => pb::GuestTransferKind::Pin,
                    Kind::Rule => pb::GuestTransferKind::Rule,
                },
                fate: match count.fate {
                    Fate::Moved => pb::GuestTransferFate::Moved,
                    Fate::Merged => pb::GuestTransferFate::Merged,
                    Fate::NotShown => pb::GuestTransferFate::NotShown,
                    Fate::ProfileUnavailable => pb::GuestTransferFate::ProfileUnavailable,
                    Fate::SpaceMissing => pb::GuestTransferFate::SpaceMissing,
                    Fate::DeviceOnly => pb::GuestTransferFate::DeviceOnly,
                },
                rows: count.rows,
            })
            .collect(),
        mappings: report.mappings as u64,
    }
}

fn guest_transferred(answer: GuestTransferred) -> pb::GuestTransferred {
    use pb::GuestTransferOutcome as O;
    let (outcome, refusal, report) = match answer {
        GuestTransferred::Committed(report) => (O::Committed, None, Some(report)),
        GuestTransferred::AlreadyTransferred(report) => (O::AlreadyTransferred, None, Some(report)),
        GuestTransferred::NothingToTransfer(report) => (O::NothingToTransfer, None, Some(report)),
        GuestTransferred::Refused(refusal) => (O::Refused, Some(refusal), None),
    };
    pb::GuestTransferred {
        outcome,
        refusal: refusal.map_or(pb::GuestTransferRefusal::Unspecified, guest_refusal),
        report: report.map(guest_report),
    }
}

fn guest_finished(finish: GuestTransferFinish) -> pb::GuestTransferFinished {
    use pb::GuestTransferFinish as F;
    let (outcome, refusal) = match finish {
        GuestTransferFinish::Retired => (F::Retired, None),
        GuestTransferFinish::SourceChanged => (F::SourceChanged, None),
        GuestTransferFinish::Unknown => (F::Unknown, None),
        GuestTransferFinish::Refused(refusal) => (F::Refused, Some(refusal)),
    };
    pb::GuestTransferFinished {
        outcome,
        refusal: refusal.map_or(pb::GuestTransferRefusal::Unspecified, guest_refusal),
    }
}

fn guest_mapping(mapping: guest_transfer::Mapping) -> pb::GuestTransferMapping {
    use guest_transfer::Mapping;
    use pb::GuestTransferMappingKind as K;
    let ids = |from: &str, to: &str| {
        Box::new(pb::LocalIdMapping {
            from: from.to_owned(),
            to: to.to_owned(),
        })
    };
    pb::GuestTransferMapping {
        kind: Some(match mapping {
            Mapping::Profile { from, to } => K::Profile(ids(from.as_str(), to.as_str())),
            Mapping::Space { from, to } => K::Space(ids(from.as_str(), to.as_str())),
            Mapping::Bookmark { from, to } => K::Bookmark(ids(from.as_str(), to.as_str())),
            Mapping::Pin {
                from,
                to,
                owner,
                merged,
                dormant,
                panes,
            } => K::Pin(Box::new(pb::GuestPinMapping {
                from: from.as_str().into(),
                to: to.as_str().into(),
                owner: Some(pin_owner_message(owner)),
                merged,
                dormant,
                panes: panes.iter().map(|pane| pane.as_str().into()).collect(),
            })),
        }),
    }
}

/// A step of the migration journal (ABI 1.53; the export's steps 1.54).
fn migration_work(request: pb::MigrationRequest) -> Result<Work, Refusal> {
    let step = match request.step.ok_or(Refusal::Invalid)? {
        pb::MigrationRequestStep::Begin(begin) => {
            let pb::BeginMigration { migration, source } = *begin;
            let source = source.ok_or(Refusal::Invalid)?;
            MigrationWork::Begin {
                migration: identifier(&migration)?,
                source: migration::Source {
                    digest: digest(&source.digest)?,
                    kind: match source.kind {
                        pb::MigrationSourceKind::Mac => migration::SourceKind::Mac,
                        pb::MigrationSourceKind::Windows => migration::SourceKind::Windows,
                        pb::MigrationSourceKind::Unspecified => return Err(Refusal::Invalid),
                    },
                    schema_version: source.schema_version,
                },
            }
        }
        pb::MigrationRequestStep::Status(_) => MigrationWork::Status,
        pb::MigrationRequestStep::Abort(abort) => MigrationWork::Abort {
            migration: identifier(&abort.migration)?,
        },
        // The export's bytes stay as the host sent them: the Store stages
        // them and decodes them through the export codec.
        pb::MigrationRequestStep::SubmitManifest(submit) => {
            let pb::SubmitSealedManifest {
                migration,
                manifest,
            } = *submit;
            MigrationWork::SubmitManifest {
                migration: identifier(&migration)?,
                manifest,
            }
        }
        pb::MigrationRequestStep::VerifyTarget(verify) => {
            let pb::VerifyTarget {
                migration,
                export_digest,
            } = *verify;
            MigrationWork::VerifyTarget {
                migration: identifier(&migration)?,
                export_digest: digest(&export_digest)?,
            }
        }
        pb::MigrationRequestStep::ActivateTarget(activate) => {
            let pb::ActivateTarget {
                migration,
                verification_digest,
            } = *activate;
            MigrationWork::ActivateTarget {
                migration: identifier(&migration)?,
                verification_digest: digest(&verification_digest)?,
            }
        }
        pb::MigrationRequestStep::BuildTarget(build) => {
            let pb::BuildTarget {
                migration,
                export_digest,
            } = *build;
            MigrationWork::BuildTarget {
                migration: identifier(&migration)?,
                export_digest: digest(&export_digest)?,
            }
        }
        pb::MigrationRequestStep::ImportChunk(import) => {
            let pb::ImportChunk {
                migration,
                export_digest,
                index,
                chunk,
            } = *import;
            MigrationWork::ImportChunk {
                migration: identifier(&migration)?,
                export_digest: digest(&export_digest)?,
                index,
                chunk,
            }
        }
    };
    Ok(Work::Migration(step))
}

fn migration_status(status: &migration::Status) -> pb::MigrationStatus {
    let stage = |stage: migration::Stage| match stage {
        migration::Stage::Quiescing => pb::MigrationStage::Quiescing,
        migration::Stage::Sealed => pb::MigrationStage::Sealed,
        migration::Stage::Building => pb::MigrationStage::Building,
        migration::Stage::Verified => pb::MigrationStage::Verified,
        migration::Stage::Blocked => pb::MigrationStage::Blocked,
        migration::Stage::CoreActive => pb::MigrationStage::CoreActive,
        migration::Stage::Retained => pb::MigrationStage::Retained,
    };
    pb::MigrationStatus {
        authority: match status.authority {
            None => pb::MigrationAuthority::None,
            Some(migration::AuthorityKind::Legacy) => pb::MigrationAuthority::Legacy,
            Some(migration::AuthorityKind::Core) => pb::MigrationAuthority::Core,
        },
        legacy_source: status.legacy_source,
        attempt: status.attempt.as_ref().map(|attempt| pb::MigrationAttempt {
            migration: attempt.migration.to_vec(),
            ordinal: u64::try_from(attempt.ordinal).unwrap_or(0),
            source: Some(pb::MigrationSource {
                digest: attempt.source.digest.to_vec(),
                kind: match attempt.source.kind {
                    migration::SourceKind::Mac => pb::MigrationSourceKind::Mac,
                    migration::SourceKind::Windows => pb::MigrationSourceKind::Windows,
                },
                schema_version: attempt.source.schema_version,
            }),
            stage: stage(attempt.stage),
            prior_stage: attempt
                .prior_stage
                .map_or(pb::MigrationStage::Unspecified, stage),
            blocked: match attempt.blocked {
                None => pb::MigrationBlockedReason::Unspecified,
                Some(migration::BlockedReason::Cancelled) => pb::MigrationBlockedReason::Cancelled,
                Some(migration::BlockedReason::Refused) => pb::MigrationBlockedReason::Refused,
            },
            abandoned: attempt.abandoned,
            export_digest: attempt
                .export_digest
                .map(|d| d.to_vec())
                .unwrap_or_default(),
            target_uuid: attempt.target_uuid.map(|u| u.to_vec()).unwrap_or_default(),
            verification_digest: attempt
                .verification_digest
                .map(|d| d.to_vec())
                .unwrap_or_default(),
            refusals: attempt
                .refusals
                .iter()
                .map(|(class, count)| pb::MigrationRefusalCount {
                    class: refusal_class(*class),
                    count: *count,
                })
                .collect(),
            refusal_details: attempt
                .refusal_detail
                .iter()
                .map(|detail| pb::MigrationRefusalDetail {
                    class: refusal_class(detail.class()),
                    reason: refusal_reason(detail.reason),
                    record: refused_record_kind(detail.record),
                    count: detail.count,
                })
                .collect(),
            dispositions: attempt
                .dispositions
                .iter()
                .map(|d| pb::MigrationDisposition {
                    reason: refusal_reason(d.reason),
                    record: refused_record_kind(d.record),
                    action: u64::try_from(d.action.code())
                        .ok()
                        .and_then(pb::MigrationDispositionAction::from_number)
                        .unwrap_or_default(),
                    count: d.count,
                })
                .collect(),
            shown_comparison: attempt.shown.as_ref().map(|differences| {
                pb::MigrationShownComparison {
                    differences: differences
                        .nonzero()
                        .into_iter()
                        .map(|(surface, kind, count)| pb::MigrationShownDifference {
                            surface: pb::MigrationShownSurface::from_number(surface.code())
                                .unwrap_or_default(),
                            kind: pb::MigrationShownDifferenceKind::from_number(kind.code())
                                .unwrap_or_default(),
                            count,
                        })
                        .collect(),
                }
            }),
        }),
        export: status.export.as_ref().map(|export| pb::MigrationExport {
            staged: export.staged.clone(),
            complete: export.complete,
        }),
        build: status.build.map(|build| pb::MigrationBuild {
            target: build.target.to_vec(),
            complete: build.complete,
        }),
    }
}

fn refusal_class(class: migration::RefusalClass) -> pb::MigrationRefusalClass {
    use migration::RefusalClass as R;
    use pb::MigrationRefusalClass as P;
    match class {
        R::DanglingReference => P::DanglingReference,
        R::WrongKind => P::WrongKind,
        R::FolderCycle => P::FolderCycle,
        R::DuplicateIdentity => P::DuplicateIdentity,
        R::DefaultSpace => P::DefaultSpace,
        R::UnsupportedValue => P::UnsupportedValue,
        R::Unplaced => P::Unplaced,
        R::ProfileDeletionInProgress => P::ProfileDeletionInProgress,
        R::PinScopeMigrationPending => P::PinScopeMigrationPending,
        R::PinIdentityDivergent => P::PinIdentityDivergent,
        R::SyncStateUnsupported => P::SyncStateUnsupported,
    }
}

/// A refusal's reason by its stable code, which the schema's numbers repeat
/// (ABI 1.69); `host::convert_tests` checks every name.
fn refusal_reason(reason: migration::RefusalReason) -> pb::MigrationRefusalReason {
    u64::try_from(reason.code())
        .ok()
        .and_then(pb::MigrationRefusalReason::from_number)
        .unwrap_or_default()
}

/// A refused record's kind by its stable code (ABI 1.69).
fn refused_record_kind(kind: migration::RefusedRecordKind) -> pb::MigrationRecordKind {
    u64::try_from(kind.code())
        .ok()
        .and_then(pb::MigrationRecordKind::from_number)
        .unwrap_or_default()
}

fn migration_answer(answer: &MigrationAnswer) -> pb::MigrationAnswer {
    pb::MigrationAnswer {
        outcome: match answer.outcome {
            MigrationOutcome::Done => pb::MigrationOutcome::Done,
            MigrationOutcome::Refused(refusal) => match refusal {
                migration::Refusal::EmptyAccount => pb::MigrationOutcome::EmptyAccount,
                migration::Refusal::AlreadyCore => pb::MigrationOutcome::AlreadyCore,
                migration::Refusal::SourceMismatch => pb::MigrationOutcome::SourceMismatch,
                migration::Refusal::AttemptInProgress => pb::MigrationOutcome::AttemptInProgress,
                migration::Refusal::Stale => pb::MigrationOutcome::Stale,
                migration::Refusal::ExportMismatch => pb::MigrationOutcome::ExportMismatch,
                migration::Refusal::WrongStage => pb::MigrationOutcome::WrongStage,
                migration::Refusal::ExportIncomplete => pb::MigrationOutcome::ExportIncomplete,
                migration::Refusal::BuildIncomplete => pb::MigrationOutcome::BuildIncomplete,
                migration::Refusal::VerificationMismatch => {
                    pb::MigrationOutcome::VerificationMismatch
                }
            },
            MigrationOutcome::Invalid => pb::MigrationOutcome::Invalid,
            MigrationOutcome::RecoveryRequired => pb::MigrationOutcome::RecoveryRequired,
            MigrationOutcome::InvalidExport(_) => pb::MigrationOutcome::InvalidExport,
            MigrationOutcome::StagingCorrupt => pb::MigrationOutcome::StagingCorrupt,
            MigrationOutcome::TargetFailed => pb::MigrationOutcome::TargetFailed,
            MigrationOutcome::VerificationFailed => pb::MigrationOutcome::VerificationFailed,
            MigrationOutcome::TargetNotMountable(_) => pb::MigrationOutcome::TargetNotMountable,
            MigrationOutcome::Failed => pb::MigrationOutcome::Failed,
        },
        status: answer.status.as_ref().map(migration_status),
        problem: match answer.outcome {
            MigrationOutcome::InvalidExport(invalid) => export_problem(invalid),
            _ => pb::LegacyExportProblem::Unspecified,
        },
        mismatches: answer
            .mismatches
            .iter()
            .map(|m| pb::MigrationMismatch {
                entity: m.entity.clone(),
                property: m.property.clone(),
                count: m.count,
            })
            .collect(),
        mount_refusal: match answer.outcome {
            MigrationOutcome::TargetNotMountable(class) => match class {
                migration::MountRefusal::InvalidData => pb::MigrationMountRefusal::InvalidData,
                migration::MountRefusal::UnsupportedState => {
                    pb::MigrationMountRefusal::UnsupportedState
                }
                migration::MountRefusal::Other => pb::MigrationMountRefusal::Other,
            },
            _ => pb::MigrationMountRefusal::Unspecified,
        },
    }
}

fn export_problem(invalid: phi_core::legacy_export::Invalid) -> pb::LegacyExportProblem {
    use pb::LegacyExportProblem as P;
    use phi_core::legacy_export::Invalid as I;
    match invalid {
        I::Encoding => P::Encoding,
        I::Format => P::Format,
        I::UnsupportedSource => P::UnsupportedSource,
        I::Bounds => P::Bounds,
        I::Counts => P::Counts,
        I::Files => P::Files,
        I::Defaults => P::Defaults,
        I::Entry => P::Entry,
        I::Digest => P::Digest,
        I::Order => P::Order,
        I::Handle => P::Handle,
        I::Kind => P::Kind,
        I::Extension => P::Extension,
        I::FilePart => P::FilePart,
        I::Secret => P::Secret,
        I::UnlistedDefault => P::UnlistedDefault,
        I::Total => P::Total,
    }
}

/// A 32-byte digest member.
fn digest(bytes: &[u8]) -> Result<[u8; 32], Refusal> {
    bytes.try_into().map_err(|_| Refusal::Invalid)
}
fn identifier(bytes: &[u8]) -> Result<[u8; 16], Refusal> {
    bytes.try_into().map_err(|_| Refusal::Invalid)
}

/// The user's choices for a pairing. An entry without a target, an empty
/// identifier and a second entry for the same Profile or Space are refused:
/// what a choice means is never guessed. Whether the choices are a plan is
/// the Store's to say.
fn pairing_choices(choices: pb::PairingChoices) -> Result<PairingChoices, Refusal> {
    let account_profile = |id: String| ProfileUuid::new(id).map_err(|_| Refusal::Invalid);
    let mut chosen = PairingChoices::default();
    for choice in choices.profiles {
        let target = match choice.target.ok_or(Refusal::Invalid)? {
            pb::PairingProfileChoiceTarget::AccountProfile(id) => {
                ProfileChoice::Remote(account_profile(id)?)
            }
            pb::PairingProfileChoiceTarget::RegisterNew(_) => ProfileChoice::RegisterNew,
        };
        if chosen
            .profiles
            .insert(local_profile(choice.profile)?, target)
            .is_some()
        {
            return Err(Refusal::Invalid);
        }
    }
    for choice in choices.account_profiles {
        if chosen
            .account_profiles
            .insert(
                account_profile(choice.account_profile)?,
                local_profile(choice.adopted_by)?,
            )
            .is_some()
        {
            return Err(Refusal::Invalid);
        }
    }
    for id in choices.create {
        let id = account_profile(id)?;
        if chosen.account_profiles.contains_key(&id) || !chosen.create.insert(id) {
            return Err(Refusal::Invalid);
        }
    }
    chosen.new_profile_name = device_label(choices.new_profile_name)?;
    for choice in choices.spaces {
        let target = match choice.target.ok_or(Refusal::Invalid)? {
            pb::PairingSpaceChoiceTarget::AccountSpace(id) => {
                SpaceChoice::Existing(SpaceUuid::new(id).map_err(|_| Refusal::Invalid)?)
            }
            pb::PairingSpaceChoiceTarget::AddAsNew(_) => SpaceChoice::AddAsNew,
        };
        if chosen
            .spaces
            .insert(local_space(choice.space)?, target)
            .is_some()
        {
            return Err(Refusal::Invalid);
        }
    }
    Ok(chosen)
}

/// The bound of a device's name and platform, which the Store's registration
/// holds too: a text that it would refuse never reaches the mailbox.
const MAX_DEVICE_LABEL_BYTES: usize = 4096;

fn device_label(text: String) -> Result<String, Refusal> {
    if text.len() > MAX_DEVICE_LABEL_BYTES || text.contains('\0') {
        return Err(Refusal::Invalid);
    }
    Ok(text)
}

/// The work of a `Submission` that travels with a secret beside it: the
/// recovery code that the user typed, to confirm new keys or to join an
/// account. The secret is no member of any message. A submission of another
/// kind is refused, and so is a code that is no text.
pub fn secret_submission(bytes: &[u8], secret: &[u8]) -> Result<Work, Refusal> {
    match pb::Submission::decode(bytes)?
        .work
        .ok_or(Refusal::Invalid)?
    {
        pb::SubmissionWork::ConfirmRecovery(confirm) => Ok(Work::ConfirmRecovery {
            store: StoreId::from_bytes(identifier(&confirm.store)?),
            code: SecretText::from_utf8(secret).map_err(|_| Refusal::Invalid)?,
        }),
        pb::SubmissionWork::JoinWithRecovery(join) => Ok(Work::JoinWithRecovery {
            store: StoreId::from_bytes(identifier(&join.store)?),
            name: device_label(join.name)?,
            platform: device_label(join.platform)?,
            code: SecretText::from_utf8(secret).map_err(|_| Refusal::Invalid)?,
        }),
        _ => Err(Refusal::Invalid),
    }
}

pub fn submission(bytes: &[u8]) -> Result<Work, Refusal> {
    match pb::Submission::decode(bytes)?
        .work
        .ok_or(Refusal::Invalid)?
    {
        pb::SubmissionWork::Execute(execute) => {
            let command = command(
                execute
                    .command
                    .and_then(|command| command.kind)
                    .ok_or(Refusal::Invalid)?,
            )?;
            Ok(Work::Execute(Box::new(Request {
                operation: OperationId::from_bytes(identifier(&execute.operation)?),
                store: StoreId::from_bytes(identifier(&execute.store)?),
                expected_revision: execute
                    .expected_revision
                    .map(|revision| StoreRevision::new(revision).map_err(|_| Refusal::Invalid))
                    .transpose()?,
                command,
            })))
        }
        pb::SubmissionWork::Receipt(query) => Ok(Work::Receipt(OperationId::from_bytes(
            identifier(&query.operation)?,
        ))),
        pb::SubmissionWork::Read(read) => Ok(Work::Read(match read.family {
            pb::Family::Unspecified => return Err(Refusal::Invalid),
            pb::Family::Profiles => Family::Profiles,
            pb::Family::Spaces => Family::Spaces,
            pb::Family::Pins => Family::Pins,
            pb::Family::Bookmarks => Family::Bookmarks,
            pb::Family::Rules => Family::Rules,
            pb::Family::Settings => Family::Settings,
        })),
        pb::SubmissionWork::DeleteSpace(delete) => Ok(Work::DeleteSpace {
            operation: OperationId::from_bytes(identifier(&delete.operation)?),
            store: StoreId::from_bytes(identifier(&delete.store)?),
            space: local_space(delete.space)?,
        }),
        pb::SubmissionWork::UnlockSync(unlock) => Ok(Work::Unlock {
            store: StoreId::from_bytes(identifier(&unlock.store)?),
        }),
        pb::SubmissionWork::RequestSync(request) => Ok(Work::Sync {
            store: StoreId::from_bytes(identifier(&request.store)?),
            demand: match request.demand {
                pb::SyncDemand::Unspecified => return Err(Refusal::Invalid),
                pb::SyncDemand::User => SyncDemand::User,
                pb::SyncDemand::Foreground => SyncDemand::Foreground,
            },
        }),
        pb::SubmissionWork::CreateAccountKeys(create) => Ok(Work::CreateAccountKeys {
            store: StoreId::from_bytes(identifier(&create.store)?),
        }),
        // Its code travels beside the message: see `secret_submission`.
        pb::SubmissionWork::ConfirmRecovery(_) => Err(Refusal::Invalid),
        pb::SubmissionWork::RegisterDevice(register) => Ok(Work::RegisterDevice {
            store: StoreId::from_bytes(identifier(&register.store)?),
            name: device_label(register.name)?,
            platform: device_label(register.platform)?,
        }),
        pb::SubmissionWork::ListAccountDevices(list) => Ok(Work::ListDevices {
            store: StoreId::from_bytes(identifier(&list.store)?),
        }),
        pb::SubmissionWork::RemoveThisDevice(work) => Ok(Work::SyncCleanup {
            store: StoreId::from_bytes(identifier(&work.store)?),
            mode: CleanupMode::RemoveThisDevice,
        }),
        pb::SubmissionWork::ResetAccountSyncData(work) => Ok(Work::SyncCleanup {
            store: StoreId::from_bytes(identifier(&work.store)?),
            mode: CleanupMode::ResetAccountSyncData,
        }),
        pb::SubmissionWork::ReconfigureSync(work) => Ok(Work::SyncCleanup {
            store: StoreId::from_bytes(identifier(&work.store)?),
            mode: CleanupMode::Reconfigure,
        }),
        pb::SubmissionWork::DeleteAccountData(work) => Ok(Work::DeleteAccountData {
            store: StoreId::from_bytes(identifier(&work.store)?),
        }),
        pb::SubmissionWork::ReviewPairing(review) => Ok(Work::ReviewPairing {
            store: StoreId::from_bytes(identifier(&review.store)?),
        }),
        pb::SubmissionWork::ConfirmPairing(confirm) => {
            let pb::ConfirmPairing { store, choices } = *confirm;
            Ok(Work::ConfirmPairing {
                store: StoreId::from_bytes(identifier(&store)?),
                choices: choices.map(pairing_choices).transpose()?,
            })
        }
        // Its code travels beside the message: see `secret_submission`.
        pb::SubmissionWork::JoinWithRecovery(_) => Err(Refusal::Invalid),
        pb::SubmissionWork::CancelPairing(cancel) => Ok(Work::CancelPairing {
            store: StoreId::from_bytes(identifier(&cancel.store)?),
        }),
        pb::SubmissionWork::PreviewReplace(preview) => Ok(Work::PreviewReplace {
            store: StoreId::from_bytes(identifier(&preview.store)?),
        }),
        pb::SubmissionWork::ReplaceLocalData(replace) => {
            let named = replace.profiles.len();
            let profiles: std::collections::BTreeSet<_> = replace
                .profiles
                .iter()
                .cloned()
                .map(local_profile)
                .collect::<Result<_, _>>()?;
            // A Profile is named once.
            if profiles.len() != named {
                return Err(Refusal::Invalid);
            }
            Ok(Work::ReplaceLocalData {
                store: StoreId::from_bytes(identifier(&replace.store)?),
                operation: OperationId::from_bytes(identifier(&replace.operation)?),
                profiles,
            })
        }
        pb::SubmissionWork::InspectSetup(inspect) => Ok(Work::InspectSetup {
            store: StoreId::from_bytes(identifier(&inspect.store)?),
        }),
        pb::SubmissionWork::CancelJoin(cancel) => Ok(Work::CancelJoin {
            store: StoreId::from_bytes(identifier(&cancel.store)?),
        }),
        pb::SubmissionWork::JoinByApproval(join) => Ok(Work::JoinByApproval {
            store: StoreId::from_bytes(identifier(&join.store)?),
            name: device_label(join.name)?,
            platform: device_label(join.platform)?,
        }),
        pb::SubmissionWork::CheckJoinApproval(check) => Ok(Work::CheckJoinApproval {
            store: StoreId::from_bytes(identifier(&check.store)?),
        }),
        pb::SubmissionWork::ListJoinRequests(list) => Ok(Work::ListJoinRequests {
            store: StoreId::from_bytes(identifier(&list.store)?),
        }),
        pb::SubmissionWork::ApproveJoinRequest(approve) => Ok(Work::ApproveJoinRequest {
            store: StoreId::from_bytes(identifier(&approve.store)?),
            request_id: device_label(approve.request_id)?,
            code: device_label(approve.verification_code)?,
        }),
        pb::SubmissionWork::DenyJoinRequest(deny) => Ok(Work::DenyJoinRequest {
            store: StoreId::from_bytes(identifier(&deny.store)?),
            request_id: device_label(deny.request_id)?,
        }),
        pb::SubmissionWork::StartOver(ask) => Ok(Work::StartOver {
            store: StoreId::from_bytes(identifier(&ask.store)?),
            name: device_label(ask.name)?,
            platform: device_label(ask.platform)?,
        }),
        pb::SubmissionWork::ReadStartOver(read) => Ok(Work::ReadStartOver {
            store: StoreId::from_bytes(identifier(&read.store)?),
        }),
        pb::SubmissionWork::CancelStartOver(cancel) => Ok(Work::CancelStartOver {
            store: StoreId::from_bytes(identifier(&cancel.store)?),
        }),
        pb::SubmissionWork::FinishStartOver(finish) => Ok(Work::FinishStartOver {
            store: StoreId::from_bytes(identifier(&finish.store)?),
        }),
        pb::SubmissionWork::AddProfile(add) => {
            let pb::AddProfile {
                operation,
                store,
                name,
            } = *add;
            Ok(Work::AddProfile {
                operation: OperationId::from_bytes(identifier(&operation)?),
                store: StoreId::from_bytes(identifier(&store)?),
                name,
            })
        }
        pb::SubmissionWork::ListProfileAdditions(list) => Ok(Work::PendingProfileAdditions {
            store: StoreId::from_bytes(identifier(&list.store)?),
        }),
        pb::SubmissionWork::PreviewProfileDeletion(preview) => {
            let pb::PreviewProfileDeletion { store, profile } = *preview;
            Ok(Work::PreviewProfileDeletion {
                store: StoreId::from_bytes(identifier(&store)?),
                profile: local_profile(profile)?,
            })
        }
        pb::SubmissionWork::DeleteLocalProfile(delete) => {
            let pb::DeleteLocalProfile {
                operation,
                store,
                profile,
                spaces,
            } = *delete;
            Ok(Work::DeleteLocalProfile {
                operation: OperationId::from_bytes(identifier(&operation)?),
                store: StoreId::from_bytes(identifier(&store)?),
                profile: local_profile(profile)?,
                spaces: spaces
                    .into_iter()
                    .map(local_space)
                    .collect::<Result<_, _>>()?,
            })
        }
        pb::SubmissionWork::CancelLocalProfileDeletion(cancel) => {
            let pb::CancelLocalProfileDeletion {
                operation,
                store,
                profile,
            } = *cancel;
            Ok(Work::CancelLocalProfileDeletion {
                operation: OperationId::from_bytes(identifier(&operation)?),
                store: StoreId::from_bytes(identifier(&store)?),
                profile: local_profile(profile)?,
            })
        }
        pb::SubmissionWork::MakeProfileDeviceOnly(make) => {
            let pb::MakeProfileDeviceOnly {
                store,
                profile,
                remove_from_account,
            } = *make;
            Ok(Work::MakeProfileDeviceOnly {
                store: StoreId::from_bytes(identifier(&store)?),
                profile: local_profile(profile)?,
                remove_from_account,
            })
        }
        pb::SubmissionWork::TransferGuest(transfer) => guest_transfer_work(*transfer),
        pb::SubmissionWork::GuestTransferStatus(status) => Ok(Work::GuestTransferStatus {
            store: StoreId::from_bytes(identifier(&status.store)?),
            transfer: OperationId::from_bytes(identifier(&status.transfer)?),
        }),
        pb::SubmissionWork::ReadGuestTransferMappings(read) => Ok(Work::GuestTransferMappings {
            store: StoreId::from_bytes(identifier(&read.store)?),
            transfer: OperationId::from_bytes(identifier(&read.transfer)?),
            offset: read.offset,
            limit: read.limit,
        }),
        pb::SubmissionWork::FinishGuestTransfer(finish) => Ok(Work::FinishGuestTransfer {
            store: StoreId::from_bytes(identifier(&finish.store)?),
            transfer: OperationId::from_bytes(identifier(&finish.transfer)?),
        }),
        pb::SubmissionWork::Migration(request) => migration_work(*request),
        pb::SubmissionWork::ListProfileDeletions(list) => Ok(Work::ListProfileDeletions {
            store: StoreId::from_bytes(identifier(&list.store)?),
        }),
        pb::SubmissionWork::ReadHeldInput(read) => Ok(Work::ReadHeldInput {
            store: StoreId::from_bytes(identifier(&read.store)?),
        }),
        pb::SubmissionWork::ReadPinRepairCases(read) => Ok(Work::ReadPinRepairCases {
            store: StoreId::from_bytes(identifier(&read.store)?),
        }),
        pb::SubmissionWork::PreviewBookmarkDeletion(preview) => {
            let deletion = preview.deletion.ok_or(Refusal::Invalid)?;
            Ok(Work::PreviewBookmarkDeletion {
                store: StoreId::from_bytes(identifier(&preview.store)?),
                request: DeleteRequest {
                    selection: selected(deletion.ids)?,
                    owner: owner(deletion.owner)?,
                },
            })
        }
        pb::SubmissionWork::ReadBookmarkDeletionWarnings(read) => {
            let after = match read.after {
                None => None,
                Some(cursor) if cursor.revision < 0 => return Err(Refusal::Invalid),
                Some(cursor) => Some(phi_store::data::sync::BookmarkDeletionWarningCursor::new(
                    cursor.revision,
                    phi_core::ids::BatchId::from_bytes(identifier(&cursor.batch)?),
                )),
            };
            Ok(Work::ReadBookmarkDeletionWarnings {
                store: StoreId::from_bytes(identifier(&read.store)?),
                after,
            })
        }
        pb::SubmissionWork::MarkRowSeen(seen) => {
            let pb::MarkRowSeen {
                store,
                row,
                seen_ms,
            } = *seen;
            Ok(Work::MarkRowSeen {
                store: StoreId::from_bytes(identifier(&store)?),
                row: LocalTabId::new(row).map_err(|_| Refusal::Invalid)?,
                seen_ms,
            })
        }
        pb::SubmissionWork::SetPinIcon(set) => {
            let pb::SetPinIcon { store, pin, icon } = *set;
            if icon
                .as_deref()
                .is_some_and(|icon| !phi_store::data::pin_icon::valid_pin_icon(icon))
            {
                return Err(Refusal::Invalid);
            }
            Ok(Work::SetPinIcon {
                store: StoreId::from_bytes(identifier(&store)?),
                pin: LocalTabId::new(pin).map_err(|_| Refusal::Invalid)?,
                icon,
            })
        }
        pb::SubmissionWork::SetRowIcons(set) => {
            use phi_store::data::row_icons::Icons;
            let pb::SetRowIcons { store, row, icons } = *set;
            let icons = match icons.ok_or(Refusal::Invalid)? {
                pb::SetRowIconsIcons::Folder(folder) => Icons::Folder {
                    icon: folder.icon,
                    color: folder.color,
                },
                pb::SetRowIconsIcons::Bookmark(bookmark) => Icons::Bookmark {
                    panes: bookmark
                        .panes
                        .into_iter()
                        .map(|icon| Some(icon).filter(|icon| !icon.is_empty()))
                        .collect(),
                    split: bookmark.split,
                },
                pb::SetRowIconsIcons::PinSplit(split) => Icons::PinSplit(split.icon),
            };
            if !icons.valid() {
                return Err(Refusal::Invalid);
            }
            Ok(Work::SetRowIcons {
                store: StoreId::from_bytes(identifier(&store)?),
                row: LocalTabId::new(row).map_err(|_| Refusal::Invalid)?,
                icons,
            })
        }
        pb::SubmissionWork::SetRowImages(set) => {
            use phi_store::data::images::{ImageWrite, MAX_IMAGE_WRITES};
            let pb::SetRowImages { store, writes } = *set;
            if writes.is_empty() || writes.len() > MAX_IMAGE_WRITES {
                return Err(Refusal::Invalid);
            }
            Ok(Work::SetRowImages {
                store: StoreId::from_bytes(identifier(&store)?),
                writes: writes
                    .into_iter()
                    .map(|write| {
                        Ok(ImageWrite {
                            row: LocalTabId::new(write.row).map_err(|_| Refusal::Invalid)?,
                            pane: write.pane,
                            image: match write.change.ok_or(Refusal::Invalid)? {
                                pb::RowImageWriteChange::Image(image) => Some(asset(*image)?),
                                pb::RowImageWriteChange::Clear(_) => None,
                            },
                            only_if_missing: write.only_if_missing,
                            expected_url: write.expected_url,
                        })
                    })
                    .collect::<Result<_, Refusal>>()?,
            })
        }
        pb::SubmissionWork::ReadRowImages(read) => {
            let pb::ReadRowImages { store, rows } = *read;
            if rows.is_empty() || rows.len() > phi_store::data::images::MAX_IMAGE_ROWS {
                return Err(Refusal::Invalid);
            }
            Ok(Work::ReadRowImages {
                store: StoreId::from_bytes(identifier(&store)?),
                rows: rows
                    .into_iter()
                    .map(|row| LocalTabId::new(row).map_err(|_| Refusal::Invalid))
                    .collect::<Result<_, _>>()?,
            })
        }
        pb::SubmissionWork::ReadPinIdChanges(read) => Ok(Work::PinIdChanges(
            OperationId::from_bytes(identifier(&read.operation)?),
        )),
        pb::SubmissionWork::ReadLastPinScopeConversion(read) => Ok(Work::LastPinScopeConversion {
            store: StoreId::from_bytes(identifier(&read.store)?),
        }),
        pb::SubmissionWork::FollowNativeProfiles(follow) => Ok(Work::FollowNativeProfiles {
            store: StoreId::from_bytes(identifier(&follow.store)?),
        }),
        pb::SubmissionWork::ReadChromiumPassphrase(read) => {
            let pb::ReadChromiumPassphrase { store, profile } = *read;
            Ok(Work::ChromiumPassphrase {
                store: StoreId::from_bytes(identifier(&store)?),
                profile: local_profile(profile)?,
            })
        }
        pb::SubmissionWork::RenameLocalProfile(rename) => {
            let pb::RenameLocalProfile {
                operation,
                store,
                profile,
                name,
            } = *rename;
            Ok(Work::RenameLocalProfile {
                operation: OperationId::from_bytes(identifier(&operation)?),
                store: StoreId::from_bytes(identifier(&store)?),
                profile: local_profile(profile)?,
                name,
            })
        }
        pb::SubmissionWork::StreamBytes(bytes) => {
            let pb::StreamBytes {
                store,
                stream,
                data,
            } = *bytes;
            // A larger read is split by the host; an empty one says nothing.
            if data.is_empty() || data.len() > invalidation::MAX_CHUNK_BYTES {
                return Err(Refusal::Invalid);
            }
            Ok(Work::StreamBytes {
                store: StoreId::from_bytes(identifier(&store)?),
                stream: stream_token(stream)?,
                data,
            })
        }
        pb::SubmissionWork::StreamEnded(ended) => Ok(Work::StreamEnded {
            store: StoreId::from_bytes(identifier(&ended.store)?),
            stream: stream_token(ended.stream)?,
        }),
        pb::SubmissionWork::EvaluatePairing(evaluate) => {
            let pb::EvaluatePairing { store, choices } = *evaluate;
            Ok(Work::EvaluatePairing {
                store: StoreId::from_bytes(identifier(&store)?),
                // Choices that are absent are empty choices here: nothing is
                // confirmed, so there is no proposal to stand in for them.
                choices: pairing_choices(choices.unwrap_or_default())?,
            })
        }
    }
}

/// The answer of the host to an effect. An unset member, a token without a
/// mount or a serial, an unspecified outcome, an HTTP status outside 100 to
/// 599 and a native Profile without a valid ID are refused here.
pub fn effect_completion(bytes: &[u8]) -> Result<(EffectToken, EffectResult), Refusal> {
    let completion = pb::EffectCompletion::decode(bytes)?;
    let token = completion.token.ok_or(Refusal::Invalid)?;
    if token.mount == 0 || token.serial == 0 {
        return Err(Refusal::Invalid);
    }
    let result = match completion.result.ok_or(Refusal::Invalid)? {
        pb::EffectCompletionResult::SpaceObserved(observed) => {
            EffectResult::SpaceObserved(match observed.kind.ok_or(Refusal::Invalid)? {
                pb::SpaceObservedKind::Present(present) => space_deletion::Observation::Present {
                    local: local_space(present.space)?,
                    importing: present.importing,
                },
                pb::SpaceObservedKind::Unavailable(_) => space_deletion::Observation::Unavailable,
            })
        }
        pb::EffectCompletionResult::SpaceHidden(hidden) => {
            EffectResult::SpaceHidden(match hidden.outcome {
                pb::SpaceHideOutcome::Unspecified => return Err(Refusal::Invalid),
                pb::SpaceHideOutcome::Hidden => space_deletion::Outcome::Hidden,
                pb::SpaceHideOutcome::NotHidden => space_deletion::Outcome::NotHidden,
                pb::SpaceHideOutcome::Unknown => space_deletion::Outcome::Unknown,
            })
        }
        pb::EffectCompletionResult::DeviceKeyMissing(_) => EffectResult::DeviceKeyMissing,
        pb::EffectCompletionResult::DeviceKeyUnavailable(_) => EffectResult::DeviceKeyUnavailable,
        pb::EffectCompletionResult::Http(answer) => {
            EffectResult::Http(match answer.kind.ok_or(Refusal::Invalid)? {
                pb::HttpAnswerKind::Response(response) => {
                    // More header fields than the Store reads are no answer.
                    // The Store counts the name of a field with its value.
                    let fields = response.date.len() + response.retry_after.len();
                    let bytes = |values: &[String], name: &str| {
                        values
                            .iter()
                            .map(|value| name.len() + value.len())
                            .sum::<usize>()
                    };
                    if fields > transport::MAX_HEADER_FIELDS
                        || bytes(&response.date, crate::DATE)
                            + bytes(&response.retry_after, crate::RETRY_AFTER)
                            > transport::MAX_HEADER_BYTES
                    {
                        return Err(Refusal::Invalid);
                    }
                    HttpAnswer::Response {
                        status: u16::try_from(response.status)
                            .ok()
                            .filter(|status| (100..=599).contains(status))
                            .ok_or(Refusal::Invalid)?,
                        body: response.body,
                        date: response.date,
                        retry_after: response.retry_after,
                    }
                }
                pb::HttpAnswerKind::NoResponse(_) => HttpAnswer::NoResponse,
            })
        }
        pb::EffectCompletionResult::Profiles(list) => {
            EffectResult::Profiles(match list.kind.ok_or(Refusal::Invalid)? {
                pb::NativeProfileListKind::Observed(observed) => Some(
                    observed
                        .profiles
                        .into_iter()
                        .map(|profile| {
                            Ok(NativeProfileName {
                                id: local_profile(profile.id)?,
                                name: profile.name,
                                device_only: profile.device_only,
                            })
                        })
                        .collect::<Result<_, Refusal>>()?,
                ),
                pb::NativeProfileListKind::Unavailable(_) => None,
            })
        }
        pb::EffectCompletionResult::ProfileNames(checked) => {
            EffectResult::ProfileNames(match checked.kind.ok_or(Refusal::Invalid)? {
                pb::ProfileNamesCheckedKind::Checked(answers) => Some(ProfileNames {
                    native: answers
                        .profiles
                        .into_iter()
                        .map(|profile| {
                            Ok(NativeProfileName {
                                id: local_profile(profile.id)?,
                                name: profile.name,
                                device_only: profile.device_only,
                            })
                        })
                        .collect::<Result<_, Refusal>>()?,
                    refused: answers.refused,
                }),
                pb::ProfileNamesCheckedKind::Unavailable(_) => None,
            })
        }
        pb::EffectCompletionResult::ProfileCreation(creation) => {
            EffectResult::ProfileCreation(match creation.kind.ok_or(Refusal::Invalid)? {
                pb::ProfileCreationKind::Created(created) => {
                    let (local, incarnation) = made_profile(*created)?;
                    ProfileCreation::Created { local, incarnation }
                }
                pb::ProfileCreationKind::Gone(gone) => {
                    let (local, incarnation) = made_profile(*gone)?;
                    ProfileCreation::Gone { local, incarnation }
                }
                pb::ProfileCreationKind::NotCreated(_) => ProfileCreation::NotCreated,
                pb::ProfileCreationKind::Unresolved(_) => ProfileCreation::Unresolved,
            })
        }
        pb::EffectCompletionResult::ProfileNamesCompared(compared) => {
            EffectResult::ProfileNamesCompared(match compared.kind.ok_or(Refusal::Invalid)? {
                pb::ProfileNamesComparedKind::Compared(comparison) => Some(ProfileNamesCompared {
                    native: comparison
                        .profiles
                        .into_iter()
                        .map(|profile| {
                            Ok(NativeProfileName {
                                id: local_profile(profile.id)?,
                                name: profile.name,
                                device_only: profile.device_only,
                            })
                        })
                        .collect::<Result<_, Refusal>>()?,
                    same: comparison.same,
                }),
                pb::ProfileNamesComparedKind::Unavailable(_) => None,
            })
        }
        pb::EffectCompletionResult::ProfileRenamed(renamed) => {
            EffectResult::ProfileRenamed(match renamed.kind.ok_or(Refusal::Invalid)? {
                pb::ProfileRenamedKind::Renamed(profile) => ProfileRename::Renamed {
                    profile: local_profile(profile.profile)?,
                    name: profile.name,
                },
                pb::ProfileRenamedKind::NotRenamed(_) => ProfileRename::NotRenamed,
                pb::ProfileRenamedKind::Unresolved(_) => ProfileRename::Unresolved,
            })
        }
        pb::EffectCompletionResult::ProfileObserved(observed) => {
            EffectResult::ProfileObserved(match observed.kind.ok_or(Refusal::Invalid)? {
                pb::ProfileObservedKind::Present(present) => ProfileObservation::Present {
                    profile: local_profile(present.profile)?,
                    incarnation: incarnation(&present.incarnation)?,
                    importing: present.importing,
                    agent: present.agent,
                },
                pb::ProfileObservedKind::Absent(absent) => ProfileObservation::Absent {
                    profile: local_profile(absent.profile)?,
                    incarnation: incarnation(&absent.incarnation)?,
                },
                pb::ProfileObservedKind::Unavailable(_) => ProfileObservation::Unavailable,
            })
        }
        pb::EffectCompletionResult::ProfileDeleted(deleted) => {
            EffectResult::ProfileDeleted(match deleted.outcome {
                pb::ProfileDeletionOutcome::Unspecified => return Err(Refusal::Invalid),
                pb::ProfileDeletionOutcome::Deleted => NativeResult::Deleted,
                pb::ProfileDeletionOutcome::NotDeleted => NativeResult::NotDeleted,
                pb::ProfileDeletionOutcome::Unknown => NativeResult::Unknown,
            })
        }
        pb::EffectCompletionResult::StreamOpened(opened) => {
            EffectResult::StreamOpened(match opened.kind.ok_or(Refusal::Invalid)? {
                pb::StreamOpenedKind::Head(head) => {
                    // More header fields than the Store reads are no answer.
                    let fields = head.content_type.len() + head.date.len() + head.retry_after.len();
                    let bytes = |values: &[String], name: &str| {
                        values
                            .iter()
                            .map(|value| name.len() + value.len())
                            .sum::<usize>()
                    };
                    if fields > transport::MAX_HEADER_FIELDS
                        || bytes(&head.content_type, crate::CONTENT_TYPE)
                            + bytes(&head.date, crate::DATE)
                            + bytes(&head.retry_after, crate::RETRY_AFTER)
                            > transport::MAX_HEADER_BYTES
                    {
                        return Err(Refusal::Invalid);
                    }
                    Some(StreamHead {
                        status: u16::try_from(head.status)
                            .ok()
                            .filter(|status| (100..=599).contains(status))
                            .ok_or(Refusal::Invalid)?,
                        content_type: head.content_type,
                        date: head.date,
                        retry_after: head.retry_after,
                    })
                }
                pb::StreamOpenedKind::NoResponse(_) => None,
            })
        }
        pb::EffectCompletionResult::SyncQuiesced(quiesced) => {
            let pb::SyncQuiesced {
                quiesced,
                reference,
            } = *quiesced;
            EffectResult::SyncQuiesced(match quiesced {
                true => Some(reference),
                false if reference.is_empty() => None,
                false => return Err(Refusal::Invalid),
            })
        }
        pb::EffectCompletionResult::SyncArtifacts(state) => {
            let pb::SyncArtifactsState {
                available,
                reference,
                enrollment_epoch,
                retired_revision,
                manifest_version,
                barrier_intact,
                receipt,
                removed,
            } = *state;
            EffectResult::SyncArtifacts(match available {
                true => Some(SyncArtifactsState {
                    reference,
                    epoch: enrollment_epoch,
                    retired_revision,
                    manifest_version: u16::try_from(manifest_version)
                        .map_err(|_| Refusal::Invalid)?,
                    barrier_intact,
                    receipt,
                    // Only values of the allowlist: the codec refuses a value
                    // that the schema does not name, and this refuses the
                    // unnamed default.
                    removed: removed
                        .into_iter()
                        .map(|entry| sync_artifact(entry.artifact))
                        .collect::<Result<_, _>>()?,
                }),
                false => None,
            })
        }
        pb::EffectCompletionResult::DeviceKeyRotation(state) => {
            let pb::DeviceKeyRotationState {
                result,
                has_current,
                current,
                reference,
                expected_old,
                candidate,
                old_retired,
            } = *state;
            let key = |bytes: &[u8]| {
                phi_core::keys::DevicePublicKey::from_bytes(bytes).map_err(|_| Refusal::Invalid)
            };
            let current = match has_current {
                true => Some(key(&current)?),
                false if current.is_empty() => None,
                false => return Err(Refusal::Invalid),
            };
            EffectResult::DeviceKeyRotation(match result {
                pb::DeviceKeyRotationResult::Unspecified => return Err(Refusal::Invalid),
                pb::DeviceKeyRotationResult::Unavailable => RotationState::Unavailable,
                pb::DeviceKeyRotationResult::Absent => RotationState::Absent { current },
                pb::DeviceKeyRotationResult::Present => RotationState::Present {
                    reference,
                    expected_old: key(&expected_old)?,
                    candidate: key(&candidate)?,
                    current,
                    old_retired,
                },
            })
        }
        pb::EffectCompletionResult::DeviceKeyRemoval(state) => {
            let pb::DeviceKeyRemovalState {
                available,
                reference,
                account_item_absent,
                absent_references,
            } = *state;
            EffectResult::DeviceKeyRemoval(match available {
                true => Some(DeviceKeyRemovalState {
                    reference,
                    account_item_absent,
                    absent_references,
                }),
                // Unavailable carries nothing else.
                false
                    if reference.is_empty()
                        && !account_item_absent
                        && absent_references.is_empty() =>
                {
                    None
                }
                false => return Err(Refusal::Invalid),
            })
        }
        pb::EffectCompletionResult::AccountDataRemoval(removal) => {
            let pb::AccountDataRemoval {
                accepted,
                reference,
            } = *removal;
            EffectResult::AccountDataRemoval(match accepted {
                true => Some(reference),
                false if reference.is_empty() => None,
                false => return Err(Refusal::Invalid),
            })
        }
    };
    Ok((
        EffectToken {
            mount: token.mount,
            serial: token.serial,
        },
        result,
    ))
}

/// The Profile that a creation made, as the host names it.
fn made_profile(made: pb::ProfileCreated) -> Result<(LocalProfileId, [u8; 32]), Refusal> {
    Ok((
        local_profile(made.profile)?,
        incarnation(&made.incarnation)?,
    ))
}

/// The token of the effect that opened a stream. A token without a mount or a
/// serial names none.
fn stream_token(token: Option<pb::EffectToken>) -> Result<EffectToken, Refusal> {
    let token = token.ok_or(Refusal::Invalid)?;
    if token.mount == 0 || token.serial == 0 {
        return Err(Refusal::Invalid);
    }
    Ok(EffectToken {
        mount: token.mount,
        serial: token.serial,
    })
}

/// An incarnation of another length names no Profile.
fn incarnation(bytes: &[u8]) -> Result<[u8; 32], Refusal> {
    bytes.try_into().map_err(|_| Refusal::Invalid)
}

/// One value of the version-1 allowlist of a host's sync artifacts.
fn sync_artifact(value: pb::SyncArtifact) -> Result<SyncArtifact, Refusal> {
    use pb::SyncArtifact as Value;
    Ok(match value {
        Value::Unspecified => return Err(Refusal::Invalid),
        Value::Enrollment => SyncArtifact::Enrollment,
        Value::ResolvedKeys => SyncArtifact::ResolvedKeys,
        Value::RegistrationEnvelopes => SyncArtifact::RegistrationEnvelopes,
        Value::Mappings => SyncArtifact::Mappings,
        Value::OwnedCursors => SyncArtifact::OwnedCursors,
        Value::EngineState => SyncArtifact::EngineState,
        Value::SettingSidecars => SyncArtifact::SettingSidecars,
        Value::DefaultSpaceMirror => SyncArtifact::DefaultSpaceMirror,
        Value::SpaceState => SyncArtifact::SpaceState,
        Value::ProfileDeletionIntents => SyncArtifact::ProfileDeletionIntents,
        Value::LegacyMarker => SyncArtifact::LegacyMarker,
    })
}

fn sync_artifact_value(artifact: SyncArtifact) -> pb::SyncArtifact {
    use pb::SyncArtifact as Value;
    match artifact {
        SyncArtifact::Enrollment => Value::Enrollment,
        SyncArtifact::ResolvedKeys => Value::ResolvedKeys,
        SyncArtifact::RegistrationEnvelopes => Value::RegistrationEnvelopes,
        SyncArtifact::Mappings => Value::Mappings,
        SyncArtifact::OwnedCursors => Value::OwnedCursors,
        SyncArtifact::EngineState => Value::EngineState,
        SyncArtifact::SettingSidecars => Value::SettingSidecars,
        SyncArtifact::DefaultSpaceMirror => Value::DefaultSpaceMirror,
        SyncArtifact::SpaceState => Value::SpaceState,
        SyncArtifact::ProfileDeletionIntents => Value::ProfileDeletionIntents,
        SyncArtifact::LegacyMarker => Value::LegacyMarker,
    }
}

/// A refusal of the user's deletion of a Profile, with the Space that
/// `SPACE_NOT_DELETABLE` names; unspecified for none.
/// The answer to [`Work::MakeProfileDeviceOnly`] (ABI 1.71).
fn profile_device_only_message(
    outcome: phi_store::data::profile_deletion::removal::Outcome,
) -> pb::ProfileDeviceOnly {
    use pb::{ProfileDeviceOnlyOutcome as O, ProfileDeviceOnlyRefusal as R};
    use phi_store::data::profile_deletion::removal::{Outcome, Refusal};
    let mut answer = pb::ProfileDeviceOnly::default();
    match outcome {
        Outcome::Already => answer.outcome = O::Already,
        Outcome::Marked(revision) => {
            answer.outcome = O::Marked;
            answer.revision = revision.get();
        }
        Outcome::Removed(revision) => {
            answer.outcome = O::Removed;
            answer.revision = revision.get();
        }
        Outcome::Refused(refusal) => {
            answer.outcome = O::Refused;
            answer.refusal = match refusal {
                Refusal::NotFound => R::NotFound,
                Refusal::Absent => R::Absent,
                Refusal::DefaultProfile => R::DefaultProfile,
                Refusal::DeletionOpen => R::DeletionOpen,
                Refusal::CleanupPending => R::CleanupPending,
                Refusal::SetupOpen => R::SetupOpen,
                Refusal::RenameOpen => R::RenameOpen,
                Refusal::NotEnrolled => R::NotEnrolled,
                Refusal::SyncPending => R::SyncPending,
                Refusal::InUse => R::InUse,
                Refusal::InAccount => R::InAccount,
            };
        }
    }
    answer
}
fn profile_deletion_refusal(refusal: Option<&UserRefusal>) -> (pb::ProfileDeletionRefusal, String) {
    use pb::ProfileDeletionRefusal as R;
    let Some(refusal) = refusal else {
        return (R::Unspecified, String::new());
    };
    let reason = match refusal {
        UserRefusal::NotFound => R::NotFound,
        UserRefusal::Absent => R::Absent,
        UserRefusal::DeletionOpen => R::DeletionOpen,
        UserRefusal::DefaultProfile => R::DefaultProfile,
        UserRefusal::LastProfile => R::LastProfile,
        UserRefusal::NoOtherSpace => R::NoOtherSpace,
        UserRefusal::CleanupPending => R::CleanupPending,
        UserRefusal::SetupOpen => R::SetupOpen,
        UserRefusal::RenameOpen => R::RenameOpen,
        UserRefusal::NotEnrolled => R::NotEnrolled,
        UserRefusal::SpaceNotDeletable(space) => {
            return (R::SpaceNotDeletable, space.as_str().to_owned());
        }
        UserRefusal::SyncPending => R::SyncPending,
        UserRefusal::SpacesChanged => R::SpacesChanged,
        UserRefusal::Importing => R::Importing,
        UserRefusal::AgentRunning => R::AgentRunning,
    };
    (reason, String::new())
}

fn open_profile_deletion(open: OpenDeletion) -> pb::OpenProfileDeletion {
    use pb::OpenProfileDeletionStage as Stage;
    pb::OpenProfileDeletion {
        profile: open.profile.as_str().to_owned(),
        operation: open
            .operation
            .map(|operation| operation.as_bytes().to_vec())
            .unwrap_or_default(),
        stage: match open.stage {
            OpenStage::Spaces => Stage::Spaces,
            OpenStage::Prepared => Stage::Prepared,
            OpenStage::Dispatched => Stage::Dispatched,
        },
        spaces_left: open.spaces_left,
        spaces_deleted: open.spaces_deleted,
    }
}

fn local_profile(id: String) -> Result<LocalProfileId, Refusal> {
    LocalProfileId::new(id).map_err(|_| Refusal::Invalid)
}
fn local_space(id: String) -> Result<LocalSpaceId, Refusal> {
    LocalSpaceId::new(id).map_err(|_| Refusal::Invalid)
}
fn local_tab(id: String) -> Result<LocalTabId, Refusal> {
    LocalTabId::new(id).map_err(|_| Refusal::Invalid)
}
fn local_tabs(ids: Vec<String>) -> Result<Vec<LocalTabId>, Refusal> {
    ids.into_iter().map(local_tab).collect()
}
/// A strict move and a deletion name at least one row.
fn selected(ids: Vec<String>) -> Result<Selection, Refusal> {
    Selection::new(local_tabs(ids)?).map_err(|_| Refusal::Invalid)
}
fn space_ref(space: pb::SpaceRef) -> Result<SpaceRef, Refusal> {
    Ok(match space.kind.ok_or(Refusal::Invalid)? {
        pb::SpaceRefKind::DefaultSpace(_) => SpaceRef::Default,
        pb::SpaceRefKind::Space(id) => SpaceRef::Space(local_space(id)?),
    })
}
fn owner(owner: Option<pb::SpaceOwner>) -> Result<Owner, Refusal> {
    let owner = owner.ok_or(Refusal::Invalid)?;
    Ok(Owner {
        profile: local_profile(owner.profile)?,
        space: space_ref(owner.space.ok_or(Refusal::Invalid)?)?,
    })
}
/// The parent is always stated. An unset parent is refused and never read as
/// the root.
fn destination(destination: Option<pb::BookmarkDestination>) -> Result<Destination, Refusal> {
    let destination = destination.ok_or(Refusal::Invalid)?;
    Ok(Destination {
        owner: owner(destination.owner)?,
        parent: match destination.parent.ok_or(Refusal::Invalid)? {
            pb::BookmarkDestinationParent::UseRoot(_) => Parent::UseRoot,
            pb::BookmarkDestinationParent::Folder(id) => Parent::Explicit(local_tab(id)?),
        },
    })
}
fn empty_title(value: pb::EmptyTitle) -> Result<EmptyTitle, Refusal> {
    match value {
        pb::EmptyTitle::Unspecified => Err(Refusal::Invalid),
        pb::EmptyTitle::UseUrl => Ok(EmptyTitle::UseUrl),
        pb::EmptyTitle::Preserve => Ok(EmptyTitle::Preserve),
    }
}
fn url(input: pb::UrlInput) -> Result<UrlInput, Refusal> {
    Ok(match input.kind.ok_or(Refusal::Invalid)? {
        pb::UrlInputKind::UserText(text) => UrlInput::UserText(text),
        pb::UrlInputKind::Serialized(text) => UrlInput::Serialized(text),
    })
}
/// The Store checks the pixel count of a BGRA image and records a rejection.
fn asset(asset: pb::LocalAsset) -> Result<LocalAsset, Refusal> {
    Ok(match asset.kind.ok_or(Refusal::Invalid)? {
        pb::LocalAssetKind::Encoded(bytes) => LocalAsset::Encoded(bytes),
        pb::LocalAssetKind::Bgra(image) => LocalAsset::Bgra {
            bytes: image.pixels,
            width: image.width,
            height: image.height,
        },
    })
}
fn asset_message(asset: LocalAsset) -> pb::LocalAsset {
    pb::LocalAsset {
        kind: Some(match asset {
            LocalAsset::Encoded(bytes) => pb::LocalAssetKind::Encoded(bytes),
            LocalAsset::Bgra {
                bytes,
                width,
                height,
            } => pb::LocalAssetKind::Bgra(Box::new(pb::BgraImage {
                pixels: bytes,
                width,
                height,
            })),
        }),
    }
}
/// Panes 3 and 4 of a bookmark, in pane order. Their number and their
/// relation to the second pane are the Store's to check (`InvalidState`), so
/// a request with too many panes keeps its rejection receipt; only a pane
/// without a URL is malformed here.
fn extra_panes(panes: Vec<pb::ExtraPane>) -> Result<Vec<ExtraPane>, Refusal> {
    panes
        .into_iter()
        .map(|pane| {
            Ok(ExtraPane {
                url: url(pane.url.ok_or(Refusal::Invalid)?)?,
                title: pane.title,
            })
        })
        .collect()
}
fn text_patch(patch: Option<pb::TextPatch>) -> Result<Patch<String>, Refusal> {
    let Some(patch) = patch else {
        return Ok(Patch::Keep);
    };
    Ok(match patch.kind.ok_or(Refusal::Invalid)? {
        pb::TextPatchKind::Clear(_) => Patch::Clear,
        pb::TextPatchKind::Set(text) => Patch::Set(text),
    })
}
fn url_patch(patch: Option<pb::UrlPatch>) -> Result<Patch<UrlInput>, Refusal> {
    let Some(patch) = patch else {
        return Ok(Patch::Keep);
    };
    Ok(match patch.kind.ok_or(Refusal::Invalid)? {
        pb::UrlPatchKind::Clear(_) => Patch::Clear,
        pb::UrlPatchKind::Set(input) => Patch::Set(url(*input)?),
    })
}
fn asset_patch(patch: Option<pb::AssetPatch>) -> Result<Patch<LocalAsset>, Refusal> {
    let Some(patch) = patch else {
        return Ok(Patch::Keep);
    };
    Ok(match patch.kind.ok_or(Refusal::Invalid)? {
        pb::AssetPatchKind::Clear(_) => Patch::Clear,
        pb::AssetPatchKind::Set(image) => Patch::Set(asset(*image)?),
    })
}
fn generation(value: i64) -> Result<Generation, Refusal> {
    Generation::new(value).map_err(|_| Refusal::Invalid)
}
fn store_revision(value: i64) -> Result<StoreRevision, Refusal> {
    StoreRevision::new(value).map_err(|_| Refusal::Invalid)
}
fn pin_owner(owner: Option<pb::PinOwner>) -> Result<pins::Owner, Refusal> {
    Ok(
        match owner.and_then(|owner| owner.kind).ok_or(Refusal::Invalid)? {
            pb::PinOwnerKind::App(_) => pins::Owner::App,
            pb::PinOwnerKind::Profile(id) => pins::Owner::Profile(local_profile(id)?),
            pb::PinOwnerKind::Space(space) => {
                let Owner { profile, space } = self::owner(Some(*space))?;
                pins::Owner::Space { profile, space }
            }
        },
    )
}
fn pin_scope(scope: pb::PinScope) -> Result<Scope, Refusal> {
    match scope {
        pb::PinScope::Unspecified => Err(Refusal::Invalid),
        pb::PinScope::App => Ok(Scope::App),
        pb::PinScope::Profile => Ok(Scope::Profile),
        pb::PinScope::Space => Ok(Scope::Space),
    }
}
fn rule_content(content: pb::RuleContent) -> rules::Content {
    rules::Content {
        host: content.host,
        path: content.path_prefix,
        ask: content.ask,
    }
}
fn rule_target(target: pb::RuleTarget) -> Result<rules::Target, Refusal> {
    Ok(match target.kind.ok_or(Refusal::Invalid)? {
        pb::RuleTargetKind::DefaultSpace(_) => rules::Target::Default,
        pb::RuleTargetKind::Space(id) => rules::Target::Space(local_space(id)?),
        pb::RuleTargetKind::Kiosk(_) => rules::Target::Kiosk,
        pb::RuleTargetKind::Incognito(_) => rules::Target::Incognito,
    })
}
fn local_rule(id: String) -> Result<LocalRuleId, Refusal> {
    LocalRuleId::new(id).map_err(|_| Refusal::Invalid)
}
/// A number of the domain is finite; the Store never sees another one.
fn finite(value: Double) -> Result<FiniteReal, Refusal> {
    FiniteReal::new(value.get()).map_err(|_| Refusal::Invalid)
}
fn opacity(patch: Option<pb::OpacityPatch>) -> Result<Patch<FiniteReal>, Refusal> {
    let Some(patch) = patch else {
        return Ok(Patch::Keep);
    };
    Ok(match patch.kind.ok_or(Refusal::Invalid)? {
        pb::OpacityPatchKind::Clear(_) => Patch::Clear,
        pb::OpacityPatchKind::Set(value) => Patch::Set(finite(value)?),
    })
}
fn setting_key(key: pb::SettingKey) -> Result<settings::Key, Refusal> {
    Ok(match key {
        pb::SettingKey::Unspecified => return Err(Refusal::Invalid),
        pb::SettingKey::OpenNewTabPageOnCmdT => settings::Key::OpenNewTabPageOnCmdT,
        pb::SettingKey::AlwaysShowUrlPath => settings::Key::AlwaysShowURLPath,
        pb::SettingKey::AlwaysShowBookmarkBar => settings::Key::AlwaysShowBookmarkBar,
        pb::SettingKey::ShowBookmarkBarOnNewTabPage => settings::Key::ShowBookmarkBarOnNewTabPage,
        pb::SettingKey::SuppressCloseIncognitoSpaceWarning => {
            settings::Key::SuppressCloseIncognitoSpaceWarning
        }
        pb::SettingKey::LayoutMode => settings::Key::LayoutMode,
        pb::SettingKey::AutoPictureInPictureMode => settings::Key::AutoPictureInPictureMode,
        pb::SettingKey::PinScope => settings::Key::PinScope,
        pb::SettingKey::DefaultSpaceRole => settings::Key::DefaultSpaceRole,
        pb::SettingKey::Appearance => settings::Key::Appearance,
        pb::SettingKey::Theme => settings::Key::Theme,
        pb::SettingKey::SelectionTint => settings::Key::SelectionTint,
        pb::SettingKey::NewTabsAtTop => settings::Key::NewTabsAtTop,
    })
}
fn setting_value(setting: pb::EditSetting) -> Result<(settings::Key, Scalar), Refusal> {
    Ok((
        setting_key(setting.key)?,
        match setting.value.ok_or(Refusal::Invalid)? {
            pb::EditSettingValue::Boolean(value) => Scalar::Bool(value),
            pb::EditSettingValue::Text(value) => Scalar::String(value),
            pb::EditSettingValue::Integer(value) => Scalar::Int(value),
        },
    ))
}
fn setting_key_message(key: settings::Key) -> pb::SettingKey {
    match key {
        settings::Key::OpenNewTabPageOnCmdT => pb::SettingKey::OpenNewTabPageOnCmdT,
        settings::Key::AlwaysShowURLPath => pb::SettingKey::AlwaysShowUrlPath,
        settings::Key::AlwaysShowBookmarkBar => pb::SettingKey::AlwaysShowBookmarkBar,
        settings::Key::ShowBookmarkBarOnNewTabPage => pb::SettingKey::ShowBookmarkBarOnNewTabPage,
        settings::Key::SuppressCloseIncognitoSpaceWarning => {
            pb::SettingKey::SuppressCloseIncognitoSpaceWarning
        }
        settings::Key::LayoutMode => pb::SettingKey::LayoutMode,
        settings::Key::AutoPictureInPictureMode => pb::SettingKey::AutoPictureInPictureMode,
        settings::Key::PinScope => pb::SettingKey::PinScope,
        settings::Key::DefaultSpaceRole => pb::SettingKey::DefaultSpaceRole,
        settings::Key::Appearance => pb::SettingKey::Appearance,
        settings::Key::Theme => pb::SettingKey::Theme,
        settings::Key::SelectionTint => pb::SettingKey::SelectionTint,
        settings::Key::NewTabsAtTop => pb::SettingKey::NewTabsAtTop,
    }
}

/// An identifier that cannot name its object, an unset oneof, an unspecified
/// enumeration value and a number that is not finite are refused here. Every
/// other decision belongs to the Store, which records a rejection.
fn command(kind: pb::CommandKind) -> Result<Command, Refusal> {
    Ok(match kind {
        pb::CommandKind::SetDefaultSpace(command) => {
            Command::SetDefaultSpace(local_space(command.space)?)
        }
        pb::CommandKind::InitializeAccount(command) => {
            let pb::InitializeAccount {
                profiles,
                owner,
                root_title,
                preferences,
            } = *command;
            Command::InitializeAccount(InitializeAccount {
                profiles: profiles
                    .into_iter()
                    .map(|profile| {
                        Ok(NativeProfileName {
                            id: local_profile(profile.id)?,
                            name: profile.name,
                            device_only: profile.device_only,
                        })
                    })
                    .collect::<Result<_, Refusal>>()?,
                owner: local_profile(owner)?,
                root_title,
                // The capture is complete or it is not a capture: a missing,
                // repeated or owner key and a value of the wrong kind have no
                // command to reject.
                preferences: settings::CapturedPreferences::new(
                    preferences
                        .into_iter()
                        .map(setting_value)
                        .collect::<Result<Vec<_>, Refusal>>()?,
                )
                .map_err(|_| Refusal::Invalid)?,
            })
        }
        pb::CommandKind::EditSpace(command) => Command::EditSpace(EditSpace {
            id: local_space(command.space)?,
            name: command.name,
            color_hex: command.color_hex,
            icon_name: command.icon_name,
        }),
        pb::CommandKind::CreateSpace(command) => Command::CreateSpace(CreateSpace {
            profile: local_profile(command.profile)?,
            name: command.name,
            color_hex: command.color_hex,
            icon_name: command.icon_name,
            root_title: command.root_title,
            after: command.after.map(local_space).transpose()?,
        }),
        pb::CommandKind::RebindSpace(command) => Command::RebindSpace(RebindSpace {
            id: local_space(command.space)?,
            profile: local_profile(command.profile)?,
        }),
        pb::CommandKind::ReorderSpaces(command) => Command::ReorderSpaces(
            command
                .spaces
                .into_iter()
                .map(local_space)
                .collect::<Result<_, _>>()?,
        ),
        pb::CommandKind::SetSpaceTheme(command) => Command::SetSpaceTheme(SetSpaceTheme {
            id: local_space(command.space)?,
            theme: match command.pinned {
                None => SpaceTheme::FollowGlobal,
                Some(pinned) => SpaceTheme::Pinned {
                    theme: pinned.theme,
                    resolved_color_hex: pinned.resolved_color_hex,
                },
            },
            keep_palette: command.keep_palette,
        }),
        pb::CommandKind::EditSpaceOpacity(command) => Command::EditSpaceOpacity(EditSpaceOpacity {
            id: local_space(command.space)?,
            light: opacity(command.light)?,
            dark: opacity(command.dark)?,
        }),
        pb::CommandKind::SetSpacePresentation(command) => {
            use pb::SetSpacePresentationValue as Value;
            Command::SetSpacePresentation(SetSpacePresentation {
                id: local_space(command.space)?,
                value: match command.value.ok_or(Refusal::Invalid)? {
                    Value::PureThemeSlider(value) => {
                        SpacePresentation::PureThemeSlider(finite(value)?)
                    }
                    Value::OverlayLightSaturation(value) => {
                        SpacePresentation::OverlayLightSaturation(finite(value)?)
                    }
                    Value::OverlayDarkSaturation(value) => {
                        SpacePresentation::OverlayDarkSaturation(finite(value)?)
                    }
                    Value::ThemePalette(palette) => {
                        let compact = ThemePalette {
                            hue: finite(palette.hue)?,
                            saturation: finite(palette.saturation)?,
                            brightness: finite(palette.brightness)?,
                            harmony: match palette.harmony {
                                pb::PaletteHarmony::Unspecified => return Err(Refusal::Invalid),
                                pb::PaletteHarmony::Single => PaletteHarmony::Single,
                                pb::PaletteHarmony::Analogous => PaletteHarmony::Analogous,
                                pb::PaletteHarmony::Complementary => PaletteHarmony::Complementary,
                                pb::PaletteHarmony::SplitComplementary => {
                                    PaletteHarmony::SplitComplementary
                                }
                            },
                        };
                        match palette.mac_json {
                            Some(json) => SpacePresentation::MacPalette(compact, json),
                            None => SpacePresentation::ThemePalette(compact),
                        }
                    }
                },
            })
        }
        pb::CommandKind::RenameBookmark(command) => {
            let owner = owner(command.owner)?;
            Command::RenameBookmark(RenameBookmark {
                id: local_tab(command.id)?,
                profile: owner.profile,
                space: owner.space,
                title: command.title,
                empty_title: empty_title(command.empty_title)?,
            })
        }
        pb::CommandKind::MoveBookmarks(command) => Command::MoveBookmarks(MoveRequest {
            selection: selected(command.ids)?,
            source: owner(command.source)?,
            destination: destination(command.destination)?,
            index: command.index,
        }),
        pb::CommandKind::MoveBookmarkSelection(command) => {
            Command::MoveBookmarkSelection(selection::Request {
                gesture: match command.gesture {
                    pb::MoveGesture::Unspecified => return Err(Refusal::Invalid),
                    pb::MoveGesture::Selection => selection::Gesture::Selection,
                    pb::MoveGesture::SpaceBatch => selection::Gesture::SpaceBatch,
                },
                selection: local_tabs(command.ids)?,
                source_profile: local_profile(command.source_profile)?,
                source_space: command.source_space.map(space_ref).transpose()?,
                destination: destination(command.destination)?,
                index: command.index,
            })
        }
        pb::CommandKind::DeleteBookmarks(command) => Command::DeleteBookmarks(DeleteRequest {
            selection: selected(command.ids)?,
            owner: owner(command.owner)?,
        }),
        pb::CommandKind::CreateFolder(command) => Command::CreateFolder(CreateFolder {
            title: command.title,
            destination: destination(command.destination)?,
            index: command.index,
        }),
        pb::CommandKind::CreateBookmark(command) => Command::CreateBookmark(CreateBookmark {
            url: url(command.url.ok_or(Refusal::Invalid)?)?,
            title: command.title,
            empty_title: empty_title(command.empty_title)?,
            secondary: command
                .secondary
                .map(|secondary| {
                    Ok::<_, Refusal>(SecondaryBookmark {
                        url: url(secondary.url.ok_or(Refusal::Invalid)?)?,
                        title: secondary.title,
                        layout: secondary.layout,
                    })
                })
                .transpose()?,
            extra_panes: extra_panes(command.extra_panes)?,
            assets: [
                command.asset.map(asset).transpose()?,
                command.secondary_asset.map(asset).transpose()?,
            ],
            destination: destination(command.destination)?,
            index: command.index,
        }),
        pb::CommandKind::ImportBookmarks(command) => {
            use phi_core::bookmarks::import::{
                ImportBookmarks, ImportedBookmark, ImportedMembers, ImportedRow,
            };
            Command::ImportBookmarks(ImportBookmarks {
                rows: command
                    .rows
                    .into_iter()
                    .map(|row| {
                        Ok::<_, Refusal>(ImportedRow {
                            parent: row.parent,
                            members: match row.kind.ok_or(Refusal::Invalid)? {
                                pb::ImportedRowKind::Folder(title) => {
                                    ImportedMembers::Folder { title }
                                }
                                pb::ImportedRowKind::Bookmark(bookmark) => {
                                    ImportedMembers::Bookmark(ImportedBookmark {
                                        url: url(bookmark.url.ok_or(Refusal::Invalid)?)?,
                                        title: bookmark.title,
                                        empty_title: empty_title(bookmark.empty_title)?,
                                        secondary: bookmark
                                            .secondary
                                            .map(|secondary| {
                                                Ok::<_, Refusal>(SecondaryBookmark {
                                                    url: url(secondary
                                                        .url
                                                        .ok_or(Refusal::Invalid)?)?,
                                                    title: secondary.title,
                                                    layout: secondary.layout,
                                                })
                                            })
                                            .transpose()?,
                                    })
                                }
                            },
                            source: row.source,
                        })
                    })
                    .collect::<Result<_, _>>()?,
                destination: destination(command.destination)?,
                index: command.index,
            })
        }
        pb::CommandKind::CloneBookmarks(command) => {
            Command::CloneBookmarks(phi_core::bookmarks::cloning::CloneBookmarks {
                rows: command
                    .rows
                    .into_iter()
                    .map(|row| {
                        Ok::<_, Refusal>(phi_core::bookmarks::cloning::ClonedRow {
                            id: local_tab(row.id)?,
                            whole: row.whole,
                        })
                    })
                    .collect::<Result<_, _>>()?,
                source: owner(command.source)?,
                destination: destination(command.destination)?,
                index: command.index,
            })
        }
        pb::CommandKind::CreateFolderWithBookmarks(command) => {
            Command::CreateFolderWithBookmarks(CreateFolderWithBookmarks {
                folder: CreateFolder {
                    title: command.title,
                    destination: destination(command.destination)?,
                    index: command.index,
                },
                bookmarks: command
                    .bookmarks
                    .into_iter()
                    .map(|bookmark| {
                        Ok(FolderBookmark {
                            url: url(bookmark.url.ok_or(Refusal::Invalid)?)?,
                            title: bookmark.title,
                            empty_title: empty_title(bookmark.empty_title)?,
                            secondary: bookmark
                                .secondary
                                .map(|secondary| {
                                    Ok::<_, Refusal>(SecondaryBookmark {
                                        url: url(secondary.url.ok_or(Refusal::Invalid)?)?,
                                        title: secondary.title,
                                        layout: secondary.layout,
                                    })
                                })
                                .transpose()?,
                            extra_panes: extra_panes(bookmark.extra_panes)?,
                            assets: [
                                bookmark.asset.map(asset).transpose()?,
                                bookmark.secondary_asset.map(asset).transpose()?,
                            ],
                        })
                    })
                    .collect::<Result<_, Refusal>>()?,
            })
        }
        pb::CommandKind::EditBookmark(command) => Command::EditBookmark(EditBookmark {
            id: local_tab(command.id)?,
            owner: owner(command.owner)?,
            title: command.title,
            url: command.url.map(url).transpose()?,
            empty_title: empty_title(command.empty_title)?,
            secondary_url: url_patch(command.secondary_url)?,
            secondary_title: text_patch(command.secondary_title)?,
            layout: text_patch(command.layout)?,
            icon: command.icon,
            assets: [
                asset_patch(command.asset)?,
                asset_patch(command.secondary_asset)?,
            ],
            // An absent patch keeps panes 3 and 4; a `set` of none reaches
            // the Store, which refuses it (that is `clear`).
            extra_panes: match command.extra_panes {
                None => Patch::Keep,
                Some(patch) => match patch.kind.ok_or(Refusal::Invalid)? {
                    pb::ExtraPanesPatchKind::Clear(_) => Patch::Clear,
                    pb::ExtraPanesPatchKind::Set(panes) => Patch::Set(extra_panes(panes.panes)?),
                },
            },
        }),
        pb::CommandKind::EditRules(command) => Command::EditRules(rules::Request {
            edits: command
                .edits
                .into_iter()
                .map(|edit| {
                    Ok::<_, Refusal>(rules::Edit {
                        id: local_rule(edit.id)?,
                        content: edit.content.map(rule_content),
                        target: edit.target.map(rule_target).transpose()?,
                        index: edit.index,
                    })
                })
                .collect::<Result<_, _>>()?,
            // A new rule states its content and its target.
            creates: command
                .creates
                .into_iter()
                .map(|create| {
                    Ok::<_, Refusal>(rules::Create {
                        content: rule_content(create.content.ok_or(Refusal::Invalid)?),
                        target: rule_target(create.target.ok_or(Refusal::Invalid)?)?,
                        index: create.index,
                    })
                })
                .collect::<Result<_, _>>()?,
            deletes: command
                .deletes
                .into_iter()
                .map(local_rule)
                .collect::<Result<_, _>>()?,
        }),
        pb::CommandKind::EditPin(command) => Command::EditPin(pins::Edit {
            id: local_tab(command.id)?,
            owner: pin_owner(command.owner)?,
            scope_generation: generation(command.scope_generation)?,
            title: command.title,
            url: command.url.map(url).transpose()?,
        }),
        pb::CommandKind::ImportPins(command) => {
            use phi_core::pins::import::{CopyOwner, ImportPins, ImportedPin, SecondPage};
            Command::ImportPins(ImportPins {
                entries: command
                    .entries
                    .into_iter()
                    .map(|entry| {
                        Ok::<_, Refusal>(ImportedPin {
                            title: entry.title,
                            url: url(entry.url.ok_or(Refusal::Invalid)?)?,
                            second: entry
                                .second
                                .map(|second| {
                                    Ok::<_, Refusal>(SecondPage {
                                        title: second.title,
                                        url: url(second.url.ok_or(Refusal::Invalid)?)?,
                                    })
                                })
                                .transpose()?,
                            layout: entry.layout,
                        })
                    })
                    .collect::<Result<_, _>>()?,
                owners: command
                    .owners
                    .into_iter()
                    .map(|owner| {
                        Ok::<_, Refusal>(CopyOwner {
                            owner: pin_owner(owner.owner)?,
                            scope_generation: generation(owner.scope_generation)?,
                            index: owner.index,
                        })
                    })
                    .collect::<Result<_, _>>()?,
            })
        }
        pb::CommandKind::CreatePins(command) => Command::CreatePins(pins::Create {
            owner: pin_owner(command.owner)?,
            scope_generation: generation(command.scope_generation)?,
            entries: command
                .entries
                .into_iter()
                .map(|entry| {
                    Ok::<_, Refusal>(pins::NewPin {
                        title: entry.title,
                        url: url(entry.url.ok_or(Refusal::Invalid)?)?,
                        partner: entry
                            .partner
                            .map(usize::try_from)
                            .transpose()
                            .map_err(|_| Refusal::Invalid)?,
                        layout: entry.layout,
                        // Batch positions; the Store refuses a list that is
                        // not a split of three or four (`InvalidEdit`).
                        panes: entry
                            .panes
                            .into_iter()
                            .map(usize::try_from)
                            .collect::<Result<_, _>>()
                            .map_err(|_| Refusal::Invalid)?,
                    })
                })
                .collect::<Result<_, _>>()?,
            index: command.index,
        }),
        pb::CommandKind::ConvertBookmarksToPins(command) => {
            Command::ConvertBookmarksToPins(pins::conversion::BookmarksToPins {
                bookmarks: command
                    .bookmarks
                    .into_iter()
                    .map(|bookmark| {
                        Ok::<_, Refusal>(pins::conversion::FromBookmark {
                            id: local_tab(bookmark.id)?,
                            split: bookmark.split,
                            // 0 to 2 is the Store's to check against the
                            // bookmark; a number that is no byte is malformed.
                            extra_panes: u8::try_from(bookmark.extra_panes)
                                .map_err(|_| Refusal::Invalid)?,
                        })
                    })
                    .collect::<Result<_, _>>()?,
                source: owner(command.source)?,
                target: pin_owner(command.target)?,
                scope_generation: generation(command.scope_generation)?,
                index: command.index,
            })
        }
        pb::CommandKind::ConvertPinToBookmark(command) => {
            Command::ConvertPinToBookmark(pins::conversion::PinToBookmark {
                pin: local_tab(command.pin)?,
                owner: pin_owner(command.owner)?,
                scope_generation: generation(command.scope_generation)?,
                destination: destination(command.destination)?,
                index: command.index,
            })
        }
        pb::CommandKind::DeletePin(command) => Command::DeletePin(pins::Delete {
            id: local_tab(command.id)?,
            owner: pin_owner(command.owner)?,
            scope_generation: generation(command.scope_generation)?,
            only_this_pane: command.only_this_pane,
        }),
        pb::CommandKind::TransferPin(command) => Command::TransferPin(pins::TransferRequest {
            transfer: pins::Transfer {
                id: local_tab(command.id)?,
                source: pin_owner(command.source)?,
                target: pin_owner(command.target)?,
                partner_hint: command.partner_hint.map(local_tab).transpose()?,
                index: command.index,
                index_includes_source: command.index_includes_source,
            },
            scope_generation: generation(command.scope_generation)?,
        }),
        pb::CommandKind::SetPinSplit(command) => {
            // The split is always stated; an unset member never unlinks a Pin.
            // The Store refuses a `panes` list that is not a split of three or
            // four including `id` (`InvalidEdit`). An empty list would read as
            // `unsplit`, a second encoding of it, so it is malformed.
            let (partner, panes) = match command.split.ok_or(Refusal::Invalid)? {
                pb::SetPinSplitSplit::Unsplit(_) => (None, Vec::new()),
                pb::SetPinSplitSplit::Partner(id) => (Some(local_tab(id)?), Vec::new()),
                pb::SetPinSplitSplit::Panes(panes) if panes.ids.is_empty() => {
                    return Err(Refusal::Invalid);
                }
                pb::SetPinSplitSplit::Panes(panes) => (None, local_tabs(panes.ids)?),
            };
            Command::SetPinSplit(pins::SetPinSplit {
                id: local_tab(command.id)?,
                owner: pin_owner(command.owner)?,
                scope_generation: generation(command.scope_generation)?,
                partner,
                layout: text_patch(command.layout)?,
                panes,
            })
        }
        pb::CommandKind::ChangePinScope(command) => {
            Command::ChangePinScope(pins::scope::ChangeScope {
                source: pin_scope(command.source)?,
                target: pin_scope(command.target)?,
                generation: generation(command.generation)?,
                preferred_profile: command.preferred_profile.map(local_profile).transpose()?,
                preferred_space: command.preferred_space.map(local_space).transpose()?,
            })
        }
        pb::CommandKind::CancelPinScope(command) => {
            Command::CancelPinScope(pins::scope::CancelScope {
                transition: OperationId::from_bytes(identifier(&command.transition)?),
                desired_revision: store_revision(command.desired_revision)?,
            })
        }
        pb::CommandKind::ApplyPinScope(command) => {
            Command::ApplyPinScope(pins::scope::ApplyScope {
                transition: OperationId::from_bytes(identifier(&command.transition)?),
                desired_revision: store_revision(command.desired_revision)?,
            })
        }
        pb::CommandKind::RecordPinRepairDecision(command) => {
            use phi_core::pin_identity::resolution as r;
            let contribution = |c: Option<pb::PinRepairContribution>| {
                let c = c.ok_or(Refusal::Invalid)?;
                Ok::<_, Refusal>(r::Contribution {
                    candidate: c.candidate,
                    source: local_tab(c.source)?,
                })
            };
            Command::RecordPinRepairDecision(r::Decision {
                case: OperationId::from_bytes(identifier(&command.repair_case)?),
                evidence_digest: digest(&command.evidence_digest)?,
                generation: generation(command.generation)?,
                sources: command
                    .sources
                    .into_iter()
                    .map(|s| Ok((local_tab(s.row)?, store_revision(s.revision)?)))
                    .collect::<Result<_, Refusal>>()?,
                choices: command
                    .choices
                    .into_iter()
                    .map(|choice| {
                        Ok(r::Choice {
                            contribution: contribution(choice.contribution)?,
                            action: match choice.action.ok_or(Refusal::Invalid)? {
                                pb::PinRepairChoiceAction::Archive(_) => r::Action::Archive,
                                pb::PinRepairChoiceAction::Keep(keep) => r::Action::KeepNew {
                                    partner: keep
                                        .partner
                                        .map(|partner| contribution(Some(partner)))
                                        .transpose()?,
                                },
                            },
                        })
                    })
                    .collect::<Result<_, Refusal>>()?,
            })
        }
        pb::CommandKind::ApplyPinRepair(command) => {
            Command::ApplyPinRepair(phi_core::pin_identity::resolution::Apply {
                case: OperationId::from_bytes(identifier(&command.repair_case)?),
                evidence_digest: digest(&command.evidence_digest)?,
                decision: OperationId::from_bytes(identifier(&command.decision)?),
                generation: generation(command.generation)?,
            })
        }
        pb::CommandKind::EditSetting(command) => {
            let (key, value) = setting_value(*command)?;
            Command::EditSetting { key, value }
        }
    })
}

/// The IDs that the command of an execute submission creates when the Store
/// accepts it, as a `PlannedIds` message. Nothing is read or written. A
/// receipt query and a read create nothing to plan and are refused.
pub fn planned_ids(bytes: &[u8]) -> Result<Vec<u8>, Refusal> {
    let Work::Execute(request) = submission(bytes)? else {
        return Err(Refusal::Invalid);
    };
    let local = |ids: Vec<String>| Box::new(pb::LocalIds { ids });
    let kind = match request.planned_ids() {
        PlannedIds::None => None,
        PlannedIds::Space { id, root } => Some(pb::PlannedIdsKind::SpaceCreated(Box::new(
            pb::SpaceCreated {
                id: id.as_str().to_owned(),
                root: root.as_str().to_owned(),
            },
        ))),
        PlannedIds::Rows(ids) => Some(pb::PlannedIdsKind::Created(local(
            ids.iter().map(|id| id.as_str().to_owned()).collect(),
        ))),
        PlannedIds::Rules(ids) => Some(pb::PlannedIdsKind::RulesCreated(local(
            ids.iter().map(|id| id.as_str().to_owned()).collect(),
        ))),
    };
    Ok(pb::PlannedIds { kind }.encode())
}

pub fn event(event: Event) -> Vec<u8> {
    event_message(event).encode()
}

pub fn join_result(closed: Closed) -> Vec<u8> {
    pb::JoinResult {
        report: close_report(closed.report),
        undelivered: closed.undelivered.into_iter().map(event_message).collect(),
    }
    .encode()
}

fn empty() -> Box<pb::Empty> {
    Box::default()
}

fn replace_plan_message(plan: ReplacePlan) -> pb::ReplacePlan {
    pb::ReplacePlan {
        admission: match plan.admission {
            ReplaceAdmission::Replaceable => pb::ReplaceAdmission::Replaceable,
            ReplaceAdmission::AccountEmpty => pb::ReplaceAdmission::AccountEmpty,
            ReplaceAdmission::DefaultUnavailable => pb::ReplaceAdmission::DefaultUnavailable,
        },
        removed_profiles: plan
            .removed_profiles
            .iter()
            .map(|id| id.as_str().into())
            .collect(),
        device: Some(pb::ReplaceDeviceCounts {
            profiles: plan.device.profiles,
            spaces: plan.device.spaces,
            bookmarks: plan.device.bookmarks,
            folders: plan.device.folders,
            pins: plan.device.pins,
            rules: plan.device.rules,
            holds_data: plan.device.holds_data,
        }),
        account: Some(pb::ReplaceAccountCounts {
            profiles: plan.account.profiles,
            spaces: plan.account.spaces,
            items: plan.account.items.map(|items| pb::ReplaceItemCounts {
                bookmarks: items.bookmarks,
                pins: items.pins,
                rules: items.rules,
            }),
        }),
    }
}

fn pairing_options_message(options: PairingOptions) -> pb::PairingOptions {
    let value = |value: PairingSpaceValue| pb::PairingSpaceValue {
        kind: Some(match value {
            PairingSpaceValue::Text(text) => pb::PairingSpaceValueKind::Text(text),
            PairingSpaceValue::Icon(icon) => pb::PairingSpaceValueKind::Icon(icon),
            PairingSpaceValue::Default => pb::PairingSpaceValueKind::DefaultValue(empty()),
            PairingSpaceValue::Percent(percent) => pb::PairingSpaceValueKind::Percent(percent),
        }),
    };
    pb::PairingOptions {
        profiles: options
            .profiles
            .into_iter()
            .map(|profile| pb::PairingProfileOptions {
                profile: profile.id.as_str().into(),
                selection: Some(match profile.selection {
                    ProfileChoice::Remote(id) => {
                        pb::PairingProfileOptionsSelection::AccountProfile(id.as_str().into())
                    }
                    ProfileChoice::RegisterNew => {
                        pb::PairingProfileOptionsSelection::RegisterNew(empty())
                    }
                }),
                fixed: profile.fixed,
                options: profile
                    .options
                    .iter()
                    .map(|id| id.as_str().into())
                    .collect(),
            })
            .collect(),
        account_profiles: options
            .account_profiles
            .into_iter()
            .map(|profile| pb::PairingAccountProfileOptions {
                account_profile: profile.id.as_str().into(),
                choice: profile.choice.map(|choice| match choice {
                    AccountProfileChoice::AdoptedBy(local) => {
                        pb::PairingAccountProfileOptionsChoice::AdoptedBy(local.as_str().into())
                    }
                    AccountProfileChoice::Create => {
                        pb::PairingAccountProfileOptionsChoice::Create(empty())
                    }
                }),
                adopters: profile
                    .adopters
                    .iter()
                    .map(|id| id.as_str().into())
                    .collect(),
                creatable: profile.creatable,
            })
            .collect(),
        spaces: options
            .spaces
            .into_iter()
            .map(|space| pb::PairingSpaceOptions {
                space: space.id.as_str().into(),
                assignment: space.assignment.map(|assignment| match assignment {
                    SpaceChoice::Existing(id) => {
                        pb::PairingSpaceOptionsAssignment::AccountSpace(id.as_str().into())
                    }
                    SpaceChoice::AddAsNew => pb::PairingSpaceOptionsAssignment::AddAsNew(empty()),
                }),
                options: space.options.iter().map(|id| id.as_str().into()).collect(),
                suggestion: space.suggestion.map(|id| id.as_str().into()),
            })
            .collect(),
        unassigned_account_spaces: options
            .unassigned_account_spaces
            .iter()
            .map(|id| id.as_str().into())
            .collect(),
        overwrites: options
            .overwrites
            .into_iter()
            .map(|overwrite| pb::PairingSpaceOverwrite {
                space: overwrite.space.as_str().into(),
                name: overwrite.name,
                icon_name: overwrite.icon_name,
                changes: overwrite
                    .changes
                    .into_iter()
                    .map(|change| pb::PairingSpaceChange {
                        field: match change.field {
                            PairingSpaceField::Name => pb::PairingSpaceField::Name,
                            PairingSpaceField::Icon => pb::PairingSpaceField::Icon,
                            PairingSpaceField::Color => pb::PairingSpaceField::Color,
                            PairingSpaceField::Theme => pb::PairingSpaceField::Theme,
                            PairingSpaceField::OpacityLight => pb::PairingSpaceField::OpacityLight,
                            PairingSpaceField::OpacityDark => pb::PairingSpaceField::OpacityDark,
                        },
                        local: Some(value(change.local)),
                        account: Some(value(change.account)),
                    })
                    .collect(),
            })
            .collect(),
        complete: options.complete,
    }
}

fn pairing_view_message(view: PairingView) -> pb::PairingView {
    pb::PairingView {
        profiles: view
            .profiles
            .into_iter()
            .map(|profile| pb::PairingLocalProfile {
                id: profile.id.as_str().into(),
                name: profile.name,
                is_default: profile.is_default,
                proposal: Some(match profile.proposal {
                    ProfileChoice::Remote(id) => {
                        pb::PairingLocalProfileProposal::AccountProfile(id.as_str().into())
                    }
                    ProfileChoice::RegisterNew => {
                        pb::PairingLocalProfileProposal::RegisterNew(empty())
                    }
                }),
                fixed: profile.fixed,
            })
            .collect(),
        account_profiles: view
            .account_profiles
            .into_iter()
            .map(|profile| pb::PairingAccountProfile {
                id: profile.id.as_str().into(),
                name: profile.name,
                is_default: profile.is_default,
                creatable: profile.creatable,
            })
            .collect(),
        spaces: view
            .spaces
            .into_iter()
            .map(|space| pb::PairingLocalSpace {
                id: space.id.as_str().into(),
                profile: space.profile.as_str().into(),
                name: space.name,
                color_hex: space.color_hex,
                icon_name: space.icon_name,
            })
            .collect(),
        account_spaces: view
            .account_spaces
            .into_iter()
            .map(|space| pb::PairingAccountSpace {
                id: space.id.as_str().into(),
                profile: space.profile.as_str().into(),
                profile_name: space.profile_name,
                name: space.name,
                color_hex: space.color_hex,
                icon_name: space.icon_name,
                theme: space.theme,
                overlay_opacity_light: space.overlay_opacity_light,
                overlay_opacity_dark: space.overlay_opacity_dark,
            })
            .collect(),
        skipped_entities: view.skipped_entities,
    }
}

fn event_message(event: Event) -> pb::Event {
    let kind = match event {
        Event::Mount(MountStatus::Ready { store, revision }) => {
            pb::EventKind::MountReady(Box::new(pb::MountReady {
                store: store.as_bytes().to_vec(),
                revision: revision.get(),
            }))
        }
        Event::Mount(MountStatus::Retrying {
            attempt,
            delay,
            cause,
        }) => pb::EventKind::MountRetrying(Box::new(pb::MountRetrying {
            attempt: attempt.into(),
            delay_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            cause: incomplete(cause),
        })),
        Event::Mount(MountStatus::Unavailable(error)) => {
            pb::EventKind::MountUnavailable(Box::new(mount_error(&error)))
        }
        Event::Mount(MountStatus::Migration(status)) => {
            pb::EventKind::MigrationSession(Box::new(migration_status(&status)))
        }
        Event::Verification { attempt, progress } => {
            pb::EventKind::Verification(Box::new(scan_progress(attempt, progress)))
        }
        Event::Changed { revision, families } => pb::EventKind::Changed(Box::new(pb::Changed {
            revision: revision.get(),
            families: families
                .into_iter()
                .map(|family| pb::ChangedFamily {
                    family: self::family(family),
                })
                .collect(),
        })),
        Event::Completed { ticket, completion } => {
            pb::EventKind::Completed(Box::new(pb::Completed {
                ticket: ticket.get(),
                result: Some(match completion {
                    Completion::Outcome(value) => {
                        pb::CompletedResult::Outcome(Box::new(outcome(value)))
                    }
                    Completion::PinsImported(answer) => {
                        let id = |id: Option<phi_core::ids::LocalTabId>| {
                            id.map(|id| id.as_str().to_owned()).unwrap_or_default()
                        };
                        pb::CompletedResult::PinsImported(Box::new(pb::PinsImported {
                            outcome: Some(outcome(answer.outcome)),
                            entries: answer
                                .entries
                                .into_iter()
                                .map(|entry| pb::ImportedPinResult {
                                    skipped: entry.fate.skipped,
                                    second_page_dropped: entry.fate.second_pane_dropped,
                                    copies: entry
                                        .copies
                                        .into_iter()
                                        .map(|(first, second)| pb::ImportedPinCopy {
                                            id: id(Some(first)),
                                            second_id: id(second),
                                        })
                                        .collect(),
                                })
                                .collect(),
                        }))
                    }
                    Completion::BookmarksImported(answer) => {
                        pb::CompletedResult::BookmarksImported(Box::new(pb::BookmarksImported {
                            outcome: Some(outcome(answer.outcome)),
                            rows: answer
                                .rows
                                .into_iter()
                                .map(|row| pb::ImportedRowResult {
                                    id: row.id.map(|id| id.as_str().to_owned()).unwrap_or_default(),
                                    skipped: row.fate.skipped,
                                    second_pane_dropped: row.fate.second_pane_dropped,
                                })
                                .collect(),
                        }))
                    }
                    Completion::Receipt(receipt) => {
                        pb::CompletedResult::Receipt(Box::new(pb::Receipt {
                            outcome: receipt.map(outcome),
                        }))
                    }
                    Completion::Snapshot(value) => {
                        pb::CompletedResult::Snapshot(Box::new(snapshot_message(*value)))
                    }
                    Completion::Failed(error) => {
                        pb::CompletedResult::Failed(Box::new(store_error(&error)))
                    }
                    Completion::Cancelled => pb::CompletedResult::Cancelled(empty()),
                    Completion::Interrupted => pb::CompletedResult::Interrupted(empty()),
                    Completion::Retired => pb::CompletedResult::Retired(empty()),
                    Completion::SpaceDeletion(deletion) => {
                        let (state, revision) = match deletion {
                            SpaceDeletion::Deleted(revision) => {
                                (pb::SpaceDeletionState::Deleted, Some(revision.get()))
                            }
                            SpaceDeletion::NotDeleted => (pb::SpaceDeletionState::NotDeleted, None),
                            SpaceDeletion::Importing => (pb::SpaceDeletionState::Importing, None),
                            SpaceDeletion::LastSpace => (pb::SpaceDeletionState::LastSpace, None),
                            SpaceDeletion::Unknown => (pb::SpaceDeletionState::Unknown, None),
                        };
                        pb::CompletedResult::SpaceDeletion(Box::new(pb::SpaceDeletion {
                            state,
                            revision,
                        }))
                    }
                    Completion::Unlock(start) => {
                        pb::CompletedResult::SyncUnlock(Box::new(pb::SyncUnlock {
                            start: match start {
                                UnlockStart::Started => pb::SyncUnlockStart::Started,
                                UnlockStart::NotEnrolled => pb::SyncUnlockStart::NotEnrolled,
                            },
                        }))
                    }
                    Completion::Stream(delivery) => {
                        pb::CompletedResult::Stream(Box::new(pb::StreamDelivery {
                            outcome: match delivery {
                                StreamDelivery::Taken => pb::StreamDeliveryOutcome::Taken,
                                StreamDelivery::NotCurrent => pb::StreamDeliveryOutcome::NotCurrent,
                            },
                        }))
                    }
                    Completion::Sync(request) => {
                        pb::CompletedResult::SyncRequested(Box::new(pb::SyncRequested {
                            outcome: match request {
                                SyncRequest::Requested => pb::SyncRequestOutcome::Requested,
                                SyncRequest::NotReady => pb::SyncRequestOutcome::NotReady,
                            },
                        }))
                    }
                    Completion::AccountKeys(state) => {
                        pb::CompletedResult::AccountKeys(Box::new(pb::AccountKeys {
                            state: match state {
                                AccountKeys::RecoveryCode => pb::AccountKeysState::RecoveryCode,
                                AccountKeys::ConfirmRecovery => {
                                    pb::AccountKeysState::ConfirmRecovery
                                }
                                AccountKeys::Confirmed => pb::AccountKeysState::Confirmed,
                                AccountKeys::JoinRequired => pb::AccountKeysState::JoinRequired,
                                AccountKeys::StartOverPending => {
                                    pb::AccountKeysState::StartOverPending
                                }
                                AccountKeys::NotSignedIn => pb::AccountKeysState::NotSignedIn,
                                AccountKeys::Unavailable => pb::AccountKeysState::Unavailable,
                                AccountKeys::DeviceKeyMissing => {
                                    pb::AccountKeysState::DeviceKeyMissing
                                }
                                AccountKeys::DeviceKeyUnavailable => {
                                    pb::AccountKeysState::DeviceKeyUnavailable
                                }
                                AccountKeys::Busy => pb::AccountKeysState::Busy,
                            },
                        }))
                    }
                    Completion::Recovery(outcome) => {
                        pb::CompletedResult::Recovery(Box::new(pb::RecoveryConfirmation {
                            outcome: match outcome {
                                Recovery::Confirmed => pb::RecoveryOutcome::Confirmed,
                                Recovery::WrongCode => pb::RecoveryOutcome::WrongCode,
                                Recovery::NothingToConfirm => pb::RecoveryOutcome::NothingToConfirm,
                                Recovery::JoinRequired => pb::RecoveryOutcome::JoinRequired,
                                Recovery::NotSignedIn => pb::RecoveryOutcome::NotSignedIn,
                                Recovery::Unavailable => pb::RecoveryOutcome::Unavailable,
                                Recovery::DeviceKeyMissing => pb::RecoveryOutcome::DeviceKeyMissing,
                                Recovery::DeviceKeyUnavailable => {
                                    pb::RecoveryOutcome::DeviceKeyUnavailable
                                }
                                Recovery::DeviceKeyChanged => pb::RecoveryOutcome::DeviceKeyChanged,
                                Recovery::Busy => pb::RecoveryOutcome::Busy,
                            },
                        }))
                    }
                    Completion::DeviceRegistration(outcome) => {
                        use pb::DeviceRegistrationOutcome as Outcome;
                        pb::CompletedResult::DeviceRegistration(Box::new(pb::DeviceRegistration {
                            outcome: match outcome {
                                DeviceRegistration::Registered => Outcome::Registered,
                                DeviceRegistration::NothingToRegister => Outcome::NothingToRegister,
                                DeviceRegistration::ConfirmRecovery => Outcome::ConfirmRecovery,
                                DeviceRegistration::JoinRequired => Outcome::JoinRequired,
                                DeviceRegistration::Revoked => Outcome::Revoked,
                                DeviceRegistration::NotSignedIn => Outcome::NotSignedIn,
                                DeviceRegistration::Unavailable => Outcome::Unavailable,
                                DeviceRegistration::DeviceKeyMissing => Outcome::DeviceKeyMissing,
                                DeviceRegistration::DeviceKeyUnavailable => {
                                    Outcome::DeviceKeyUnavailable
                                }
                                DeviceRegistration::DeviceKeyChanged => Outcome::DeviceKeyChanged,
                                DeviceRegistration::Busy => Outcome::Busy,
                            },
                        }))
                    }
                    Completion::SyncCleanup(answer) => {
                        use pb::SyncCleanupMode as Mode;
                        use pb::SyncCleanupOutcome as Outcome;
                        pb::CompletedResult::SyncCleanup(Box::new(pb::SyncCleanup {
                            mode: match answer.mode {
                                CleanupMode::Reconfigure => Mode::Reconfigure,
                                CleanupMode::RemoveThisDevice => Mode::RemoveThisDevice,
                                CleanupMode::ResetAccountSyncData => Mode::ResetAccountSyncData,
                            },
                            outcome: match answer.outcome {
                                CleanupOutcome::DeviceRemoved => Outcome::DeviceRemoved,
                                CleanupOutcome::AccountSyncDataDeleted => {
                                    Outcome::AccountSyncDataDeleted
                                }
                                CleanupOutcome::Reconfigured => Outcome::Reconfigured,
                                CleanupOutcome::LastActiveDevice => Outcome::LastActiveDevice,
                                CleanupOutcome::NotLastDevice => Outcome::NotLastDevice,
                                CleanupOutcome::DeviceNotFound => Outcome::DeviceNotFound,
                                CleanupOutcome::OperationConflict => Outcome::OperationConflict,
                                CleanupOutcome::NotRegistered => Outcome::NotRegistered,
                                CleanupOutcome::NotSignedIn => Outcome::NotSignedIn,
                                CleanupOutcome::Pending => Outcome::Pending,
                                CleanupOutcome::OtherPending => Outcome::OtherPending,
                                CleanupOutcome::Busy => Outcome::Busy,
                            },
                        }))
                    }
                    Completion::AccountDataDeletion(answer) => {
                        use pb::AccountDataDeletionOutcome as Outcome;
                        pb::CompletedResult::AccountDataDeletion(Box::new(
                            pb::AccountDataDeletion {
                                outcome: match answer {
                                    AccountDataDeletion::Deleted => Outcome::Deleted,
                                    AccountDataDeletion::Pending => Outcome::Pending,
                                    AccountDataDeletion::Busy => Outcome::Busy,
                                },
                            },
                        ))
                    }
                    Completion::AccountDevices(answer) => {
                        use pb::AccountDevicesOutcome as Outcome;
                        let (outcome, devices) = match answer {
                            AccountDevices::Listed(devices) => (Outcome::Listed, devices),
                            AccountDevices::NotSignedIn => (Outcome::NotSignedIn, Vec::new()),
                            AccountDevices::Unavailable => (Outcome::Unavailable, Vec::new()),
                            AccountDevices::Busy => (Outcome::Busy, Vec::new()),
                        };
                        pb::CompletedResult::AccountDevices(Box::new(pb::AccountDevices {
                            outcome,
                            devices: devices
                                .into_iter()
                                .map(|device| pb::AccountDevice {
                                    id: device.id,
                                    name: device.name,
                                    platform: device.platform,
                                    status: match device.status {
                                        AccountDeviceStatus::Active => {
                                            pb::AccountDeviceStatus::Active
                                        }
                                        AccountDeviceStatus::Revoked => {
                                            pb::AccountDeviceStatus::Revoked
                                        }
                                        AccountDeviceStatus::Other => {
                                            pb::AccountDeviceStatus::Other
                                        }
                                    },
                                    created_ms: device.created_ms,
                                    revoked_ms: device.revoked_ms,
                                    this_device: device.this_device,
                                })
                                .collect(),
                        }))
                    }
                    Completion::PairingReview(review) => {
                        use pb::PairingReviewState as State;
                        let (state, view) = match review {
                            PairingReview::NothingToChoose => (State::NothingToChoose, None),
                            PairingReview::ChoicesRequired(view) => {
                                (State::ChoicesRequired, Some(pairing_view_message(*view)))
                            }
                            PairingReview::Paired => (State::Paired, None),
                            PairingReview::RegisterDevice => (State::RegisterDevice, None),
                            PairingReview::ProfilesUnavailable => {
                                (State::ProfilesUnavailable, None)
                            }
                            PairingReview::NotSignedIn => (State::NotSignedIn, None),
                            PairingReview::Unavailable => (State::Unavailable, None),
                            PairingReview::DeviceKeyMissing => (State::DeviceKeyMissing, None),
                            PairingReview::DeviceKeyUnavailable => {
                                (State::DeviceKeyUnavailable, None)
                            }
                            PairingReview::DeviceKeyChanged => (State::DeviceKeyChanged, None),
                            PairingReview::Busy => (State::Busy, None),
                            PairingReview::ProfileUnresolved => (State::ProfileUnresolved, None),
                            PairingReview::ProfileNotCreated => (State::ProfileNotCreated, None),
                        };
                        pb::CompletedResult::PairingReview(Box::new(pb::PairingReview {
                            state,
                            view,
                        }))
                    }
                    Completion::Pairing(outcome) => {
                        use pb::PairingOutcome as Outcome;
                        pb::CompletedResult::Pairing(Box::new(pb::Pairing {
                            outcome: match outcome {
                                Pairing::Paired => Outcome::Paired,
                                Pairing::NothingReviewed => Outcome::NothingReviewed,
                                Pairing::ChoicesRequired => Outcome::ChoicesRequired,
                                Pairing::ChoicesIncomplete => Outcome::ChoicesIncomplete,
                                Pairing::ChoicesRefused => Outcome::ChoicesRefused,
                                Pairing::ProfileUnresolved => Outcome::ProfileUnresolved,
                                Pairing::ProfileNotCreated => Outcome::ProfileNotCreated,
                                Pairing::ChoicesDiffer => Outcome::ChoicesDiffer,
                                Pairing::RegisterDevice => Outcome::RegisterDevice,
                                Pairing::ProfilesUnavailable => Outcome::ProfilesUnavailable,
                                Pairing::NotSignedIn => Outcome::NotSignedIn,
                                Pairing::Unavailable => Outcome::Unavailable,
                                Pairing::DeviceKeyMissing => Outcome::DeviceKeyMissing,
                                Pairing::DeviceKeyUnavailable => Outcome::DeviceKeyUnavailable,
                                Pairing::DeviceKeyChanged => Outcome::DeviceKeyChanged,
                                Pairing::Busy => Outcome::Busy,
                            },
                        }))
                    }
                    Completion::ReplacePreview(preview) => {
                        use pb::ReplacePreviewState as State;
                        let (state, plan) = match preview {
                            ReplacePreview::Previewed(plan) => {
                                (State::Previewed, Some(replace_plan_message(*plan)))
                            }
                            ReplacePreview::NothingReviewed => (State::NothingReviewed, None),
                            ReplacePreview::Busy => (State::Busy, None),
                        };
                        pb::CompletedResult::ReplacePreview(Box::new(pb::ReplacePreview {
                            state,
                            plan,
                        }))
                    }
                    Completion::LocalReplacement(replacement) => {
                        use pb::LocalReplacementOutcome as Outcome;
                        let (outcome, profiles) = match replacement {
                            LocalReplacement::Replaced { profiles } => (
                                Outcome::Replaced,
                                profiles.iter().map(|id| id.as_str().into()).collect(),
                            ),
                            LocalReplacement::ProfilesRemain { profiles } => (
                                Outcome::ProfilesRemain,
                                profiles.iter().map(|id| id.as_str().into()).collect(),
                            ),
                            LocalReplacement::NothingReviewed => {
                                (Outcome::NothingReviewed, Vec::new())
                            }
                            LocalReplacement::AccountEmpty => (Outcome::AccountEmpty, Vec::new()),
                            LocalReplacement::DefaultUnavailable => {
                                (Outcome::DefaultUnavailable, Vec::new())
                            }
                            LocalReplacement::History => (Outcome::History, Vec::new()),
                            LocalReplacement::PendingWork => (Outcome::PendingWork, Vec::new()),
                            LocalReplacement::ImportedData => (Outcome::ImportedData, Vec::new()),
                            LocalReplacement::ProfileNotDeletable => {
                                (Outcome::ProfileNotDeletable, Vec::new())
                            }
                            LocalReplacement::OperationReused => {
                                (Outcome::OperationReused, Vec::new())
                            }
                            LocalReplacement::Paired => (Outcome::Paired, Vec::new()),
                            LocalReplacement::PlanChanged => (Outcome::PlanChanged, Vec::new()),
                            LocalReplacement::Busy => (Outcome::Busy, Vec::new()),
                        };
                        pb::CompletedResult::LocalReplacement(Box::new(pb::LocalReplacement {
                            outcome,
                            profiles,
                        }))
                    }
                    Completion::SetupState(SetupState {
                        stage,
                        busy,
                        review_waits,
                        verification_code,
                    }) => pb::CompletedResult::SetupState(Box::new(pb::SetupState {
                        stage: match stage {
                            SetupStage::NotBegun => pb::SetupStage::NotBegun,
                            SetupStage::RecoveryCode => pb::SetupStage::RecoveryCode,
                            SetupStage::ConfirmRecovery => pb::SetupStage::ConfirmRecovery,
                            SetupStage::KeysConfirmed => pb::SetupStage::KeysConfirmed,
                            SetupStage::Joined => pb::SetupStage::Joined,
                            SetupStage::JoinRequired => pb::SetupStage::JoinRequired,
                            SetupStage::Revoked => pb::SetupStage::Revoked,
                            SetupStage::PairingStaged => pb::SetupStage::PairingStaged,
                            SetupStage::Paired => pb::SetupStage::Paired,
                            SetupStage::AwaitingApproval => pb::SetupStage::AwaitingApproval,
                            SetupStage::StartOverPending => pb::SetupStage::StartOverPending,
                        },
                        busy,
                        review_waits,
                        verification_code: verification_code.unwrap_or_default(),
                    })),
                    Completion::JoinCancellation(cancellation) => {
                        use pb::JoinCancellationOutcome as Outcome;
                        let (outcome, device_registered) = match cancellation {
                            JoinCancellation::Cancelled { registered } => {
                                (Outcome::Cancelled, registered)
                            }
                            JoinCancellation::NothingStaged => (Outcome::NothingStaged, false),
                            JoinCancellation::PairingStaged => (Outcome::PairingStaged, false),
                            JoinCancellation::Paired => (Outcome::Paired, false),
                            JoinCancellation::Busy => (Outcome::Busy, false),
                            JoinCancellation::Unavailable => (Outcome::Unavailable, false),
                        };
                        pb::CompletedResult::JoinCancellation(Box::new(pb::JoinCancellation {
                            outcome,
                            device_registered,
                        }))
                    }
                    Completion::ProfileAddition(addition) => {
                        use pb::ProfileAdditionOutcome as Outcome;
                        let (outcome, profile, name) = match addition {
                            ProfileAddition::Added { local, name } => {
                                (Outcome::Added, local.as_str().to_owned(), name)
                            }
                            ProfileAddition::NameTaken => {
                                (Outcome::NameTaken, String::new(), String::new())
                            }
                            ProfileAddition::NotCreated => {
                                (Outcome::NotCreated, String::new(), String::new())
                            }
                            ProfileAddition::Gone => (Outcome::Gone, String::new(), String::new()),
                            ProfileAddition::Unresolved => {
                                (Outcome::Unresolved, String::new(), String::new())
                            }
                            ProfileAddition::Unavailable => {
                                (Outcome::Unavailable, String::new(), String::new())
                            }
                            ProfileAddition::NotNow => {
                                (Outcome::NotNow, String::new(), String::new())
                            }
                            ProfileAddition::OperationReused => {
                                (Outcome::OperationReused, String::new(), String::new())
                            }
                        };
                        pb::CompletedResult::ProfileAddition(Box::new(pb::ProfileAddition {
                            outcome,
                            profile,
                            name,
                        }))
                    }
                    Completion::PinIconSet(set) => {
                        use crate::PinIconSet;
                        use pb::PinIconOutcome as Outcome;
                        let (outcome, revision, rejection) = match set {
                            PinIconSet::Set(revision) => (Outcome::Set, revision, None),
                            PinIconSet::Unchanged(revision) => (Outcome::Unchanged, revision, None),
                            PinIconSet::Refused(revision, reason) => {
                                (Outcome::Refused, revision, Some(rejection(reason)))
                            }
                        };
                        pb::CompletedResult::PinIconSet(Box::new(pb::PinIconSet {
                            outcome,
                            revision: revision.get(),
                            rejection,
                        }))
                    }
                    Completion::RowIconsSet(set) => {
                        use crate::RowIconsSet;
                        use pb::RowIconsOutcome as Outcome;
                        let (outcome, revision, rejection) = match set {
                            RowIconsSet::Set(revision) => (Outcome::Set, revision, None),
                            RowIconsSet::Unchanged(revision) => {
                                (Outcome::Unchanged, revision, None)
                            }
                            RowIconsSet::Refused(revision, reason) => {
                                (Outcome::Refused, revision, Some(rejection(reason)))
                            }
                        };
                        pb::CompletedResult::RowIconsSet(Box::new(pb::RowIconsSet {
                            outcome,
                            revision: revision.get(),
                            rejection,
                        }))
                    }
                    Completion::RowSeen(seen) => {
                        use pb::RowSeenOutcome as Outcome;
                        let (outcome, revision, rejection) = match seen {
                            RowSeen::Marked(revision) => (Outcome::Marked, revision, None),
                            RowSeen::Unchanged(revision) => (Outcome::Unchanged, revision, None),
                            RowSeen::Refused(revision, reason) => {
                                (Outcome::Refused, revision, Some(rejection(reason)))
                            }
                        };
                        pb::CompletedResult::RowSeen(Box::new(pb::RowSeen {
                            outcome,
                            revision: revision.get(),
                            rejection,
                        }))
                    }
                    Completion::RowImagesWritten(written) => {
                        use pb::RowImageOutcome as Outcome;
                        use phi_store::data::images::ImageOutcome;
                        pb::CompletedResult::RowImagesWritten(Box::new(pb::RowImagesWritten {
                            revision: written.revision.get(),
                            results: written
                                .outcomes
                                .into_iter()
                                .map(|outcome| {
                                    let (outcome, rejection) = match outcome {
                                        ImageOutcome::Changed => (Outcome::Changed, None),
                                        ImageOutcome::Unchanged => (Outcome::Unchanged, None),
                                        ImageOutcome::UrlMismatch => (Outcome::UrlMismatch, None),
                                        ImageOutcome::Refused(reason) => {
                                            (Outcome::Refused, Some(rejection(reason)))
                                        }
                                    };
                                    pb::RowImageResult { outcome, rejection }
                                })
                                .collect(),
                        }))
                    }
                    Completion::ChromiumPassphrase(answer) => {
                        use pb::ChromiumPassphraseOutcome as Outcome;
                        let (outcome, account_profile) = match answer {
                            ChromiumPassphrase::Ready { profile } => {
                                (Outcome::Ready, profile.as_str().to_owned())
                            }
                            ChromiumPassphrase::Locked => (Outcome::Locked, String::new()),
                            ChromiumPassphrase::Withdrawn => (Outcome::Withdrawn, String::new()),
                            ChromiumPassphrase::Unmapped => (Outcome::Unmapped, String::new()),
                            ChromiumPassphrase::NotEligible => {
                                (Outcome::NotEligible, String::new())
                            }
                        };
                        pb::CompletedResult::ChromiumPassphrase(Box::new(pb::ChromiumPassphrase {
                            outcome,
                            account_profile,
                        }))
                    }
                    Completion::LastPinScopeConversion(operation) => {
                        pb::CompletedResult::LastPinScopeConversion(Box::new(
                            pb::LastPinScopeConversion {
                                converted: operation.is_some(),
                                operation: operation
                                    .map(|operation| operation.as_bytes().to_vec())
                                    .unwrap_or_default(),
                            },
                        ))
                    }
                    Completion::NativeProfilesFollowed(followed) => {
                        use crate::NativeProfilesFollowed as Followed;
                        use pb::NativeProfilesOutcome as Outcome;
                        use phi_store::data::profile_reconcile::Hold;
                        let ids = |ids: Vec<LocalProfileId>| {
                            ids.into_iter().map(|id| id.as_str().to_owned()).collect()
                        };
                        let mut message = pb::NativeProfilesFollowed::default();
                        match followed {
                            Followed::Changed {
                                taken_in,
                                absent,
                                returned,
                            } => {
                                message.outcome = Outcome::Changed;
                                message.taken_in = ids(taken_in);
                                message.absent = ids(absent);
                                message.returned = ids(returned);
                            }
                            Followed::Unchanged => message.outcome = Outcome::Unchanged,
                            Followed::Held(hold) => {
                                message.outcome = Outcome::Held;
                                message.hold = match hold {
                                    Hold::EmptyList => pb::NativeProfilesHold::EmptyList,
                                    Hold::NoFirstRows => pb::NativeProfilesHold::NoFirstRows,
                                    Hold::Cleanup => pb::NativeProfilesHold::Cleanup,
                                    Hold::Pairing => pb::NativeProfilesHold::Pairing,
                                    Hold::Creation => pb::NativeProfilesHold::Creation,
                                    Hold::Sync => pb::NativeProfilesHold::Sync,
                                };
                            }
                            Followed::Unavailable => message.outcome = Outcome::Unavailable,
                        }
                        pb::CompletedResult::NativeProfilesFollowed(Box::new(message))
                    }
                    Completion::PinIdChanges(changes) => {
                        pb::CompletedResult::PinIdChanges(Box::new(pb::PinIdChanges {
                            converted: changes.is_some(),
                            owners: changes
                                .unwrap_or_default()
                                .into_iter()
                                .map(|owner| pb::OwnerPinIdChanges {
                                    owner: Some(pin_owner_message(owner.owner)),
                                    changes: owner
                                        .changes
                                        .into_iter()
                                        .map(|(old, new)| pb::PinIdChange {
                                            old_id: old.as_str().into(),
                                            new_id: new.as_str().into(),
                                        })
                                        .collect(),
                                })
                                .collect(),
                        }))
                    }
                    Completion::RowImages(read) => {
                        use phi_store::data::images::{PaneImage, RowImages};
                        let pane = |pane: PaneImage| match pane {
                            PaneImage::Absent => None,
                            PaneImage::Image(image) => Some(pb::PaneImage {
                                kind: Some(pb::PaneImageKind::Image(Box::new(asset_message(
                                    image,
                                )))),
                            }),
                            PaneImage::TooLarge => Some(pb::PaneImage {
                                kind: Some(pb::PaneImageKind::TooLarge(Box::new(pb::Empty {}))),
                            }),
                        };
                        pb::CompletedResult::RowImages(Box::new(pb::RowImages {
                            revision: read.revision.get(),
                            rows: read
                                .rows
                                .into_iter()
                                .map(|row| match row {
                                    RowImages::NotFound => pb::RowImagesRow::default(),
                                    RowImages::Found {
                                        revision,
                                        panes: [primary, secondary],
                                    } => pb::RowImagesRow {
                                        found: true,
                                        revision,
                                        primary: pane(primary),
                                        secondary: pane(secondary),
                                    },
                                })
                                .collect(),
                            complete: read.complete,
                        }))
                    }
                    Completion::LocalProfileRename(rename) => {
                        use pb::LocalProfileRenameOutcome as Outcome;
                        let (outcome, name) = match rename {
                            LocalProfileRename::Renamed { name } => (Outcome::Renamed, name),
                            LocalProfileRename::Unchanged => (Outcome::Unchanged, String::new()),
                            LocalProfileRename::NameTaken => (Outcome::NameTaken, String::new()),
                            LocalProfileRename::NotRenamed => (Outcome::NotRenamed, String::new()),
                            LocalProfileRename::Gone => (Outcome::Gone, String::new()),
                            LocalProfileRename::Unavailable => {
                                (Outcome::Unavailable, String::new())
                            }
                            LocalProfileRename::Unresolved => (Outcome::Unresolved, String::new()),
                            LocalProfileRename::NotNow => (Outcome::NotNow, String::new()),
                            LocalProfileRename::OperationReused => {
                                (Outcome::OperationReused, String::new())
                            }
                        };
                        pb::CompletedResult::LocalProfileRename(Box::new(pb::LocalProfileRename {
                            outcome,
                            name,
                        }))
                    }
                    Completion::ProfileDeletionPreview(preflight) => {
                        let (refusal, refused_space) =
                            profile_deletion_refusal(preflight.refusal.as_ref());
                        pb::CompletedResult::ProfileDeletionPreview(Box::new(
                            pb::ProfileDeletionPreview {
                                refusal,
                                refused_space,
                                spaces: preflight
                                    .spaces
                                    .into_iter()
                                    .map(|space| pb::SpaceRemoval {
                                        space: space.space.as_str().to_owned(),
                                        name: space.name,
                                        bookmarks: space.bookmarks,
                                        folders: space.folders,
                                        pins: space.pins,
                                        other_rows: space.other,
                                        rules: space.rules,
                                    })
                                    .collect(),
                                profile_pins: preflight.profile_pins,
                                open: preflight.open.map(open_profile_deletion),
                            },
                        ))
                    }
                    Completion::LocalProfileDeletion(deletion) => {
                        use pb::LocalProfileDeletionOutcome as Outcome;
                        let mut answer = pb::LocalProfileDeletion::default();
                        match deletion {
                            LocalProfileDeletion::Deleted(revision) => {
                                answer.outcome = Outcome::Deleted;
                                answer.revision = revision.get();
                            }
                            LocalProfileDeletion::Refused(refusal) => {
                                answer.outcome = Outcome::Refused;
                                (answer.refusal, answer.space) =
                                    profile_deletion_refusal(Some(&refusal));
                            }
                            LocalProfileDeletion::NotDeleted { space } => {
                                answer.outcome = Outcome::NotDeleted;
                                answer.space = space
                                    .map(|space| space.as_str().to_owned())
                                    .unwrap_or_default();
                            }
                            LocalProfileDeletion::Unresolved => {
                                answer.outcome = Outcome::Unresolved
                            }
                            LocalProfileDeletion::Unavailable => {
                                answer.outcome = Outcome::Unavailable
                            }
                            LocalProfileDeletion::OperationReused => {
                                answer.outcome = Outcome::OperationReused
                            }
                        }
                        pb::CompletedResult::LocalProfileDeletion(Box::new(answer))
                    }
                    Completion::ProfileDeviceOnly(outcome) => {
                        pb::CompletedResult::ProfileDeviceOnly(Box::new(
                            profile_device_only_message(outcome),
                        ))
                    }
                    Completion::GuestTransferred(answer) => {
                        pb::CompletedResult::GuestTransferred(Box::new(guest_transferred(answer)))
                    }
                    Completion::GuestTransferState(report) => {
                        pb::CompletedResult::GuestTransferState(Box::new(pb::GuestTransferState {
                            report: report.map(guest_report),
                        }))
                    }
                    Completion::GuestTransferMappings(page) => {
                        pb::CompletedResult::GuestTransferMappings(Box::new(
                            pb::GuestTransferMappings {
                                found: page.found,
                                offset: page.offset,
                                total: page.total,
                                mappings: page.mappings.into_iter().map(guest_mapping).collect(),
                            },
                        ))
                    }
                    Completion::GuestTransferFinished(finish) => {
                        pb::CompletedResult::GuestTransferFinished(Box::new(guest_finished(finish)))
                    }
                    Completion::HeldInput(held) => {
                        pb::CompletedResult::HeldInput(Box::new(held_input_message(*held)))
                    }
                    Completion::PinRepairCases(cases) => pb::CompletedResult::PinRepairCases(
                        Box::new(pin_repair_cases_message(*cases)),
                    ),
                    Completion::Migration(answer) => {
                        pb::CompletedResult::Migration(Box::new(migration_answer(&answer)))
                    }
                    Completion::BookmarkDeletionPreview(preview) => {
                        pb::CompletedResult::BookmarkDeletionPreview(Box::new(
                            pb::BookmarkDeletionPreview {
                                store: preview.store.as_bytes().to_vec(),
                                revision: preview.revision.get(),
                                rejected: preview.refused.map(rejection),
                                roots: preview.roots,
                                folder_roots: preview.folder_roots,
                                bookmarks: preview.bookmarks,
                                folders: preview.folders,
                                splits: preview.splits,
                                on_account: preview.on_account,
                            },
                        ))
                    }
                    Completion::BookmarkDeletionWarnings(page) => {
                        let cursor = |c: phi_store::data::sync::BookmarkDeletionWarningCursor| {
                            pb::BookmarkDeletionWarningCursor {
                                revision: c.revision(),
                                batch: c.batch().as_bytes().to_vec(),
                            }
                        };
                        pb::CompletedResult::BookmarkDeletionWarnings(Box::new(
                            pb::BookmarkDeletionWarnings {
                                warnings: page
                                    .warnings
                                    .into_iter()
                                    .map(|w| pb::BookmarkDeletionWarning {
                                        batch: w.batch.as_bytes().to_vec(),
                                        rejected_descendants: w.rejected_descendants as u64,
                                    })
                                    .collect(),
                                after: page.after.map(cursor),
                                more: page.more,
                            },
                        ))
                    }
                    Completion::ProfileDeletions(open) => {
                        pb::CompletedResult::ProfileDeletions(Box::new(pb::ProfileDeletions {
                            deletions: open.into_iter().map(open_profile_deletion).collect(),
                        }))
                    }
                    Completion::PendingProfileAdditions(PendingProfileAdditions {
                        additions,
                        more,
                    }) => pb::CompletedResult::ProfileAdditions(Box::new(pb::ProfileAdditions {
                        additions: additions
                            .into_iter()
                            .map(|addition| pb::PendingProfileAddition {
                                operation: addition.operation.as_bytes().to_vec(),
                                name: addition.name,
                            })
                            .collect(),
                        more,
                    })),
                    Completion::PairingEvaluation(evaluation) => {
                        use pb::PairingEvaluationState as State;
                        let (state, options) = match evaluation {
                            PairingEvaluation::Evaluated(options) => {
                                (State::Evaluated, Some(pairing_options_message(*options)))
                            }
                            PairingEvaluation::ChoicesRefused => (State::ChoicesRefused, None),
                            PairingEvaluation::NothingReviewed => (State::NothingReviewed, None),
                            PairingEvaluation::Busy => (State::Busy, None),
                        };
                        pb::CompletedResult::PairingEvaluation(Box::new(pb::PairingEvaluation {
                            state,
                            options,
                        }))
                    }
                    Completion::PairingCancellation(outcome) => {
                        use pb::PairingCancellationOutcome as Outcome;
                        pb::CompletedResult::PairingCancellation(Box::new(
                            pb::PairingCancellation {
                                outcome: match outcome {
                                    PairingCancellation::Cancelled => Outcome::Cancelled,
                                    PairingCancellation::NothingStaged => Outcome::NothingStaged,
                                    PairingCancellation::Paired => Outcome::Paired,
                                    PairingCancellation::Busy => Outcome::Busy,
                                },
                            },
                        ))
                    }
                    Completion::Join(outcome) => {
                        use pb::JoinOutcome as Outcome;
                        pb::CompletedResult::Join(Box::new(pb::Join {
                            outcome: match outcome {
                                Join::Joined => Outcome::Joined,
                                Join::WrongCode => Outcome::WrongCode,
                                Join::NoAccountKeys => Outcome::NoAccountKeys,
                                Join::NotJoinable => Outcome::NotJoinable,
                                Join::NotSignedIn => Outcome::NotSignedIn,
                                Join::Unavailable => Outcome::Unavailable,
                                Join::DeviceKeyMissing => Outcome::DeviceKeyMissing,
                                Join::DeviceKeyUnavailable => Outcome::DeviceKeyUnavailable,
                                Join::DeviceKeyChanged => Outcome::DeviceKeyChanged,
                                Join::Busy => Outcome::Busy,
                            },
                        }))
                    }
                    Completion::JoinApproval(approval) => {
                        use pb::JoinApprovalOutcome as Outcome;
                        let (outcome, verification_code, expires_ms) = match approval {
                            JoinApproval::Waiting { code, expires_ms } => {
                                (Outcome::Waiting, code, expires_ms.unwrap_or(0))
                            }
                            JoinApproval::Approved => (Outcome::Approved, String::new(), 0),
                            JoinApproval::Denied => (Outcome::Denied, String::new(), 0),
                            JoinApproval::Expired => (Outcome::Expired, String::new(), 0),
                            JoinApproval::Cancelled => (Outcome::Cancelled, String::new(), 0),
                            JoinApproval::TooManyPending => {
                                (Outcome::TooManyPending, String::new(), 0)
                            }
                            JoinApproval::NotJoinable => (Outcome::NotJoinable, String::new(), 0),
                            JoinApproval::NotSignedIn => (Outcome::NotSignedIn, String::new(), 0),
                            JoinApproval::Unavailable => (Outcome::Unavailable, String::new(), 0),
                            JoinApproval::DeviceKeyMissing => {
                                (Outcome::DeviceKeyMissing, String::new(), 0)
                            }
                            JoinApproval::DeviceKeyUnavailable => {
                                (Outcome::DeviceKeyUnavailable, String::new(), 0)
                            }
                            JoinApproval::DeviceKeyChanged => {
                                (Outcome::DeviceKeyChanged, String::new(), 0)
                            }
                            JoinApproval::Busy => (Outcome::Busy, String::new(), 0),
                            JoinApproval::NothingStaged => {
                                (Outcome::NothingStaged, String::new(), 0)
                            }
                            JoinApproval::Refused => (Outcome::Refused, String::new(), 0),
                        };
                        pb::CompletedResult::JoinApproval(Box::new(pb::JoinApproval {
                            outcome,
                            verification_code,
                            expires_ms,
                        }))
                    }
                    Completion::StartOver(answer) => {
                        pb::CompletedResult::StartOver(Box::new(start_over_state(answer)))
                    }
                    Completion::JoinRequests(answer) => {
                        use pb::JoinRequestsOutcome as Outcome;
                        let (outcome, requests, start_over) = match answer {
                            JoinRequests::Listed {
                                requests,
                                start_over,
                            } => (
                                Outcome::Listed,
                                requests
                                    .into_iter()
                                    .map(|item| pb::PendingJoinRequest {
                                        request_id: item.request_id,
                                        name: item.name,
                                        platform: item.platform,
                                        verification_code: item.verification_code,
                                        created_ms: item.created_ms,
                                        expires_ms: item.expires_ms,
                                    })
                                    .collect(),
                                start_over.map(|item| pb::StartOverRequest {
                                    join_request_id: item.join_request_id,
                                    name: item.name,
                                    platform: item.platform,
                                    verification_code: item.verification_code,
                                    created_ms: item.created_ms,
                                    execute_after_ms: item.execute_after_ms,
                                    approvable: item.approvable,
                                }),
                            ),
                            JoinRequests::NotSignedIn => (Outcome::NotSignedIn, Vec::new(), None),
                            JoinRequests::Unavailable => (Outcome::Unavailable, Vec::new(), None),
                            JoinRequests::Busy => (Outcome::Busy, Vec::new(), None),
                        };
                        pb::CompletedResult::JoinRequests(Box::new(pb::JoinRequests {
                            outcome,
                            requests,
                            start_over,
                        }))
                    }
                    Completion::JoinRequestDecision(decision) => {
                        use pb::JoinRequestDecisionOutcome as Outcome;
                        pb::CompletedResult::JoinRequestDecision(Box::new(
                            pb::JoinRequestDecision {
                                outcome: match decision {
                                    JoinRequestDecision::Approved => Outcome::Approved,
                                    JoinRequestDecision::Denied => Outcome::Denied,
                                    JoinRequestDecision::DeclinedStartOver => {
                                        Outcome::DeclinedStartOver
                                    }
                                    JoinRequestDecision::AlreadyResolved => {
                                        Outcome::AlreadyResolved
                                    }
                                    JoinRequestDecision::Expired => Outcome::Expired,
                                    JoinRequestDecision::Changed => Outcome::Changed,
                                    JoinRequestDecision::NotReady => Outcome::NotReady,
                                    JoinRequestDecision::NotEnrolled => Outcome::NotEnrolled,
                                    JoinRequestDecision::NotSignedIn => Outcome::NotSignedIn,
                                    JoinRequestDecision::Unavailable => Outcome::Unavailable,
                                    JoinRequestDecision::Busy => Outcome::Busy,
                                },
                            },
                        ))
                    }
                }),
            }))
        }
        Event::Effect { token, effect } => pb::EventKind::Effect(Box::new(pb::Effect {
            token: Some(pb::EffectToken {
                mount: token.mount,
                serial: token.serial,
            }),
            kind: Some(match effect {
                Effect::ObserveSpace { space } => {
                    pb::EffectKind::ObserveSpace(Box::new(pb::ObserveSpace {
                        space: space.as_str().to_owned(),
                    }))
                }
                Effect::HideSpace {
                    operation,
                    space,
                    profile,
                    lookup,
                } => pb::EffectKind::HideSpace(Box::new(pb::HideSpace {
                    operation: operation.as_bytes().to_vec(),
                    space: space.as_str().to_owned(),
                    profile: profile.as_str().to_owned(),
                    lookup,
                })),
                Effect::ReadDeviceKey => pb::EffectKind::ReadDeviceKey(empty()),
                Effect::Http(request) => {
                    let (content_type, body) = match request.body {
                        Some(http::Body::Json(body)) => (pb::HttpContentType::Json, Some(body)),
                        Some(http::Body::Octets(body)) => {
                            (pb::HttpContentType::OctetStream, Some(body))
                        }
                        None => (pb::HttpContentType::Unspecified, None),
                    };
                    pb::EffectKind::Http(Box::new(pb::HttpRequest {
                        method: match request.method {
                            http::Method::Get => pb::HttpMethod::Get,
                            http::Method::Put => pb::HttpMethod::Put,
                            http::Method::Post => pb::HttpMethod::Post,
                            http::Method::Patch => pb::HttpMethod::Patch,
                        },
                        path: request.path,
                        body,
                        content_type,
                    }))
                }
                Effect::ObserveProfiles => pb::EffectKind::ObserveProfiles(empty()),
                Effect::CreateDeviceKey => pb::EffectKind::CreateDeviceKey(empty()),
                Effect::CheckProfileNames {
                    candidates,
                    reserved,
                    excluding,
                } => pb::EffectKind::CheckProfileNames(Box::new(pb::CheckProfileNames {
                    candidates,
                    reserved,
                    excluding: excluding
                        .map(|profile| profile.as_str().to_owned())
                        .unwrap_or_default(),
                })),
                Effect::CreateProfile {
                    creation,
                    name,
                    lookup,
                } => pb::EffectKind::CreateProfile(Box::new(pb::CreateProfile {
                    creation: creation.as_bytes().to_vec(),
                    name,
                    lookup,
                })),
                Effect::CompareProfileNames { name, names } => {
                    pb::EffectKind::CompareProfileNames(Box::new(pb::CompareProfileNames {
                        name,
                        names,
                    }))
                }
                Effect::RenameProfile {
                    operation,
                    profile,
                    name,
                    lookup,
                    incarnation,
                } => pb::EffectKind::RenameProfile(Box::new(pb::RenameProfile {
                    operation: operation.as_bytes().to_vec(),
                    profile: profile.as_str().to_owned(),
                    name,
                    lookup,
                    // A rename of a round names no physical Profile.
                    incarnation: incarnation.map(|bytes| bytes.to_vec()).unwrap_or_default(),
                })),
                Effect::OpenInvalidationStream { path } => {
                    pb::EffectKind::OpenInvalidationStream(Box::new(pb::OpenInvalidationStream {
                        path,
                    }))
                }
                Effect::ObserveProfile { profile } => {
                    pb::EffectKind::ObserveProfile(Box::new(pb::ObserveProfile {
                        profile: profile.as_str().to_owned(),
                    }))
                }
                Effect::DeleteProfile {
                    operation,
                    profile,
                    incarnation,
                    lookup,
                } => pb::EffectKind::DeleteProfile(Box::new(pb::DeleteProfile {
                    operation: operation.as_bytes().to_vec(),
                    profile: profile.as_str().to_owned(),
                    incarnation: incarnation.to_vec(),
                    lookup,
                })),
                Effect::QuiesceSync { reference, epoch } => {
                    pb::EffectKind::QuiesceSync(Box::new(pb::QuiesceSync {
                        reference,
                        enrollment_epoch: epoch,
                    }))
                }
                Effect::SyncArtifacts {
                    step,
                    reference,
                    epoch,
                    retired_revision,
                    manifest_version,
                    artifacts,
                } => pb::EffectKind::SyncArtifacts(Box::new(pb::SyncArtifacts {
                    step: match step {
                        ArtifactStep::Lookup => pb::SyncArtifactsStep::Lookup,
                        ArtifactStep::Remove => pb::SyncArtifactsStep::Remove,
                    },
                    reference,
                    enrollment_epoch: epoch,
                    retired_revision,
                    manifest_version: u32::from(manifest_version),
                    artifacts: artifacts
                        .into_iter()
                        .map(|artifact| pb::SyncArtifactEntry {
                            artifact: sync_artifact_value(artifact),
                        })
                        .collect(),
                })),
                Effect::DeviceKeyRotation {
                    step,
                    reference,
                    expected_old,
                    candidate,
                    secret_ticket,
                } => pb::EffectKind::DeviceKeyRotation(Box::new(pb::DeviceKeyRotation {
                    step: match step {
                        RotationStep::Lookup => pb::DeviceKeyRotationStep::Lookup,
                        RotationStep::Stage => pb::DeviceKeyRotationStep::Stage,
                        RotationStep::Activate => pb::DeviceKeyRotationStep::Activate,
                        RotationStep::Retire => pb::DeviceKeyRotationStep::Retire,
                    },
                    reference,
                    expected_old: expected_old.as_bytes().to_vec(),
                    candidate: candidate
                        .map(|key| key.as_bytes().to_vec())
                        .unwrap_or_default(),
                    handover_ticket: secret_ticket.map_or(0, crate::Ticket::get),
                })),
                Effect::DeviceKeyRemoval {
                    step,
                    reference,
                    rotation_references,
                } => pb::EffectKind::DeviceKeyRemoval(Box::new(pb::DeviceKeyRemoval {
                    step: match step {
                        DeviceKeyRemovalStep::Lookup => pb::DeviceKeyRemovalStep::Lookup,
                        DeviceKeyRemovalStep::Remove => pb::DeviceKeyRemovalStep::Remove,
                    },
                    reference,
                    rotation_references,
                })),
                Effect::RemoveAccountData { reference, items } => {
                    pb::EffectKind::RemoveAccountData(Box::new(pb::RemoveAccountData {
                        reference,
                        items: items
                            .into_iter()
                            .map(|item| pb::AccountDataEntry {
                                item: match item {
                                    AccountDataItem::DataRoot => pb::AccountDataItem::DataRoot,
                                },
                            })
                            .collect(),
                    }))
                }
            }),
        })),
        Event::Sync(status) => pb::EventKind::Sync(Box::new(pb::SyncStatusChanged {
            status: match status {
                SyncStatus::Unlocking => pb::SyncStatus::Unlocking,
                SyncStatus::Resolving => pb::SyncStatus::Resolving,
                SyncStatus::Ready => pb::SyncStatus::Ready,
                SyncStatus::Waiting => pb::SyncStatus::Waiting,
                SyncStatus::NeedsJoin => pb::SyncStatus::NeedsJoin,
                SyncStatus::NotSignedIn => pb::SyncStatus::NotSignedIn,
                SyncStatus::DeviceKeyMissing => pb::SyncStatus::DeviceKeyMissing,
                SyncStatus::DeviceKeyUnavailable => pb::SyncStatus::DeviceKeyUnavailable,
                SyncStatus::Stopped => pb::SyncStatus::Stopped,
            },
        })),
        Event::ChromiumInvalidation(invalidation) => {
            pb::EventKind::ChromiumInvalidation(Box::new(pb::ChromiumInvalidation {
                hints: Some(match invalidation {
                    ChromiumInvalidation::CatchUp { user_initiated } => {
                        pb::ChromiumInvalidationHints::CatchUp(Box::new(pb::ChromiumCatchUp {
                            user_initiated,
                        }))
                    }
                    ChromiumInvalidation::Profiles(profiles) => {
                        pb::ChromiumInvalidationHints::Profiles(Box::new(
                            pb::ChromiumProfileHints {
                                profiles: profiles
                                    .into_iter()
                                    .map(|hint| pb::ChromiumProfileHint {
                                        profile: hint.profile,
                                        data_types: hint
                                            .data_types
                                            .into_iter()
                                            .map(|id| pb::ChromiumDataType { id })
                                            .collect(),
                                        excluding_client: hint.excluding_client,
                                    })
                                    .collect(),
                            },
                        ))
                    }
                }),
            }))
        }
        Event::ChromiumKeysChanged => pb::EventKind::ChromiumKeysChanged(Box::default()),
        Event::StartOverNotice => pb::EventKind::StartOverNotice(Box::default()),
        Event::SyncReport(report) => pb::EventKind::SyncReport(Box::new(pb::SyncReport {
            last_success_ms: report.last_success_ms,
            round_running: report.round_running,
            problem: match report.problem {
                None => pb::SyncProblem::None,
                Some(crate::SyncProblem::Offline) => pb::SyncProblem::Offline,
                Some(crate::SyncProblem::ServiceError) => pb::SyncProblem::ServiceError,
                Some(crate::SyncProblem::NotSignedIn) => pb::SyncProblem::NotSignedIn,
                Some(crate::SyncProblem::DeviceRemoved) => pb::SyncProblem::DeviceRemoved,
                Some(crate::SyncProblem::DeviceKeyMissing) => pb::SyncProblem::DeviceKeyMissing,
                Some(crate::SyncProblem::DeviceKeyUnavailable) => {
                    pb::SyncProblem::DeviceKeyUnavailable
                }
                Some(crate::SyncProblem::ResetRequired) => pb::SyncProblem::ResetRequired,
                Some(crate::SyncProblem::UnnamedFailure) => pb::SyncProblem::UnnamedFailure,
                Some(crate::SyncProblem::LocalStateMissing) => pb::SyncProblem::LocalStateMissing,
            },
            failed_rounds: report.failed_rounds,
            setup_required: report.setup_required,
        })),
        Event::PinScopeApplied {
            operation,
            revision,
        } => pb::EventKind::PinScopeApplied(Box::new(pb::PinScopeApplied {
            operation: operation.as_bytes().to_vec(),
            revision: revision.get(),
        })),
        Event::StreamClosed { stream } => pb::EventKind::StreamClosed(Box::new(pb::StreamClosed {
            stream: Some(pb::EffectToken {
                mount: stream.mount,
                serial: stream.serial,
            }),
        })),
        Event::Closing(progress) => pb::EventKind::Closing(Box::new(scan_progress(0, progress))),
        Event::Closed { report, error } => pb::EventKind::Closed(Box::new(pb::Closed {
            report: close_report(report),
            error: error.as_ref().map(store_error),
        })),
    };
    pb::Event { kind: Some(kind) }
}

fn pin_repair_contribution_message(
    contribution: phi_core::pin_identity::resolution::Contribution,
) -> pb::PinRepairContribution {
    pb::PinRepairContribution {
        candidate: contribution.candidate,
        source: contribution.source.as_str().to_owned(),
    }
}

fn pin_repair_cases_message(
    cases: phi_store::data::pin_repair_cases::RepairCases,
) -> pb::PinRepairCases {
    use phi_store::data::pin_repair_cases::OwnerKind;
    pb::PinRepairCases {
        store: cases.store.as_bytes().to_vec(),
        revision: cases.revision.get(),
        cases: cases
            .cases
            .into_iter()
            .map(|case| pb::PinRepairCase {
                repair_case: case.case.as_bytes().to_vec(),
                evidence_digest: case.evidence_digest.to_vec(),
                generation: case.generation.get(),
                decidable: case.decidable,
                sources: case
                    .sources
                    .into_iter()
                    .map(|(row, revision)| pb::PinRepairSource {
                        row: row.as_str().to_owned(),
                        revision: revision.get(),
                    })
                    .collect(),
                contributions: case
                    .contributions
                    .into_iter()
                    .map(|c| pb::PinRepairCaseContribution {
                        contribution: Some(pin_repair_contribution_message(c.contribution)),
                        owner_kind: match c.owner_kind {
                            OwnerKind::App => pb::PinRepairOwnerKind::App,
                            OwnerKind::Profile => pb::PinRepairOwnerKind::Profile,
                            OwnerKind::Space => pb::PinRepairOwnerKind::Space,
                        },
                        owner_group: c.owner_group,
                    })
                    .collect(),
                decision: case.decision.map(|decision| pb::PinRepairCaseDecision {
                    operation: decision.operation.as_bytes().to_vec(),
                    planned: decision
                        .planned
                        .into_iter()
                        .map(|planned| pb::PinRepairPlannedRow {
                            contribution: Some(pin_repair_contribution_message(
                                planned.contribution,
                            )),
                            row: planned.row.as_str().to_owned(),
                            partner: planned.partner.map(|row| row.as_str().to_owned()),
                        })
                        .collect(),
                }),
            })
            .collect(),
    }
}

fn held_input_message(held: phi_store::data::held_input::HeldInput) -> pb::HeldInput {
    use phi_store::data::held_input::{InboundHold as In, OutboundHold as Out};
    pb::HeldInput {
        store: held.store.as_bytes().to_vec(),
        revision: held.revision.get(),
        pin_input_unclassified: held.pin_input_unclassified,
        inbound: held
            .inbound
            .into_iter()
            .map(|c| pb::InboundHeldCount {
                family: c.family.map(family),
                reason: match c.reason {
                    In::Unreadable => pb::InboundHold::Unreadable,
                    In::UnknownKind => pb::InboundHold::UnknownKind,
                    In::AwaitingLanding => pb::InboundHold::AwaitingLanding,
                    In::Contradictory => pb::InboundHold::Contradictory,
                    In::InvalidPinIdentity => pb::InboundHold::InvalidPinIdentity,
                    In::DeletionDeferred => pb::InboundHold::DeletionDeferred,
                    In::AwaitingProfile => pb::InboundHold::AwaitingProfile,
                    In::AwaitingPartner => pb::InboundHold::AwaitingPartner,
                    In::Parked => pb::InboundHold::Parked,
                    In::PinRepair => pb::InboundHold::PinRepair,
                    In::UnsupportedValue => pb::InboundHold::UnsupportedValue,
                },
                count: c.count,
            })
            .collect(),
        outbound: held
            .outbound
            .into_iter()
            .map(|c| pb::OutboundHeldCount {
                family: family(c.family),
                reason: match c.reason {
                    Out::Stopped => pb::OutboundHold::Stopped,
                    Out::Rejected => pb::OutboundHold::Rejected,
                    Out::Oversized => pb::OutboundHold::Oversized,
                    Out::OutcomeUnknown => pb::OutboundHold::OutcomeUnknown,
                    Out::DeletionWaiting => pb::OutboundHold::DeletionWaiting,
                    Out::EditWaiting => pb::OutboundHold::EditWaiting,
                },
                count: c.count,
            })
            .collect(),
    }
}

fn family(family: Family) -> pb::Family {
    match family {
        Family::Profiles => pb::Family::Profiles,
        Family::Spaces => pb::Family::Spaces,
        Family::Pins => pb::Family::Pins,
        Family::Bookmarks => pb::Family::Bookmarks,
        Family::Rules => pb::Family::Rules,
        Family::Settings => pb::Family::Settings,
    }
}

fn space_owner_message(profile: LocalProfileId, space: SpaceRef) -> pb::SpaceOwner {
    pb::SpaceOwner {
        profile: profile.as_str().into(),
        space: Some(pb::SpaceRef {
            kind: Some(match space {
                SpaceRef::Default => pb::SpaceRefKind::DefaultSpace(empty()),
                SpaceRef::Space(id) => pb::SpaceRefKind::Space(id.as_str().into()),
            }),
        }),
    }
}

fn pin_owner_message(owner: pins::Owner) -> pb::PinOwner {
    pb::PinOwner {
        kind: Some(match owner {
            pins::Owner::App => pb::PinOwnerKind::App(empty()),
            pins::Owner::Profile(profile) => pb::PinOwnerKind::Profile(profile.as_str().into()),
            pins::Owner::Space { profile, space } => {
                pb::PinOwnerKind::Space(Box::new(space_owner_message(profile, space)))
            }
        }),
    }
}

/// A Space without an override carries no appearance message.
fn appearance(value: Appearance) -> Option<pb::SpaceAppearance> {
    if value == Appearance::default() {
        return None;
    }
    let double = |number: Option<Number>| number.map(|number| Double::new(number.get()));
    Some(pb::SpaceAppearance {
        theme: value.theme,
        opacity_light: double(value.opacity_light),
        opacity_dark: double(value.opacity_dark),
        pure_theme_slider: double(value.pure_theme_slider),
        overlay_light_saturation: double(value.overlay_light_saturation),
        overlay_dark_saturation: double(value.overlay_dark_saturation),
        window_background_dark_saturation: double(value.window_background_dark_saturation),
        palette: value.palette.map(|palette| pb::ThemePalette {
            mac_json: value.mac_palette_json,
            hue: Double::new(palette.hue.get()),
            saturation: Double::new(palette.saturation.get()),
            brightness: Double::new(palette.brightness.get()),
            harmony: match palette.harmony {
                PaletteHarmony::Single => pb::PaletteHarmony::Single,
                PaletteHarmony::Analogous => pb::PaletteHarmony::Analogous,
                PaletteHarmony::Complementary => pb::PaletteHarmony::Complementary,
                PaletteHarmony::SplitComplementary => pb::PaletteHarmony::SplitComplementary,
            },
        }),
    })
}

fn snapshot_message(value: Snapshot) -> pb::Snapshot {
    pb::Snapshot {
        store: value.store.as_bytes().to_vec(),
        revision: value.revision.get(),
        content: Some(match value.content {
            Content::Profiles(profiles) => {
                pb::SnapshotContent::Profiles(Box::new(pb::ProfilesSnapshot {
                    profiles: profiles
                        .into_iter()
                        .map(|profile| pb::ProfileRow {
                            id: profile.id.as_str().into(),
                            display_name: profile.display_name,
                            available: profile.available,
                            device_only: profile.device_only,
                            in_account: profile.in_account,
                            leaving_account: profile.leaving_account,
                        })
                        .collect(),
                }))
            }
            Content::Spaces {
                strip,
                default_space,
            } => pb::SnapshotContent::Spaces(Box::new(pb::SpacesSnapshot {
                spaces: strip
                    .into_iter()
                    .map(|space| pb::SpaceRow {
                        id: space.id.as_str().into(),
                        profile: space.profile.as_str().into(),
                        name: space.name,
                        color_hex: space.color_hex,
                        icon_name: space.icon_name,
                        profile_available: space.profile_available,
                        appearance: appearance(space.appearance),
                    })
                    .collect(),
                default_space: default_space.as_str().into(),
            })),
            Content::Pins {
                scope: actual,
                generation,
                pending,
                pins,
            } => pb::SnapshotContent::Pins(Box::new(pb::PinsSnapshot {
                scope: scope(actual),
                scope_generation: generation.get(),
                pending: pending.map(|pending| pb::PendingPinScope {
                    transition: pending.transition.as_bytes().to_vec(),
                    target: scope(pending.target),
                    desired_revision: pending.desired_revision.get(),
                }),
                pins: pins
                    .into_iter()
                    .map(|pin| pb::PinRow {
                        id: pin.id.as_str().into(),
                        owner: Some(pin_owner_message(pin.owner)),
                        title: pin.title,
                        url: pin.url,
                        needs_metadata: pin.needs_metadata,
                        partner: pin.partner.map(|partner| partner.as_str().into()),
                        layout: pin.layout,
                        last_seen_ms: pin.last_seen_ms,
                        image_primary: pin.images[0],
                        image_secondary: pin.images[1],
                        revision: pin.revision,
                        panes: pin
                            .panes
                            .into_iter()
                            .map(|member| member.as_str().into())
                            .collect(),
                        created_ms: pin.created_ms,
                        updated_ms: pin.updated_ms,
                        icon: pin.icon,
                        override_title: pin.override_title,
                        split_icon: pin.split_icon,
                    })
                    .collect(),
            })),
            Content::Bookmarks(rows) => {
                pb::SnapshotContent::Bookmarks(Box::new(pb::BookmarksSnapshot {
                    bookmarks: rows
                        .into_iter()
                        .map(|row| pb::BookmarkRow {
                            id: row.id.as_str().into(),
                            parent: row.parent.map(|parent| parent.as_str().into()),
                            owner: Some(space_owner_message(row.owner.profile, row.owner.space)),
                            folder: row.folder,
                            title: row.title,
                            url: row.url,
                            override_title: row.override_title,
                            icon: row.icon,
                            folder_color: row.folder_color,
                            pane_icons: row
                                .pane_icons
                                .into_iter()
                                .map(Option::unwrap_or_default)
                                .collect(),
                            split_icon: row.split_icon,
                            secondary_url: row.secondary_url,
                            secondary_title: row.secondary_title,
                            layout: row.layout,
                            needs_metadata: row.needs_metadata,
                            last_seen_ms: row.last_seen_ms,
                            image_primary: row.images[0],
                            image_secondary: row.images[1],
                            revision: row.revision,
                            extra_panes: row
                                .extra_panes
                                .into_iter()
                                .map(|pane| pb::ExtraPaneRow {
                                    url: pane.url,
                                    title: pane.title,
                                })
                                .collect(),
                            source: row.source,
                            created_ms: row.created_ms,
                            updated_ms: row.updated_ms,
                        })
                        .collect(),
                }))
            }
            Content::Rules(rows) => pb::SnapshotContent::Rules(Box::new(pb::RulesSnapshot {
                rules: rows
                    .into_iter()
                    .map(|rule| pb::RuleRow {
                        id: rule.id.as_str().into(),
                        host: rule.host,
                        path_prefix: rule.path_prefix,
                        target: Some(pb::RuleTarget {
                            kind: Some(match rule.target {
                                rules::Target::Default => pb::RuleTargetKind::DefaultSpace(empty()),
                                rules::Target::Space(id) => {
                                    pb::RuleTargetKind::Space(id.as_str().into())
                                }
                                rules::Target::Kiosk => pb::RuleTargetKind::Kiosk(empty()),
                                rules::Target::Incognito => pb::RuleTargetKind::Incognito(empty()),
                            }),
                        }),
                        ask: rule.ask,
                    })
                    .collect(),
            })),
            Content::Settings(rows) => {
                pb::SnapshotContent::Settings(Box::new(pb::SettingsSnapshot {
                    settings: rows
                        .into_iter()
                        .map(|row| pb::SettingRow {
                            key: setting_key_message(row.key),
                            value: row.value.map(|value| match value {
                                Scalar::Bool(value) => pb::SettingRowValue::Boolean(value),
                                Scalar::String(value) => pb::SettingRowValue::Text(value),
                                Scalar::Int(value) => pb::SettingRowValue::Integer(value),
                            }),
                        })
                        .collect(),
                }))
            }
        }),
    }
}

fn incomplete(cause: snapshot::Incomplete) -> pb::Incomplete {
    match cause {
        snapshot::Incomplete::Cancelled => pb::Incomplete::Cancelled,
        snapshot::Incomplete::Deadline => pb::Incomplete::Deadline,
        snapshot::Incomplete::Busy => pb::Incomplete::Busy,
        snapshot::Incomplete::Read => pb::Incomplete::Read,
        snapshot::Incomplete::Interrupted => pb::Incomplete::Interrupted,
    }
}

fn scan_progress(attempt: u8, progress: snapshot::Progress) -> pb::ScanProgress {
    let (stage, table, rows) = match progress {
        snapshot::Progress::SchemaValidated => (pb::ScanStage::SchemaValidated, 0, 0),
        snapshot::Progress::TableStarted { table, rows } => {
            (pb::ScanStage::TableStarted, table, rows)
        }
        snapshot::Progress::RowScanned { table, rows } => (pb::ScanStage::RowScanned, table, rows),
    };
    pb::ScanProgress {
        attempt: attempt.into(),
        stage,
        table,
        rows,
    }
}

fn close_report(report: CloseReport) -> pb::CloseReport {
    match report {
        CloseReport::Clean => pb::CloseReport::Clean,
        CloseReport::Unclean => pb::CloseReport::Unclean,
        CloseReport::NotMounted => pb::CloseReport::NotMounted,
        CloseReport::Poisoned => pb::CloseReport::Poisoned,
    }
}

fn mount_error(error: &MountError) -> pb::MountUnavailable {
    let failure = match error {
        MountError::Lock(locking::Error::Busy) => pb::MountFailure::LockBusy,
        MountError::Lock(locking::Error::InvalidPath) => pb::MountFailure::LockInvalidPath,
        MountError::Lock(locking::Error::Io(_)) => pb::MountFailure::LockIo,
        MountError::NotActivated => pb::MountFailure::NotActivated,
        MountError::MigrationRequired(_) => pb::MountFailure::MigrationRequired,
        // A migration session whose control database cannot be read.
        MountError::Migration(migration::Error::Control(_)) => pb::MountFailure::Control,
        MountError::Migration(_) => pb::MountFailure::Activation,
        MountError::Activation(_) => pb::MountFailure::Activation,
        MountError::Control(_) => pb::MountFailure::Control,
        MountError::Store(_) => pb::MountFailure::Store,
        MountError::Entropy => pb::MountFailure::Entropy,
        MountError::Closed => pb::MountFailure::Closed,
        MountError::Cancelled => pb::MountFailure::Cancelled,
    };
    pb::MountUnavailable {
        failure,
        store: match error {
            MountError::Store(error) => Some(store_error(error)),
            _ => None,
        },
        migration: match error {
            MountError::MigrationRequired(Some(status)) => Some(migration_status(status)),
            _ => None,
        },
    }
}

/// The failure family of a store error. The nested causes of the key, pairing,
/// sync and profile families are not separated: no host message can trigger
/// them yet, and their native mapping is still to be defined.
fn store_error(error: &data::Error) -> pb::StoreError {
    use pb::StoreErrorCode as Code;
    let mut cause = pb::Incomplete::Unspecified;
    let mut refused = None;
    let code = match error {
        data::Error::Control(_) => Code::Control,
        data::Error::VerificationIncomplete(incomplete_cause) => {
            cause = incomplete(*incomplete_cause);
            Code::VerificationIncomplete
        }
        data::Error::VerificationUnclassified { .. } => Code::VerificationUnclassified,
        // A close event already says "unclean"; report what made it so.
        data::Error::UncleanClose(inner) => return store_error(inner),
        data::Error::InvalidPath => Code::InvalidPath,
        data::Error::InvalidData => Code::InvalidData,
        data::Error::UnsupportedState => Code::UnsupportedState,
        data::Error::RecoveryRequired => Code::RecoveryRequired,
        data::Error::CleanupPendingRepair(_)
        | data::Error::CleanupPendingNativeEffects
        | data::Error::CleanupPendingKeyOperation(_) => Code::CleanupPending,
        data::Error::StaleSession => Code::StaleSession,
        data::Error::OperationIdConflict => Code::OperationIdConflict,
        data::Error::AccountDeleted => Code::AccountDeleted,
        data::Error::Busy => Code::Busy,
        data::Error::Exhausted => Code::Exhausted,
        data::Error::Fenced => Code::Fenced,
        data::Error::CommitOutcomeUnknown => Code::CommitOutcomeUnknown,
        data::Error::Storage(_) => Code::Storage,
        data::Error::Clock => Code::Clock,
        data::Error::GuestRetired => Code::GuestRetired,
        data::Error::GuestTransferRejected(reason) => {
            refused = Some(rejection(*reason));
            Code::GuestTransferRejected
        }
        _ => Code::Other,
    };
    pb::StoreError {
        code,
        incomplete: cause,
        rejection: refused,
    }
}

fn scope(scope: Scope) -> pb::PinScope {
    match scope {
        Scope::App => pb::PinScope::App,
        Scope::Profile => pb::PinScope::Profile,
        Scope::Space => pb::PinScope::Space,
    }
}

fn rejection(reason: Rejection) -> pb::Rejection {
    use pb::RejectionCode as Code;
    let mut repair_case = Vec::new();
    let code = match reason {
        Rejection::StaleRevision => Code::StaleRevision,
        Rejection::NotFound => Code::NotFound,
        Rejection::WrongOwner => Code::WrongOwner,
        Rejection::ProtectedRoot => Code::ProtectedRoot,
        Rejection::InvalidState => Code::InvalidState,
        Rejection::InvalidParent => Code::InvalidParent,
        Rejection::InvalidTree => Code::InvalidTree,
        Rejection::WouldCycle => Code::WouldCycle,
        Rejection::InvalidRank => Code::InvalidRank,
        Rejection::UnavailableOwner => Code::UnavailableOwner,
        Rejection::InvalidUrl => Code::InvalidUrl,
        Rejection::InvalidAsset => Code::InvalidAsset,
        Rejection::InvalidSetting => Code::InvalidSetting,
        Rejection::StaleScope => Code::StaleScope,
        Rejection::PinIdentityRepairRequired(case) => {
            repair_case = case.as_bytes().to_vec();
            Code::PinIdentityRepairRequired
        }
        Rejection::StaleRepairEvidence => Code::StaleRepairEvidence,
        Rejection::InvalidRepairDecision => Code::InvalidRepairDecision,
        Rejection::RepairDecisionAlreadyRecorded => Code::RepairDecisionAlreadyRecorded,
        Rejection::RepairDecisionRequired => Code::RepairDecisionRequired,
        Rejection::RepairApplicationBlocked => Code::RepairApplicationBlocked,
        Rejection::RepairAlreadyResolved => Code::RepairAlreadyResolved,
        Rejection::ScopeApplicationBlocked => Code::ScopeApplicationBlocked,
    };
    pb::Rejection { code, repair_case }
}

fn outcome(value: Outcome) -> pb::Outcome {
    let revision = value.revision().get();
    let local = |ids: Vec<String>| Box::new(pb::LocalIds { ids });
    let kind = match value {
        Outcome::Changed(_) => pb::OutcomeKind::Changed(empty()),
        Outcome::Unchanged(_) => pb::OutcomeKind::Unchanged(empty()),
        Outcome::Rejected { reason, .. } => pb::OutcomeKind::Rejected(Box::new(rejection(reason))),
        Outcome::Created { ids, .. } => {
            pb::OutcomeKind::Created(local(ids.iter().map(|id| id.as_str().to_owned()).collect()))
        }
        Outcome::RulesCreated { ids, .. } => pb::OutcomeKind::RulesCreated(local(
            ids.iter().map(|id| id.as_str().to_owned()).collect(),
        )),
        Outcome::SpaceCreated { id, root, .. } => {
            pb::OutcomeKind::SpaceCreated(Box::new(pb::SpaceCreated {
                id: id.as_str().to_owned(),
                root: root.as_str().to_owned(),
            }))
        }
        Outcome::PinScopeRequested { intent, .. } => {
            pb::OutcomeKind::PinScopeRequested(Box::new(pb::PinScopeIntent {
                source: scope(intent.source),
                target: scope(intent.target),
                generation: intent.generation.get(),
                preferred_profile: intent
                    .preferred_profile
                    .map(|profile| profile.as_str().to_owned()),
                preferred_space: intent
                    .preferred_space
                    .map(|space| space.as_str().to_owned()),
            }))
        }
        Outcome::PinRepairResolved { case, .. } => {
            pb::OutcomeKind::PinRepairResolved(case.as_bytes().to_vec())
        }
        Outcome::PinRepairDecisionRecorded { case, .. } => {
            pb::OutcomeKind::PinRepairDecisionRecorded(case.as_bytes().to_vec())
        }
    };
    pb::Outcome {
        revision,
        kind: Some(kind),
    }
}

#[cfg(test)]
#[path = "convert_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "convert_wide_tests.rs"]
mod wide_tests;

/// The answer of a work of a request to start over (ABI 1.64). A date or a
/// time that the service did not name is 0, a name that it did not name
/// empty.
fn start_over_state(answer: StartOverState) -> pb::StartOverState {
    use pb::StartOverOutcome as Outcome;
    let mut state = pb::StartOverState::default();
    state.outcome = match answer {
        StartOverState::Pending {
            execute_after_ms,
            code,
        } => {
            state.execute_after_ms = execute_after_ms;
            state.verification_code = code;
            Outcome::Pending
        }
        StartOverState::Ready {
            execute_after_ms,
            code,
        } => {
            state.execute_after_ms = execute_after_ms;
            state.verification_code = code;
            Outcome::Ready
        }
        StartOverState::Approved => Outcome::Approved,
        StartOverState::Denied => Outcome::Denied,
        StartOverState::Blocked {
            last_active_ms,
            device_name,
        } => {
            state.last_active_ms = last_active_ms.unwrap_or(0);
            state.device_name = device_name.unwrap_or_default();
            Outcome::Blocked
        }
        StartOverState::Expired => Outcome::Expired,
        StartOverState::Executed => Outcome::Executed,
        StartOverState::None => Outcome::None,
        StartOverState::DevicesActive {
            last_active_ms,
            device_name,
        } => {
            state.last_active_ms = last_active_ms.unwrap_or(0);
            state.device_name = device_name.unwrap_or_default();
            Outcome::DevicesActive
        }
        StartOverState::RequestExists { execute_after_ms } => {
            state.execute_after_ms = execute_after_ms.unwrap_or(0);
            Outcome::RequestExists
        }
        StartOverState::StaleAuthentication => Outcome::StaleAuthentication,
        StartOverState::AccountEmpty => Outcome::AccountEmpty,
        StartOverState::DeviceKnown => Outcome::DeviceKnown,
        StartOverState::Conflict => Outcome::Conflict,
        StartOverState::TooEarly { execute_after_ms } => {
            state.execute_after_ms = execute_after_ms.unwrap_or(0);
            Outcome::TooEarly
        }
        StartOverState::NotOffered => Outcome::NotOffered,
        StartOverState::NotJoinable => Outcome::NotJoinable,
        StartOverState::NotSignedIn => Outcome::NotSignedIn,
        StartOverState::Unavailable => Outcome::Unavailable,
        StartOverState::DeviceKeyMissing => Outcome::DeviceKeyMissing,
        StartOverState::DeviceKeyUnavailable => Outcome::DeviceKeyUnavailable,
        StartOverState::Busy => Outcome::Busy,
    };
    state
}
