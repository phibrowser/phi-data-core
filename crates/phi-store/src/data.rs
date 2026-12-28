//! Account-owned local transactions. The initial writer admits the validated
//! bookmark/rule/ordinary-setting/stable-pin creation/content subset; other persisted families fail closed until their typed
//! validators and recovery handlers are implemented. This is not client cutover.
use crate::{
    control::{self, Authority, ControlStore},
    locking, snapshot,
    values::TimestampValue,
    verification::{self, Comparison, DataState},
};
use phi_core::{
    commands::{Command, Outcome, Rejection, RenameTarget, Request, SpaceRef},
    ids::{LocalProfileId, LocalSpaceId, OperationId, StoreId, StoreRevision},
    timestamp::{LocalTimestamp, MillisecondRounding},
    wire::{self, Message},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
#[path = "data_tests.rs"]
mod tests;

#[path = "data_guest.rs"]
mod guest;
pub(crate) use guest::GuestLocal;

#[path = "data_account_deletion.rs"]
pub mod account_deletion;
#[path = "data_rollback.rs"]
pub mod rollback;
#[path = "data_approval.rs"]
pub mod approval;
#[path = "data_bookmark_cloning.rs"]
mod bookmark_cloning;
#[path = "data_bookmark_deletion_preview.rs"]
pub mod bookmark_deletion_preview;
#[path = "data_bookmark_import.rs"]
mod bookmark_import;
#[path = "data_bookmark_projection.rs"]
mod bookmark_projection;
#[path = "data_cleanup.rs"]
pub mod cleanup;
#[path = "data_creation.rs"]
mod creation;
#[path = "data_deletion.rs"]
mod deletion;
#[path = "data_device_only.rs"]
pub(in crate::data) mod device_only;
#[path = "data_editing.rs"]
mod editing;
#[path = "data_enrollment.rs"]
pub mod enrollment;
#[path = "data_first_rows.rs"]
mod first_rows;
#[path = "data_guest_transfer.rs"]
pub mod guest_transfer;
#[path = "data_held_input.rs"]
pub mod held_input;
#[path = "data_images.rs"]
pub mod images;
#[path = "data_import_gate.rs"]
pub(crate) mod import_gate;
#[path = "data_key_effects.rs"]
pub mod key_effects;
#[path = "data_last_seen.rs"]
pub mod last_seen;
#[path = "data_local_replace.rs"]
pub mod local_replace;
#[path = "data_local_tabs.rs"]
mod local_tabs;
#[path = "data_migration_v13.rs"]
pub(crate) mod migration_v13;
#[path = "data_movement.rs"]
mod movement;
#[path = "data_pairing_operation.rs"]
pub mod pairing;
#[path = "data_pairing_preview.rs"]
pub mod pairing_preview;
#[path = "data_pairing_review.rs"]
pub mod pairing_review;
#[path = "data_pin_allocation.rs"]
pub mod pin_allocation;
#[path = "data_pin_conversion.rs"]
mod pin_conversion;
#[path = "data_pin_icon.rs"]
pub mod pin_icon;
#[path = "data_pin_repair_cases.rs"]
pub mod pin_repair_cases;
#[path = "data_pin_scope.rs"]
pub mod pin_scope;
#[path = "data_pin_settlement.rs"]
pub(crate) mod pin_settlement;
#[path = "data_pins.rs"]
mod pins;
#[path = "data_profile_content.rs"]
mod profile_content;
#[path = "data_profile_creation.rs"]
pub mod profile_creation;
#[path = "data_profile_deletion.rs"]
pub mod profile_deletion;
#[path = "data_profile_reconcile.rs"]
pub mod profile_reconcile;
#[path = "data_profile_rename.rs"]
pub mod profile_rename;
#[path = "data_read.rs"]
pub mod read;
#[path = "data_registration.rs"]
pub mod registration;
#[path = "data_repairs.rs"]
mod repairs;
#[path = "data_retirement.rs"]
mod retirement;
#[path = "data_rotation.rs"]
pub mod rotation;
#[path = "data_rules.rs"]
mod rules;
#[path = "data_pin_scope_conversion.rs"]
mod scope_conversion;
#[path = "data_settings.rs"]
mod settings;
#[path = "data_space_binding.rs"]
mod space_binding;
#[path = "data_space_content.rs"]
mod space_content;
#[path = "data_space_create.rs"]
mod space_create;
#[path = "data_space_deletion.rs"]
pub mod space_deletion;
#[path = "data_space_opacity.rs"]
mod space_opacity;
#[path = "data_space_order.rs"]
mod space_order;
#[path = "data_space_presentation.rs"]
mod space_presentation;
#[path = "data_space_theme.rs"]
mod space_theme;
#[path = "data_start_over.rs"]
pub mod start_over;
#[path = "data_sync.rs"]
pub mod sync;

enum Mutation {
    ChangePinScope(Box<pin_scope::Plan>),
    ApplyPinScope(Box<scope_conversion::Plan>),
    CreateSpace(Box<space_create::Plan>),
    InitializeAccount(Box<first_rows::Plan>),
    EditSpace(Box<space_content::Plan>),
    RebindSpace(Box<space_content::Plan>),
    ReorderSpaces(Box<space_order::Plan>),
    SetSpaceTheme(Box<space_theme::Plan>),
    EditSpaceOpacity(Box<space_opacity::Plan>),
    SetSpacePresentation(Box<space_presentation::Plan>),
    SetDefaultSpace(Box<settings::default_space::Plan>),
    ApplyPinRepair(Box<pins::ApplicationPlan>),
    RecordPinRepairDecision(Box<repairs::DecisionPlan>),
    RecordPinScopeRepairDecision(Box<scope_conversion::repair::decision::Plan>),
    SetPinSplit(Box<pins::SplitPlan>),
    TransferPin(Box<pins::TransferPlan>),
    DeletePin(Box<phi_core::pins::DeletePlan>),
    CreatePins(Box<phi_core::pins::CreatePlan>),
    EditPin(Box<pins::Plan>),
    EditSetting(Box<settings::Plan>),
    EditRules(Box<rules::Plan>),
    Rename {
        id: String,
        title: String,
        sync_uuid: Option<Vec<u8>>,
    },
    Move(Vec<phi_core::bookmarks::movement::Placement>),
    MoveSelection(phi_core::bookmarks::selection::Plan),
    Delete(phi_core::bookmarks::deletion::Deletion),
    CreateFolder(Box<phi_core::bookmarks::creation::CreationPlan>),
    CreateBookmark(Box<phi_core::bookmarks::creation::BookmarkPlan>),
    CreateFolderWithBookmarks(Box<phi_core::bookmarks::creation::FolderWithBookmarksPlan>),
    /// A conversion between bookmarks and Pins: both halves, each the
    /// mutation of its single command.
    Conversion(Box<pin_conversion::Plan>),
    /// A copy of bookmark rows: each copy as its single creation command
    /// plans it, and the members that no single command sets.
    Clone(Box<bookmark_cloning::Plan>),
    /// A chunk of imported bookmarks: each row that is not skipped as its
    /// single creation command plans it, and each row's imported source.
    Import(Box<bookmark_import::Plan>),
    /// Another browser's pinned entries: each owner's copies as the mutation
    /// of its `CreatePins`.
    ImportPins(Box<pins::import::Plan>),
    EditBookmark {
        id: String,
        plan: Box<phi_core::bookmarks::editing::EditPlan>,
        sync_uuid: Option<Vec<u8>>,
    },
}
struct Planned {
    mutation: Mutation,
    overwritten: Option<i64>,
}
/// What one command writes: the operation and the digest of its receipt, the
/// request when a request was planned, and whether the caller holds the
/// transaction.
struct Entry<'a> {
    operation: OperationId,
    digest: [u8; 32],
    /// `None` for a mutation that a transfer planned without a request.
    request: Option<&'a Request>,
    /// The write belongs to a transaction that the caller began and ends
    /// (`guest_transfer`). A failure is then the caller's to roll back.
    joined: bool,
}
/// The transaction of one command, or the caller's.
enum Writer<'a> {
    Own(rusqlite::Transaction<'a>),
    Joined(&'a Connection),
}
impl std::ops::Deref for Writer<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            Self::Own(tx) => tx,
            Self::Joined(db) => db,
        }
    }
}

fn plan(db: &Connection, request: &Request) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if pin_scope::state(db)?.is_some_and(|s| s.pending.is_some())
        && matches!(
            &request.command,
            Command::EditPin(_)
                | Command::CreatePins(_)
                | Command::DeletePin(_)
                | Command::TransferPin(_)
                | Command::SetPinSplit(_)
                | Command::ConvertBookmarksToPins(_)
                | Command::ConvertPinToBookmark(_)
                | Command::ImportPins(_)
        )
    {
        return Ok(Err(Rejection::StaleScope));
    }
    let gates = repairs::load(db, header(db)?.0)?;
    if let Some(case) = gates.command(request) {
        return Ok(Err(Rejection::PinIdentityRepairRequired(case)));
    }
    let planned = plan_geometry(db, request)?;
    if planned.is_err() {
        return Ok(planned);
    }
    let owners: Vec<_> = match &request.command {
        Command::EditRules(_)
        | Command::EditSpace(_)
        | Command::SetSpacePresentation(_)
        | Command::EditSpaceOpacity(_)
        | Command::SetSpaceTheme(_)
        | Command::ReorderSpaces(_)
        | Command::RebindSpace(_)
        | Command::CreateSpace(_)
        | Command::InitializeAccount(_)
        | Command::EditSetting { .. }
        | Command::SetDefaultSpace(_)
        | Command::ChangePinScope(_)
        | Command::CancelPinScope(_)
        | Command::ApplyPinScope(_)
        | Command::EditPin(_)
        | Command::CreatePins(_)
        | Command::DeletePin(_)
        | Command::TransferPin(_)
        | Command::SetPinSplit(_)
        | Command::RecordPinRepairDecision(_)
        | Command::ApplyPinRepair(_)
        // Each owner is checked as `CreatePins` checks its owner.
        | Command::ImportPins(_) => vec![],
        Command::RenameBookmark(c) => vec![(&c.profile, &c.space)],
        Command::EditBookmark(c) => vec![(&c.owner.profile, &c.owner.space)],
        Command::MoveBookmarks(c) => vec![
            (&c.source.profile, &c.source.space),
            (&c.destination.owner.profile, &c.destination.owner.space),
        ],
        Command::MoveBookmarkSelection(c) => {
            let mut owners = vec![(&c.destination.owner.profile, &c.destination.owner.space)];
            if let Some(space) = &c.source_space {
                owners.push((&c.source_profile, space));
            }
            owners
        }
        Command::DeleteBookmarks(c) => vec![(&c.owner.profile, &c.owner.space)],
        Command::CreateFolder(c) => {
            vec![(&c.destination.owner.profile, &c.destination.owner.space)]
        }
        Command::CreateBookmark(c) => {
            vec![(&c.destination.owner.profile, &c.destination.owner.space)]
        }
        Command::CreateFolderWithBookmarks(c) => vec![(
            &c.folder.destination.owner.profile,
            &c.folder.destination.owner.space,
        )],
        // The Pin half checks its owner as `CreatePins` and `DeletePin` do.
        Command::ConvertBookmarksToPins(c) => vec![(&c.source.profile, &c.source.space)],
        Command::ConvertPinToBookmark(c) => {
            vec![(&c.destination.owner.profile, &c.destination.owner.space)]
        }
        Command::CloneBookmarks(c) => vec![
            (&c.source.profile, &c.source.space),
            (&c.destination.owner.profile, &c.destination.owner.space),
        ],
        Command::ImportBookmarks(c) => {
            vec![(&c.destination.owner.profile, &c.destination.owner.space)]
        }
    };
    for (profile, space) in owners {
        if !writable_owner(db, profile, space)? {
            return Ok(Err(Rejection::UnavailableOwner));
        }
    }
    // Nothing crosses between a device-only Profile and the account.
    if matches!(planned, Ok(Some(_))) && device_only::crosses(db, &request.command)? {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    if let Ok(Some(plan)) = &planned
        && let Some(case) = gates.mutation(db, &plan.mutation)?
    {
        return Ok(Err(Rejection::PinIdentityRepairRequired(case)));
    }
    Ok(planned)
}

fn writable_owner(
    db: &Connection,
    profile: &LocalProfileId,
    space: &SpaceRef,
) -> Result<bool, Error> {
    let available: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
        [profile.as_str()],
        |r| r.get(0),
    )?;
    if !available {
        return Ok(false);
    }
    match space {
        SpaceRef::Default=>space_deletion::writable(db,"default-space"),
        SpaceRef::Space(id)=>Ok(space_deletion::writable(db,id.as_str())? && db.query_row("SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=? AND profile_id=? AND visibility=0)",params![id.as_str(),profile.as_str()],|r|r.get(0))?),
    }
}

fn plan_geometry(
    db: &Connection,
    request: &Request,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    match &request.command {
        Command::ChangePinScope(c) => pin_scope::plan_change(db, c),
        Command::CancelPinScope(c) => pin_scope::plan_cancel(db, c),
        Command::ApplyPinScope(_) => scope_conversion::plan(db, request),
        Command::SetSpacePresentation(c) => space_presentation::plan(db, c),
        Command::EditSpaceOpacity(c) => space_opacity::plan(db, c),
        Command::SetSpaceTheme(c) => space_theme::plan(db, c),
        Command::ReorderSpaces(ids) => space_order::plan(db, ids),
        Command::RebindSpace(command) => space_content::plan_rebind(db, command),
        Command::CreateSpace(command) => space_create::plan(db, request, command),
        Command::InitializeAccount(command) => first_rows::plan(db, request, command),
        Command::EditSpace(command) => space_content::plan(db, command),
        Command::ApplyPinRepair(command) => pins::plan_application(db, request, command),
        Command::RecordPinRepairDecision(decision) => {
            if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=35 AND operation_uuid=?)",[decision.case.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {
                scope_conversion::repair::decision::plan(db, request, decision)
            } else { repairs::plan_decision(db, request, decision) }
        }
        Command::SetPinSplit(command) => pins::plan_split(db, command),
        Command::TransferPin(command) => pins::plan_transfer(db, request, command),
        Command::DeletePin(command) => pins::plan_delete(db, command),
        Command::CreatePins(command) => pins::plan_create(db, request, command),
        Command::ImportPins(command) => pins::import::plan(db, request, command),
        Command::EditPin(command) => pins::plan(db, command),
        Command::EditSetting { key, value } => settings::plan(db, *key, value),
        Command::SetDefaultSpace(local) => settings::default_space::plan(db, local),
        Command::EditRules(command) => rules::plan(db, request, command),
        Command::EditBookmark(command) => editing::plan(db, command),
        Command::CreateBookmark(command) => {
            let snapshot = movement::snapshot(db)?;
            let id = phi_core::ids::generate_local_tab_id(request.store, request.operation, 0);
            Ok(phi_core::bookmarks::creation::plan_bookmark(
                &snapshot.rows,
                &snapshot.roots,
                command,
                id,
            )
            .map(|plan| {
                Some(Planned {
                    mutation: Mutation::CreateBookmark(Box::new(plan)),
                    overwritten: Some(snapshot.max_stamp),
                })
            }))
        }
        Command::RenameBookmark(command) => {
            let Some(row) = read_bookmark(db, command.id.as_str())? else {
                return Ok(Err(Rejection::NotFound));
            };
            Ok(command
                .plan(RenameTarget {
                    profile: &row.profile,
                    space: &row.space,
                    title: &row.title,
                    url: &row.url,
                    protected_root: row.root,
                })
                .map(|title| {
                    title.map(|title| Planned {
                        mutation: Mutation::Rename {
                            id: command.id.as_str().into(),
                            title,
                            sync_uuid: row.sync_uuid,
                        },
                        overwritten: Some(row.content_stamp),
                    })
                }))
        }
        Command::ConvertBookmarksToPins(command) => {
            pin_conversion::plan_to_pins(db, request, command)
        }
        Command::CloneBookmarks(command) => bookmark_cloning::plan(db, request, command),
        Command::ImportBookmarks(command) => bookmark_import::plan(db, request, command),
        Command::ConvertPinToBookmark(command) => {
            pin_conversion::plan_to_bookmark(db, request, command)
        }
        Command::CreateFolderWithBookmarks(command) => {
            // The ordinals of the planned IDs: the folder, then each bookmark.
            if command.bookmarks.len() > phi_core::bookmarks::creation::MAX_FOLDER_BOOKMARKS {
                return Ok(Err(Rejection::InvalidState));
            }
            let snapshot = movement::snapshot(db)?;
            let ids: Vec<_> = (0..=command.bookmarks.len() as u64)
                .map(|ordinal| {
                    phi_core::ids::generate_local_tab_id(request.store, request.operation, ordinal)
                })
                .collect();
            Ok(phi_core::bookmarks::creation::plan_folder_with_bookmarks(
                &snapshot.rows,
                &snapshot.roots,
                command,
                &ids,
            )
            .map(|plan| {
                Some(Planned {
                    mutation: Mutation::CreateFolderWithBookmarks(Box::new(plan)),
                    overwritten: Some(snapshot.max_stamp),
                })
            }))
        }
        Command::CreateFolder(command) => {
            let snapshot = movement::snapshot(db)?;
            let id = phi_core::ids::generate_local_tab_id(request.store, request.operation, 0);
            Ok(phi_core::bookmarks::creation::plan_folder(
                &snapshot.rows,
                &snapshot.roots,
                command,
                id,
            )
            .map(|plan| {
                Some(Planned {
                    mutation: Mutation::CreateFolder(Box::new(plan)),
                    overwritten: Some(snapshot.max_stamp),
                })
            }))
        }
        Command::DeleteBookmarks(command) => {
            let snapshot = movement::snapshot(db)?;
            Ok(
                phi_core::bookmarks::deletion::plan_delete(
                    &snapshot.rows,
                    &snapshot.roots,
                    command,
                )
                .map(|changes| {
                    Some(Planned {
                        mutation: Mutation::Delete(changes),
                        overwritten: Some(snapshot.max_stamp),
                    })
                }),
            )
        }
        Command::MoveBookmarkSelection(command) => {
            let snapshot = movement::snapshot(db)?;
            let changes = match phi_core::bookmarks::selection::plan(
                &snapshot.rows,
                &snapshot.roots,
                command,
            ) {
                Ok(plan) => plan,
                Err(reason) => return Ok(Err(reason)),
            };
            // A profile-wide source is not permission to touch hidden, terminal
            // or unavailable Spaces. Check every concrete source and neighbor.
            for owner in &changes.owners {
                if !writable_owner(db, &owner.profile, &owner.space)? {
                    return Ok(Err(Rejection::UnavailableOwner));
                }
            }
            Ok(Ok((!changes.changes.is_empty()).then_some(Planned {
                mutation: Mutation::MoveSelection(changes),
                overwritten: Some(snapshot.max_stamp),
            })))
        }
        Command::MoveBookmarks(command) => {
            let snapshot = movement::snapshot(db)?;
            Ok(
                phi_core::bookmarks::movement::plan_move(&snapshot.rows, &snapshot.roots, command)
                    .map(|changes| {
                        (!changes.is_empty()).then_some(Planned {
                            mutation: Mutation::Move(changes),
                            overwritten: Some(snapshot.max_stamp),
                        })
                    }),
            )
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Control(control::Error),
    VerificationIncomplete(snapshot::Incomplete),
    /// Admission stays closed. No automatic retry or corruption inference.
    VerificationUnclassified {
        extended_code: Option<i32>,
    },
    UncleanClose(Box<Error>),
    InvalidPath,
    InvalidData,
    UnsupportedState,
    RecoveryRequired,
    CleanupPendingRepair(OperationId),
    CleanupPendingNativeEffects,
    CleanupPendingKeyOperation(OperationId),
    StaleSession,
    OperationIdConflict,
    ProfileDefaultMismatch,
    /// The store is sealed for account deletion; sync, key use, enrollment,
    /// cleanup and rotation never resume on it.
    AccountDeleted,
    /// The store was a guest's and its data was moved into an account
    /// (`guest_transfer`): no mount opens it again, and the host deletes its
    /// directory.
    GuestRetired,
    /// A part of a guest's transfer was refused by the Store's own rules, for
    /// this reason. The whole transfer was rolled back.
    GuestTransferRejected(Rejection),
    /// "Use your account's data" was refused before changing anything.
    LocalReplaceRefused(local_replace::ReplaceRefusal),
    Busy,
    Exhausted,
    Fenced,
    CommitOutcomeUnknown,
    Storage(Option<i32>),
    Clock,
    Key(phi_core::keys::Error),
    PairingPreview(phi_core::pairing::preview::Error),
    ProfileRegistry(phi_core::pairing::registry::Error),
    PreviewUnavailable,
    PairingReview(pairing_review::Refusal),
    ProfileChoice(phi_core::pairing::profiles::Error),
    SpaceChoice(phi_core::pairing::spaces::Error),
    SpaceMapping(phi_core::pairing::spaces::mappings::Error),
    SyncRound(phi_core::sync::round::Error),
    SyncGate(phi_core::sync::round::Gate),
    SyncSchedule(phi_core::sync::schedule::Error),
    SyncStream(phi_core::sync::invalidation::Error),
    SyncProfiles(phi_core::sync::profiles::Error),
    SyncProfilePause(phi_core::sync::profile_pause::Error),
    SyncUnlock(phi_core::sync::unlock_retry::Error),
    SyncHttp(u16),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "data store error: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<control::Error> for Error {
    fn from(e: control::Error) -> Self {
        Self::Control(e)
    }
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::SqliteFailure(e, _)
                if matches!(
                    e.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) =>
            {
                Self::Busy
            }
            rusqlite::Error::SqliteFailure(e, _) => Self::Storage(Some(e.extended_code)),
            _ => Self::Storage(None),
        }
    }
}

/// Issued only after durable mount generation reservation. Not part of the
/// operation digest: a later authorized mount can recover the original receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountToken {
    account: [u8; 32],
    store: StoreId,
    generation: i64,
    security: i64,
}
impl MountToken {
    /// The mounted store, which every command request must name.
    pub fn store(&self) -> StoreId {
        self.store
    }
    /// The mount generation that this token was issued for. No earlier or
    /// later mount of the account has the same one.
    pub fn generation(&self) -> i64 {
        self.generation
    }
}

pub struct Store<'owner, 'lock> {
    path: PathBuf,
    db: Connection,
    control: &'owner mut ControlStore<'lock>,
    token: MountToken,
    fenced: bool,
    registration_session: registration::Session,
    rotation_session: rotation::Session,
    cleanup_session: cleanup::Session,
    approval_session: approval::Session,
    key_effects_session: key_effects::Session,
    pairing_preview_session: pairing_preview::Session,
    pairing_review_session: pairing_review::Session,
    pairing_session: pairing::Session,
    sync_session: sync::Session,
    pin_scope_follower: pin_scope::follower::Session,
    startup_session: sync::startup::Session,
    profile_deletion_session: profile_deletion::Session,
    profile_rename_session: profile_rename::Session,
    profile_creation_session: profile_creation::Session,
    space_deletion_session: space_deletion::Session,
    /// The families that the step of a round in progress changed; `None`
    /// outside such a step (`Self::round_step`).
    round_step: Option<read::Families>,
    /// The families that steps of rounds changed since the driver last took
    /// them (`Self::take_round_changes`).
    round_changes: read::Families,
    #[cfg(test)]
    failure: Option<tests::Failure>,
}

impl<'owner, 'lock> Store<'owner, 'lock> {
    /// Consume the writer even on failure. Dropping without this call is an
    /// unclean close; it deliberately leaves the last valid checkpoint intact.
    pub fn close(
        mut self,
        verification_control: &snapshot::Control,
        progress: impl FnMut(snapshot::Progress),
    ) -> Result<(), Error> {
        let result = (|| {
            self.ready(self.token)?;
            self.fenced = true;
            let observed = verification::scan(&self.path, verification_control, progress)
                .map_err(verification_error)?;
            if observed.store_uuid() != *self.token.store.as_bytes()
                || header(&self.db)?
                    != (observed.view_revision(), observed.storage_commit_sequence())
            {
                return Err(Error::RecoveryRequired);
            }
            verification_control.check().map_err(verification_error)?;
            self.control.save_checkpoint(&observed)?;
            Ok(())
        })();
        result.map_err(|e| Error::UncleanClose(Box::new(e)))
    }
    /// Open an existing, control-authorized data file. Never create, activate,
    /// restore, silently repair or fall back to another store. The one header
    /// change made here is the first mount of a target that control already
    /// activated: its prepared header is marked active before anything else.
    pub fn open(control: &'owner mut ControlStore<'lock>, path: &Path) -> Result<Self, Error> {
        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(120))
            .ok_or(Error::Exhausted)?;
        Self::open_with_verification(
            control,
            path,
            &snapshot::Control::with_deadline(deadline),
            |_| {},
        )
    }
    /// A retry always scans a fresh coherent snapshot. No partial scan can
    /// advance the checkpoint or clock, or reserve a mount generation.
    pub fn open_with_verification(
        control: &'owner mut ControlStore<'lock>,
        path: &Path,
        verification_control: &snapshot::Control,
        progress: impl FnMut(snapshot::Progress),
    ) -> Result<Self, Error> {
        if !path.starts_with(control.directory()) {
            return Err(Error::InvalidPath);
        }
        // Before the data file is looked at: a guest's store that was moved into
        // an account holds what the account has now, and says so also when the
        // host's deletion of the directory took the data file and then stopped.
        if control.retirement()?.is_some() {
            return Err(Error::GuestRetired);
        }
        locking::validate_path(path, false).map_err(|_| Error::InvalidPath)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::InvalidPath)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            locking::validate_path(&path.with_file_name(format!("{name}{suffix}")), true)
                .map_err(|_| Error::InvalidPath)?;
        }
        // A version-12 file is migrated in place first (the one migration of
        // this build); every other older version is refused below as before.
        migration_v13::migrate(control, path, verification_control)?;
        let mut progress = progress;
        let mut observed = verification::scan(path, verification_control, &mut progress)
            .map_err(verification_error)?;
        if observed.state() == DataState::Prepared {
            mark_active(control, path, &observed)?;
            // Admission below uses only a snapshot taken after the mark.
            observed = verification::scan(path, verification_control, &mut progress)
                .map_err(verification_error)?;
        }
        let authority = control.state()?.authority;
        if observed.backend_identity() != control.identity().backend()
            || observed.account_storage_id() != control.identity().storage()
            || observed.state() != DataState::Active
            || authority
                != (Authority::Core {
                    store_uuid: observed.store_uuid(),
                    schema: crate::schema::DATA_VERSION,
                    activation_sequence: observed.activation_sequence(),
                })
        {
            return Err(Error::RecoveryRequired);
        }
        if let Some(checkpoint) = control.checkpoint()? {
            if !matches!(
                checkpoint.compare(&observed),
                Comparison::Equal | Comparison::DataAhead
            ) {
                return Err(Error::RecoveryRequired);
            }
        } else {
            return Err(Error::RecoveryRequired);
        }
        verification_control.check().map_err(verification_error)?;
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
        )
        .map_err(|e| verification_error(e.into()))?;
        db.busy_timeout(std::time::Duration::ZERO)
            .map_err(|e| verification_error(e.into()))?;
        let stop = verification_control.clone();
        db.progress_handler(1000, Some(move || stop.check().is_err()))
            .map_err(|e| verification_error(e.into()))?;
        let validation = (|| -> Result<i64, Error> {
            db.execute_batch("PRAGMA trusted_schema=OFF;")?;
            let tx = db.transaction()?;
            let high_water = validate_local_subset(&tx)?.max(profile_rename::validate(
                &tx,
                control.state()?.security_generation,
            )?);
            verification_control.check().map_err(verification_error)?;
            validate_lifecycle(&tx, control.state()?.security_generation)?;
            if header(&tx)? != (observed.view_revision(), observed.storage_commit_sequence()) {
                return Err(Error::RecoveryRequired);
            }
            tx.commit()?;
            Ok(high_water)
        })();
        db.progress_handler(0, None::<fn() -> bool>)
            .map_err(|e| verification_error(e.into()))?;
        verification_control.check().map_err(verification_error)?;
        let high_water = validation.map_err(domain_verification_error)?;
        control.observe(high_water)?;
        control.save_checkpoint(&observed)?;
        control::configure_writer(&db)?;
        let state = control.begin_mount()?;
        let mut account = Sha256::new();
        account.update(b"phi-account-token-v1\0");
        for value in [control.identity().backend(), control.identity().storage()] {
            account.update((value.len() as u64).to_be_bytes());
            account.update(value.as_bytes());
        }
        let mut store = Self {
            path: path.to_owned(),
            db,
            control,
            token: MountToken {
                account: account.finalize().into(),
                store: StoreId::from_bytes(observed.store_uuid()),
                generation: state.mount_generation,
                security: state.security_generation,
            },
            fenced: false,
            registration_session: registration::Session::default(),
            rotation_session: rotation::Session::default(),
            cleanup_session: cleanup::Session::default(),
            approval_session: approval::Session::default(),
            key_effects_session: key_effects::Session::default(),
            pairing_preview_session: pairing_preview::Session::default(),
            pairing_review_session: pairing_review::Session::default(),
            pairing_session: pairing::Session::default(),
            sync_session: sync::Session::default(),
            pin_scope_follower: pin_scope::follower::Session::default(),
            startup_session: sync::startup::Session::default(),
            profile_deletion_session: profile_deletion::Session::default(),
            profile_rename_session: profile_rename::Session::default(),
            profile_creation_session: profile_creation::Session::default(),
            space_deletion_session: space_deletion::Session::default(),
            round_step: None,
            round_changes: read::Families::NONE,
            #[cfg(test)]
            failure: None,
        };
        store.restore_imported_palettes()?;
        // Cases recorded before the settle pass existed, or left open by a
        // crash between a page and its pass, settle once after the mount. A
        // case that cannot settle stays open; only a commit whose outcome is
        // unknown (the writer is fenced) fails the mount.
        if let Err(Error::CommitOutcomeUnknown) = store.settle_pin_repairs() {
            return Err(Error::CommitOutcomeUnknown);
        }
        Ok(store)
    }
    pub fn token(&self) -> MountToken {
        self.token
    }
    /// The view revision of the mounted store. It names a read; it authorizes
    /// nothing and is not the storage sequence used by checkpoints.
    pub fn revision(&self, token: MountToken) -> Result<StoreRevision, Error> {
        self.ready(token)?;
        StoreRevision::new(header(&self.db)?.0).map_err(|_| Error::InvalidData)
    }
    /// Read only: `wall_ms` corrected by the last measurement of the
    /// service's clock, as the Store corrects the time of its own stamps
    /// (`phi_core::clock::corrected`). Without a measurement, or with one
    /// within the correction threshold, it is `wall_ms` itself.
    pub fn corrected_wall_ms(&self, token: MountToken, wall_ms: i64) -> Result<i64, Error> {
        self.ready(token)?;
        Ok(phi_core::clock::corrected(
            wall_ms,
            self.control.state()?.wall_offset,
        ))
    }
    /// Read immutable pending evidence using the current account mount token.
    /// This does not resolve a case or authorize any associated write.
    pub fn inspect_pin_repair(
        &self,
        token: MountToken,
        case: OperationId,
    ) -> Result<Option<crate::pin_repairs::Pending>, Error> {
        self.ready(token)?;
        let tx = self.db.unchecked_transaction()?;
        let pending = crate::pin_repairs::inspect(&tx, case).map_err(repairs::error)?;
        tx.commit()?;
        Ok(pending)
    }
    /// Preview retained live arrivals against current established claims. This
    /// leaves all evidence, rows, cursors, receipts, clocks and case gates intact.
    pub fn preview_pin_repair_arrivals(
        &self,
        token: MountToken,
        case: OperationId,
    ) -> Result<Option<crate::pin_repairs::ArrivalPreview>, Error> {
        self.ready(token)?;
        let tx = self.db.unchecked_transaction()?;
        let pending = crate::pin_repairs::inspect(&tx, case).map_err(repairs::error)?;
        let preview = pending
            .filter(|pending| pending.is_pending())
            .map(|pending| pins::preview(&tx, &pending.record))
            .transpose()?;
        tx.commit()?;
        Ok(preview)
    }
    /// A23: effect dispatch never holds a SQLite transaction. Every public
    /// method that returns a host or service attempt (`*Attempt`, `*Work`)
    /// calls this as its first statement, so a leaked transaction refuses with
    /// `UnsupportedState` before any session, permit, journal or clock change.
    /// `a23_tests` derives the issuer list from the source and enforces this.
    pub(in crate::data) fn a23_dispatch_guard(&self) -> Result<(), Error> {
        if self.db.is_autocommit() {
            Ok(())
        } else {
            Err(Error::UnsupportedState)
        }
    }
    fn ready(&self, token: MountToken) -> Result<(), Error> {
        if self.fenced {
            return Err(Error::Fenced);
        }
        if token != self.token {
            return Err(Error::StaleSession);
        }
        let state = self.control.state()?;
        if state.mount_generation != token.generation || state.security_generation != token.security
        {
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    pub fn receipt(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Outcome>, Error> {
        self.ready(token)?;
        Ok(read_receipt(&self.db, operation)?.map(|(_, outcome)| outcome))
    }
    /// Read the receipt only if it belongs to this exact request. This is a
    /// read-only recovery query: a missing receipt never dispatches a command.
    pub fn receipt_for_request(
        &self,
        token: MountToken,
        request: &Request,
    ) -> Result<Option<Outcome>, Error> {
        self.ready(token)?;
        if request.store != self.token.store {
            return Err(Error::StaleSession);
        }
        match read_receipt(&self.db, request.operation)? {
            None => Ok(None),
            Some((digest, outcome)) if digest == request.digest() => {
                if matches!(&request.command, Command::ApplyPinScope(_))
                    && matches!(outcome, Outcome::Changed(_))
                {
                    scope_conversion::verify_operation(&self.db, request, &outcome)?;
                }
                Ok(Some(outcome))
            }
            Some(_) => Err(Error::OperationIdConflict),
        }
    }
    /// Wall time is obtained inside the core boundary. Tests use a private
    /// deterministic clock; hosts cannot smuggle logical stamps into commands.
    pub fn execute(&mut self, token: MountToken, request: &Request) -> Result<Outcome, Error> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(duration.as_secs()).map_err(|_| Error::Clock)?,
            duration.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        self.execute_at(token, request, date)
    }
    fn execute_at(
        &mut self,
        token: MountToken,
        request: &Request,
        date: LocalTimestamp,
    ) -> Result<Outcome, Error> {
        self.execute_one(token, request, date, None)
    }

    fn execute_one(
        &mut self,
        token: MountToken,
        request: &Request,
        date: LocalTimestamp,
        guest_digest: Option<[u8; 32]>,
    ) -> Result<Outcome, Error> {
        self.ready(token)?;
        if request.store != self.token.store {
            return Err(Error::StaleSession);
        }
        let digest = guest_digest.unwrap_or_else(|| request.digest());
        if enrollment::contains(&self.db, request.operation)? {
            return Err(Error::OperationIdConflict);
        }
        if self.db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE request_uuid=?1 OR batch_uuid=?1)",[request.operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {
            return Err(Error::OperationIdConflict);
        }
        if let Some((previous, outcome)) = read_receipt(&self.db, request.operation)? {
            return if previous == digest {
                if matches!(&request.command, Command::ApplyPinScope(_))
                    && matches!(outcome, Outcome::Changed(_))
                {
                    scope_conversion::verify_operation(&self.db, request, &outcome)?;
                }
                Ok(outcome)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        scope_conversion::require_unused_operation(&self.db, request.operation)?;
        // Slice S6a: an Apply or a Cancel of the current pending scope choice
        // is no longer refused for a stable Pin identity case. The Store first
        // settles what it can and ends the rest (status 6, rows kept), in its
        // own commit before this command. A request that states an expected
        // revision is planned as it stands (that commit would make it stale).
        if request.expected_revision.is_none() {
            let current = pin_scope::state(&self.db)?.and_then(|s| s.pending);
            let names = |transition: OperationId, revision: StoreRevision| {
                current
                    .as_ref()
                    .is_some_and(|p| p.operation == transition && p.revision == revision)
            };
            if match &request.command {
                Command::CancelPinScope(c) => names(c.transition, c.desired_revision),
                Command::ApplyPinScope(c) => names(c.transition, c.desired_revision),
                _ => false,
            } {
                self.clear_scope_blocking_cases()?;
            }
        }
        let (revision, sequence) = header(&self.db)?;
        let revision = StoreRevision::new(revision).map_err(|_| Error::InvalidData)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let planned = if request
            .expected_revision
            .is_some_and(|expected| expected != revision)
        {
            Err(Rejection::StaleRevision)
        } else {
            plan(&self.db, request)?
        };
        let entry = Entry {
            operation: request.operation,
            digest,
            request: Some(request),
            joined: guest_digest.is_some(),
        };
        self.write_planned(&entry, revision, sequence, planned, date)
    }
    /// Writes what was planned at `revision` as the commit `sequence`, with
    /// its receipt: in a transaction of its own, or as one part of the
    /// caller's (`Entry::joined`).
    fn write_planned(
        &mut self,
        entry: &Entry<'_>,
        revision: StoreRevision,
        sequence: i64,
        planned: Result<Option<Planned>, Rejection>,
        date: LocalTimestamp,
    ) -> Result<Outcome, Error> {
        if entry.joined == self.db.is_autocommit() {
            return Err(Error::UnsupportedState);
        }
        let mut mutation = None;
        let outcome = match planned {
            Err(reason) => Outcome::Rejected { revision, reason },
            Ok(None) => Outcome::Unchanged(revision),
            Ok(Some(mut plan)) => {
                let next = revision.next().map_err(|_| Error::Exhausted)?;
                let wall = date
                    .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                    .map_err(|_| Error::Clock)?;
                let stamp = match plan.overwritten {
                    Some(floor) => Some(self.control.reserve(wall, floor)?),
                    None => None,
                };
                if let Mutation::ApplyPinScope(scope) = &mut plan.mutation {
                    scope_conversion::seal(scope, stamp, wall)?;
                }
                let outcome = match &plan.mutation {
                    Mutation::ChangePinScope(plan) if plan.intent.source != plan.intent.target => {
                        Outcome::PinScopeRequested {
                            revision: next,
                            intent: plan.intent.clone(),
                        }
                    }
                    Mutation::CreateSpace(plan) => Outcome::SpaceCreated {
                        revision: next,
                        id: plan.id.clone(),
                        root: plan.root.clone(),
                    },
                    Mutation::ApplyPinRepair(plan) => Outcome::PinRepairResolved {
                        revision: next,
                        case: plan.pending.record.case(),
                    },
                    Mutation::RecordPinScopeRepairDecision(plan) => {
                        Outcome::PinRepairDecisionRecorded {
                            revision: next,
                            case: plan.recorded.plan.decision().case,
                        }
                    }
                    Mutation::RecordPinRepairDecision(plan) => Outcome::PinRepairDecisionRecorded {
                        revision: next,
                        case: plan.record.case(),
                    },
                    Mutation::TransferPin(plan) if !plan.created.is_empty() => Outcome::Created {
                        revision: next,
                        ids: plan.created.clone(),
                    },
                    Mutation::CreatePins(plan) => Outcome::Created {
                        revision: next,
                        ids: plan.created.iter().map(|p| p.id.clone()).collect(),
                    },
                    Mutation::EditRules(plan) if !plan.created.is_empty() => {
                        Outcome::RulesCreated {
                            revision: next,
                            ids: plan.created.clone(),
                        }
                    }
                    Mutation::CreateFolder(plan) => Outcome::Created {
                        revision: next,
                        ids: vec![plan.id.clone()],
                    },
                    Mutation::CreateBookmark(plan) => Outcome::Created {
                        revision: next,
                        ids: vec![plan.node.id.clone()],
                    },
                    Mutation::Conversion(plan) => Outcome::Created {
                        revision: next,
                        ids: plan.created.clone(),
                    },
                    Mutation::Clone(plan) => Outcome::Created {
                        revision: next,
                        ids: plan.steps.iter().map(|s| s.id().clone()).collect(),
                    },
                    Mutation::Import(plan) => Outcome::Created {
                        revision: next,
                        ids: plan.steps.iter().map(|s| s.id().clone()).collect(),
                    },
                    Mutation::ImportPins(plan) => Outcome::Created {
                        revision: next,
                        ids: plan.ids.clone(),
                    },
                    Mutation::CreateFolderWithBookmarks(plan) => Outcome::Created {
                        revision: next,
                        ids: std::iter::once(plan.folder.id.clone())
                            .chain(plan.bookmarks.iter().map(|b| b.node.id.clone()))
                            .collect(),
                    },
                    _ => Outcome::Changed(next),
                };
                mutation = Some((plan.mutation, stamp));
                outcome
            }
        };
        #[cfg(test)]
        self.fail(tests::Failure::Reservation)?;
        #[cfg(test)]
        let failure = self.failure;
        let tx = if entry.joined {
            Writer::Joined(&self.db)
        } else {
            Writer::Own(
                self.db
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?,
            )
        };
        let write = (|| {
            if header(&tx)? != (revision.get(), sequence - 1) {
                return Err(Error::RecoveryRequired);
            }
            if let Some((mutation, stamp)) = &mutation {
                match mutation {
                    Mutation::ApplyPinScope(plan) => {
                        scope_conversion::apply(&tx, plan, |_i| {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::PinScope(_i))?;
                            Ok(())
                        })?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::ChangePinScope(plan) => {
                        let request = entry.request.ok_or(Error::InvalidData)?;
                        pin_scope::apply(&tx, plan, request, *stamp, outcome.revision().get())?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::SetSpacePresentation(plan) => {
                        space_presentation::apply(&tx, plan, outcome.revision().get(), |_i| {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::SpacePresentation(_i))?;
                            Ok(())
                        })?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::EditSpaceOpacity(plan) => {
                        space_opacity::apply(&tx, plan, *stamp, outcome.revision().get(), || {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::Row)?;
                            Ok(())
                        })?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Intent)?;
                    }
                    Mutation::SetSpaceTheme(plan) => {
                        space_theme::apply(
                            &tx,
                            plan,
                            *stamp,
                            date,
                            outcome.revision().get(),
                            || {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::Row)?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Intent)?;
                    }
                    Mutation::ReorderSpaces(plan) => {
                        space_order::apply(&tx, plan, *stamp, outcome.revision().get(), || {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::Row)?;
                            Ok(())
                        })?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Intent)?;
                    }
                    Mutation::CreateSpace(plan) => {
                        space_create::apply(
                            &tx,
                            plan,
                            stamp.ok_or(Error::InvalidData)?,
                            date,
                            outcome.revision().get(),
                            || {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::Row)?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Intent)?;
                    }
                    Mutation::InitializeAccount(plan) => {
                        first_rows::apply(&tx, plan, date, outcome.revision().get(), || {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::Row)?;
                            Ok(())
                        })?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Intent)?;
                    }
                    Mutation::EditSpace(plan) | Mutation::RebindSpace(plan) => {
                        space_content::apply(
                            &tx,
                            plan,
                            stamp.ok_or(Error::InvalidData)?,
                            date,
                            outcome.revision().get(),
                            || {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::Row)?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Intent)?;
                    }
                    Mutation::SetDefaultSpace(plan) => {
                        settings::default_space::apply_plan(
                            &tx,
                            plan,
                            *stamp,
                            outcome.revision().get(),
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::ApplyPinRepair(plan) => {
                        pins::apply_repair(&tx, plan, *stamp, date, outcome.revision(), |stage| {
                            match stage {
                                pins::ApplicationStage::Row(_i) => {
                                    #[cfg(test)]
                                    tests::fail(failure, tests::Failure::PinRow(_i))?;
                                }
                                pins::ApplicationStage::Asset(_i) => {
                                    #[cfg(test)]
                                    tests::fail(failure, tests::Failure::Asset(_i))?;
                                }
                                pins::ApplicationStage::Cursor(_i) => {
                                    #[cfg(test)]
                                    tests::fail(failure, tests::Failure::PinCursor(_i))?;
                                }
                                pins::ApplicationStage::Arrival(_i) => {
                                    #[cfg(test)]
                                    tests::fail(failure, tests::Failure::PinArrival(_i))?;
                                }
                            }
                            Ok(())
                        })?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::RecordPinScopeRepairDecision(plan) => {
                        scope_conversion::repair::decision::apply(&tx, plan)?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::RecordPinRepairDecision(plan) => {
                        // The decision is written inside a transaction of its own only.
                        let (Writer::Own(tx), Some(request)) = (&tx, entry.request) else {
                            return Err(Error::UnsupportedState);
                        };
                        repairs::apply_decision(
                            tx,
                            plan,
                            request.expected_revision,
                            outcome.revision(),
                            sequence,
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::SetPinSplit(plan) => {
                        pins::apply_split(
                            &tx,
                            plan,
                            *stamp,
                            date,
                            outcome.revision().get(),
                            |stage| {
                                match stage {
                                    pins::SplitStage::Row(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinRow(_i))?;
                                    }
                                    pins::SplitStage::Intent(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinIntent(_i))?;
                                    }
                                }
                                Ok(())
                            },
                        )?;
                    }
                    Mutation::TransferPin(plan) => {
                        pins::apply_transfer(
                            &tx,
                            plan,
                            *stamp,
                            date,
                            outcome.revision().get(),
                            |stage| {
                                match stage {
                                    pins::TransferStage::Copy(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinRow(_i))?;
                                    }
                                    pins::TransferStage::Asset(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::Asset(_i))?;
                                    }
                                    pins::TransferStage::Link(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinLink(_i))?;
                                    }
                                    pins::TransferStage::Intent(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinIntent(_i))?;
                                    }
                                    pins::TransferStage::Cursor(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinCursor(_i))?;
                                    }
                                    pins::TransferStage::Delete(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::DeleteRow(_i))?;
                                    }
                                    pins::TransferStage::Placement(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::MoveRow(_i))?;
                                    }
                                }
                                Ok(())
                            },
                        )?;
                    }
                    Mutation::DeletePin(plan) => {
                        pins::apply_delete(
                            &tx,
                            plan,
                            stamp.ok_or(Error::InvalidData)?,
                            date,
                            outcome.revision().get(),
                            |stage| {
                                match stage {
                                    pins::DeleteStage::Cursor(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinIntent(_i))?;
                                    }
                                    pins::DeleteStage::Assets(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::Asset(_i))?;
                                    }
                                    pins::DeleteStage::Row(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::DeleteRow(_i))?;
                                    }
                                    pins::DeleteStage::Relink(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinLink(_i))?;
                                    }
                                    pins::DeleteStage::Neighbor(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::MoveRow(_i))?;
                                    }
                                }
                                Ok(())
                            },
                        )?;
                    }
                    Mutation::CreatePins(plan) => {
                        pins::apply_create(
                            &tx,
                            plan,
                            stamp.ok_or(Error::InvalidData)?,
                            date,
                            outcome.revision().get(),
                            |stage| {
                                // Keep the stage payload observed in non-test builds too.
                                match stage {
                                    pins::CreateStage::Row(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinRow(_i))?;
                                    }
                                    pins::CreateStage::Link(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinLink(_i))?;
                                    }
                                    pins::CreateStage::Intent(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::PinIntent(_i))?;
                                    }
                                    pins::CreateStage::Neighbor(_i) => {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::MoveRow(_i))?;
                                    }
                                }
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::ImportPins(plan) => {
                        // Each owner's copies as its `CreatePins` writes them,
                        // all under the one command stamp.
                        for (create, _owner) in plan.creates.iter().zip(0_usize..) {
                            let Mutation::CreatePins(create) = create else {
                                return Err(Error::InvalidData);
                            };
                            pins::apply_create(
                                &tx,
                                create,
                                stamp.ok_or(Error::InvalidData)?,
                                date,
                                outcome.revision().get(),
                                |stage| {
                                    match stage {
                                        pins::CreateStage::Row(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::PinRow(_i))?;
                                        }
                                        pins::CreateStage::Link(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::PinLink(_i))?;
                                        }
                                        pins::CreateStage::Intent(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::PinIntent(_i))?;
                                        }
                                        pins::CreateStage::Neighbor(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::MoveRow(_i))?;
                                        }
                                    }
                                    Ok(())
                                },
                            )?;
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::ImportPinsOwner(_owner))?;
                        }
                    }
                    Mutation::EditPin(plan) => {
                        pins::apply(&tx, plan, *stamp, date, outcome.revision().get(), || {
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::Row)?;
                            Ok(())
                        })?;
                    }
                    Mutation::EditSetting(plan) => {
                        settings::apply(
                            &tx,
                            plan,
                            stamp.ok_or(Error::InvalidData)?,
                            outcome.revision().get(),
                            || {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::Row)?;
                                Ok(())
                            },
                        )?;
                    }
                    Mutation::EditRules(plan) => {
                        rules::apply(
                            &tx,
                            plan,
                            *stamp,
                            date,
                            outcome.revision().get(),
                            |_index, _intent| {
                                #[cfg(test)]
                                tests::fail(
                                    failure,
                                    if _intent {
                                        tests::Failure::RuleIntent(_index)
                                    } else {
                                        tests::Failure::RuleRow(_index)
                                    },
                                )?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::EditBookmark {
                        id,
                        plan,
                        sync_uuid,
                    } => {
                        editing::apply(
                            &tx,
                            id,
                            plan,
                            *stamp,
                            date,
                            outcome.revision().get(),
                            |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::Asset(_index))?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                        if let Some(stamp) = stamp
                            && let Some(identity) = sync_uuid
                        {
                            editing::intent(&tx, identity, id, plan, *stamp)?;
                        }
                    }
                    Mutation::CreateBookmark(plan) => {
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        creation::insert_bookmark(
                            &tx,
                            plan,
                            date,
                            stamp,
                            outcome.revision().get(),
                            |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::Asset(_index))?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                        movement::apply(
                            &tx,
                            &plan.node.neighbors,
                            date,
                            stamp,
                            outcome.revision().get(),
                            |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::MoveRow(_index))?;
                                Ok(())
                            },
                        )?;
                    }
                    Mutation::Rename {
                        id,
                        title,
                        sync_uuid,
                    } => {
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        tx.execute("UPDATE tab_rows SET title=?,updated_at=?,content_edited_at=?,content_stamp=?,revision=? WHERE local_id=?",params![title,TimestampValue(date),TimestampValue(date),stamp,outcome.revision().get(),id])?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                        if let Some(identity) = sync_uuid {
                            update_title_intent(&tx, identity, id, title, stamp)?;
                        }
                    }
                    Mutation::Clone(plan) => {
                        // Each copy as its single creation command writes it,
                        // then the members that no single command sets, all
                        // under the one command stamp.
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        let revision = outcome.revision().get();
                        for (step, _position) in plan.steps.iter().zip(0_usize..) {
                            let neighbors = match step {
                                phi_core::bookmarks::cloning::CloneStep::Folder(created) => {
                                    creation::insert(&tx, created, date, stamp, revision)?;
                                    &created.neighbors
                                }
                                phi_core::bookmarks::cloning::CloneStep::Bookmark(created) => {
                                    creation::insert_bookmark(
                                        &tx,
                                        created,
                                        date,
                                        stamp,
                                        revision,
                                        |_index| {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::Asset(_index))?;
                                            Ok(())
                                        },
                                    )?;
                                    &created.node.neighbors
                                }
                            };
                            movement::apply(&tx, neighbors, date, stamp, revision, |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::MoveRow(_index))?;
                                Ok(())
                            })?;
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::CloneRow(_position))?;
                        }
                        bookmark_cloning::apply_locals(&tx, &plan.locals)?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::CloneLocals)?;
                    }
                    Mutation::Import(plan) => {
                        // Each row as its single creation command writes it,
                        // then the imported sources, all under the one command
                        // stamp.
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        let revision = outcome.revision().get();
                        for (step, _position) in plan.steps.iter().zip(0_usize..) {
                            match step {
                                phi_core::bookmarks::import::ImportStep::Folder(created) => {
                                    creation::insert(&tx, created, date, stamp, revision)?;
                                }
                                phi_core::bookmarks::import::ImportStep::Bookmark(created) => {
                                    creation::insert_bookmark(
                                        &tx,
                                        created,
                                        date,
                                        stamp,
                                        revision,
                                        |_| Ok(()),
                                    )?;
                                }
                            }
                            movement::apply(
                                &tx,
                                &step.node().neighbors,
                                date,
                                stamp,
                                revision,
                                |_index| {
                                    #[cfg(test)]
                                    tests::fail(failure, tests::Failure::MoveRow(_index))?;
                                    Ok(())
                                },
                            )?;
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::ImportRow(_position))?;
                        }
                        bookmark_import::apply_sources(&tx, &plan.sources)?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::ImportSources)?;
                    }
                    Mutation::Conversion(plan) => {
                        // The creation as its single command writes it, the
                        // favicons, then the deletion as its single command
                        // writes it, all under the one command stamp.
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        let revision = outcome.revision().get();
                        match &plan.create {
                            Mutation::CreatePins(created) => {
                                pins::apply_create(&tx, created, stamp, date, revision, |stage| {
                                    match stage {
                                        pins::CreateStage::Row(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::PinRow(_i))?;
                                        }
                                        pins::CreateStage::Link(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::PinLink(_i))?;
                                        }
                                        pins::CreateStage::Intent(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::PinIntent(_i))?;
                                        }
                                        pins::CreateStage::Neighbor(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::MoveRow(_i))?;
                                        }
                                    }
                                    Ok(())
                                })?;
                            }
                            Mutation::CreateBookmark(created) => {
                                creation::insert_bookmark(
                                    &tx,
                                    created,
                                    date,
                                    stamp,
                                    revision,
                                    |_index| {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::Asset(_index))?;
                                        Ok(())
                                    },
                                )?;
                                movement::apply(
                                    &tx,
                                    &created.node.neighbors,
                                    date,
                                    stamp,
                                    revision,
                                    |_index| {
                                        #[cfg(test)]
                                        tests::fail(failure, tests::Failure::MoveRow(_index))?;
                                        Ok(())
                                    },
                                )?;
                            }
                            _ => return Err(Error::InvalidData),
                        }
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                        pin_conversion::copy_assets(&tx, &plan.assets)?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::ConversionAssets)?;
                        match &plan.delete {
                            Mutation::Delete(changes) => {
                                deletion::apply(&tx, changes, date, stamp, revision, |_index| {
                                    #[cfg(test)]
                                    tests::fail(failure, tests::Failure::DeleteRow(_index))?;
                                    Ok(())
                                })?;
                            }
                            Mutation::DeletePin(removed) => {
                                pins::apply_delete(&tx, removed, stamp, date, revision, |stage| {
                                    match stage {
                                        pins::DeleteStage::Cursor(_i)
                                        | pins::DeleteStage::Assets(_i)
                                        | pins::DeleteStage::Row(_i)
                                        | pins::DeleteStage::Relink(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::DeleteRow(_i))?;
                                        }
                                        pins::DeleteStage::Neighbor(_i) => {
                                            #[cfg(test)]
                                            tests::fail(failure, tests::Failure::MoveRow(_i))?;
                                        }
                                    }
                                    Ok(())
                                })?;
                            }
                            _ => return Err(Error::InvalidData),
                        }
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::ConversionDeleted)?;
                    }
                    Mutation::CreateFolderWithBookmarks(plan) => {
                        // The folder as `CreateFolder` writes it, then each
                        // bookmark as the `CreateBookmark` that appends it, all
                        // under the one command stamp of this transaction.
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        creation::insert(&tx, &plan.folder, date, stamp, outcome.revision().get())?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                        movement::apply(
                            &tx,
                            &plan.folder.neighbors,
                            date,
                            stamp,
                            outcome.revision().get(),
                            |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::MoveRow(_index))?;
                                Ok(())
                            },
                        )?;
                        for (bookmark, _position) in plan.bookmarks.iter().zip(0_usize..) {
                            creation::insert_bookmark(
                                &tx,
                                bookmark,
                                date,
                                stamp,
                                outcome.revision().get(),
                                |_index| {
                                    #[cfg(test)]
                                    tests::fail(failure, tests::Failure::Asset(_index))?;
                                    Ok(())
                                },
                            )?;
                            #[cfg(test)]
                            tests::fail(failure, tests::Failure::FolderBookmark(_position))?;
                        }
                    }
                    Mutation::CreateFolder(plan) => {
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        creation::insert(&tx, plan, date, stamp, outcome.revision().get())?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                        movement::apply(
                            &tx,
                            &plan.neighbors,
                            date,
                            stamp,
                            outcome.revision().get(),
                            |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::MoveRow(_index))?;
                                Ok(())
                            },
                        )?;
                    }
                    Mutation::Delete(changes) => {
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        deletion::apply(
                            &tx,
                            changes,
                            date,
                            stamp,
                            outcome.revision().get(),
                            |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::DeleteRow(_index))?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::MoveSelection(plan) => {
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        movement::apply_selection(
                            &tx,
                            &plan.changes,
                            date,
                            stamp,
                            outcome.revision().get(),
                            |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::MoveRow(_index))?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                    Mutation::Move(changes) => {
                        let stamp = stamp.ok_or(Error::InvalidData)?;
                        movement::apply(
                            &tx,
                            changes,
                            date,
                            stamp,
                            outcome.revision().get(),
                            |_index| {
                                #[cfg(test)]
                                tests::fail(failure, tests::Failure::MoveRow(_index))?;
                                Ok(())
                            },
                        )?;
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::Row)?;
                    }
                }
                #[cfg(test)]
                tests::fail(failure, tests::Failure::Intent)?;
            }
            tx.execute(
                "UPDATE store_meta SET view_revision=?,storage_commit_sequence=? WHERE singleton=1",
                params![outcome.revision().get(), sequence],
            )?;
            if let Some((Mutation::ApplyPinRepair(plan), stamp)) = &mutation {
                let request = entry.request.ok_or(Error::InvalidData)?;
                pins::finish_repair(&tx, plan, request, *stamp, outcome.revision(), sequence)?;
            }
            #[cfg(test)]
            tests::fail(failure, tests::Failure::Sequence)?;
            tx.execute(
                "INSERT INTO command_receipts(operation_uuid,command_digest,status,result_version,result,committed_revision,committed_sequence) VALUES(?,?,1,1,?,?,?)",
                params![
                    &entry.operation.as_bytes()[..],
                    &entry.digest[..],
                    outcome.encode(),
                    outcome.revision().get(),
                    sequence
                ],
            )?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::Receipt)?;
            if matches!(
                &mutation,
                Some((Mutation::RecordPinScopeRepairDecision(_), _))
            ) {
                scope_conversion::repair::decision::validate(&tx)?;
            }
            if let Some((Mutation::ApplyPinScope(plan), _)) = &mutation {
                scope_conversion::finish(&tx, plan, || {
                    #[cfg(test)]
                    tests::fail(failure, tests::Failure::PinScopeRepairCompletion)?;
                    Ok(())
                })?;
                #[cfg(test)]
                tests::fail(failure, tests::Failure::PinScopeJournal)?;
            }
            if matches!(&mutation, Some((Mutation::ChangePinScope(_), _))) {
                settings::validate(&tx, outcome.revision().get())?;
                pins::validate(&tx, outcome.revision().get())?;
            }
            Ok(())
        })();
        let tx = match tx {
            Writer::Own(tx) => tx,
            // The caller commits or rolls back the whole transaction.
            Writer::Joined(_) => return write.map(|()| outcome),
        };
        if let Err(error) = write {
            if tx.rollback().is_err() {
                self.fenced = true;
                return Err(Error::CommitOutcomeUnknown);
            }
            return Err(error);
        }
        if tx.commit().is_err() {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        #[cfg(test)]
        if self.failure == Some(tests::Failure::Commit) {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        Ok(outcome)
    }
}

/// First core mount after activation. Control already names exactly this store
/// and holds the checkpoint of its prepared snapshot, so nothing can have been
/// written since. One data transaction marks the header active; a crash before
/// its commit repeats this step, and after it the store mounts as an ordinary
/// active store whose data is ahead of the checkpoint.
fn mark_active(
    control: &ControlStore<'_>,
    path: &Path,
    observed: &verification::StoreSnapshot,
) -> Result<(), Error> {
    let authorized = control.state()?.authority
        == (Authority::Core {
            store_uuid: observed.store_uuid(),
            schema: crate::schema::DATA_VERSION,
            activation_sequence: observed.activation_sequence(),
        });
    let unchanged = control
        .checkpoint()?
        .is_some_and(|checkpoint| checkpoint.compare(observed) == Comparison::Equal);
    if !authorized
        || !unchanged
        || observed.backend_identity() != control.identity().backend()
        || observed.account_storage_id() != control.identity().storage()
    {
        return Err(Error::RecoveryRequired);
    }
    let mut db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )?;
    db.busy_timeout(std::time::Duration::ZERO)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    control::configure_writer(&db)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let marked = tx.execute(
        "UPDATE store_meta SET state=1,storage_commit_sequence=storage_commit_sequence+1 WHERE singleton=1 AND state=0 AND store_uuid=? AND activation_sequence=? AND storage_commit_sequence=?",
        params![
            &observed.store_uuid()[..],
            observed.activation_sequence(),
            observed.storage_commit_sequence()
        ],
    )?;
    if marked != 1 {
        return Err(Error::RecoveryRequired);
    }
    tx.commit().map_err(|_| Error::CommitOutcomeUnknown)?;
    Ok(())
}

/// The import's build (M6-4): the record of a carried pending deletion of a
/// bookmark or folder (cursor kind 3) or a Pin (kind 4) that the legacy
/// client decided at `stamp` (milliseconds) and had not published; see
/// `deletion::evidence::record_imported`. The local ID that the record
/// names is derived from the identity: the legacy row is gone.
pub(crate) fn stage_imported_deletion(
    db: &Connection,
    kind: i64,
    identity: &[u8],
    stamp: i64,
    revision: i64,
) -> Result<(), Error> {
    let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
        stamp.div_euclid(1000),
        (stamp.rem_euclid(1000) * 1_000_000) as u32,
    )
    .map_err(|_| Error::InvalidData)?;
    let mut local = b"legacy-deleted-".to_vec();
    local.extend(
        Sha256::digest(identity)[..8]
            .iter()
            .flat_map(|b| format!("{b:02x}").into_bytes()),
    );
    let local = String::from_utf8(local).map_err(|_| Error::InvalidData)?;
    match kind {
        3 => deletion::evidence::record_imported(db, identity, &local, date, stamp, revision),
        4 => pins::local_deletion::record_imported(db, identity, &local, date, stamp, revision),
        _ => Err(Error::InvalidData),
    }
}
/// The import's build (import as shown, mapping 12): the record of a removal
/// from the account that the legacy client owed
/// (`profile_deletion::removal::record_imported`).
pub(crate) fn stage_imported_removal(
    db: &Connection,
    local: &str,
    global: &str,
    revision: i64,
    sequence: i64,
    security: i64,
) -> Result<(), Error> {
    profile_deletion::removal::record_imported(db, local, global, revision, sequence, security)
}
/// The import's build (import as shown): the outbound of a carried bookmark
/// cursor whose create the legacy client may have sent and whose answer is
/// unknown (a claim without a server association or payload) is the row's
/// projection, as the core's own record of a sent create holds it
/// (`sync::bookmark_claims::record`).
pub(crate) fn stage_awaiting_bookmark_outbound(db: &Connection) -> Result<(), Error> {
    let locals: Vec<(Vec<u8>, String)> = db
        .prepare("SELECT identity,local_claim FROM entity_cursors WHERE kind=3 AND local_claim IS NOT NULL AND server_id IS NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NULL AND pending_delete=0")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (identity, local) in locals {
        let entity = bookmark_projection::project(db, &local)?.ok_or(Error::InvalidData)?;
        db.execute(
            "UPDATE entity_cursors SET pending_outbound=? WHERE kind=3 AND identity=?",
            params![entity.encode(), identity],
        )?;
    }
    Ok(())
}
fn header(db: &Connection) -> Result<(i64, i64), Error> {
    Ok(db.query_row(
        "SELECT view_revision,storage_commit_sequence FROM store_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}
fn read_receipt(db: &Connection, id: OperationId) -> Result<Option<([u8; 32], Outcome)>, Error> {
    type Receipt = (Vec<u8>, i64, i64, Vec<u8>, i64);
    let row:Option<Receipt>=db.query_row("SELECT command_digest,status,result_version,result,committed_revision FROM command_receipts WHERE operation_uuid=?",[&id.as_bytes()[..]],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    row.map(|(digest, status, version, result, revision)| {
        if status != 1 || version != 1 {
            return Err(Error::UnsupportedState);
        }
        let result = Outcome::decode(&result).map_err(|_| Error::InvalidData)?;
        if result.revision().get() != revision {
            return Err(Error::InvalidData);
        }
        if let Outcome::PinScopeRequested { revision, intent } = &result {
            let prior = revision
                .get()
                .checked_sub(1)
                .filter(|v| *v >= 0)
                .ok_or(Error::InvalidData)?;
            let store: Vec<u8> = db.query_row(
                "SELECT store_uuid FROM store_meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            let mut request = Request {
                operation: id,
                store: StoreId::from_bytes(store.try_into().map_err(|_| Error::InvalidData)?),
                expected_revision: None,
                command: Command::ChangePinScope(intent.clone()),
            };
            // A successful command either omitted its revision guard or matched
            // exactly the view preceding this receipt. Both retain all intent.
            if digest.as_slice() != request.digest() {
                request.expected_revision =
                    Some(StoreRevision::new(prior).map_err(|_| Error::InvalidData)?);
                if digest.as_slice() != request.digest() {
                    return Err(Error::InvalidData);
                }
            }
        }
        if let Outcome::PinRepairDecisionRecorded { case, .. } = &result {
            if let Some(expected) = scope_conversion::repair::decision::receipt(db, id, *case)? {
                if expected.0.as_slice() != digest || expected.1 != result {
                    return Err(Error::InvalidData);
                }
                return Ok(expected);
            }
            let pending = crate::pin_repairs::read(db, *case)
                .map_err(repairs::error)?
                .ok_or(Error::InvalidData)?;
            let decision = pending.decision.ok_or(Error::InvalidData)?;
            if decision.plan.operation() != id || decision.outcome() != result {
                return Err(Error::InvalidData);
            }
        }
        if let Outcome::PinRepairResolved { case, .. } = &result {
            let pending = crate::pin_repairs::read(db, *case)
                .map_err(repairs::error)?
                .ok_or(Error::InvalidData)?;
            let resolved = pending.resolved.ok_or(Error::InvalidData)?;
            if resolved.operation != id || resolved.outcome(*case) != result {
                return Err(Error::InvalidData);
            }
        }
        Ok((digest.try_into().map_err(|_| Error::InvalidData)?, result))
    })
    .transpose()
}
struct Bookmark {
    profile: LocalProfileId,
    space: SpaceRef,
    title: String,
    url: String,
    root: bool,
    content_stamp: i64,
    sync_uuid: Option<Vec<u8>>,
}
fn read_bookmark(db: &Connection, id: &str) -> Result<Option<Bookmark>, Error> {
    type Row = (
        String,
        i64,
        Option<String>,
        String,
        String,
        bool,
        Option<i64>,
        Option<Vec<u8>>,
    );
    let row:Option<Row>=db.query_row("SELECT profile_id,space_ref_kind,space_id,title,url,EXISTS(SELECT 1 FROM bookmark_roots WHERE root_id=tab_rows.local_id),content_stamp,sync_uuid FROM tab_rows WHERE local_id=? AND row_kind IN (1,2)",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).optional()?;
    row.map(
        |(profile, kind, space, title, url, root, stamp, sync_uuid)| {
            Ok(Bookmark {
                profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
                space: match (kind, space) {
                    (0, None) => SpaceRef::Default,
                    (1, Some(id)) => {
                        SpaceRef::Space(LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?)
                    }
                    _ => return Err(Error::InvalidData),
                },
                title,
                url,
                root,
                content_stamp: stamp.unwrap_or(0),
                sync_uuid,
            })
        },
    )
    .transpose()
}

fn update_title_intent(
    db: &Connection,
    id: &[u8],
    claim: &str,
    title: &str,
    stamp: i64,
) -> Result<(), Error> {
    update_bookmark_intent(db, id, claim, |bookmark| {
        let value = bookmark.title.get_or_insert_default();
        value.value = Some(wire::Scalar::String(title.into()));
        value.updated_at_ms = stamp;
    })
}

fn update_bookmark_intent(
    db: &Connection,
    id: &[u8],
    claim: &str,
    update: impl FnOnce(&mut wire::BookmarkEntity),
) -> Result<(), Error> {
    type Row = (
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<String>,
    );
    let (pending,reconciled,server,local):Row=db.query_row("SELECT pending_outbound,reconciled_payload,server_payload,local_claim FROM entity_cursors WHERE kind=3 AND identity=?",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    if local.as_deref() != Some(claim) {
        return Err(Error::InvalidData);
    }
    let mut intent = bookmark_payload(
        pending
            .as_deref()
            .or(reconciled.as_deref())
            .or(server.as_deref())
            .ok_or(Error::UnsupportedState)?,
        id,
    )?;
    // Latest server is the unknown carrier; a pending local intent still supplies
    // known values/stamps. No concatenation of competing opaque wire segments.
    if let Some(bytes) = server.as_deref().or(reconciled.as_deref()) {
        let carrier = bookmark_payload(bytes, id)?;
        intent = phi_core::projection::carry_unknown(&intent, Some(&carrier), None)
            .map_err(|_| Error::InvalidData)?;
    }
    let Some(wire::EntityKind::Bookmark(bookmark)) = &mut intent.kind else {
        return Err(Error::InvalidData);
    };
    update(bookmark);
    db.execute(
        "UPDATE entity_cursors SET pending_outbound=? WHERE kind=3 AND identity=?",
        params![intent.encode(), id],
    )?;
    Ok(())
}

fn bookmark_payload(bytes: &[u8], id: &[u8]) -> Result<wire::PhiEntity, Error> {
    let payload = wire::PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
    let Some(wire::EntityKind::Bookmark(bookmark)) = &payload.kind else {
        return Err(Error::InvalidData);
    };
    if bookmark.bookmark_uuid.as_bytes() != id {
        return Err(Error::InvalidData);
    }
    if !phi_core::pin_identity::accepts_owned_id(&bookmark.bookmark_uuid) {
        return Err(Error::UnsupportedState);
    }
    phi_core::projection::validate_known_scalars(&payload).map_err(|_| Error::UnsupportedState)?;
    Ok(payload)
}

/// The mount's domain validation of a store (the local subset, the Profile
/// renames and the lifecycle validators, as `Store::open_with_verification`
/// runs them), for the import's verifier (M6-5), which runs it on a target
/// before activation.
pub(crate) fn validate_domain(db: &Connection, security: i64) -> Result<i64, Error> {
    let high_water = validate_local_subset(db)?.max(profile_rename::validate(db, security)?);
    validate_lifecycle(db, security)?;
    Ok(high_water)
}

/// The lifecycle validators mount runs after the local subset. A command that
/// may leave history it does not own (the local data replace) runs them before
/// commit, so it can never produce a store that refuses to mount.
fn validate_lifecycle(db: &Connection, security: i64) -> Result<(), Error> {
    profile_creation::validate_security(db, security)?;
    enrollment::validate(db, security)?;
    rotation::validate(db, security)?;
    registration::validate(db, security)?;
    cleanup::validate(db, security)?;
    retirement::validate(db, security)?;
    approval::validate(db, security)?;
    key_effects::validate(db, security)?;
    pairing::validate(db, security)?;
    sync::journal::validate_security(db, security)?;
    sync::metadata::names::validate_security(db, security)?;
    profile_deletion::validate(db, security)?;
    space_deletion::validate(db, security)?;
    account_deletion::validate(db, security)?;
    local_replace::validate(db, security)?;
    start_over::validate(db, security)?;
    guest_transfer::record::validate(db)?;
    Ok(())
}
pub(crate) fn validate_local_subset(db: &Connection) -> Result<i64, Error> {
    // Other families must explicitly integrate per-field local intent before
    // admitting it; a typed encoding alone cannot authorize replay.
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind<>3 AND (content_intent IS NOT NULL OR pin_projection_seed IS NOT NULL))",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::UnsupportedState);
    }
    // Explicit fail-closed milestone fence. Expand with each typed family and
    // recovery validator; do not mistake schema integrity for domain admission.
    for table in [
        "pin_repair_candidates",
        "pin_repair_references",
        "import_staging",
        "import_chunks",
    ] {
        if db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {table})"), [], |r| {
            r.get::<_, bool>(0)
        })? {
            return Err(Error::UnsupportedState);
        }
    }
    let (revision, sequence) = header(db)?;
    local_tabs::validate(db, revision)?;
    if db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t WHERE t.sync_uuid IS NOT NULL AND NOT EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=3 AND c.identity=t.sync_uuid AND c.local_claim=t.local_id)) OR EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=3 AND c.local_claim IS NOT NULL AND NOT EXISTS(SELECT 1 FROM tab_rows t WHERE t.local_id=c.local_claim AND t.sync_uuid=c.identity AND t.row_kind IN (1,2))) OR EXISTS(SELECT 1 FROM bookmark_roots r JOIN tab_rows t ON t.local_id=r.root_id WHERE t.sync_uuid IS NOT NULL)",[],|r|r.get::<_,bool>(0))? {
        return Err(Error::InvalidData);
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE comparison_version<>1 OR (pending_inbound IS NOT NULL AND kind NOT IN (2,3,5,6)) OR (pending_tombstone<>0 AND kind NOT IN (2,5,6)) OR (hidden<>0 AND kind<>2) OR (refused<>0 AND kind<>2) OR purged<>0 OR (kind=3 AND local_claim IS NOT NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NULL))",[],|r|r.get::<_,bool>(0))? {
        return Err(Error::UnsupportedState);
    }
    deletion::validate(db)?;
    let sync_high = sync::validate(db)?;
    pairing_preview::validate(db)?;
    pairing_review::validate_preferences(db)?;
    for table in ["profiles", "spaces"] {
        if db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE length(CAST(local_id AS BLOB))=0 OR revision>?)"),[revision],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData);}
    }
    let mut nodes = Vec::new();
    let mut statement=db.prepare("SELECT local_id,parent_id,row_kind,profile_id,space_ref_kind,space_id,revision FROM tab_rows WHERE row_kind IN (1,2)")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let profile: String = row.get(3)?;
        let kind: i64 = row.get(4)?;
        let space: Option<String> = row.get(5)?;
        if id.is_empty() || profile.is_empty() || row.get::<_, i64>(6)? > revision {
            return Err(Error::InvalidData);
        }
        nodes.push((
            id,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, i64>(2)?,
            profile,
            kind,
            space,
        ));
    }
    let roots = db
        .prepare("SELECT root_id,profile_id,space_ref_kind,space_ref_id FROM bookmark_roots")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    use phi_core::bookmarks::{BookmarkForest, Kind, LocalBookmarkId, Node};
    BookmarkForest::new(
        nodes.iter().map(|n| Node {
            id: LocalBookmarkId(&n.0),
            parent: n.1.as_deref().map(LocalBookmarkId),
            kind: if n.2 == 1 {
                Kind::Bookmark
            } else {
                Kind::Folder
            },
        }),
        roots.iter().map(|r| LocalBookmarkId(&r.0)),
    )
    .map_err(|_| Error::InvalidData)?;
    let index: std::collections::BTreeMap<_, _> = nodes.iter().map(|n| (&n.0, n)).collect();
    for node in &nodes {
        if let Some(parent) = &node.1 {
            let parent = index.get(parent).ok_or(Error::InvalidData)?;
            if node.3 != parent.3 || node.4 != parent.4 || node.5 != parent.5 {
                return Err(Error::InvalidData);
            }
        }
        if node.4 == 1 {
            let owner: String = db.query_row(
                "SELECT profile_id FROM spaces WHERE local_id=?",
                [&node.5],
                |r| r.get(0),
            )?;
            if owner != node.3 {
                return Err(Error::InvalidData);
            }
        }
    }
    for (id, profile, kind, space) in roots {
        let row = index.get(&id).ok_or(Error::InvalidData)?;
        if row.3 != profile || row.4 != kind || row.5.as_deref().unwrap_or("") != space {
            return Err(Error::InvalidData);
        }
    }
    scope_conversion::repair::decision::validate(db)?;
    let mut high = sync_high
        .max(profile_content::validate(db, revision)?)
        .max(profile_creation::validate(db)?)
        .max(space_content::validate(db, revision)?)
        .max(rules::validate(db, revision)?)
        .max(settings::validate(db, revision)?)
        .max(pins::validate(db, revision)?)
        .max(pin_allocation::validate(db)?)
        .max(scope_conversion::validate(db)?)
        .max(scope_conversion::repair::validate(db)?)
        .max(pin_scope::remote::validate(db)?)
        .max(pin_scope::input::validate(db)?)
        .max(pin_scope::unknown_kind::validate(db)?)
        .max(pins::validate_matches(db)?)
        .max(repairs::load(db, revision)?.high_water);
    let mut ranks = db.prepare("SELECT rank FROM tab_rows WHERE rank IS NOT NULL")?;
    let mut rank_rows = ranks.query([])?;
    while let Some(row) = rank_rows.next()? {
        high = high.max(row.get::<_, crate::values::RankValue>(0)?.0.stamp());
    }
    for column in ["content_stamp", "location_stamp"] {
        if let Some(stamp) =
            db.query_row(&format!("SELECT max({column}) FROM tab_rows"), [], |r| {
                r.get::<_, Option<i64>>(0)
            })?
        {
            high = high.max(stamp);
        }
    }
    let mut query=db.prepare("SELECT kind,identity,server_payload,reconciled_payload,pending_inbound,pending_outbound,delete_decided_at,local_claim FROM entity_cursors")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        if matches!(row.get::<_, i64>(0)?, 1 | 2 | 4 | 5 | 6) {
            continue; // Validated and observed by their typed domain owners.
        }
        if row.get::<_, i64>(0)? != 3 {
            return Err(Error::UnsupportedState);
        }
        let identity: Vec<u8> = row.get(1)?;
        let name =
            phi_core::ids::BookmarkUuid::from_utf8(&identity).map_err(|_| Error::InvalidData)?;
        if !phi_core::pin_identity::accepts_owned_id(name.as_str()) {
            return Err(Error::UnsupportedState);
        }
        for column in 2..6 {
            if let Some(bytes) = row.get::<_, Option<Vec<u8>>>(column)? {
                let entity = bookmark_payload(&bytes, &identity)?;
                if let Some(stamp) = phi_core::projection::logical_max(&entity) {
                    high = high.max(stamp);
                }
            }
        }
        if let Some(stamp) = row.get::<_, Option<i64>>(6)? {
            high = high.max(stamp);
        }
        if let Some(claim) = row.get::<_, Option<String>>(7)? {
            let bytes = row
                .get::<_, Option<Vec<u8>>>(5)?
                .or(row.get(3)?)
                .or(row.get(2)?)
                .ok_or(Error::UnsupportedState)?;
            let entity = bookmark_payload(&bytes, &identity)?;
            let Some(wire::EntityKind::Bookmark(entity)) = entity.kind else {
                return Err(Error::InvalidData);
            };
            let (kind,title,url,secondary_url,secondary_title):(i64,String,String,Option<String>,Option<String>)=db.query_row("SELECT row_kind,title,url,secondary_url,secondary_title FROM tab_rows WHERE local_id=?",[claim],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
            if (kind == 2) != entity.is_folder
                || title != wire::value(&entity.title).str()
                || url != wire::value(&entity.url).str()
                || secondary_url.as_deref().unwrap_or("")
                    != wire::value(&entity.secondary_url).str()
                || secondary_title.as_deref().unwrap_or("")
                    != wire::value(&entity.secondary_title).str()
            {
                // Import builders must establish exact pending local intent
                // before activation. Never overwrite unprojected legacy edits.
                return Err(Error::UnsupportedState);
            }
        }
    }
    let mut query = db.prepare(
        "SELECT operation_uuid,committed_revision,committed_sequence FROM command_receipts",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let id = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        read_receipt(db, id)?.ok_or(Error::InvalidData)?;
        if row.get::<_, i64>(1)? > revision || row.get::<_, i64>(2)? > sequence {
            return Err(Error::InvalidData);
        }
    }
    Ok(high)
}

fn verification_error(error: snapshot::Error) -> Error {
    match error {
        snapshot::Error::Incomplete(reason) => Error::VerificationIncomplete(reason),
        snapshot::Error::Sqlite { extended_code } => {
            Error::VerificationUnclassified { extended_code }
        }
        snapshot::Error::InvalidPath => Error::InvalidPath,
        _ => Error::RecoveryRequired,
    }
}

fn domain_verification_error(error: Error) -> Error {
    match error {
        Error::Busy => Error::VerificationIncomplete(snapshot::Incomplete::Busy),
        Error::Storage(Some(code)) => verification_error(snapshot::Error::from(
            rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None),
        )),
        Error::Storage(None) => Error::VerificationUnclassified {
            extended_code: None,
        },
        other => other,
    }
}
