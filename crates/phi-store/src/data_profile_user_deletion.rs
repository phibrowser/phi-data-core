//! The user's deletion of a Profile of this device (M5 slices K4 and K5,
//! the owner's decision of 2026-11-19 on open point 43): the app deletes
//! the Profile's Spaces through the core on the user's behalf, after one
//! confirmation, and then the accepted Profile deletion runs.
//!
//! This module only reads. Every write of the user's deletion goes through
//! the accepted flows unchanged: the local Space deletion
//! (`space_deletion::local`) for each Space of the Profile, then the local
//! Profile deletion of the parent module. What it adds:
//!
//! - typed reasons for which those flows refuse the deletion now (the
//!   coordinator's choice Q7), each from an accepted check, and the
//!   coordinator's Q9 (no user Space outside the Profile would be left);
//! - a preflight of what the deletion removes, for the app's confirmation;
//! - the next step, with the operation of each Space deletion derived from
//!   the Profile's identity and the Space's, so that the deletion of the
//!   Spaces is resumable and recognisable without a record of its own;
//! - the listing of the open deletions.
//!
//! The derived operations are the implementer's choice (2026-11-22): the
//! durable state of the Space phase is the accepted kind-6 records under
//! those operations, so no table, journal kind or data schema changes.
use super::*;
use crate::data::space_deletion::{self, local as space_local};

/// The bound on the deletions of one Space that the host declined: the
/// derivation index runs from 0 to 31.
const SPACE_ATTEMPTS: u8 = 32;
const SPACE_MAGIC: &[u8] = b"phi-user-profile-deletion-space-v1\0";

/// Why the user's deletion of a Profile cannot run now. Each reason comes
/// from a check of the accepted flows, from the coordinator's choice Q9, or
/// from the host's observation (`Importing`, `AgentRunning`, which the
/// runtime names). A refusal changes nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The store has no such Profile.
    NotFound,
    /// The Profile is absent on this device: the store followed a native
    /// list without it (M5 slice K1).
    Absent,
    /// A deletion of the Profile is prepared or dispatched (its row is
    /// unavailable), under another operation or by the account.
    DeletionOpen,
    /// The default Profile is never deleted (accepted review).
    DefaultProfile,
    /// No other Profile of this device is available.
    LastProfile,
    /// No user Space of another available Profile would be left (Q9).
    NoOtherSpace,
    /// A cleanup of the sync setup is pending (accepted
    /// `require_sync_available`).
    CleanupPending,
    /// A pairing, or a claim or registration of a Profile, is open
    /// (accepted `require_initial_history`).
    SetupOpen,
    /// A rename of the Profile waits for the host's answer (accepted Pin
    /// cascade capture).
    RenameOpen,
    /// The Profile or one of its Spaces belongs to the account and this
    /// device has no enrollment (accepted review and Space capture).
    NotEnrolled,
    /// The accepted Space deletion never deletes this Space of the
    /// Profile (an incognito row, or `default-space`), so the accepted
    /// Profile deletion cannot admit it.
    SpaceNotDeletable(LocalSpaceId),
    /// The accepted checks refuse for sync work that waits: a request
    /// without an answer, an uncertain publication, a repair, a Space
    /// retention guard. A later round may clear it.
    SyncPending,
    /// A Space of the Profile is not among the Spaces that the user
    /// confirmed.
    SpacesChanged,
    /// An import runs (the host's observation).
    Importing,
    /// An agent runs in the Profile (the host's observation, Q8).
    AgentRunning,
}

/// What the deletion removes with one Space of the Profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceRemoval {
    pub space: LocalSpaceId,
    pub name: String,
    pub bookmarks: u32,
    pub folders: u32,
    pub pins: u32,
    /// Other rows of the Space (the open-tab metadata that the store keeps).
    pub other: u32,
    pub rules: u32,
}

/// The stage of an open deletion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenStage {
    /// Spaces of the Profile were deleted, or one is being deleted, by
    /// this flow; the Profile's own deletion is not prepared.
    Spaces,
    /// The Profile's deletion is prepared: its row is unavailable, and the
    /// host has not been asked to delete it.
    Prepared,
    /// The host was asked to delete the native Profile and no answer was
    /// taken.
    Dispatched,
}

/// A user's deletion of a Profile that is not finished.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenDeletion {
    pub profile: LocalProfileId,
    /// The operation of the Profile's own deletion once it is prepared;
    /// none in the Space phase, where any operation resumes it.
    pub operation: Option<OperationId>,
    pub stage: OpenStage,
    /// Live Spaces of the Profile.
    pub spaces_left: u32,
    /// Spaces of the Profile that this flow deleted.
    pub spaces_deleted: u32,
}

/// The read-only preflight of the user's deletion of a Profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Preflight {
    pub refusal: Option<Refusal>,
    /// The live Spaces of the Profile, in the order of their IDs.
    pub spaces: Vec<SpaceRemoval>,
    /// The Profile's own Pins, which the Profile's deletion removes.
    pub profile_pins: u32,
    pub open: Option<OpenDeletion>,
}

/// How a user's deletion starts.
#[derive(Debug)]
pub enum Start {
    /// The operation names a local Profile deletion of the store: its record.
    Existing(Operation),
    Refused(Refusal),
    /// Nothing is recorded under the operation and nothing refuses it now.
    Begin,
}

/// The next step of the user's deletion of a Profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Step {
    /// A Space of the Profile: its deletion under `operation`, or with
    /// `open` the lookup of a deletion of it whose dispatch has no answer.
    Space {
        space: LocalSpaceId,
        operation: OperationId,
        open: bool,
    },
    /// No live Space is left: the Profile's own deletion.
    Profile,
}

struct SpaceRow {
    local: String,
    name: String,
    created: LocalTimestamp,
    visible: bool,
}

fn space_rows(db: &Connection, profile: &str) -> Result<Vec<SpaceRow>, Error> {
    db.prepare(
        "SELECT local_id,name,created_at,visibility FROM spaces WHERE profile_id=? ORDER BY local_id",
    )?
    .query_map([profile], |r| {
        Ok(SpaceRow {
            local: r.get(0)?,
            name: r.get(1)?,
            created: r.get::<_, TimestampValue>(2)?.0,
            visible: r.get::<_, i64>(3)? == 0,
        })
    })?
    .collect::<Result<Vec<_>, _>>()
    .map_err(Into::into)
}

fn incognito(local: &str) -> bool {
    local == "incognito-space" || local.starts_with("space.incognito")
}

/// The operation of the `n`-th deletion of a Space by the user's deletion
/// of its Profile: the first 16 bytes of a SHA-256 over the Profile's local
/// ID and model GUID, the Space's local ID and creation date, and `n`.
fn derived(profile: &str, guid: &str, space: &SpaceRow, n: u8) -> OperationId {
    let mut h = Sha256::new();
    h.update(SPACE_MAGIC);
    for value in [
        profile.as_bytes(),
        guid.as_bytes(),
        space.local.as_bytes(),
        space.created.encode().as_slice(),
    ] {
        h.update((value.len() as u64).to_be_bytes());
        h.update(value);
    }
    h.update([n]);
    let digest: [u8; 32] = h.finalize().into();
    let mut operation = [0; 16];
    operation.copy_from_slice(&digest[..16]);
    OperationId::from_bytes(operation)
}

/// What this flow did to one Space: the stage of each of its derived
/// deletions in order, up to the first operation without a record.
fn derived_stages(
    db: &Connection,
    profile: &str,
    guid: &str,
    space: &SpaceRow,
) -> Result<(Vec<space_deletion::Stage>, Option<OperationId>), Error> {
    let mut stages = Vec::new();
    for n in 0..SPACE_ATTEMPTS {
        let operation = derived(profile, guid, space, n);
        match space_local::stage_of(db, operation)? {
            Some(stage) => stages.push(stage),
            None => return Ok((stages, Some(operation))),
        }
    }
    Ok((stages, None))
}

fn guid_of(db: &Connection, profile: &str) -> Result<Option<(String, i64)>, Error> {
    Ok(db
        .query_row(
            "SELECT guid,availability FROM profiles WHERE local_id=?",
            [profile],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

fn removal(db: &Connection, space: &SpaceRow) -> Result<SpaceRemoval, Error> {
    let (bookmarks, folders, pins, other): (i64, i64, i64, i64) = db.query_row(
        "SELECT count(*) FILTER (WHERE row_kind=1),count(*) FILTER (WHERE row_kind=2),count(*) FILTER (WHERE row_kind=3),count(*) FILTER (WHERE row_kind NOT IN (1,2,3)) FROM tab_rows WHERE space_ref_kind=1 AND space_id=?",
        [&space.local],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let rules: i64 = db.query_row(
        "SELECT count(*) FROM url_rules WHERE target_kind=1 AND space_id=? AND deleted_at IS NULL",
        [&space.local],
        |r| r.get(0),
    )?;
    let count = |n: i64| u32::try_from(n).map_err(|_| Error::InvalidData);
    Ok(SpaceRemoval {
        space: LocalSpaceId::new(space.local.clone()).map_err(|_| Error::InvalidData)?,
        name: space.name.clone(),
        bookmarks: count(bookmarks)?,
        folders: count(folders)?,
        pins: count(pins)?,
        other: count(other)?,
        rules: count(rules)?,
    })
}

/// The open deletions of the store, in the order of the Profiles' IDs.
fn pending(db: &Connection) -> Result<Vec<OpenDeletion>, Error> {
    let mut open = std::collections::BTreeMap::new();
    for r in mapped::records(db)? {
        if r.e.remote.is_some() || !matches!(r.stage, Stage::Prepared | Stage::Unknown) {
            continue;
        }
        let profile = LocalProfileId::new(r.e.local.clone()).map_err(|_| Error::InvalidData)?;
        let rows = space_rows(db, &r.e.local)?;
        let mut deleted = 0;
        for space in &rows {
            let (stages, _) = derived_stages(db, &r.e.local, &r.e.guid, space)?;
            deleted += u32::from(stages.contains(&space_deletion::Stage::Applied));
        }
        open.insert(
            r.e.local.clone(),
            OpenDeletion {
                profile,
                operation: Some(OperationId::from_bytes(r.e.operation)),
                stage: if r.stage == Stage::Prepared {
                    OpenStage::Prepared
                } else {
                    OpenStage::Dispatched
                },
                spaces_left: 0,
                spaces_deleted: deleted,
            },
        );
    }
    let profiles = db
        .prepare("SELECT local_id,guid FROM profiles WHERE availability=0 ORDER BY local_id")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (profile, guid) in profiles {
        let rows = space_rows(db, &profile)?;
        let (mut deleted, mut deleting, mut left) = (0u32, false, 0u32);
        for space in &rows {
            let (stages, _) = derived_stages(db, &profile, &guid, space)?;
            deleted += u32::from(stages.contains(&space_deletion::Stage::Applied));
            deleting |= stages.contains(&space_deletion::Stage::Unknown);
            left += u32::from(space.visible);
        }
        if deleted > 0 || deleting {
            open.insert(
                profile.clone(),
                OpenDeletion {
                    profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
                    operation: None,
                    stage: OpenStage::Spaces,
                    spaces_left: left,
                    spaces_deleted: deleted,
                },
            );
        }
    }
    Ok(open.into_values().collect())
}

impl Store<'_, '_> {
    /// Why the user's deletion of `profile` cannot run now, if it cannot;
    /// with `confirmed`, also whether a live Space of the Profile is not
    /// among the Spaces that the user confirmed. The checks are those of
    /// the accepted flows, named; the host's observations follow in the
    /// runtime.
    fn user_deletion_refusal(
        &self,
        profile: &LocalProfileId,
        confirmed: Option<&[LocalSpaceId]>,
    ) -> Result<Option<Refusal>, Error> {
        let db = &self.db;
        let local = profile.as_str();
        let Some((_, availability)) = guid_of(db, local)? else {
            return Ok(Some(Refusal::NotFound));
        };
        match availability {
            0 => {}
            2 => return Ok(Some(Refusal::Absent)),
            _ => return Ok(Some(Refusal::DeletionOpen)),
        }
        if phi_core::text::content_equal(local, "Default") {
            return Ok(Some(Refusal::DefaultProfile));
        }
        if !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id<>? AND availability=0)",
            [local],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(Some(Refusal::LastProfile));
        }
        let mut other = false;
        for space in settings::default_space::available_users(db)? {
            other |= db.query_row(
                "SELECT EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE s.local_id=? AND s.profile_id<>? AND p.availability=0)",
                params![space, local],
                |r| r.get::<_, bool>(0),
            )?;
        }
        if !other {
            return Ok(Some(Refusal::NoOtherSpace));
        }
        match self.require_sync_available() {
            Err(Error::RecoveryRequired) => return Ok(Some(Refusal::CleanupPending)),
            result => result?,
        }
        match require_initial_history(db) {
            Err(Error::RecoveryRequired) => return Ok(Some(Refusal::SetupOpen)),
            result => result?,
        }
        if profile_rename::unknown(db, local)? {
            return Ok(Some(Refusal::RenameOpen));
        }
        let enrolled = sync::read_state(db)?.is_some_and(|s| s.enrollment_token.is_some());
        match mapped::binding(db, local) {
            Ok(Some(_)) if !enrolled => return Ok(Some(Refusal::NotEnrolled)),
            Err(Error::RecoveryRequired) => return Ok(Some(Refusal::SyncPending)),
            result => {
                result?;
            }
        }
        let rows = space_rows(db, local)?;
        let mut live = false;
        for space in &rows {
            let id = LocalSpaceId::new(space.local.clone()).map_err(|_| Error::InvalidData)?;
            if incognito(&space.local) || space.local == "default-space" {
                return Ok(Some(Refusal::SpaceNotDeletable(id)));
            }
            if !space.visible {
                // A Space that is deleted already must be one that the
                // accepted Profile deletion admits as a child.
                match space_local::profile_link::capture(db, local, &space.local) {
                    Err(Error::RecoveryRequired) => {
                        match space_deletion::profile_link::capture(db, local, &space.local) {
                            Err(Error::RecoveryRequired) => {
                                return Ok(Some(Refusal::SyncPending));
                            }
                            result => {
                                result?;
                            }
                        }
                    }
                    result => {
                        result?;
                    }
                }
                continue;
            }
            live = true;
            // A deletion of the Space whose dispatch has no answer is looked
            // up by the next step, not refused.
            if space_local::open_operation(db, local, &space.local)?.is_some() {
                continue;
            }
            match space_local::admissible(db, self.token.store, &id) {
                Err(Error::RecoveryRequired) => {
                    let mapped = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?)",
                        [&space.local],
                        |r| r.get::<_, bool>(0),
                    )?;
                    return Ok(Some(if mapped && !enrolled {
                        Refusal::NotEnrolled
                    } else {
                        Refusal::SyncPending
                    }));
                }
                result => result?,
            }
        }
        // The first condition of the accepted Space cascade: a sync request
        // about child content without an answer.
        if db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status=1 AND p.kind IN(3,4,5))",[],|r|r.get::<_,bool>(0))? {
            return Ok(Some(Refusal::SyncPending));
        }
        if !live {
            match cascade::capture(db, local) {
                Err(Error::RecoveryRequired) => return Ok(Some(Refusal::SyncPending)),
                result => {
                    result?;
                }
            }
        }
        if let Some(confirmed) = confirmed
            && rows
                .iter()
                .any(|space| space.visible && !confirmed.iter().any(|c| c.as_str() == space.local))
        {
            return Ok(Some(Refusal::SpacesChanged));
        }
        Ok(None)
    }

    /// What the user's deletion of `profile` would remove now, why it
    /// cannot run now if it cannot, and its open deletion if one is open.
    /// It reads and changes nothing.
    pub fn user_profile_deletion_preflight(
        &self,
        token: MountToken,
        profile: &LocalProfileId,
    ) -> Result<Preflight, Error> {
        self.ready(token)?;
        let refusal = self.user_deletion_refusal(profile, None)?;
        let spaces = space_rows(&self.db, profile.as_str())?
            .iter()
            .filter(|space| space.visible)
            .map(|space| removal(&self.db, space))
            .collect::<Result<Vec<_>, _>>()?;
        let pins: i64 = self.db.query_row(
            "SELECT count(*) FROM tab_rows WHERE profile_id=?1 AND row_kind=3 AND pin_owner_kind=1 AND pin_owner_id=?1 AND space_ref_kind IS NULL",
            [profile.as_str()],
            |r| r.get(0),
        )?;
        Ok(Preflight {
            refusal,
            spaces,
            profile_pins: u32::try_from(pins).map_err(|_| Error::InvalidData)?,
            open: pending(&self.db)?
                .into_iter()
                .find(|open| open.profile == *profile),
        })
    }

    /// How the user's deletion of `profile` under `operation` starts: from
    /// the record of a local Profile deletion of the operation, or refused,
    /// or begun. `confirmed` are the Spaces that the user confirmed.
    pub fn user_profile_deletion_start(
        &self,
        token: MountToken,
        operation: OperationId,
        profile: &LocalProfileId,
        confirmed: &[LocalSpaceId],
    ) -> Result<Start, Error> {
        self.ready(token)?;
        if let Some(r) = read(&self.db, operation)? {
            let known = r.public()?;
            if r.e.remote.is_some() || known.request.local != *profile {
                return Err(Error::OperationIdConflict);
            }
            return Ok(Start::Existing(known));
        }
        unused_operation(&self.db, operation)?;
        Ok(
            match self.user_deletion_refusal(profile, Some(confirmed))? {
                Some(refusal) => Start::Refused(refusal),
                None => Start::Begin,
            },
        )
    }

    /// Why the user's deletion of `profile` cannot go on now, for a step
    /// that an accepted flow refused: the first reason that the checks
    /// name, or `SyncPending` when none does.
    pub fn user_profile_deletion_refusal(
        &self,
        token: MountToken,
        profile: &LocalProfileId,
    ) -> Result<Refusal, Error> {
        self.ready(token)?;
        Ok(self
            .user_deletion_refusal(profile, None)?
            .unwrap_or(Refusal::SyncPending))
    }

    /// The next step of the user's deletion of `profile`: a deletion of a
    /// Space of the Profile whose dispatch has no answer (under any
    /// operation) is looked up first; then the next live Space in the
    /// order of the IDs under its derived operation; then the Profile.
    pub fn user_profile_deletion_step(
        &self,
        token: MountToken,
        profile: &LocalProfileId,
    ) -> Result<Step, Error> {
        self.ready(token)?;
        let db = &self.db;
        let local = profile.as_str();
        let (guid, _) = guid_of(db, local)?.ok_or(Error::RecoveryRequired)?;
        let rows = space_rows(db, local)?;
        for space in rows.iter().filter(|space| space.visible) {
            if let Some(operation) = space_local::open_operation(db, local, &space.local)? {
                return Ok(Step::Space {
                    space: LocalSpaceId::new(space.local.clone())
                        .map_err(|_| Error::InvalidData)?,
                    operation,
                    open: true,
                });
            }
        }
        let Some(space) = rows.iter().find(|space| space.visible) else {
            return Ok(Step::Profile);
        };
        let (stages, next) = derived_stages(db, local, &guid, space)?;
        // Only declined deletions precede the next one of a live Space.
        if stages.iter().any(|s| *s != space_deletion::Stage::Refused) {
            return Err(Error::InvalidData);
        }
        Ok(Step::Space {
            space: LocalSpaceId::new(space.local.clone()).map_err(|_| Error::InvalidData)?,
            operation: next.ok_or(Error::Exhausted)?,
            open: false,
        })
    }

    /// The user's deletions of Profiles that are not finished: a Profile
    /// deletion that is prepared or dispatched, and an available Profile
    /// some of whose Spaces this flow deleted or is deleting. A host that
    /// starts again resumes each with `DeleteLocalProfile`: with the
    /// listed operation, or with any operation in the Space phase.
    pub fn pending_user_profile_deletions(
        &self,
        token: MountToken,
    ) -> Result<Vec<OpenDeletion>, Error> {
        self.ready(token)?;
        pending(&self.db)
    }
}
