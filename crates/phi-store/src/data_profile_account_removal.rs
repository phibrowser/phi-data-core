//! A Profile of this device taken out of the account and kept on the device
//! (ABI 1.71), as the legacy Mac client marks a Profile for its agents
//! (`ProfileManager.setProfileAgentOnly` at Mac `ea473d12`). The user's
//! command [`Store::make_profile_device_only`]:
//!
//! - marks a Profile that is not in the account device-only (`scope=1`) at
//!   once, with nothing sent;
//! - with the user's confirmation, takes a Profile that is in the account out
//!   of it in one transaction: the mapping is removed and retained in a
//!   record of this module (lifecycle kind 43), the account Profile is
//!   recorded as deleted locally so that the next round publishes its
//!   ordinary tombstone, every Profile-scope Pin that has an account identity
//!   has its account record deleted while its row stays under the Profile,
//!   and the row becomes device-only.
//!
//! This is the one place where the core removes the mapping of a Profile
//! that stays on the device (`docs/sync-design.md`, "Device-only
//! Profiles"). The record feeds the dispositions of the physical deletion
//! (`super::dispositions`) as a completed local deletion, so the publication
//! of the tombstone, its acceptance, the three refusals, a peer's tombstone,
//! a newer live version and the retention are the accepted transitions of a
//! deleted Profile. The Profile is "leaving the account" until its cursor
//! finished: the tombstone was accepted or refused three times, a peer's
//! tombstone finished it, or it was never published.
use super::*;
use phi_core::{ids::ProfileUuid, projection::Kind, sync::prepared::EntityKey};
use std::collections::BTreeSet;

/// The lifecycle journal kind of a Profile taken out of the account.
pub const KIND: i64 = 43;
const MAGIC: &[u8] = b"phi-profile-account-removal-v1\0";
const DIGEST: &[u8] = b"phi-profile-account-removal-journal-v1\0";

/// Why [`Store::make_profile_device_only`] changed nothing. A refusal
/// writes nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The store has no such Profile.
    NotFound,
    /// The Profile is absent on this device.
    Absent,
    /// The `Default` Profile owns the default Space and stays in the user's
    /// Profiles.
    DefaultProfile,
    /// A deletion of the Profile is prepared or dispatched.
    DeletionOpen,
    /// A cleanup of the sync setup is pending.
    CleanupPending,
    /// A pairing, a creation of a native Profile, or a claim or registration
    /// of a Profile is open.
    SetupOpen,
    /// A rename of the Profile waits for the host's answer.
    RenameOpen,
    /// The Profile is in the account and this device has no enrollment.
    NotEnrolled,
    /// Sync work holds the Profile now: a round or a Profile pass, a request
    /// about Profiles or Pins without an answer, or, for a Profile in the
    /// account, a first complete replay that has not finished. A later try
    /// may pass.
    SyncPending,
    /// A Space of this store is bound to the Profile, or a Space of the
    /// account names its account Profile.
    InUse,
    /// The Profile is in the account and the command did not say to take it
    /// out.
    InAccount,
}

/// What [`Store::make_profile_device_only`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The Profile was device-only already. Nothing changed.
    Already,
    /// The Profile was not in the account and is device-only now, at this
    /// view revision. Nothing is sent.
    Marked(StoreRevision),
    /// The Profile left the account and is device-only now, at this view
    /// revision. The next round publishes the tombstone.
    Removed(StoreRevision),
    Refused(Refusal),
}

pub(super) struct Record {
    operation: [u8; 16],
    store: [u8; 16],
    local: String,
    guid: String,
    mapping: Mapping,
    revision: i64,
    sequence: i64,
    successor: Option<incarnation::Successor>,
    epoch: i64,
    security: i64,
}

impl Record {
    fn body(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(self.store);
        for value in [&self.local, &self.guid] {
            out.extend((value.len() as u64).to_be_bytes());
            out.extend(value.as_bytes());
        }
        let m = &self.mapping;
        out.extend((m.remote.as_bytes().len() as u64).to_be_bytes());
        out.extend(m.remote.as_bytes());
        out.extend(m.revision.to_be_bytes());
        out.extend(m.provenance.to_be_bytes());
        out.push(u8::from(m.model_sync.is_some()));
        if let Some(value) = &m.model_sync {
            out.extend((value.len() as u64).to_be_bytes());
            out.extend(value.as_bytes());
        }
        out.extend(self.revision.to_be_bytes());
        out.extend(self.sequence.to_be_bytes());
        out
    }
    fn evidence(&self) -> Vec<u8> {
        let mut out = self.body();
        out.push(u8::from(self.successor.is_some()));
        if let Some(successor) = &self.successor {
            successor.encode(&mut out);
        }
        out
    }
    fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut input = body.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
        let store = take(&mut input)?;
        let local = text_field(&mut input)?;
        let guid = text_field(&mut input)?;
        let mapping = Mapping {
            remote: ProfileUuid::new(text_field(&mut input)?).map_err(|_| Error::InvalidData)?,
            revision: i64::from_be_bytes(take(&mut input)?),
            provenance: i64::from_be_bytes(take(&mut input)?),
            model_sync: match take::<1>(&mut input)?[0] {
                0 => None,
                1 => Some(text_field(&mut input)?),
                _ => return Err(Error::InvalidData),
            },
        };
        let revision = i64::from_be_bytes(take(&mut input)?);
        let sequence = i64::from_be_bytes(take(&mut input)?);
        let successor = match take::<1>(&mut input)?[0] {
            0 => None,
            1 => Some(incarnation::Successor::decode(&mut input)?),
            _ => return Err(Error::InvalidData),
        };
        if !input.is_empty() {
            return Err(Error::InvalidData);
        }
        Ok(Self {
            operation: [0; 16],
            store,
            local,
            guid,
            mapping,
            revision,
            sequence,
            successor,
            epoch: 0,
            security: 0,
        })
    }
    /// The operation: the first 16 bytes of the digest of the immutable body.
    fn derive_operation(&mut self) {
        let digest: [u8; 32] = Sha256::digest(self.body()).into();
        self.operation = digest[..16].try_into().expect("digest prefix");
    }
    fn digest(&self, evidence: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(DIGEST);
        h.update(self.operation);
        for v in [Stage::Completed as i64, self.epoch, self.security] {
            h.update(v.to_be_bytes());
        }
        h.update((evidence.len() as u64).to_be_bytes());
        h.update(evidence);
        h.finalize().into()
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let evidence = self.evidence();
        if evidence.len() > wire::MAX_MESSAGE_BYTES / 64 {
            return Err(Error::InvalidData);
        }
        let digest = self.digest(&evidence);
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,43,1,3,?,?,?,?,?,?,0,1) ON CONFLICT(operation_uuid) DO UPDATE SET evidence=excluded.evidence,decision_digest=excluded.decision_digest WHERE kind=43",params![self.operation.as_slice(),self.epoch,self.security,self.local.as_bytes(),self.revision,evidence,digest.as_slice()])?;
        Ok(())
    }
    fn key(&self) -> EntityKey {
        EntityKey {
            kind: Kind::Profile,
            identity: self.mapping.remote.as_bytes().to_vec(),
        }
    }
}

/// The import's carried removal (import as shown, mapping 12): the legacy
/// client took the Profile `local` out of the account while the tombstone of
/// its account Profile `global` was owed. Written inside the build's
/// transaction after its rows, its sync state and its cursors, as the
/// command leaves the store: the record (the mapping that the import adopts,
/// at the build's `revision` and rows' `sequence`), the row's model sync
/// mirror cleared. The cursor and the Pins' deletions are the planner's.
pub(in crate::data) fn record_imported(
    db: &Connection,
    local: &str,
    global: &str,
    revision: i64,
    sequence: i64,
    security: i64,
) -> Result<(), Error> {
    if db.is_autocommit() || revision < 1 || sequence < 1 {
        return Err(Error::InvalidData);
    }
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let (guid, model_sync): (String, Option<Vec<u8>>) = db.query_row(
        "SELECT guid,sync_uuid FROM profiles WHERE local_id=? AND scope=1 AND local_id<>'Default'",
        [local],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let epoch: i64 = db.query_row(
        "SELECT enrollment_epoch FROM sync_state WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut record = Record {
        operation: [0; 16],
        store: store.try_into().map_err(|_| Error::InvalidData)?,
        local: local.to_owned(),
        guid,
        mapping: Mapping {
            remote: ProfileUuid::new(global.to_owned()).map_err(|_| Error::InvalidData)?,
            revision,
            provenance: phi_core::legacy_import::sync::MAPPING_ADOPTED,
            // As the binding reads the row's mirror (`mapped::binding`).
            model_sync: model_sync
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8(b).map_err(|_| Error::InvalidData))
                .transpose()?,
        },
        revision,
        sequence,
        successor: None,
        epoch,
        security,
    };
    record.derive_operation();
    record.write(db)?;
    db.execute(
        "UPDATE profiles SET sync_uuid=NULL WHERE local_id=?",
        [local],
    )?;
    Ok(())
}

type Row = (
    Vec<u8>,
    i64,
    i64,
    i64,
    i64,
    Option<Vec<u8>>,
    Option<i64>,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
    Option<i64>,
);

fn decode_row(r: Row) -> Result<Record, Error> {
    let (
        operation,
        format,
        stage,
        epoch,
        security,
        target,
        expected,
        evidence,
        digest,
        attempts,
        outcome,
    ) = r;
    if format != 1 || stage != Stage::Completed as i64 || attempts != 0 || outcome != Some(1) {
        return Err(Error::InvalidData);
    }
    if evidence.len() > wire::MAX_MESSAGE_BYTES / 64 {
        return Err(Error::InvalidData);
    }
    let mut record = Record::decode(&evidence)?;
    record.epoch = epoch;
    record.security = security;
    record.derive_operation();
    if operation.as_slice() != record.operation.as_slice()
        || target.as_deref() != Some(record.local.as_bytes())
        || expected != Some(record.revision)
        || digest.as_deref() != Some(record.digest(&evidence).as_slice())
    {
        return Err(Error::InvalidData);
    }
    Ok(record)
}

/// Every record of a Profile taken out of the account, in operation order.
pub(super) fn records(db: &Connection) -> Result<Vec<Record>, Error> {
    let mut q = db.prepare("SELECT operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE kind=43 ORDER BY operation_uuid")?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
                r.get(10)?,
            ))
        })?
        .collect::<Result<Vec<Row>, _>>()?;
    rows.into_iter().map(decode_row).collect()
}

fn current(db: &Connection, r: &Record) -> Result<bool, Error> {
    Ok(sync::read_state(db)?
        .is_some_and(|s| s.enrollment_epoch == r.epoch && s.enrollment_token.is_some())
        && !retirement::covered(db, r.epoch)?)
}

/// The dispositions of the records that hold sync authority: those of the
/// current enrollment that no newer live version ended. Each is a completed
/// local deletion of its account Profile (`super::dispositions`).
pub(super) fn dispositions(db: &Connection) -> Result<Vec<(Vec<u8>, Disposition)>, Error> {
    let mut found = Vec::new();
    for r in records(db)? {
        if r.successor.is_none() && current(db, &r)? {
            found.push((
                r.mapping.remote.as_bytes().to_vec(),
                Disposition {
                    local: r.local,
                    completed: true,
                    remote: false,
                    revision: r.revision,
                },
            ));
        }
    }
    Ok(found)
}

/// The Profile rows that are leaving the account: a record of the current
/// enrollment holds the authority and the account Profile's cursor has not
/// finished (no tombstone accepted, refused three times or met by a peer's,
/// and not deleted before publication).
/// A mapping that the user's command removed: the local Profile and its
/// model GUID, the account Profile, the mapping's revision and provenance,
/// the enrollment epoch and the store revision of the removal.
pub(in crate::data) struct Removed {
    pub local: String,
    pub guid: String,
    pub remote: ProfileUuid,
    pub revision: i64,
    pub provenance: i64,
    pub epoch: i64,
    pub at: i64,
}

/// Every mapping that a kind-43 record removed. The record ends the chain of
/// claims and registrations that led to that mapping
/// (`sync::profiles::claims::completion::Dispositions`), and it is the
/// history of a pairing that mapped the Profile.
pub(in crate::data) fn removed(db: &Connection) -> Result<Vec<Removed>, Error> {
    Ok(records(db)?
        .into_iter()
        .map(|r| Removed {
            local: r.local,
            guid: r.guid,
            remote: r.mapping.remote,
            revision: r.mapping.revision,
            provenance: r.mapping.provenance,
            epoch: r.epoch,
            at: r.revision,
        })
        .collect())
}

pub(in crate::data) fn leaving(db: &Connection) -> Result<BTreeSet<String>, Error> {
    let mut out = BTreeSet::new();
    for r in records(db)? {
        if r.successor.is_none()
            && current(db, &r)?
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6 AND identity=? AND deleted_at_ms IS NULL AND purged_at_ms IS NULL)",
                [r.mapping.remote.as_bytes()],
                |row| row.get::<_, bool>(0),
            )?
        {
            out.insert(r.local);
        }
    }
    Ok(out)
}

/// A newer live version of an account Profile that this device took out of
/// the account (`incarnation::recreate`): the record keeps it as its
/// successor and no longer holds sync authority, so the existing rules treat
/// it as an account Profile that this device does not have.
pub(super) fn succeed(
    db: &Connection,
    key: &EntityKey,
    successor: incarnation::Successor,
) -> Result<(), Error> {
    let mut found = None;
    for r in records(db)? {
        if r.successor.is_none()
            && r.mapping.remote.as_bytes() == key.identity
            && current(db, &r)?
            && found.replace(r).is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    let mut r = found.ok_or(Error::InvalidData)?;
    r.successor = Some(successor);
    r.write(db)
}

/// Mount validation of the records.
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let store: Vec<u8> = db.query_row("SELECT store_uuid FROM store_meta", [], |r| r.get(0))?;
    let (revision, sequence) = header(db)?;
    let mut held = BTreeSet::new();
    for r in records(db)? {
        if r.store.as_slice() != store
            || r.security > security
            || r.epoch < 1
            || r.revision < 1
            || r.revision > revision
            || r.sequence < 1
            || r.sequence > sequence
            || r.local.is_empty()
            || r.guid.is_empty()
            || r.mapping.revision < 0
            || r.mapping.model_sync.as_ref().is_some_and(String::is_empty)
        {
            return Err(Error::InvalidData);
        }
        let current = current(db, &r)?;
        if let Some(s) = &r.successor {
            incarnation::validate_successor(
                db,
                s,
                &r.mapping.remote,
                r.revision,
                r.sequence,
                current,
            )?;
            continue;
        }
        if !current {
            continue;
        }
        if !held.insert(r.mapping.remote.as_bytes().to_vec()) {
            return Err(Error::InvalidData);
        }
        // The removal holds the account Profile's identity: nothing maps it
        // again, and its cursor keeps the deletion.
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?) OR NOT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6 AND identity=?)",
            [r.mapping.remote.as_bytes(), r.mapping.remote.as_bytes()],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(Error::InvalidData);
        }
    }
    // While it leaves the account the row stays device-only and unmapped.
    for local in leaving(db)? {
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles p WHERE p.local_id=? AND (p.scope<>1 OR p.sync_uuid IS NOT NULL OR EXISTS(SELECT 1 FROM profile_mappings m WHERE m.local_id=p.local_id)))",
            [&local],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

/// Whether the Profile is in use for its removal from the account: a Space
/// row of this store bound to it, or, when it is mapped to `remote`, a Space of
/// the account that names that account Profile and is not deleted (a hidden
/// cursor is always a deleted one). A Space row that counts as hidden for a Profile tombstone
/// (`phi_core::sync::profile_deletion::Space::Hidden`: mapped, and its cursor
/// hidden, deleted or purged, so the account has deleted it and this device
/// keeps it hidden) does not keep the Profile in use, as the legacy client
/// ignores rows that the account soft-deleted (`SpaceManager.isProfileInUse`).
/// Every other row does: live, unmapped, unknown, a pending deletion, and
/// agent Spaces.
fn in_use(db: &Connection, local: &str, remote: Option<&ProfileUuid>) -> Result<bool, Error> {
    let mut q = db.prepare("SELECT s.name,s.color_hex,s.icon_name,m.global_uuid IS NOT NULL,c.hidden,c.deleted_at_ms IS NOT NULL OR c.purged_at_ms IS NOT NULL FROM spaces s LEFT JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id LEFT JOIN entity_cursors c ON c.kind=2 AND c.identity=m.global_uuid WHERE s.profile_id=?")?;
    let mut rows = q.query([local])?;
    while let Some(row) = rows.next()? {
        let (name, color, icon): (String, String, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
        let agent = phi_core::merge::space_refuses(&wire::SpaceEntity {
            name: Some(wire::SettingValue::string(&name, 0)),
            color_hex: Some(wire::SettingValue::string(&color, 0)),
            icon_name: Some(wire::SettingValue::string(&icon, 0)),
            ..Default::default()
        });
        let hidden = row.get::<_, bool>(3)?
            && match row.get::<_, Option<bool>>(4)? {
                None => false,
                Some(hidden) => hidden || row.get::<_, Option<bool>>(5)? == Some(true),
            };
        if agent || !hidden {
            return Ok(true);
        }
    }
    let Some(remote) = remote else {
        return Ok(false);
    };
    let mut q = db.prepare("SELECT held_global_profile,server_payload,reconciled_payload,pending_inbound FROM entity_cursors WHERE kind=2 AND deleted_at_ms IS NULL AND purged_at_ms IS NULL")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        if row
            .get::<_, Option<Vec<u8>>>(0)?
            .is_some_and(|held| held == remote.as_bytes())
        {
            return Ok(true);
        }
        for column in 1..=3 {
            let Some(bytes) = row.get::<_, Option<Vec<u8>>>(column)? else {
                continue;
            };
            let payload = wire::PhiEntity::decode(&bytes).map_err(|_| Error::InvalidData)?;
            if let Some(wire::EntityKind::Space(space)) = &payload.kind
                && wire::value(&space.profile_uuid).str().as_bytes() == remote.as_bytes()
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn now() -> Result<LocalTimestamp, Error> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)?;
    LocalTimestamp::from_unix_seconds_and_nanoseconds(
        i64::try_from(now.as_secs()).map_err(|_| Error::Clock)?,
        now.subsec_nanos(),
    )
    .map_err(|_| Error::Clock)
}

impl Store<'_, '_> {
    /// Makes the Profile `profile` of this device device-only (ABI 1.71); see
    /// the module. `remove_from_account` is the user's confirmation that a
    /// Profile in the account leaves it: without it such a Profile is refused
    /// with [`Refusal::InAccount`]. The checks run in the order of the legacy
    /// client's; a refusal writes nothing.
    pub fn make_profile_device_only(
        &mut self,
        token: MountToken,
        profile: &LocalProfileId,
        remove_from_account: bool,
    ) -> Result<Outcome, Error> {
        self.ready(token)?;
        let local = profile.as_str();
        let row: Option<(String, i64, i64)> = self
            .db
            .query_row(
                "SELECT guid,availability,scope FROM profiles WHERE local_id=?",
                [local],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((guid, availability, scope)) = row else {
            return Ok(Outcome::Refused(Refusal::NotFound));
        };
        if availability == 2 {
            return Ok(Outcome::Refused(Refusal::Absent));
        }
        if scope == 1 {
            return Ok(Outcome::Already);
        }
        if phi_core::text::content_equal(local, "Default") {
            return Ok(Outcome::Refused(Refusal::DefaultProfile));
        }
        if let Some(refusal) = self.device_only_busy(profile, availability)? {
            return Ok(Outcome::Refused(refusal));
        }
        let mapping = match mapped::binding(&self.db, local) {
            Ok(mapping) => mapping,
            Err(Error::RecoveryRequired) => return Ok(Outcome::Refused(Refusal::SyncPending)),
            Err(error) => return Err(error),
        };
        if in_use(&self.db, local, mapping.as_ref().map(|m| &m.remote))? {
            return Ok(Outcome::Refused(Refusal::InUse));
        }
        let Some(mapping) = mapping else {
            return self.mark_device_only(profile).map(Outcome::Marked);
        };
        if !remove_from_account {
            return Ok(Outcome::Refused(Refusal::InAccount));
        }
        let Some(state) = sync::read_state(&self.db)?.filter(|s| s.enrollment_token.is_some())
        else {
            return Ok(Outcome::Refused(Refusal::NotEnrolled));
        };
        // Only once every Space of the account was read can the store tell
        // that none names the Profile (the legacy `hasDrainedFullReplay`).
        if !state.full_replay_complete || state.replay_in_progress {
            return Ok(Outcome::Refused(Refusal::SyncPending));
        }
        self.remove_from_account(profile, guid, mapping, state.enrollment_epoch)
            .map(Outcome::Removed)
    }

    /// The checks that refuse while other work holds the Profile.
    fn device_only_busy(
        &self,
        profile: &LocalProfileId,
        availability: i64,
    ) -> Result<Option<Refusal>, Error> {
        let db = &self.db;
        if availability != 0 {
            return Ok(Some(Refusal::DeletionOpen));
        }
        match self.require_sync_available() {
            Err(Error::RecoveryRequired) => return Ok(Some(Refusal::CleanupPending)),
            result => result?,
        }
        match require_initial_history(db) {
            Err(Error::RecoveryRequired) => return Ok(Some(Refusal::SetupOpen)),
            result => result?,
        }
        if profile_creation::dispatch_unresolved(db)?
            || pairing::native_profiles::dispatch_unresolved(db)?
            || sync::profiles::claims::native::dispatch_unresolved(db)?
        {
            return Ok(Some(Refusal::SetupOpen));
        }
        if sync::metadata::names::unknown_for_local(db, profile)? {
            return Ok(Some(Refusal::RenameOpen));
        }
        if self.sync_session.profile_set_held()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status=1 AND p.kind IN(4,6))",[],|r|r.get::<_,bool>(0))?
        {
            return Ok(Some(Refusal::SyncPending));
        }
        Ok(None)
    }

    /// A Profile that is not in the account becomes device-only, as a
    /// marked native list makes it.
    fn mark_device_only(&mut self, profile: &LocalProfileId) -> Result<StoreRevision, Error> {
        let revision = header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
        let local = profile.as_str().to_owned();
        self.commit_lifecycle_as(
            read::PROFILE_RECONCILE,
            |db| {
                if db.execute(
                    "UPDATE profiles SET scope=1,revision=? WHERE local_id=? AND scope=0 AND availability=0 AND local_id<>'Default' AND NOT EXISTS(SELECT 1 FROM profile_mappings m WHERE m.local_id=profiles.local_id)",
                    params![revision, local],
                )? != 1
                {
                    return Err(Error::StaleSession);
                }
                Ok(())
            },
            |db| {
                validate_local_subset(db)?;
                Ok(())
            },
        )?;
        StoreRevision::new(revision).map_err(|_| Error::InvalidData)
    }

    /// The removal from the account, in one transaction; see the module.
    fn remove_from_account(
        &mut self,
        profile: &LocalProfileId,
        guid: String,
        mapping: Mapping,
        epoch: i64,
    ) -> Result<StoreRevision, Error> {
        let date = now()?;
        let wall = date
            .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::Clock)?;
        if wall < 0 {
            return Err(Error::Clock);
        }
        let stamp = self
            .control
            .reserve(wall, validate_local_subset(&self.db)?)?;
        let (revision, sequence) = header(&self.db)?;
        let revision = revision.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let security = self.token.security;
        let mut record = Record {
            operation: [0; 16],
            store: *self.token.store.as_bytes(),
            local: profile.as_str().to_owned(),
            guid,
            mapping,
            revision,
            sequence,
            successor: None,
            epoch,
            security,
        };
        record.derive_operation();
        self.commit_lifecycle_as(
            read::Families::of(&[read::Family::Profiles, read::Family::Pins]),
            |db| {
                let local = record.local.as_str();
                if mapped::binding(db, local)?.as_ref() != Some(&record.mapping)
                    || !db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND guid=? AND scope=0 AND availability=0)",
                        params![local, record.guid],
                        |r| r.get::<_, bool>(0),
                    )?
                {
                    return Err(Error::StaleSession);
                }
                // The Pins first: their deletion names the identity that the
                // mapped owner gives.
                pins::detach_profile_pins(db, profile, stamp, date, revision)?;
                let m = &record.mapping;
                if db.execute(
                    "DELETE FROM profile_mappings WHERE local_id=? AND global_uuid=? AND mapping_revision=? AND provenance=?",
                    params![local, m.remote.as_bytes(), m.revision, m.provenance],
                )? != 1
                {
                    return Err(Error::StaleSession);
                }
                if db.execute(
                    "UPDATE profiles SET scope=1,sync_uuid=NULL,revision=? WHERE local_id=? AND scope=0",
                    params![revision, local],
                )? != 1
                {
                    return Err(Error::StaleSession);
                }
                record.write(db)?;
                sync::metadata::deletion::local_complete(db, &record.key(), wall)
            },
            |db| {
                validate_local_subset(db)?;
                validate(db, security)
            },
        )?;
        StoreRevision::new(revision).map_err(|_| Error::InvalidData)
    }
}
