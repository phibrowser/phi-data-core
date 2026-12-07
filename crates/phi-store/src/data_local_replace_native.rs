//! The native Profiles that a replace removed (M5, 2026-11-22). The replace
//! purges the rows of the Profiles that the user confirmed in one transaction;
//! their native Profiles live on until the host deletes them. One record per
//! purged Profile (lifecycle kind 40), written in the same transaction as the
//! receipt, holds two things. Both are the implementer's choices, made by the
//! coordinator of 2026-11-22, not the owner's decisions:
//!
//! - **The hold.** While it holds, the Profile reconcile takes no native
//!   Profile of that ID in, so no row comes back and nothing registers it with
//!   the account, also after a quit or a crash before the host deleted it. It
//!   ends when the store sees a complete native list without the ID; that list
//!   also proves that nothing of that ID is left to delete.
//! - **The deletion.** The replace's work asks the host to observe the native
//!   Profile and then to delete the physical Profile of that incarnation
//!   through `DeleteProfile`, on the host's existing executor. A dispatch is
//!   durable before the host is asked, so a deletion without an answer is asked
//!   about again as a lookup of the same operation. A refusal is tried again,
//!   after a fresh observation, the next time the host sends the work; a
//!   Profile whose observed incarnation is gone, or that is absent, is not
//!   deleted: nothing of the Profile that the user confirmed is left.
//!
//! The record names no secret and holds no browser data: the Profile's native
//! ID, the replace's operation and, once observed, the opaque incarnation.
use super::*;
use std::collections::BTreeSet;

pub(super) const KIND: i64 = 40;
const MAGIC: &[u8] = b"phi-local-replace-native-v1\0";

/// Where the removal of one native Profile stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
enum Stage {
    /// Not observed yet: the incarnation is not known.
    Unobserved = 1,
    /// Observed: the incarnation of the physical Profile to delete is known.
    Observed = 2,
    /// A deletion of that incarnation was handed to the host and has no
    /// answer: it may have run.
    Dispatched = 3,
    /// The host deleted it.
    Deleted = 4,
    /// Nothing is left to delete: the Profile is absent, its observed
    /// incarnation is gone, or a native list without its ID was seen.
    Gone = 5,
    /// The host answered that it did not delete it.
    Declined = 6,
}
impl Stage {
    fn from(value: i64) -> Result<Self, Error> {
        Ok(match value {
            1 => Self::Unobserved,
            2 => Self::Observed,
            3 => Self::Dispatched,
            4 => Self::Deleted,
            5 => Self::Gone,
            6 => Self::Declined,
            _ => return Err(Error::InvalidData),
        })
    }
    fn done(self) -> bool {
        matches!(self, Self::Deleted | Self::Gone)
    }
}

/// What the host saw of a native Profile that a replace removed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemovalObservation {
    /// The Profile is there, as this physical Profile.
    Present { incarnation: [u8; 32] },
    /// No Profile of that ID, or of the incarnation the host kept, exists.
    Absent,
    /// The host cannot observe it now.
    Unavailable,
}

/// The next step of the removal of one native Profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemovalStep {
    /// Observe the Profile.
    Observe,
    /// Delete the physical Profile of `incarnation` under `operation`, or,
    /// with `lookup`, say what that deletion did. The dispatch is recorded.
    Delete {
        operation: OperationId,
        incarnation: [u8; 32],
        lookup: bool,
    },
    /// Nothing is left to do.
    Done,
}

/// The native Profiles of one replace.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Removals {
    /// Removed, or nothing of them left: in local ID order.
    pub removed: Vec<LocalProfileId>,
    /// Still to remove: in local ID order.
    pub pending: Vec<LocalProfileId>,
}

struct Record {
    replace: OperationId,
    profile: String,
    stage: Stage,
    epoch: i64,
    security: i64,
    incarnation: Option<[u8; 32]>,
    attempts: i64,
    released: bool,
}

fn hash16(parts: &[&[u8]]) -> OperationId {
    let mut h = Sha256::new();
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    let digest: [u8; 32] = h.finalize().into();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    OperationId::from_bytes(id)
}
/// The record's own operation: one per replace and Profile.
fn record_id(replace: OperationId, profile: &str) -> OperationId {
    hash16(&[
        b"phi-local-replace-native-record-v1",
        replace.as_bytes(),
        profile.as_bytes(),
    ])
}
/// The operation of one deletion attempt, under which the host keeps what it
/// did: a lookup names the same one, a new attempt another.
pub(super) fn attempt_operation(replace: OperationId, profile: &str, attempt: i64) -> OperationId {
    hash16(&[
        b"phi-local-replace-native-delete-v1",
        replace.as_bytes(),
        profile.as_bytes(),
        &attempt.to_be_bytes(),
    ])
}
fn evidence(replace: OperationId, profile: &str) -> Vec<u8> {
    let mut b = MAGIC.to_vec();
    b.extend_from_slice(replace.as_bytes());
    b.extend_from_slice(profile.as_bytes());
    b
}
fn digest(id: OperationId, security: i64, epoch: i64, evidence: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"phi-local-replace-native-journal-v1\0");
    h.update(id.as_bytes());
    h.update(security.to_be_bytes());
    h.update(epoch.to_be_bytes());
    h.update(evidence);
    h.finalize().into()
}

/// Writes one record per purged Profile, holding, not observed. A record that
/// exists is kept as it is.
pub(super) fn insert(
    db: &Connection,
    replace: OperationId,
    epoch: i64,
    security: i64,
    profiles: &[String],
) -> Result<(), Error> {
    for profile in profiles {
        let id = record_id(replace, profile);
        let evidence = evidence(replace, profile);
        db.execute(
            "INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,evidence,decision_digest,attempt_count,outcome) VALUES(?,?,1,1,?,?,?,?,0,NULL) ON CONFLICT(operation_uuid) DO NOTHING",
            params![
                id.as_bytes().as_slice(),
                KIND,
                epoch,
                security,
                evidence,
                digest(id, security, epoch, &evidence).as_slice()
            ],
        )?;
    }
    Ok(())
}

/// kind, format, stage, epoch, security, target, revision, request, public
/// key, secret, evidence, digest, attempts, outcome.
type Raw = (
    Vec<u8>,
    i64,
    i64,
    i64,
    i64,
    Option<Vec<u8>>,
    Option<i64>,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
    Option<i64>,
);
fn records(db: &Connection) -> Result<Vec<Record>, Error> {
    let mut q = db.prepare("SELECT operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE kind=? ORDER BY evidence")?;
    let raw = q
        .query_map([KIND], |r| {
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
                r.get(11)?,
                r.get(12)?,
                r.get(13)?,
            ))
        })?
        .collect::<Result<Vec<Raw>, _>>()?;
    let mut out = Vec::with_capacity(raw.len());
    for (
        id,
        format,
        stage,
        epoch,
        security,
        target,
        revision,
        request,
        key,
        secret,
        ev,
        stored,
        attempts,
        outcome,
    ) in raw
    {
        let body = ev.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
        if body.len() <= 16 {
            return Err(Error::InvalidData);
        }
        let replace =
            OperationId::from_bytes(body[..16].try_into().map_err(|_| Error::InvalidData)?);
        let profile = std::str::from_utf8(&body[16..]).map_err(|_| Error::InvalidData)?;
        LocalProfileId::new(profile.to_owned()).map_err(|_| Error::InvalidData)?;
        let expected = record_id(replace, profile);
        let stage = Stage::from(stage)?;
        let incarnation = target
            .map(|t| <[u8; 32]>::try_from(t.as_slice()).map_err(|_| Error::InvalidData))
            .transpose()?;
        let released = match outcome {
            None => false,
            Some(1) => true,
            Some(_) => return Err(Error::InvalidData),
        };
        let consistent = match stage {
            Stage::Unobserved => incarnation.is_none() && attempts == 0,
            Stage::Gone => attempts >= 0,
            Stage::Observed | Stage::Declined => incarnation.is_some() && attempts >= 0,
            Stage::Dispatched | Stage::Deleted => incarnation.is_some() && attempts >= 1,
        };
        if id.as_slice() != expected.as_bytes()
            || format != 1
            || !consistent
            || (released && !stage.done())
            || epoch < 0
            || security < 0
            || revision.is_some()
            || request.is_some()
            || key.is_some()
            || secret.is_some()
            || stored.as_deref() != Some(digest(expected, security, epoch, &ev).as_slice())
        {
            return Err(Error::InvalidData);
        }
        out.push(Record {
            replace,
            profile: profile.to_owned(),
            stage,
            epoch,
            security,
            incarnation,
            attempts,
            released,
        });
    }
    Ok(out)
}
fn record(db: &Connection, replace: OperationId, profile: &str) -> Result<Record, Error> {
    records(db)?
        .into_iter()
        .find(|r| r.replace == replace && r.profile == profile)
        .ok_or(Error::InvalidData)
}
fn write(db: &Connection, r: &Record) -> Result<(), Error> {
    let changed = db.execute(
        "UPDATE lifecycle_journals SET stage=?,target_identity=?,attempt_count=?,outcome=? WHERE operation_uuid=? AND kind=?",
        params![
            r.stage as i64,
            r.incarnation.map(|i| i.to_vec()),
            r.attempts,
            r.released.then_some(1),
            record_id(r.replace, &r.profile).as_bytes().as_slice(),
            KIND
        ],
    )?;
    if changed != 1 {
        return Err(Error::StaleSession);
    }
    Ok(())
}

/// Mount validation: each record is well formed, belongs to a replace
/// receipt of this store that purged its Profile, ran under that receipt's
/// enrollment, and carries this store's security generation.
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    for r in records(db)? {
        let (receipt, _) = read(db, r.replace)?.ok_or(Error::InvalidData)?;
        if !receipt.purged.profiles.contains(&r.profile) || receipt.enrollment_epoch != r.epoch {
            return Err(Error::InvalidData);
        }
        if r.security != security {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}

/// The native IDs that a replace's hold keeps out of the store.
pub(in crate::data) fn held(db: &Connection) -> Result<BTreeSet<String>, Error> {
    Ok(records(db)?
        .into_iter()
        .filter(|r| !r.released)
        .map(|r| r.profile)
        .collect())
}
/// The held IDs that a complete native list does not name, in local ID order.
pub(in crate::data) fn releasable(
    db: &Connection,
    listed: &BTreeSet<&str>,
) -> Result<Vec<LocalProfileId>, Error> {
    let mut out = held(db)?
        .into_iter()
        .filter(|id| !listed.contains(id.as_str()))
        .map(|id| LocalProfileId::new(id).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    out.sort();
    out.dedup();
    Ok(out)
}
/// Ends the hold of these IDs inside the caller's transaction. A list without
/// the ID also proves that nothing of it is left to delete.
pub(in crate::data) fn release(db: &Connection, profiles: &[LocalProfileId]) -> Result<(), Error> {
    for mut r in records(db)? {
        if r.released || !profiles.iter().any(|p| p.as_str() == r.profile) {
            continue;
        }
        r.released = true;
        if !r.stage.done() {
            r.stage = Stage::Gone;
        }
        write(db, &r)?;
    }
    Ok(())
}

impl Store<'_, '_> {
    fn removal_commit(
        &mut self,
        change: impl FnOnce(&Connection) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let security = self.token.security;
        self.commit_lifecycle_checked(change, |db| super::validate(db, security))
    }

    /// Where the removal of the native Profiles of this replace stands. A
    /// receipt that a build before ABI 1.44 wrote has no records; they are
    /// written here, holding, as the replace writes them.
    pub fn local_replace_removals(
        &mut self,
        token: MountToken,
        replace: OperationId,
    ) -> Result<Removals, Error> {
        self.ready(token)?;
        let (receipt, _) = read(&self.db, replace)?.ok_or(Error::InvalidData)?;
        let mine: Vec<Record> = records(&self.db)?
            .into_iter()
            .filter(|r| r.replace == replace)
            .collect();
        if mine.len() < receipt.purged.profiles.len() {
            let security = token.security;
            self.removal_commit(|db| {
                insert(
                    db,
                    replace,
                    receipt.enrollment_epoch,
                    security,
                    &receipt.purged.profiles,
                )
            })?;
        }
        let mut out = Removals::default();
        for r in records(&self.db)?
            .into_iter()
            .filter(|r| r.replace == replace)
        {
            let id = LocalProfileId::new(r.profile).map_err(|_| Error::InvalidData)?;
            if r.stage.done() {
                out.removed.push(id);
            } else {
                out.pending.push(id);
            }
        }
        out.removed.sort();
        out.pending.sort();
        Ok(out)
    }

    /// The next step for one native Profile of this replace. A deletion is
    /// recorded as dispatched before it is handed out, so a deletion that
    /// lost its answer is asked about as a lookup of the same operation.
    pub fn next_local_replace_removal(
        &mut self,
        token: MountToken,
        replace: OperationId,
        profile: &LocalProfileId,
    ) -> Result<RemovalStep, Error> {
        self.ready(token)?;
        let mut r = record(&self.db, replace, profile.as_str())?;
        match r.stage {
            Stage::Unobserved | Stage::Declined => Ok(RemovalStep::Observe),
            Stage::Deleted | Stage::Gone => Ok(RemovalStep::Done),
            Stage::Dispatched => Ok(RemovalStep::Delete {
                operation: attempt_operation(replace, &r.profile, r.attempts),
                incarnation: r.incarnation.ok_or(Error::InvalidData)?,
                lookup: true,
            }),
            Stage::Observed => {
                let incarnation = r.incarnation.ok_or(Error::InvalidData)?;
                r.attempts = r.attempts.checked_add(1).ok_or(Error::Exhausted)?;
                r.stage = Stage::Dispatched;
                self.removal_commit(|db| write(db, &r))?;
                Ok(RemovalStep::Delete {
                    operation: attempt_operation(replace, &r.profile, r.attempts),
                    incarnation,
                    lookup: false,
                })
            }
        }
    }

    /// The host observed a native Profile of this replace. Present, it is the
    /// physical Profile to delete, unless an earlier observation named
    /// another incarnation: that one is gone, and the Profile there now is not
    /// the one the user confirmed. Absent, nothing is left to delete.
    /// Unavailable changes nothing. Returns whether the record changed.
    pub fn observed_local_replace_removal(
        &mut self,
        token: MountToken,
        replace: OperationId,
        profile: &LocalProfileId,
        observation: RemovalObservation,
    ) -> Result<bool, Error> {
        self.ready(token)?;
        let mut r = record(&self.db, replace, profile.as_str())?;
        match (r.stage, observation) {
            // A list without the ID ended it meanwhile.
            (Stage::Deleted | Stage::Gone, _) => return Ok(false),
            (Stage::Unobserved | Stage::Declined, RemovalObservation::Unavailable) => {
                return Ok(false);
            }
            (Stage::Unobserved, RemovalObservation::Present { incarnation }) => {
                r.incarnation = Some(incarnation);
                r.stage = Stage::Observed;
            }
            (Stage::Declined, RemovalObservation::Present { incarnation }) => {
                r.stage = if r.incarnation == Some(incarnation) {
                    Stage::Observed
                } else {
                    Stage::Gone
                };
            }
            (Stage::Unobserved | Stage::Declined, RemovalObservation::Absent) => {
                r.stage = Stage::Gone;
            }
            (Stage::Observed | Stage::Dispatched, _) => return Err(Error::InvalidData),
        }
        self.removal_commit(|db| write(db, &r))?;
        Ok(true)
    }

    /// The host answered a deletion of this replace. Returns whether the
    /// record changed. An answer that says nothing leaves the dispatch, which
    /// the next step asks about as a lookup.
    pub fn finish_local_replace_removal(
        &mut self,
        token: MountToken,
        replace: OperationId,
        profile: &LocalProfileId,
        result: phi_core::sync::profile_deletion::NativeResult,
    ) -> Result<bool, Error> {
        use phi_core::sync::profile_deletion::NativeResult;
        self.ready(token)?;
        let mut r = record(&self.db, replace, profile.as_str())?;
        if r.stage.done() {
            return Ok(false);
        }
        if r.stage != Stage::Dispatched {
            return Err(Error::InvalidData);
        }
        r.stage = match result {
            NativeResult::Deleted => Stage::Deleted,
            NativeResult::NotDeleted => Stage::Declined,
            NativeResult::Unknown => return Ok(false),
        };
        self.removal_commit(|db| write(db, &r))?;
        Ok(true)
    }
}
