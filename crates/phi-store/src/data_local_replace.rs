//! Pairing with "Use your account's data" (PHI-1716): an unpaired purge of this
//! store's Phi data before its first enrollment, so pairing lands the account
//! without merging. Owner decisions 2026-10-31 (owner may override): one shared,
//! host-agnostic owner; a dedicated purge mode with one durable receipt and no
//! per-Profile journal or tombstone; URL rules are hard-deleted only here.
//!
//! The purge is refused once sync history, a pairing or pending work exists, so
//! none of its deletions can ever be published and no pre-replace identity, key
//! or stamp can reach the new enrollment. History retired by a completed
//! cleanup, the joining enrollment and completed local history do not refuse. Closing
//! windows is the host's; the purged Profiles' native Profiles are deleted
//! through the core's `DeleteProfile` effects (`native`, ABI 1.44).
//!
//! What the replace leaves (owner decision of 2026-11-22, "替换后放一个全新的空默认空间",
//! which changes the design that M4 accepted): one freshly seeded, empty
//! default Space, as `InitializeAccount` seeds it for a new device (stamp-zero
//! provenance, default metadata, bound to the Default Profile), which the
//! account's default Space overwrites when it arrives; and the agent Spaces of
//! the Profiles that stay, which are never synced, as the legacy client keeps
//! them. Everything else of every Space goes, the old default Space's content
//! and metadata included.
//!
//! A device-only Profile (`scope=1`; `docs/sync-design.md`, "Device-only
//! Profiles") is never data of the account: the replace keeps it with
//! everything it owns (its Spaces, their bookmarks, Pins, rules and open
//! tabs, its own bookmarks and Pins), refuses to remove it, and counts none of
//! it.
use super::*;
use enrollment::PRE_ENROLLMENT_HISTORY;
use phi_core::{commands::InitializeAccount, merge, wire::SettingValue};
use std::collections::BTreeSet;

#[path = "data_local_replace_native.rs"]
pub mod native;

const KIND: i64 = 38;
/// Receipt format 1 (legacy, no ordering) and format 2 (2026-11-04, R-g7-1:
/// format 1 plus the committed store revision). Additive: format 1 stays
/// readable; the writer emits format 2 only.
const MAGIC: &[u8] = b"phi-local-replace-v1\0";
const MAGIC_V2: &[u8] = b"phi-local-replace-v2\0";

/// Why a replace was refused. Nothing changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplaceRefusal {
    /// A lifecycle journal the replace does not admit: a pairing or Profile
    /// key in progress, a pending cleanup or rotation, or any other journal of
    /// the live enrollment. Admitted: the joining enrollment (bootstrap,
    /// registration, approval, recovery, the domain key), earlier replace
    /// receipts, completed local history (the kinds a first bootstrap admits)
    /// and everything a completed cleanup retired or left behind.
    LifecycleHistory,
    /// Mappings, cursors, sync state, arrivals, rejections or prepared requests.
    SyncHistory,
    /// Pending host effects, imports, Pin repairs, an active scope repair case
    /// or a pending scope change.
    PendingWork,
    /// Imported legacy extension fields; their owner is the M6 import contract.
    ImportedLegacyData,
    /// The Default Profile, an unknown Profile, or one with a deletion pending.
    ProfileNotDeletable(LocalProfileId),
}
/// Local identities removed by one replace, each sorted and unique.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Purged {
    pub profiles: Vec<String>,
    /// Every Space row but the agent Spaces of the Profiles that stay. The
    /// old `default-space` is listed: its row went, and a fresh one stands in
    /// its place.
    pub spaces: Vec<String>,
    pub pins: Vec<String>,
    /// Bookmarks and folders other than the kept Profiles' default roots.
    pub bookmarks: Vec<String>,
    /// Every URL-rule row, soft-deleted ones included.
    pub rules: Vec<String>,
    /// Preserved open-tab metadata rows of purged Spaces and Profiles.
    pub tabs: Vec<String>,
    /// Setting registers whose local stamp/intent returned to a derived seed.
    pub settings: Vec<String>,
}
/// What a replace would remove, counted as Mac's `PhiDataCounts` and
/// `LocalPhiInventory` count it (for the sync-method step). Every count is a
/// subset of the receipt the replace would write on the same store. Agent
/// Spaces are Space rows on the M5 integration branch; they are never data of
/// the account and are not counted (the replace keeps those of the Profiles
/// that stay and purges those of the Profiles it removes).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Inventory {
    /// Local Profile rows, Default included.
    pub profiles: usize,
    /// Pairable Spaces: every Space row but agent Spaces, `default-space`
    /// included.
    pub spaces: usize,
    /// Pairable Space rows other than `default-space`.
    pub non_default_spaces: usize,
    /// Bookmark rows in any Space or Profile.
    pub bookmarks: usize,
    /// Folders other than canonical roots (Profile default roots, Space roots).
    pub folders: usize,
    /// Pin rows in every scope and owner, dormant copies included: what the
    /// replace purges and what `is_empty` reads.
    pub pins: usize,
    /// The Pins that the user sees (finding V10): the rows that the host's
    /// read of the Pins family shows, those of the actual scope that are not
    /// dormant. After a change of the Pin scope the rows of the other scopes
    /// stay as backups and are in `pins` only. Display evidence.
    pub visible_pins: usize,
    /// Live URL rules.
    pub rules: usize,
    /// Soft-deleted URL-rule rows: purged too, but never shown and not data.
    pub deleted_rules: usize,
}
impl Inventory {
    /// Nothing beyond what a fresh store seeds: the Default Profile, empty
    /// roots and at most the `default-space` row.
    pub fn is_empty(&self) -> bool {
        self.profiles <= 1
            && self.non_default_spaces == 0
            && self.bookmarks == 0
            && self.folders == 0
            && self.pins == 0
            && self.rules == 0
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalReplace {
    pub operation: OperationId,
    /// SHA-256 of the request (sorted Profile IDs to delete).
    pub request: [u8; 32],
    /// The enrollment the replace ran under (native ordering: after joining,
    /// before pairing): its epoch and device identity, or 0/None on a store
    /// that never enrolled. Both belong to the new account and are untouched.
    pub enrollment_epoch: i64,
    pub device: Option<phi_core::keys::DevicePublicKey>,
    pub purged: Purged,
    /// The store revision the replace committed (format 2), in the unit a
    /// cleanup records as its retired revision; `None` for a format-1 receipt.
    pub revision: Option<i64>,
}

fn request_digest(profiles: &BTreeSet<LocalProfileId>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"phi-local-replace-request-v1\0");
    h.update((profiles.len() as u64).to_be_bytes());
    for p in profiles {
        h.update((p.as_str().len() as u64).to_be_bytes());
        h.update(p.as_str().as_bytes());
    }
    h.finalize().into()
}
fn categories(p: &Purged) -> [&Vec<String>; 7] {
    [
        &p.profiles,
        &p.spaces,
        &p.pins,
        &p.bookmarks,
        &p.rules,
        &p.tabs,
        &p.settings,
    ]
}
fn evidence(r: &LocalReplace) -> Result<Vec<u8>, Error> {
    let mut b = match r.revision {
        Some(_) => MAGIC_V2.to_vec(),
        None => MAGIC.to_vec(),
    };
    b.extend_from_slice(&r.request);
    for list in categories(&r.purged) {
        b.extend_from_slice(
            &u32::try_from(list.len())
                .map_err(|_| Error::Exhausted)?
                .to_be_bytes(),
        );
        for id in list {
            b.extend_from_slice(
                &u16::try_from(id.len())
                    .map_err(|_| Error::Exhausted)?
                    .to_be_bytes(),
            );
            b.extend_from_slice(id.as_bytes());
        }
    }
    if let Some(revision) = r.revision {
        b.extend_from_slice(&revision.to_be_bytes());
    }
    Ok(b)
}
fn digest(r: &LocalReplace, security: i64, evidence: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"phi-local-replace-journal-v1\0");
    h.update(r.operation.as_bytes());
    h.update(security.to_be_bytes());
    h.update(r.enrollment_epoch.to_be_bytes());
    match &r.device {
        Some(d) => {
            h.update([1]);
            h.update(d.as_bytes());
        }
        None => h.update([0]),
    }
    h.update(evidence);
    h.finalize().into()
}
fn decode(operation: OperationId, bytes: &[u8]) -> Result<LocalReplace, Error> {
    let (mut b, revision) = match bytes.strip_prefix(MAGIC_V2) {
        Some(rest) => {
            let split = rest.len().checked_sub(8).ok_or(Error::InvalidData)?;
            let (body, tail) = rest.split_at(split);
            (
                body,
                Some(i64::from_be_bytes(
                    tail.try_into().map_err(|_| Error::InvalidData)?,
                )),
            )
        }
        None => (bytes.strip_prefix(MAGIC).ok_or(Error::InvalidData)?, None),
    };
    let request: [u8; 32] = b
        .get(..32)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    b = &b[32..];
    let mut lists: Vec<Vec<String>> = Vec::new();
    for _ in 0..7 {
        let n = u32::from_be_bytes(
            b.get(..4)
                .ok_or(Error::InvalidData)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        b = &b[4..];
        let mut list = Vec::new();
        for _ in 0..n {
            let len = usize::from(u16::from_be_bytes(
                b.get(..2)
                    .ok_or(Error::InvalidData)?
                    .try_into()
                    .map_err(|_| Error::InvalidData)?,
            ));
            let id = std::str::from_utf8(b.get(2..2 + len).ok_or(Error::InvalidData)?)
                .map_err(|_| Error::InvalidData)?;
            if id.is_empty() || list.last().is_some_and(|last: &String| last.as_str() >= id) {
                return Err(Error::InvalidData);
            }
            list.push(id.to_owned());
            b = &b[2 + len..];
        }
        lists.push(list);
    }
    if !b.is_empty() {
        return Err(Error::InvalidData);
    }
    let mut it = lists.into_iter();
    let mut next = || it.next().unwrap_or_default();
    Ok(LocalReplace {
        operation,
        request,
        enrollment_epoch: 0,
        device: None,
        purged: Purged {
            profiles: next(),
            spaces: next(),
            pins: next(),
            bookmarks: next(),
            rules: next(),
            tabs: next(),
            settings: next(),
        },
        revision,
    })
}
/// kind, format, stage, epoch, security, evidence, digest, attempt, outcome, key.
type Row = (
    Option<Vec<u8>>,
    i64,
    i64,
    i64,
    i64,
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
    Option<i64>,
);
/// The current enrollment identity: the latest unretired bootstrap or device
/// registration, as (epoch, public key).
fn enrollment(db: &Connection) -> Result<Option<(i64, Vec<u8>)>, Error> {
    Ok(db
        .query_row(
            "SELECT enrollment_epoch,public_key_identity FROM lifecycle_journals WHERE kind IN (1,2,4,8) AND stage<>100 AND public_key_identity IS NOT NULL ORDER BY enrollment_epoch DESC,kind DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<(LocalReplace, i64)>, Error> {
    let row: Option<Row> = db
        .query_row(
            "SELECT public_key_identity,kind,format_version,stage,enrollment_epoch,security_generation,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?",
            [operation.as_bytes().as_slice()],
            |r| {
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
                ))
            },
        )
        .optional()?;
    let Some((key, kind, format, stage, epoch, security, evidence, stored, attempt, outcome)) = row
    else {
        return Ok(None);
    };
    if kind != KIND {
        return Err(Error::OperationIdConflict);
    }
    let mut value = decode(operation, &evidence)?;
    value.enrollment_epoch = epoch;
    value.device = key
        .as_deref()
        .map(phi_core::keys::DevicePublicKey::from_bytes)
        .transpose()
        .map_err(Error::Key)?;
    // The enrollment it ran under must still be this store's history, with the
    // same epoch and device (it may since have been retired by a cleanup).
    let enrolled = match &value.device {
        Some(d) => db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN (1,2,4,8) AND enrollment_epoch=? AND public_key_identity=?)",
            params![epoch, d.as_bytes().as_slice()],
            |r| r.get::<_, bool>(0),
        )?,
        None => epoch == 0,
    };
    // Format 2 records the committed revision: positive and not above the
    // store's current revision. Format 1 records none.
    let ordered = match value.revision {
        Some(r) => format == 2 && r >= 1 && r <= header(db)?.0,
        None => format == 1,
    };
    if !ordered
        || stage != 1
        || epoch < 0
        || (epoch == 0) != value.device.is_none()
        || !enrolled
        || attempt != 0
        || outcome != Some(1)
        || security < 0
        || stored.as_deref() != Some(digest(&value, security, &evidence).as_slice())
        || db.query_row(
            "SELECT target_identity IS NOT NULL OR expected_revision IS NOT NULL OR request_id IS NOT NULL OR secret_reference IS NOT NULL FROM lifecycle_journals WHERE operation_uuid=?",
            [operation.as_bytes().as_slice()],
            |r| r.get::<_, bool>(0),
        )?
        || read_receipt(db, operation)?.is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(Some((value, security)))
}
/// Test-only: rewrite the recorded enrollment under a recomputed digest, so
/// mount validation is exercised on the identity rule, not a digest mismatch.
#[cfg(test)]
pub(in crate::data) fn forge_enrollment(
    db: &Connection,
    operation: OperationId,
    epoch: i64,
    device: Option<phi_core::keys::DevicePublicKey>,
) {
    let (key, _, _, _, _, security, evidence, _, _, _): Row = db
        .query_row(
            "SELECT public_key_identity,kind,format_version,stage,enrollment_epoch,security_generation,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?",
            [operation.as_bytes().as_slice()],
            |r| {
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
                ))
            },
        )
        .unwrap();
    let _ = key;
    let mut value = decode(operation, &evidence).unwrap();
    value.enrollment_epoch = epoch;
    value.device = device;
    db.execute(
        "UPDATE lifecycle_journals SET enrollment_epoch=?,public_key_identity=?,decision_digest=? WHERE operation_uuid=?",
        params![
            epoch,
            value.device.as_ref().map(|d| d.as_bytes().to_vec()),
            digest(&value, security, &evidence).as_slice(),
            operation.as_bytes().as_slice()
        ],
    )
    .unwrap();
}
/// Whether a local replace governs this store's derived setting seeds
/// (adoption tag 0): a replace receipt is the newest of the store's replace and
/// completed-cleanup events. A format-2 receipt is newer when its committed
/// revision is above every Complete cleanup's retired revision (the same store
/// revision unit). A format-1 receipt records no revision; it counts only when
/// no cleanup completed (a legacy shape no shipped store has). While it holds,
/// such a seed never competes with the account: an account register for its
/// key replaces it at any stamp, and it is never published; it only fills keys
/// the account lacks. Acceptor's ruling 2026-11-04 (owner may override); native
/// tie behaviour after "Use your account's data" is unverified, so this is a
/// Rust-side rule.
pub(in crate::data) fn seeds_yield(db: &Connection) -> Result<bool, Error> {
    if !exists(
        db,
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=38)",
    )? {
        return Ok(false);
    }
    // A Complete cleanup always records its retired revision (cleanup mount
    // validation); the latest one bounds every older replace.
    let (cleanups, retired): (i64, Option<i64>) = db.query_row(
        "SELECT count(*),max(expected_revision) FROM lifecycle_journals WHERE kind=10 AND stage=11",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let ids = db
        .prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=?")?
        .query_map([KIND], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in ids {
        let op = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        let (receipt, _) = read(db, op)?.ok_or(Error::InvalidData)?;
        let newer = match receipt.revision {
            Some(revision) => cleanups == 0 || retired.is_some_and(|c| revision > c),
            None => cleanups == 0,
        };
        if newer {
            return Ok(true);
        }
    }
    Ok(false)
}
/// Whether a replace governed the derived seeds at store revision `at` (a
/// kind-33 remote decision's revision), by the same lifecycle order as
/// [`seeds_yield`]: a format-2 receipt committed before `at` with no cleanup
/// retirement between the two, or a format-1 receipt with no cleanup retired
/// before `at`. Mount validation of a decision whose winner is only the
/// received register (not the LWW outcome) requires it (review R-g7-8).
pub(in crate::data) fn seeds_yielded_at(db: &Connection, at: i64) -> Result<bool, Error> {
    let retired = db
        .prepare("SELECT expected_revision FROM lifecycle_journals WHERE kind=10 AND expected_revision IS NOT NULL AND expected_revision<?")?
        .query_map([at], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let ids = db
        .prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=?")?
        .query_map([KIND], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in ids {
        let op = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        let (receipt, _) = read(db, op)?.ok_or(Error::InvalidData)?;
        let governed = match receipt.revision {
            Some(revision) => revision < at && retired.iter().all(|&c| c <= revision),
            None => retired.is_empty(),
        };
        if governed {
            return Ok(true);
        }
    }
    Ok(false)
}
/// Test-only: rewrite a receipt as the legacy format 1 (no revision) under a
/// recomputed digest.
#[cfg(test)]
pub(in crate::data) fn downgrade_to_v1(db: &Connection, operation: OperationId) {
    rewrite(db, operation, |r| r.revision = None, 1);
}
/// Test-only: rewrite the recorded revision under a recomputed digest, so
/// mount validation is exercised on the revision rule, not a digest mismatch.
#[cfg(test)]
pub(in crate::data) fn forge_revision(db: &Connection, operation: OperationId, revision: i64) {
    rewrite(db, operation, |r| r.revision = Some(revision), 2);
}
#[cfg(test)]
fn rewrite(
    db: &Connection,
    operation: OperationId,
    change: impl FnOnce(&mut LocalReplace),
    format: i64,
) {
    let (key, epoch, security, evidence): (Option<Vec<u8>>, i64, i64, Vec<u8>) = db
        .query_row(
            "SELECT public_key_identity,enrollment_epoch,security_generation,evidence FROM lifecycle_journals WHERE operation_uuid=?",
            [operation.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    let mut value = decode(operation, &evidence).unwrap();
    value.enrollment_epoch = epoch;
    value.device = key
        .as_deref()
        .map(|k| phi_core::keys::DevicePublicKey::from_bytes(k).unwrap());
    change(&mut value);
    let evidence = self::evidence(&value).unwrap();
    db.execute(
        "UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE operation_uuid=?",
        params![
            format,
            evidence,
            digest(&value, security, &evidence).as_slice(),
            operation.as_bytes().as_slice()
        ],
    )
    .unwrap();
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let ids = db
        .prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=?")?
        .query_map([KIND], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in ids {
        let op = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        let (_, stored) = read(db, op)?.ok_or(Error::InvalidData)?;
        if stored != security {
            return Err(Error::RecoveryRequired);
        }
    }
    native::validate(db, security)
}
fn exists(db: &Connection, sql: &str) -> Result<bool, Error> {
    Ok(db.query_row(sql, [], |r| r.get::<_, bool>(0))?)
}
fn ids(db: &Connection, sql: &str) -> Result<Vec<String>, Error> {
    let mut list = db
        .prepare(sql)?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    list.sort();
    list.dedup();
    Ok(list)
}
fn admission(db: &Connection, profiles: &BTreeSet<LocalProfileId>) -> Result<(), Error> {
    let refuse = |r| Err(Error::LocalReplaceRefused(r));
    account_deletion::require_live(db)?;
    // A cursor is history unless it never had a server version or payload:
    // local claims and unpublished intents, and the marker a local deletion
    // leaves for a never-published row (it keeps its local owner key).
    if exists(
        db,
        "SELECT EXISTS(SELECT 1 FROM profile_mappings) OR EXISTS(SELECT 1 FROM space_mappings) OR EXISTS(SELECT 1 FROM entity_cursors WHERE NOT (server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL AND server_provenance IS NULL AND reconciled_provenance IS NULL AND pending_inbound IS NULL AND held_global_profile IS NULL AND purged=0 AND hidden=0 AND refused=0 AND ((owner_uuid IS NULL AND pending_owner_uuid IS NULL) OR (deleted_before_publish=1 AND local_claim IS NULL)))) OR EXISTS(SELECT 1 FROM sync_state) OR EXISTS(SELECT 1 FROM kind_sync_state) OR EXISTS(SELECT 1 FROM unreadable_arrivals) OR EXISTS(SELECT 1 FROM unmatched_tombstones) OR EXISTS(SELECT 1 FROM live_rejections) OR EXISTS(SELECT 1 FROM prepared_batches) OR EXISTS(SELECT 1 FROM prepared_commits) OR EXISTS(SELECT 1 FROM prepared_dependencies) OR EXISTS(SELECT 1 FROM profiles WHERE sync_uuid IS NOT NULL) OR EXISTS(SELECT 1 FROM data_settings WHERE default_space_uuid IS NOT NULL)",
    )? {
        return refuse(ReplaceRefusal::SyncHistory);
    }
    // A cleanup that has not reached Complete (or Rejected) is pending.
    if exists(
        db,
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=10 AND stage NOT IN (4,11))",
    )? {
        return refuse(ReplaceRefusal::LifecycleHistory);
    }
    // Everything at or below the epoch a completed cleanup closed belongs to a
    // retired enrollment: retired journals, terminal cleanups, completed
    // rotations (the cleanup's child included) and inert residue such as an
    // abandoned pairing. Above it, only the joining enrollment is admitted.
    // Pre-enrollment history is the set bootstrap admission defines.
    let closed = cleanup::completed_cleanup_epoch(db)?;
    if db.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE NOT (kind IN ({PRE_ENROLLMENT_HISTORY}) OR (kind IN (1,2,3,4,6,8,41) AND stage<>100 AND enrollment_epoch>coalesce(?1,0)) OR (?1 IS NOT NULL AND enrollment_epoch<=?1 AND kind<>37 AND NOT (kind IN (1,2,3,4,5,6,8,41) AND stage<>100) AND NOT (kind=9 AND stage<>7))))"
        ),
        [closed],
        |r| r.get::<_, bool>(0),
    )? {
        return refuse(ReplaceRefusal::LifecycleHistory);
    }
    // Pin identity repair records do not refuse (M5 slice S3b; the design is
    // the implementer's, after the owner's principle of 2026-11-25 that sync
    // is blocked as little as possible): terminal history (applied, settled,
    // ended, superseded) is kept as the retirement of a cleanup keeps it, and
    // a case that is still open is settled or ended by the replace itself.
    // Neither a pending Pin scope choice nor its scope repair case refuses
    // (M5 slice S6c, which changes the replace admission of M4): the replace
    // ends the case and drops the choice locally, since it discards this
    // device's Pins by the user's choice and the account's scope setting
    // arrives with the account's data. The staging tables of unfinished work
    // still refuse.
    // Local Profile creation (8) and rename (7) effects are terminal history
    // once Completed/NotCreated/Gone or Applied/Refused/Unchanged. A Profile
    // under a deletion (`availability=1`) is pending work; an absent Profile
    // (`availability=2`, M5 slice K3) is not: the replace purges its Spaces,
    // Pins, bookmarks and rules as it purges every local row, and keeps its row
    // with its default root as it keeps every Profile that it does not remove.
    if exists(
        db,
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE NOT ((kind=8 AND stage IN (4,5,6)) OR (kind=7 AND stage IN (3,4,5)))) OR EXISTS(SELECT 1 FROM import_staging) OR EXISTS(SELECT 1 FROM import_chunks) OR EXISTS(SELECT 1 FROM pin_repair_candidates) OR EXISTS(SELECT 1 FROM pin_repair_references) OR EXISTS(SELECT 1 FROM profiles WHERE availability=1) OR EXISTS(SELECT 1 FROM spaces WHERE visibility=1)",
    )? {
        return refuse(ReplaceRefusal::PendingWork);
    }
    if exists(db, "SELECT EXISTS(SELECT 1 FROM legacy_extensions)")? {
        return refuse(ReplaceRefusal::ImportedLegacyData);
    }
    for p in profiles {
        if p.as_str() == "Default"
            || !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0 AND scope=0)",
                [p.as_str()],
                |r| r.get::<_, bool>(0),
            )?
        {
            return refuse(ReplaceRefusal::ProfileNotDeletable(p.clone()));
        }
    }
    Ok(())
}
/// The Spaces of device-only Profiles, as SQL.
const DEVICE_ONLY_SPACES: &str = "(SELECT local_id FROM spaces WHERE profile_id IN (SELECT local_id FROM profiles WHERE scope=1))";
/// The `tab_rows` that a device-only Profile owns, as an SQL condition: its
/// bookmarks, folders and open tabs, and the Pins of it or of its Spaces.
fn device_only_rows() -> String {
    format!(
        "((row_kind IN (1,2,4,5) AND profile_id IN (SELECT local_id FROM profiles WHERE scope=1)) OR (row_kind=3 AND ((pin_owner_kind=1 AND pin_owner_id IN (SELECT local_id FROM profiles WHERE scope=1)) OR (pin_owner_kind=2 AND pin_owner_id IN {DEVICE_ONLY_SPACES}))))"
    )
}
/// The URL rules of a device-only Profile's Spaces, as an SQL condition.
fn device_only_rules() -> String {
    format!("(target_kind=1 AND space_id IN {DEVICE_ONLY_SPACES})")
}
/// Whether a Space row is an agent Space, by the frozen Mac predicate that
/// every other reader of the Store uses. Incognito rows and `default-space`
/// are never agent Spaces here.
fn agent_space(local: &str, name: &str, color: &str, icon: &str) -> bool {
    local != InitializeAccount::SPACE_ID
        && local != "incognito-space"
        && !local.starts_with("space.incognito")
        && merge::space_refuses(&wire::SpaceEntity {
            name: Some(SettingValue::string(name, 0)),
            color_hex: Some(SettingValue::string(color, 0)),
            icon_name: Some(SettingValue::string(icon, 0)),
            ..Default::default()
        })
}
/// The agent Spaces of the Profiles that stay: the rows that the replace
/// keeps.
fn kept_agent_spaces(
    db: &Connection,
    profiles: &BTreeSet<LocalProfileId>,
) -> Result<BTreeSet<String>, Error> {
    let mut q = db.prepare("SELECT local_id,profile_id,name,color_hex,icon_name FROM spaces")?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows
        .into_iter()
        .filter(|(local, profile, name, color, icon)| {
            !profiles.iter().any(|p| p.as_str() == profile) && agent_space(local, name, color, icon)
        })
        .map(|(local, ..)| local)
        .collect())
}
/// Agent Space rows of the Profiles in the account, which are never data of
/// the account (a device-only Profile's are not counted at all).
fn agent_space_count(db: &Connection) -> Result<usize, Error> {
    let mut q = db.prepare("SELECT s.local_id,s.name,s.color_hex,s.icon_name FROM spaces s WHERE NOT EXISTS(SELECT 1 FROM profiles p WHERE p.local_id=s.profile_id AND p.scope=1)")?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows
        .iter()
        .filter(|(local, name, color, icon)| agent_space(local, name, color, icon))
        .count())
}
/// The fresh default Space, exactly as `InitializeAccount` seeds it for a new
/// device: `default-space` with the native constants, sort and display order
/// 0, bound to the Default Profile, and a projection seed at stamp zero with no
/// intent, so the account's default Space overwrites it when it arrives and
/// nothing of it is ever an edit. Owner decision of 2026-11-22.
fn seed_default_space(db: &Connection, revision: i64, date: LocalTimestamp) -> Result<(), Error> {
    db.execute("INSERT INTO spaces(local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision) VALUES(?,'Default',?,?,?,0,0,?,?,0,?)",params![InitializeAccount::SPACE_ID,InitializeAccount::SPACE_NAME,InitializeAccount::SPACE_COLOR_HEX,InitializeAccount::SPACE_ICON_NAME,TimestampValue(date),TimestampValue(date),revision])?;
    db.execute(
        "INSERT INTO space_local_state VALUES(?,NULL,?,?)",
        params![
            InitializeAccount::SPACE_ID,
            crate::values::MetadataSeedValue(first_rows::seed()?),
            revision
        ],
    )?;
    Ok(())
}
/// Collect, then delete, inside the caller's transaction.
fn purge(
    db: &Connection,
    profiles: &BTreeSet<LocalProfileId>,
    revision: i64,
    date: LocalTimestamp,
) -> Result<Purged, Error> {
    db.execute_batch("CREATE TEMP TABLE IF NOT EXISTS replace_profiles(id TEXT PRIMARY KEY); DELETE FROM replace_profiles; CREATE TEMP TABLE IF NOT EXISTS replace_kept_spaces(id TEXT PRIMARY KEY); DELETE FROM replace_kept_spaces;")?;
    for p in profiles {
        db.execute("INSERT INTO replace_profiles(id) VALUES(?)", [p.as_str()])?;
    }
    for space in kept_agent_spaces(db, profiles)? {
        db.execute("INSERT INTO replace_kept_spaces(id) VALUES(?)", [space])?;
    }
    db.execute(
        &format!("INSERT OR IGNORE INTO replace_kept_spaces(id) SELECT local_id FROM {DEVICE_ONLY_SPACES}"),
        [],
    )?;
    let kept_rows = device_only_rows();
    let kept_rules = device_only_rules();
    // The local cursors of what a device-only Profile keeps (a rule's from its
    // creation): they never carry the account's state.
    let kept_cursors = format!(
        "(local_claim IN (SELECT local_id FROM tab_rows WHERE {kept_rows}) OR (kind=5 AND local_claim IN (SELECT local_id FROM url_rules WHERE {kept_rules})))"
    );
    // Kept roots: the default (non-Space) root of every kept Profile, and the
    // root of every kept agent Space (emptied, as every root).
    let kept_roots = "SELECT root_id FROM bookmark_roots WHERE (space_ref_kind=0 AND profile_id NOT IN (SELECT id FROM replace_profiles)) OR (space_ref_kind=1 AND space_ref_id IN (SELECT id FROM replace_kept_spaces))";
    // Open-tab metadata goes with its Space or Profile; that of a kept agent
    // Space stays with it.
    let gone_owner = "((space_ref_kind=1 AND space_id IS NOT NULL AND space_id NOT IN (SELECT id FROM replace_kept_spaces)) OR profile_id IN (SELECT id FROM replace_profiles))";
    let purged = Purged {
        profiles: profiles.iter().map(|p| p.as_str().to_owned()).collect(),
        spaces: ids(
            db,
            "SELECT local_id FROM spaces WHERE local_id NOT IN (SELECT id FROM replace_kept_spaces)",
        )?,
        pins: ids(
            db,
            &format!("SELECT local_id FROM tab_rows WHERE row_kind=3 AND NOT {kept_rows}"),
        )?,
        bookmarks: ids(
            db,
            &format!(
                "SELECT local_id FROM tab_rows WHERE row_kind IN (1,2) AND local_id NOT IN ({kept_roots}) AND NOT {kept_rows}"
            ),
        )?,
        rules: ids(
            db,
            &format!("SELECT local_id FROM url_rules WHERE NOT {kept_rules}"),
        )?,
        tabs: ids(
            db,
            &format!("SELECT local_id FROM tab_rows WHERE row_kind IN (4,5) AND {gone_owner}"),
        )?,
        settings: ids(
            db,
            "SELECT key FROM setting_values WHERE adoption_state<>0 OR stamp<>0 OR pending_intent IS NOT NULL",
        )?,
    };
    db.execute_batch(&format!(
        "CREATE TEMP TABLE IF NOT EXISTS replace_rows(id TEXT PRIMARY KEY); DELETE FROM replace_rows;
         INSERT OR IGNORE INTO replace_rows SELECT local_id FROM tab_rows WHERE row_kind=3 AND NOT {kept_rows};
         INSERT OR IGNORE INTO replace_rows SELECT local_id FROM tab_rows WHERE row_kind IN (1,2) AND local_id NOT IN ({kept_roots}) AND NOT {kept_rows};
         INSERT OR IGNORE INTO replace_rows SELECT local_id FROM tab_rows WHERE row_kind IN (4,5) AND {gone_owner};
         DELETE FROM tab_assets WHERE tab_id IN (SELECT id FROM replace_rows);
         DELETE FROM tab_rows WHERE local_id IN (SELECT id FROM replace_rows);
         DELETE FROM bookmark_roots WHERE (space_ref_kind=1 AND space_ref_id NOT IN (SELECT id FROM replace_kept_spaces)) OR profile_id IN (SELECT id FROM replace_profiles);
         DELETE FROM url_rules WHERE NOT {kept_rules};
         DELETE FROM entity_cursors WHERE NOT {kept_cursors};
         DELETE FROM space_preferences WHERE space_id NOT IN (SELECT id FROM replace_kept_spaces);
         DELETE FROM space_local_state WHERE local_id NOT IN (SELECT id FROM replace_kept_spaces);
         DELETE FROM spaces WHERE local_id NOT IN (SELECT id FROM replace_kept_spaces);
         DELETE FROM profile_local_state WHERE local_id IN (SELECT id FROM replace_profiles);
         DELETE FROM profiles WHERE local_id IN (SELECT id FROM replace_profiles);
         DROP TABLE replace_rows; DROP TABLE replace_profiles;"
    ))?;
    seed_default_space(db, revision, date)?;
    // Settings keep their values as a derived seed: no local stamp or intent
    // survives, and while this receipt governs the enrollment (`seeds_yield`)
    // the settings landing lets every account register replace its seed at
    // any stamp, and publication skips the seeds. A seed only fills keys the
    // account lacks.
    db.execute(
        "UPDATE setting_values SET stamp=0,pending_intent=NULL,adoption_state=0,revision=? WHERE adoption_state<>0 OR stamp<>0 OR pending_intent IS NOT NULL",
        [revision],
    )?;
    // What is left: the roots, the kept agent Spaces with their roots and open
    // tabs, the device-only Profiles with everything they own, and the fresh
    // default Space.
    if exists(
        db,
        &format!(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind IN (1,2,3) AND local_id NOT IN (SELECT root_id FROM bookmark_roots) AND NOT {kept_rows}) OR EXISTS(SELECT 1 FROM tab_rows WHERE space_ref_kind=1 AND (space_id IS NULL OR space_id NOT IN (SELECT id FROM replace_kept_spaces))) OR EXISTS(SELECT 1 FROM tab_rows t WHERE t.profile_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM profiles p WHERE p.local_id=t.profile_id)) OR EXISTS(SELECT 1 FROM url_rules WHERE NOT {kept_rules}) OR EXISTS(SELECT 1 FROM spaces WHERE local_id<>'default-space' AND local_id NOT IN (SELECT id FROM replace_kept_spaces)) OR NOT EXISTS(SELECT 1 FROM spaces WHERE local_id='default-space' AND profile_id='Default') OR EXISTS(SELECT 1 FROM entity_cursors WHERE NOT {kept_cursors})"
        ),
    )? {
        return Err(Error::InvalidData);
    }
    db.execute_batch("DROP TABLE replace_kept_spaces;")?;
    Ok(purged)
}

fn inventory(db: &Connection) -> Result<Inventory, Error> {
    let n = |sql: &str| -> Result<usize, Error> {
        usize::try_from(db.query_row(sql, [], |r| r.get::<_, i64>(0))?)
            .map_err(|_| Error::InvalidData)
    };
    // An agent Space is never `default-space`, so it counts against both. A
    // device-only Profile and what it owns are never counted; its agent
    // Spaces are among its Spaces.
    let agents = agent_space_count(db)?;
    let pairable = |count: usize| count.checked_sub(agents).ok_or(Error::InvalidData);
    let rows = device_only_rows();
    let rules = device_only_rules();
    let device_pins: BTreeSet<String> = ids(
        db,
        &format!("SELECT local_id FROM tab_rows WHERE row_kind=3 AND {rows}"),
    )?
    .into_iter()
    .collect();
    Ok(Inventory {
        profiles: n("SELECT count(*) FROM profiles WHERE scope=0")?,
        spaces: pairable(n(
            "SELECT count(*) FROM spaces s WHERE NOT EXISTS(SELECT 1 FROM profiles p WHERE p.local_id=s.profile_id AND p.scope=1)",
        )?)?,
        non_default_spaces: pairable(n(
            "SELECT count(*) FROM spaces s WHERE local_id<>'default-space' AND NOT EXISTS(SELECT 1 FROM profiles p WHERE p.local_id=s.profile_id AND p.scope=1)",
        )?)?,
        bookmarks: n(&format!(
            "SELECT count(*) FROM tab_rows WHERE row_kind=1 AND NOT {rows}"
        ))?,
        folders: n(&format!(
            "SELECT count(*) FROM tab_rows WHERE row_kind=2 AND local_id NOT IN (SELECT root_id FROM bookmark_roots) AND NOT {rows}",
        ))?,
        pins: n(&format!(
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND NOT {rows}"
        ))?,
        visible_pins: crate::data::read::visible_pin_ids(db)?
            .iter()
            .filter(|id| !device_pins.contains(id.as_str()))
            .count(),
        rules: n(&format!(
            "SELECT count(*) FROM url_rules WHERE deleted_at IS NULL AND NOT {rules}"
        ))?,
        deleted_rules: n(&format!(
            "SELECT count(*) FROM url_rules WHERE deleted_at IS NOT NULL AND NOT {rules}"
        ))?,
    })
}

impl Store<'_, '_> {
    /// Read-only counts for the sync-method step; see [`Inventory`]. It does
    /// not decide admission: `replace_local_data` still checks every gate.
    pub fn local_replace_inventory(&self, token: MountToken) -> Result<Inventory, Error> {
        self.ready(token)?;
        inventory(&self.db)
    }
    pub fn inspect_local_replace(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<LocalReplace>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|(r, _)| r))
    }
    /// Purge this never-enrolled store's Phi data for "Use your account's data".
    /// The host first quiesces imports, agent tasks and windows of the affected
    /// Spaces/Profiles, then calls this. The store ends with a fresh default
    /// Space and the agent Spaces of the Profiles that stay; the native
    /// Profiles of the returned list are held out of the store and deleted
    /// through [`native`]. Repeating the operation with the same request
    /// returns the receipt.
    pub fn replace_local_data(
        &mut self,
        token: MountToken,
        operation: OperationId,
        delete_profiles: &BTreeSet<LocalProfileId>,
    ) -> Result<LocalReplace, Error> {
        self.ready(token)?;
        let request = request_digest(delete_profiles);
        if let Some((old, _)) = read(&self.db, operation)? {
            return if old.request == request {
                Ok(old)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        if read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        // As the retirement of a cleanup: settle what can be settled; the
        // replace's transaction ends what is still open.
        self.settle_pin_repairs()?;
        admission(&self.db, delete_profiles)?;
        // The fresh default Space is bound to the Default Profile, which a
        // replace never removes. A store without an available Default row is
        // not one that a device can hold (its native Default Profile always
        // exists); the replace changes nothing on it.
        if !exists(
            &self.db,
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id='Default' AND availability=0)",
        )? {
            return Err(Error::InvalidData);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(now.as_secs()).map_err(|_| Error::Clock)?,
            now.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        let security = token.security;
        let (revision, sequence) = header(&self.db)?;
        let revision = revision.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let (enrollment_epoch, device) = match enrollment(&self.db)? {
            Some((epoch, key)) => (
                epoch,
                Some(phi_core::keys::DevicePublicKey::from_bytes(&key).map_err(Error::Key)?),
            ),
            None => (0, None),
        };
        let mut result = None;
        self.commit_lifecycle_checked(
            |db| {
                // The replace discards this device's Pins by the user's
                // choice, so nothing of an open case is left to decide.
                pin_settlement::end_open_cases(db, revision, sequence)?;
                // Slice S6c: so are the current scope repair case and the
                // pending Pin scope choice (dropped locally, nothing
                // published).
                scope_conversion::repair::end_current(db, revision, sequence)?;
                let purged = purge(db, delete_profiles, revision, date)?;
                pin_scope::drop_pending_for_replace(db, revision)?;
                // The hold and the deletion of each purged native Profile
                // commit with the receipt, so no list that the store sees
                // later can take one in before the host deleted it.
                native::insert(db, operation, enrollment_epoch, security, &purged.profiles)?;
                let value = LocalReplace {
                    operation,
                    request,
                    enrollment_epoch,
                    device: device.clone(),
                    purged,
                    revision: Some(revision),
                };
                let evidence = evidence(&value)?;
                db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,public_key_identity,evidence,decision_digest,attempt_count,outcome) VALUES(?,?,2,1,?,?,?,?,?,0,1)",
                    params![operation.as_bytes().as_slice(), KIND, enrollment_epoch, security, value.device.as_ref().map(|d| d.as_bytes().to_vec()), evidence, digest(&value, security, &evidence).as_slice()])?;
                result = Some(value);
                Ok(())
            },
            // The full mount validation: retained history the replace does not
            // own must still validate without the purged rows.
            |db| {
                validate_local_subset(db)?;
                profile_rename::validate(db, security)?;
                validate_lifecycle(db, security)
            },
        )?;
        result.ok_or(Error::InvalidData)
    }
}
