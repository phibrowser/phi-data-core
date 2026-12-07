//! Account deletion seal and device-key removal (PHI-1798).
//!
//! Native account deletion (Mac `AccountDeletionLocalDataRemoval`, `8d76a688`) is
//! not a sync cleanup path: it makes no revoke or reset call; the account's
//! server rows are purged by the deletion orchestrator. Locally it wipes the data
//! roots and deletes the account-scoped device key item. The Store owns the part
//! that is Store knowledge: a durable seal that permanently withdraws sync, key
//! use, enrollment, cleanup and rotation for this store, and the manifest of
//! device-key items this store ever staged, so no candidate private key outlives
//! the account. The host removes those items, reports a receipt, then wipes the
//! data root (including this store). Local browsing rows are not touched here.
use super::*;
use phi_core::keys::DevicePublicKey;

const KIND: i64 = 37;
const MAGIC: &[u8] = b"phi-account-deletion-v1\0";
const PREFIX: &str = "phi.account.deletion.v1/";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    /// Sync, key use, enrollment, cleanup and rotation are withdrawn for good.
    Sealed = 1,
    /// A removal request was dispatched; only a fresh host receipt can finish.
    RemovalUncertain = 2,
    /// Every listed device-key item is absent. Terminal; the journal is the
    /// exact-retry result.
    KeysRemoved = 3,
}
/// Device-key items the host must remove for this account and store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceKeys {
    /// Opaque reference binding the host's removal receipt to this account,
    /// backend, store and operation.
    pub reference: String,
    /// Every public device identity this store enrolled or rotated to, oldest
    /// first. The account-scoped item holds at most one of them.
    pub identities: Vec<DevicePublicKey>,
    /// Every rotation secret reference this store issued, oldest first. A
    /// staged candidate can exist under any of them.
    pub rotation_references: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountDeletion {
    pub operation: OperationId,
    pub phase: Phase,
    pub keys: DeviceKeys,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Journal {
    public: AccountDeletion,
    security: i64,
    attempt: i64,
    effect: u8,
    removals: i64,
}
#[derive(Debug)]
pub struct RemovalAttempt {
    mount: MountToken,
    attempt: i64,
    deletion: AccountDeletion,
}
impl RemovalAttempt {
    /// The host removes exactly these items, including proving absence.
    pub fn deletion(&self) -> &AccountDeletion {
        &self.deletion
    }
}
/// The host's observation after a removal call, bound to the reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemovalResult {
    State {
        reference: String,
        /// The account-scoped device-key item is absent. The legacy shared
        /// item is outside this contract and must be left alone.
        account_item_absent: bool,
        /// Rotation references whose items are now absent.
        absent_references: Vec<String>,
    },
    /// Keychain/DPAPI unavailable, locked or failed: nothing proven.
    Unavailable,
}

impl Journal {
    fn evidence(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = MAGIC.to_vec();
        bytes.push(self.effect);
        bytes.extend_from_slice(&self.removals.to_be_bytes());
        let ids = u16::try_from(self.public.keys.identities.len()).map_err(|_| Error::Exhausted)?;
        bytes.extend_from_slice(&ids.to_be_bytes());
        for id in &self.public.keys.identities {
            bytes.extend_from_slice(id.as_bytes());
        }
        let refs = u16::try_from(self.public.keys.rotation_references.len())
            .map_err(|_| Error::Exhausted)?;
        bytes.extend_from_slice(&refs.to_be_bytes());
        for reference in &self.public.keys.rotation_references {
            let len = u16::try_from(reference.len()).map_err(|_| Error::Exhausted)?;
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.extend_from_slice(reference.as_bytes());
        }
        Ok(bytes)
    }
    fn digest(&self, evidence: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"phi-account-deletion-journal-v1\0");
        h.update(self.public.operation.as_bytes());
        for n in [self.public.phase as i64, self.security, self.attempt] {
            h.update(n.to_be_bytes());
        }
        h.update((self.public.keys.reference.len() as u64).to_be_bytes());
        h.update(self.public.keys.reference.as_bytes());
        h.update(evidence);
        h.finalize().into()
    }
    fn outcome(&self) -> Option<i64> {
        (self.public.phase == Phase::KeysRemoved).then_some(1)
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let evidence = self.evidence()?;
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,secret_reference,evidence,decision_digest,attempt_count,outcome) VALUES(?,?,1,?,0,?,?,?,?,?,?) ON CONFLICT(operation_uuid) DO UPDATE SET stage=excluded.stage,evidence=excluded.evidence,decision_digest=excluded.decision_digest,attempt_count=excluded.attempt_count,outcome=excluded.outcome",
            params![self.public.operation.as_bytes().as_slice(),KIND,self.public.phase as i64,self.security,self.public.keys.reference,evidence,self.digest(&evidence).as_slice(),self.attempt,self.outcome()])?;
        Ok(())
    }
}

fn reference(db: &Connection, operation: OperationId) -> Result<String, Error> {
    let (backend, account, store): (String, String, Vec<u8>) = db.query_row(
        "SELECT backend_identity,account_storage_id,store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let mut h = Sha256::new();
    h.update(b"phi-account-deletion-reference-v1\0");
    for b in [
        backend.as_bytes(),
        account.as_bytes(),
        store.as_slice(),
        operation.as_bytes(),
    ] {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    }
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{PREFIX}{hex}"))
}
/// The manifest is derived from durable history only, so it is identical at
/// seal time and at every later validation: after the seal no rotation or
/// enrollment can add an item.
fn manifest(db: &Connection, operation: OperationId) -> Result<DeviceKeys, Error> {
    let mut identities: Vec<DevicePublicKey> = Vec::new();
    let mut q = db.prepare("SELECT public_key_identity FROM lifecycle_journals WHERE kind IN (1,3,8,9) AND public_key_identity IS NOT NULL ORDER BY enrollment_epoch,kind,operation_uuid")?;
    for bytes in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = DevicePublicKey::from_bytes(&bytes?).map_err(Error::Key)?;
        if !identities.contains(&key) {
            identities.push(key);
        }
    }
    let mut q = db.prepare("SELECT secret_reference FROM lifecycle_journals WHERE kind=9 AND secret_reference IS NOT NULL ORDER BY enrollment_epoch,operation_uuid")?;
    let rotation_references = q
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(DeviceKeys {
        reference: reference(db, operation)?,
        identities,
        rotation_references,
    })
}
fn read(db: &Connection) -> Result<Option<Journal>, Error> {
    let mut stmt = db.prepare("SELECT operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE kind=?")?;
    let mut rows = stmt.query([KIND])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let operation = OperationId::from_bytes(
        row.get::<_, Vec<u8>>(0)?
            .try_into()
            .map_err(|_| Error::InvalidData)?,
    );
    if row.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let phase = match row.get::<_, i64>(2)? {
        1 => Phase::Sealed,
        2 => Phase::RemovalUncertain,
        3 => Phase::KeysRemoved,
        _ => return Err(Error::UnsupportedState),
    };
    let evidence: Vec<u8> = row.get(10)?;
    let body = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let effect = *body.first().ok_or(Error::InvalidData)?;
    let removals = i64::from_be_bytes(
        body.get(1..9)
            .ok_or(Error::InvalidData)?
            .try_into()
            .map_err(|_| Error::InvalidData)?,
    );
    let next = Journal {
        public: AccountDeletion {
            operation,
            phase,
            // Recomputed, never parsed: the stored evidence must equal it.
            keys: manifest(db, operation)?,
        },
        security: row.get(4)?,
        attempt: row.get(12)?,
        effect,
        removals,
    };
    let expected = next.evidence()?;
    if expected != evidence
        || db.query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=?",
            [KIND],
            |r| r.get::<_, i64>(0),
        )? != 1
        || row.get::<_, i64>(3)? != 0
        || row.get::<_, Option<Vec<u8>>>(5)?.is_some()
        || row.get::<_, Option<i64>>(6)?.is_some()
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.as_deref() != Some(next.public.keys.reference.as_str())
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(next.digest(&evidence).as_slice())
        || row.get::<_, Option<i64>>(13)? != next.outcome()
        || next.security < 0
        || next.attempt < 0
        || next.removals < 0
        || next.removals > next.attempt
        || effect > 1
        || (phase == Phase::Sealed && (next.attempt != 0 || effect != 0))
        || (phase == Phase::RemovalUncertain && next.removals == 0)
        || (phase == Phase::KeysRemoved && (next.removals == 0 || effect != 0))
        || (effect == 1 && phase != Phase::RemovalUncertain)
        || read_receipt(db, operation)?.is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(next))
}
/// Test-only forgery with a recomputed digest over patched evidence, so mount
/// validation is exercised on semantic contradictions.
#[cfg(test)]
pub(in crate::data) fn forge(
    db: &Connection,
    phase: Phase,
    effect: u8,
    removals: i64,
    patch: impl FnOnce(&mut Vec<u8>),
) {
    let mut next = read(db).unwrap().unwrap();
    next.public.phase = phase;
    next.effect = effect;
    next.removals = removals;
    let mut evidence = next.evidence().unwrap();
    patch(&mut evidence);
    db.execute(
        "UPDATE lifecycle_journals SET stage=?,evidence=?,decision_digest=?,outcome=? WHERE kind=?",
        params![
            phase as i64,
            evidence,
            next.digest(&evidence).as_slice(),
            next.outcome(),
            KIND
        ],
    )
    .unwrap();
}
/// Every withdrawn capability consults this durable gate, so a sealed store
/// refuses after any restart without an in-memory flag.
pub(super) fn require_live(db: &Connection) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=?)",
        [KIND],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::AccountDeleted);
    }
    Ok(())
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    if let Some(next) = read(db)?
        && next.security != security
    {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}

impl Store<'_, '_> {
    pub fn inspect_account_deletion(
        &self,
        token: MountToken,
    ) -> Result<Option<AccountDeletion>, Error> {
        self.ready(token)?;
        Ok(read(&self.db)?.map(|j| j.public))
    }
    /// Seal this account's store for deletion. The host calls this before any
    /// destructive finalize edge, under the mount of the account that booked the
    /// deletion. It needs no sync state: it supersedes pending cleanup, pairing,
    /// rotation and enrollment, retiring every volatile permission first.
    /// Repeating the operation returns the journal; another operation conflicts.
    pub fn seal_account_deletion(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<AccountDeletion, Error> {
        self.review_owner(token)?;
        self.retire_cleanup_permissions(token)?;
        self.ready(token)?;
        if let Some(existing) = read(&self.db)? {
            return if existing.public.operation == operation {
                Ok(existing.public)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        if read_receipt(&self.db, operation)?.is_some()
            || enrollment::contains(&self.db, operation)?
        {
            return Err(Error::OperationIdConflict);
        }
        let next = Journal {
            public: AccountDeletion {
                operation,
                phase: Phase::Sealed,
                keys: manifest(&self.db, operation)?,
            },
            security: token.security,
            attempt: 0,
            effect: 0,
            removals: 0,
        };
        self.commit_lifecycle(|db| next.write(db))?;
        self.sync_session = sync::Session::default();
        Ok(next.public)
    }
    /// Persist the removal dispatch before the host deletes any item.
    pub fn issue_account_key_removal(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<RemovalAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.review_owner(token)?;
        self.ready(token)?;
        let mut next = read(&self.db)?.ok_or(Error::RecoveryRequired)?;
        if next.public.operation != operation {
            return Err(Error::OperationIdConflict);
        }
        if next.public.phase == Phase::KeysRemoved {
            return Err(Error::RecoveryRequired);
        }
        next.public.phase = Phase::RemovalUncertain;
        next.effect = 1;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.removals = next.removals.checked_add(1).ok_or(Error::Exhausted)?;
        self.commit_lifecycle(|db| next.write(db))?;
        debug_assert!(
            self.db.is_autocommit(),
            "A23: transaction held at key-removal dispatch"
        );
        Ok(RemovalAttempt {
            mount: token,
            attempt: next.attempt,
            deletion: next.public,
        })
    }
    /// Record the host's observation. Only a matching reference, an absent
    /// account item and every listed rotation reference absent finish; anything
    /// else keeps RemovalUncertain for another dispatch.
    pub fn finish_account_key_removal(
        &mut self,
        attempt: RemovalAttempt,
        result: RemovalResult,
    ) -> Result<AccountDeletion, Error> {
        self.review_owner(attempt.mount)?;
        self.ready(attempt.mount)?;
        let mut next = read(&self.db)?.ok_or(Error::RecoveryRequired)?;
        if next.public != attempt.deletion || next.attempt != attempt.attempt || next.effect != 1 {
            return Err(Error::StaleSession);
        }
        let complete = match &result {
            RemovalResult::State {
                reference,
                account_item_absent,
                absent_references,
            } => {
                if reference != &next.public.keys.reference {
                    return Err(Error::InvalidData);
                }
                *account_item_absent
                    && next
                        .public
                        .keys
                        .rotation_references
                        .iter()
                        .all(|r| absent_references.contains(r))
            }
            RemovalResult::Unavailable => false,
        };
        next.effect = 0;
        if complete {
            next.public.phase = Phase::KeysRemoved;
        }
        self.commit_lifecycle(|db| next.write(db))?;
        Ok(next.public)
    }
}
