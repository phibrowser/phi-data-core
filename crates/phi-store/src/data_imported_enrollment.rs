//! The imported enrollment (lifecycle kind 41, M6-4): the legacy Mac
//! client's own enrollment of this device in the account, carried by the
//! import of its synced store so that the store goes on syncing without a new
//! setup. The coordinator's rulings of 2026-12-02 (R1, R2, P2 and the inactive
//! stage) fix what it admits; the record's format, stages and the readers are
//! the implementer's design (`docs/local-transactions.md`, "Imported
//! enrollment").
//!
//! The record binds the legacy `deviceKeyID` (`base64url_nopad(SHA-256(X25519
//! public key)[..16])`, the core's `DevicePublicKey::id`) and stands in for
//! the registration (kinds 2/4/8) and the completed pairing (kind 7) of a
//! native enrollment. It never holds a secret. Its public key is unknown at
//! the import: the unlock binds it (`public_key_identity` and the service's
//! device envelope, in one lifecycle commit) once the host's key has the
//! record's ID and the service accepted the device and its envelope opened.
//! A removal or reset of the device may learn the public key from the
//! service's device list instead (the implementer's design); that
//! key is recorded without its envelope, proves no possession and admits no
//! round.
//!
//! The staging functions are the import build's (`migration_import.rs`): they
//! write the record in the build transaction of a fresh target store.
use super::*;

/// The lifecycle kind of an imported enrollment.
pub const KIND: i64 = 41;
const MAGIC: &[u8] = b"phi-imported-enrollment-v1\0";
const TOKEN_MAGIC: &[u8] = b"phi-imported-enrollment-token-v1\0";
const ENVELOPE_LEN: usize = 81;

/// What the import carries of the legacy record `sync.pairingEnrollment`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedEnrollment {
    /// The legacy record's `deviceKeyID`.
    pub device_key_id: String,
    /// The legacy record's `spaceReplayToken`.
    pub replay_token: Option<[u8; 16]>,
    /// The exact bytes of the legacy record (its JSON).
    pub legacy_record: Vec<u8>,
    /// The migration that imported it.
    pub migration: [u8; 16],
    /// The digest of the export that carried it.
    pub export_digest: [u8; 32],
}

/// The record with what the device has bound to it since the import.
#[derive(Clone, Debug)]
pub(super) struct Record {
    pub(super) enrollment: ImportedEnrollment,
    /// The device's public key: learned from the service's device list, or
    /// bound by the unlock.
    pub(super) key: Option<DevicePublicKey>,
    /// The service's device envelope that the unlock opened with the
    /// device's private key. Present exactly when the record is bound.
    pub(super) envelope: Option<[u8; ENVELOPE_LEN]>,
}

fn body(e: &ImportedEnrollment) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&e.migration);
    out.extend_from_slice(&e.export_digest);
    out.extend_from_slice(&(e.device_key_id.len() as u32).to_be_bytes());
    out.extend_from_slice(e.device_key_id.as_bytes());
    match e.replay_token {
        Some(token) => {
            out.push(1);
            out.extend_from_slice(&token);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(e.legacy_record.len() as u32).to_be_bytes());
    out.extend_from_slice(&e.legacy_record);
    out
}

/// The evidence of a record in the state that the import stages it in: the
/// immutable body and the state bytes `[1, 0, 0, 0]` (registered, no missing
/// envelope, no effect in flight, no key). The import's independent verifier
/// compares the staged row's `evidence` with these bytes.
pub fn evidence(enrollment: &ImportedEnrollment) -> Vec<u8> {
    let mut out = body(enrollment);
    out.extend_from_slice(&[1, 0, 0, 0]);
    out
}

pub(super) fn state_evidence(r: &Record, flags: [u8; 3]) -> Vec<u8> {
    let mut out = body(&r.enrollment);
    out.extend_from_slice(&flags);
    match (&r.key, &r.envelope) {
        (None, _) => out.push(0),
        (Some(key), None) => {
            out.push(1);
            out.extend_from_slice(key.as_bytes());
        }
        (Some(key), Some(envelope)) => {
            out.push(2);
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(envelope);
        }
    }
    out
}

/// The `sync_state.enrollment_token` of an imported enrollment. It names the
/// record and its device ID, never a public key, so binding the key later
/// leaves the token unchanged.
pub(in crate::data) fn token(operation: OperationId, enrollment: &ImportedEnrollment) -> Vec<u8> {
    let mut out = TOKEN_MAGIC.to_vec();
    out.extend_from_slice(operation.as_bytes());
    out.extend_from_slice(enrollment.device_key_id.as_bytes());
    out
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    let value = bytes.get(..n).ok_or(Error::InvalidData)?;
    *bytes = &bytes[n..];
    Ok(value)
}
fn length(bytes: &mut &[u8]) -> Result<usize, Error> {
    let raw: [u8; 4] = take(bytes, 4)?.try_into().map_err(|_| Error::InvalidData)?;
    Ok(u32::from_be_bytes(raw) as usize)
}

pub(super) fn decode(evidence: &[u8]) -> Result<(Record, [u8; 3]), Error> {
    if evidence.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut b = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let migration = take(&mut b, 16)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    let export_digest = take(&mut b, 32)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    let n = length(&mut b)?;
    let device_key_id = std::str::from_utf8(take(&mut b, n)?)
        .map_err(|_| Error::InvalidData)?
        .to_owned();
    let replay_token = match take(&mut b, 1)?[0] {
        0 => None,
        1 => Some(
            take(&mut b, 16)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        ),
        _ => return Err(Error::InvalidData),
    };
    let n = length(&mut b)?;
    let legacy_record = take(&mut b, n)?.to_vec();
    let flags: [u8; 3] = take(&mut b, 3)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    let (key, envelope) = match take(&mut b, 1)?[0] {
        0 => (None, None),
        1 => (Some(take(&mut b, 32)?), None),
        2 => (Some(take(&mut b, 32)?), Some(take(&mut b, ENVELOPE_LEN)?)),
        _ => return Err(Error::InvalidData),
    };
    if !b.is_empty() {
        return Err(Error::InvalidData);
    }
    let key = key
        .map(|k| DevicePublicKey::from_bytes(k).map_err(Error::Key))
        .transpose()?;
    let envelope = envelope
        .map(|e| <[u8; ENVELOPE_LEN]>::try_from(e).map_err(|_| Error::InvalidData))
        .transpose()?;
    let record = Record {
        enrollment: ImportedEnrollment {
            device_key_id,
            replay_token,
            legacy_record,
            migration,
            export_digest,
        },
        key,
        envelope,
    };
    check(&record.enrollment)?;
    if let Some(key) = &record.key {
        if key.id() != record.enrollment.device_key_id {
            return Err(Error::InvalidData);
        }
        if let Some(envelope) = &record.envelope {
            phi_core::keys::registration::DeviceEnvelope::decode(key.clone(), envelope)
                .map_err(Error::Key)?;
        }
    }
    Ok((record, flags))
}

/// The device ID has the core's form, and the legacy record is the one that
/// names it and its replay token. That the record says paired is checked
/// only for the active stage (`stage_imported`).
fn check(e: &ImportedEnrollment) -> Result<(), Error> {
    // The canonical unpadded base64url text of 16 bytes: 22 characters of
    // the alphabet, the last one carrying two bits only.
    if e.device_key_id.len() != 22
        || !phi_core::keys::reset::valid_device_id(&e.device_key_id)
        || !e.device_key_id.ends_with(['A', 'Q', 'g', 'w'])
        || e.legacy_record.len() > wire::MAX_MESSAGE_BYTES / 2
    {
        return Err(Error::InvalidData);
    }
    let legacy =
        phi_core::legacy_sync::enrollment(&e.legacy_record).map_err(|_| Error::InvalidData)?;
    if legacy.device_key_id != e.device_key_id || legacy.space_replay_token != e.replay_token {
        return Err(Error::InvalidData);
    }
    Ok(())
}

fn fresh(
    db: &Connection,
    operation: OperationId,
    enrollment: &ImportedEnrollment,
) -> Result<(), Error> {
    check(enrollment)?;
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=? OR kind IN (1,2,3,4,5,6,7,8,9,10,11,12,37,41)) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?)",
        params![operation.as_bytes().as_slice(), operation.as_bytes().as_slice()],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::OperationIdConflict);
    }
    Ok(())
}

fn staged(
    operation: OperationId,
    epoch: i64,
    security: i64,
    enrollment: &ImportedEnrollment,
    stage: Stage,
) -> Journal {
    Journal {
        public: Registration {
            operation,
            origin: Origin::Imported,
            enrollment_epoch: epoch,
            stage,
            was_registered: true,
            name: String::new(),
            platform: String::new(),
        },
        material: Material::Imported(Box::new(Record {
            enrollment: enrollment.clone(),
            key: None,
            envelope: None,
        })),
        security,
        attempt: 0,
        effect: 0,
        missing_envelope: false,
    }
}

/// Stages the active imported enrollment of a legacy record that says paired,
/// in the import's build transaction, and returns the
/// `sync_state.enrollment_token` that the caller writes with
/// `enrollment_epoch = epoch`. `operation` is the migration's UUID. The
/// record starts unbound (no public key) in stage 1 with `was_registered`
/// true, the legacy record's word that the service had accepted the device
/// (ruling P2).
pub fn stage_imported(
    tx: &rusqlite::Transaction<'_>,
    operation: [u8; 16],
    epoch: i64,
    security_generation: i64,
    enrollment: &ImportedEnrollment,
) -> Result<Vec<u8>, Error> {
    let operation = OperationId::from_bytes(operation);
    fresh(tx, operation, enrollment)?;
    let legacy = phi_core::legacy_sync::enrollment(&enrollment.legacy_record)
        .map_err(|_| Error::InvalidData)?;
    if !legacy.paired() || epoch < 1 || security_generation < 0 {
        return Err(Error::InvalidData);
    }
    staged(
        operation,
        epoch,
        security_generation,
        enrollment,
        Stage::NeedsStatus,
    )
    .write(tx)?;
    Ok(token(operation, enrollment))
}

/// Stages the inactive imported enrollment (the coordinator's ruling of
/// 2026-12-02): the device ID of the legacy record with `was_registered`
/// true, never unlockable and never paired. It is a registration only as the
/// target of a removal or a reset. The store it is staged in has no
/// `sync_state`. Its epoch is 1, the first enrollment of the import's fresh
/// store, so that the cleanup's current-epoch rule holds, the linked rotation
/// takes epoch 2 and a join by recovery code takes epoch 2 as well.
pub fn stage_inactive(
    tx: &rusqlite::Transaction<'_>,
    operation: [u8; 16],
    security_generation: i64,
    enrollment: &ImportedEnrollment,
) -> Result<(), Error> {
    let operation = OperationId::from_bytes(operation);
    fresh(tx, operation, enrollment)?;
    if security_generation < 0 {
        return Err(Error::InvalidData);
    }
    staged(
        operation,
        1,
        security_generation,
        enrollment,
        Stage::Inactive,
    )
    .write(tx)
}

/// Reads a kind-41 row; the caller checked the kind.
pub(super) fn read_row(
    db: &Connection,
    operation: OperationId,
    row: &rusqlite::Row<'_>,
) -> Result<Journal, Error> {
    if row.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let evidence: Vec<u8> = row.get(10)?;
    let (record, flags) = decode(&evidence)?;
    if flags[0] > 1 || flags[1] > 1 || flags[2] > 3 {
        return Err(Error::InvalidData);
    }
    let next = Journal {
        public: Registration {
            operation,
            origin: Origin::Imported,
            enrollment_epoch: row.get(3)?,
            stage: Stage::decode(row.get(2)?)?,
            was_registered: flags[0] == 1,
            name: String::new(),
            platform: String::new(),
        },
        material: Material::Imported(Box::new(record)),
        security: row.get(4)?,
        attempt: row.get(12)?,
        effect: flags[2],
        missing_envelope: flags[1] == 1,
    };
    let Material::Imported(record) = &next.material else {
        return Err(Error::InvalidData);
    };
    let stage = next.public.stage;
    if next.public.enrollment_epoch < 1
        || next.security < 0
        || next.attempt < 0
        || !matches!(
            stage,
            Stage::NeedsStatus
                | Stage::NeedsEnvelope
                | Stage::Registered
                | Stage::Revoked
                | Stage::JoinRequired
                | Stage::Inactive
        )
        || !next.public.was_registered
        || next.missing_envelope
        || next.effect == 2
        || (next.effect == 3 && stage != Stage::NeedsEnvelope)
        || (stage.terminal() && next.effect != 0)
        // Registered only once bound; a bound record keeps its envelope in
        // every later stage.
        || (stage == Stage::Registered && record.envelope.is_none())
        || (stage == Stage::Inactive && next.attempt != 0)
        // Before its first status check a record is staged (1), inactive
        // (9) or ended by a host key of another ID (7, `issue_startup_status`).
        || (next.attempt == 0
            && (!matches!(
                stage,
                Stage::NeedsStatus | Stage::Inactive | Stage::JoinRequired
            ) || next.effect != 0))
        || row.get::<_, Option<Vec<u8>>>(5)?.as_deref()
            != Some(record.enrollment.device_key_id.as_bytes())
        || row.get::<_, Option<i64>>(6)?.is_some()
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.as_deref()
            != record.key.as_ref().map(|k| k.as_bytes().as_slice())
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(next.digest().as_slice())
        || row.get::<_, Option<i64>>(13)? != next.outcome()
        || read_receipt(db, operation)?.is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(next)
}

/// The store's live imported enrollment, if it has one.
pub(super) fn live(db: &Connection) -> Result<Option<Journal>, Error> {
    let id: Option<Vec<u8>> = db
        .query_row(
            "SELECT operation_uuid FROM lifecycle_journals WHERE kind=41 AND stage<>100",
            [],
            |r| r.get(0),
        )
        .optional()?;
    id.map(|id| {
        required(
            db,
            OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
        )
    })
    .transpose()
}

/// The token and epoch that a paired `sync_state` must carry when it rests
/// on the live active imported enrollment (no completed kind-7 pairing).
pub(in crate::data) fn paired_shape(db: &Connection) -> Result<Option<(Vec<u8>, i64)>, Error> {
    Ok(live(db)?.and_then(|next| {
        let Material::Imported(record) = &next.material else {
            return None;
        };
        (next.public.stage != Stage::Inactive).then(|| {
            (
                token(next.public.operation, &record.enrollment),
                next.public.enrollment_epoch,
            )
        })
    }))
}

/// Whether `sync_state` is the imported shape before its first pull: the
/// imported token, the replay latch armed from a nil marker. Only this shape
/// may hold Settings, Space and Profile cursors without a birthday (the
/// coordinator's ruling of 2026-12-02); the replay learns it.
pub(in crate::data) fn before_first_pull(db: &Connection) -> Result<bool, Error> {
    let Some(state) = crate::data::sync::read_state(db)? else {
        return Ok(false);
    };
    let Some((token, epoch)) = paired_shape(db)? else {
        return Ok(false);
    };
    Ok(state.enrollment_token.as_deref() == Some(token.as_slice())
        && state.enrollment_epoch == epoch
        && state.birthday.is_none()
        && state.marker.is_none()
        && state.replay_in_progress
        && !state.full_replay_complete)
}

/// Mount validation of the kind-41 rows that are not retired.
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let count: i64 = db.query_row(
        "SELECT count(*) FROM lifecycle_journals WHERE kind=41 AND stage<>100",
        [],
        |r| r.get(0),
    )?;
    if count > 1 {
        return Err(Error::InvalidData);
    }
    let Some(next) = live(db)? else {
        return Ok(());
    };
    let epoch = next.public.enrollment_epoch;
    // An imported enrollment never shares its epoch with a native bootstrap,
    // registration, approval or pairing (the coordinator's ruling R1).
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN (1,2,3,4,7,8) AND enrollment_epoch=?)",
        [epoch],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::InvalidData);
    }
    let state = crate::data::sync::read_state(db)?;
    if next.public.stage == Stage::Inactive {
        // Not enrolled: no sync state of its own. A join by recovery code
        // that completed later enrolled the store at a later epoch.
        if let Some(state) = state
            && (state.enrollment_epoch <= epoch
                || !db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN (1,3,8) AND enrollment_epoch=?)",
                    [state.enrollment_epoch],
                    |r| r.get::<_, bool>(0),
                )?)
        {
            return Err(Error::InvalidData);
        }
        return Ok(());
    }
    // An active record is the store's enrollment until a cleanup retires it.
    if state.as_ref().is_none_or(|s| s.enrollment_epoch != epoch) {
        return Err(Error::InvalidData);
    }
    Ok(())
}

impl Store<'_, '_> {
    /// The live imported enrollment, if the store has one: its public state
    /// and the device ID it binds.
    pub fn imported_enrollment(
        &self,
        token: MountToken,
    ) -> Result<Option<(Registration, String)>, Error> {
        self.ready(token)?;
        Ok(live(&self.db)?.map(|next| {
            let id = next.material.device_id();
            (next.public, id)
        }))
    }
    /// Whether a removal or a reset of this store's imported enrollment must
    /// first learn the device's public key from the service's device list.
    pub fn imported_key_unknown(&self, token: MountToken) -> Result<bool, Error> {
        self.ready(token)?;
        Ok(live(&self.db)?.is_some_and(|next| next.material.device().is_none()))
    }
    /// Records the public key of the imported enrollment's device from the
    /// service's device list, for a removal or a reset of the device (the
    /// implementer's design): the one row whose public key has the
    /// record's device ID, recomputed here. `false` when no row matches.
    /// The key is not proof of possession: the record stays unbound and no
    /// round is admitted by it.
    pub fn learn_imported_device_key(
        &mut self,
        token: MountToken,
        devices: &[phi_core::keys::devices::Device],
    ) -> Result<bool, Error> {
        self.review_owner(token)?;
        self.ready(token)?;
        self.require_sync_available()?;
        let mut next = live(&self.db)?.ok_or(Error::RecoveryRequired)?;
        let Material::Imported(record) = &mut next.material else {
            return Err(Error::InvalidData);
        };
        if record.key.is_some() {
            return Ok(true);
        }
        let id = record.enrollment.device_key_id.clone();
        let mut found = None;
        for device in devices.iter().filter(|d| d.id == id) {
            let Ok(key) = DevicePublicKey::from_bytes(&device.public_key) else {
                continue;
            };
            if key.id() != id || found.is_some() {
                return Ok(false);
            }
            found = Some(key);
        }
        let Some(key) = found else {
            return Ok(false);
        };
        record.key = Some(key);
        self.retire_device_authorization()?;
        self.save_registration(&next)?;
        Ok(true)
    }
}

/// Test-only: writes a staged record without the staging's admission, so
/// mount validation is exercised on contradictory histories.
#[cfg(test)]
pub(in crate::data) fn forge(
    db: &Connection,
    operation: OperationId,
    epoch: i64,
    security: i64,
    enrollment: &ImportedEnrollment,
    inactive: bool,
) {
    let stage = if inactive {
        Stage::Inactive
    } else {
        Stage::NeedsStatus
    };
    staged(operation, epoch, security, enrollment, stage)
        .write(db)
        .unwrap();
}
