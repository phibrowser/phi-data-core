//! Ciphertext-free lifecycle history retained by the atomic cleanup transaction.
use super::*;
use phi_core::keys::DevicePublicKey;

const MAGIC: &[u8] = b"phi-retired-lifecycle-v1\0";
pub(super) struct Retired {
    pub operation: OperationId,
    pub kind: i64,
    pub epoch: i64,
    pub security: i64,
    pub cleanup: OperationId,
    pub target: Vec<u8>,
    pub device: Option<Vec<u8>>,
    pub source: Option<OperationId>,
    pub pairing: Option<(OperationId, u64)>,
    pub original_stage: i64,
    pub original_format: i64,
    original_outcome: Option<i64>,
    original_digest: [u8; 32],
    original_evidence: [u8; 32],
}
impl Retired {
    fn evidence(&self) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(self.cleanup.as_bytes());
        for n in [
            self.original_format,
            self.original_stage,
            self.original_outcome.unwrap_or(-1),
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&self.original_digest);
        b.extend_from_slice(&self.original_evidence);
        b.push(u8::from(self.source.is_some()));
        if let Some(id) = self.source {
            b.extend_from_slice(id.as_bytes());
        }
        b.push(u8::from(self.pairing.is_some()));
        if let Some((id, n)) = self.pairing {
            b.extend_from_slice(id.as_bytes());
            b.extend_from_slice(&n.to_be_bytes());
        }
        b
    }
    fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"phi-retired-lifecycle-journal-v1\0");
        h.update(self.operation.as_bytes());
        for n in [self.kind, self.epoch, self.security] {
            h.update(n.to_be_bytes());
        }
        h.update((self.target.len() as u64).to_be_bytes());
        h.update(&self.target);
        h.update([u8::from(self.device.is_some())]);
        if let Some(d) = &self.device {
            h.update(d);
        }
        h.update(self.evidence());
        h.finalize().into()
    }
    pub fn write(&self, db: &Connection) -> Result<(), Error> {
        if db.execute("UPDATE lifecycle_journals SET format_version=3,stage=100,expected_revision=NULL,request_id=NULL,secret_reference=NULL,evidence=?,decision_digest=?,attempt_count=0,outcome=1 WHERE operation_uuid=? AND decision_digest=? AND stage<>100",
            params![self.evidence(),self.digest().as_slice(),self.operation.as_bytes().as_slice(),self.original_digest.as_slice()])?!=1 {return Err(Error::StaleSession);}
        Ok(())
    }
}
pub(super) fn prepare(db: &Connection, cleanup: OperationId) -> Result<Vec<Retired>, Error> {
    let mut stmt=db.prepare("SELECT operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,public_key_identity,evidence,decision_digest,outcome FROM lifecycle_journals WHERE kind IN (1,2,3,4,5,6,8,11,12,41) AND stage<>100 AND NOT(kind=11 AND stage IN(3,4,5)) AND NOT(kind=12 AND stage=3) ORDER BY operation_uuid")?;
    let mut rows = stmt.query([])?;
    let mut result = Vec::new();
    while let Some(r) = rows.next()? {
        let operation = OperationId::from_bytes(
            r.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let kind = r.get::<_, i64>(1)?;
        let (source, pairing) = match kind {
            2 | 4 => {
                let next = registration::history_source(db, operation)?;
                (Some(next), None)
            }
            5 | 6 => {
                let next = key_effects::read(db, operation)?.ok_or(Error::InvalidData)?;
                (
                    Some(next.public.registration),
                    next.pairing.map(|p| (p.parent, p.ordinal)),
                )
            }
            11 => (
                Some(sync::profiles::claims::history_registration(db, operation)?),
                None,
            ),
            12 => (
                Some(sync::profiles::register::history_registration(
                    db, operation,
                )?),
                None,
            ),
            _ => (None, None),
        };
        result.push(Retired {
            operation,
            kind,
            original_format: r.get(2)?,
            original_stage: r.get(3)?,
            epoch: r.get(4)?,
            security: r.get(5)?,
            cleanup,
            target: r.get(6)?,
            device: r.get(7)?,
            source,
            pairing,
            original_evidence: Sha256::digest(r.get::<_, Vec<u8>>(8)?).into(),
            original_digest: r
                .get::<_, Vec<u8>>(9)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
            original_outcome: r.get(10)?,
        });
    }
    Ok(result)
}
fn take<const N: usize>(b: &mut &[u8]) -> Result<[u8; N], Error> {
    let v = b
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *b = &b[N..];
    Ok(v)
}
pub(super) fn read(db: &Connection, operation: OperationId) -> Result<Option<Retired>, Error> {
    let mut stmt=db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = stmt.query([operation.as_bytes().as_slice()])?;
    let Some(r) = rows.next()? else {
        return Ok(None);
    };
    if r.get::<_, i64>(2)? != 100 {
        return Ok(None);
    }
    if r.get::<_, i64>(1)? != 3 {
        return Err(Error::UnsupportedState);
    }
    let evidence: Vec<u8> = r.get(10)?;
    let mut b = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let cleanup = OperationId::from_bytes(take(&mut b)?);
    let original_format = i64::from_be_bytes(take(&mut b)?);
    let original_stage = i64::from_be_bytes(take(&mut b)?);
    let outcome = i64::from_be_bytes(take(&mut b)?);
    if outcome < -1 {
        return Err(Error::InvalidData);
    }
    let original_digest = take(&mut b)?;
    let original_evidence = take(&mut b)?;
    let source = match take::<1>(&mut b)?[0] {
        0 => None,
        1 => Some(OperationId::from_bytes(take(&mut b)?)),
        _ => return Err(Error::InvalidData),
    };
    let pairing = match take::<1>(&mut b)?[0] {
        0 => None,
        1 => Some((
            OperationId::from_bytes(take(&mut b)?),
            u64::from_be_bytes(take(&mut b)?),
        )),
        _ => return Err(Error::InvalidData),
    };
    let next = Retired {
        operation,
        kind: r.get(0)?,
        epoch: r.get(3)?,
        security: r.get(4)?,
        target: r.get(5)?,
        device: r.get(8)?,
        cleanup,
        source,
        pairing,
        original_stage,
        original_format,
        original_outcome: (outcome >= 0).then_some(outcome),
        original_digest,
        original_evidence,
    };
    if !b.is_empty()
        || next.cleanup == operation
        || next.source == Some(operation)
        || next.epoch < 1
        || next.security < 0
        || r.get::<_, Option<i64>>(6)?.is_some()
        || r.get::<_, Option<String>>(7)?.is_some()
        || r.get::<_, Option<String>>(9)?.is_some()
        || r.get::<_, Vec<u8>>(11)? != next.digest()
        || r.get::<_, i64>(12)? != 0
        || r.get::<_, Option<i64>>(13)? != Some(1)
        || !matches!(next.kind, 1 | 2 | 3 | 4 | 5 | 6 | 8 | 11 | 12 | 41)
        || !original_format_known(next.kind, next.original_format)
        || next.source.is_some() != matches!(next.kind, 2 | 4 | 5 | 6 | 11 | 12)
        || next.pairing.is_some() != (next.kind == 5 && next.original_format == 2)
        || !(1..=match next.kind {
            1 => 5,
            2 | 4 => 7,
            3 => 11,
            5 | 6 => 6,
            8 => 8,
            11 | 12 => 2,
            41 => 9,
            _ => 0,
        })
            .contains(&next.original_stage)
    {
        return Err(Error::InvalidData);
    }
    if matches!(next.kind, 5 | 6 | 11 | 12) {
        if next.device.is_some()
            || next.target.is_empty()
            || (next.kind == 6 && next.target != b"phi")
        {
            return Err(Error::InvalidData);
        }
        phi_core::ids::ProfileUuid::from_utf8(&next.target).map_err(|_| Error::InvalidData)?;
    } else if next.kind == 41 && next.device.is_none() {
        // An imported enrollment (M6-4) whose device key was never bound or
        // learned keeps its device ID only.
        if !phi_core::keys::reset::valid_device_id(
            std::str::from_utf8(&next.target).map_err(|_| Error::InvalidData)?,
        ) {
            return Err(Error::InvalidData);
        }
    } else {
        let key = DevicePublicKey::from_bytes(next.device.as_deref().ok_or(Error::InvalidData)?)
            .map_err(Error::Key)?;
        if next.target != key.id().as_bytes() {
            return Err(Error::InvalidData);
        }
    }
    if read_receipt(db, operation)?.is_some() {
        return Err(Error::InvalidData);
    }
    Ok(Some(next))
}
/// The formats that a journal of `kind` had when a cleanup retired it: format
/// 1 of every kind, the recoverable join by approval and key effect (format
/// 2 of kinds 3 and 5), and the join by approval of an approved request to
/// start over (format 3 of kind 3, B3). The cleanup retires whatever it
/// finds (`prepare`), so a format that is written live must be listed here,
/// or the retirement that holds it is refused as damaged.
fn original_format_known(kind: i64, format: i64) -> bool {
    match format {
        1 => true,
        2 => matches!(kind, 3 | 5),
        3 => kind == 3,
        _ => false,
    }
}
pub(super) fn covered(db: &Connection, epoch: i64) -> Result<bool, Error> {
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=10 AND stage IN (7,8,9,10,11) AND enrollment_epoch>=?)",[epoch],|r|r.get(0))?)
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let mut stmt = db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE stage=100")?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in ids {
        let next = read(
            db,
            OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        let valid:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=? AND kind=10 AND stage IN (7,8,9,10,11) AND enrollment_epoch>=? AND security_generation=?)",params![next.cleanup.as_bytes().as_slice(),next.epoch,security],|r|r.get(0))?;
        if !valid || next.security != security {
            return Err(Error::InvalidData);
        }
        if let Some(source) = next.source {
            let parent = read(db, source)?.ok_or(Error::InvalidData)?;
            if parent.cleanup != next.cleanup
                || parent.epoch != next.epoch
                || parent.security != next.security
                || !match next.kind {
                    2 => parent.kind == 1,
                    4 => parent.kind == 3,
                    5 | 6 | 11 | 12 => matches!(parent.kind, 2 | 4 | 8 | 41),
                    _ => false,
                }
                || (matches!(next.kind, 2 | 4) && parent.device != next.device)
            {
                return Err(Error::InvalidData);
            }
        }
        if let Some((parent, ordinal)) = next.pairing {
            let (registration, epoch, s) = pairing::history_child(
                db,
                parent,
                usize::try_from(ordinal).map_err(|_| Error::InvalidData)?,
            )?;
            if s.key_operation != next.operation
                || s.remote.as_bytes() != next.target
                || next.source != Some(registration)
                || epoch != next.epoch
            {
                return Err(Error::InvalidData);
            }
        }
    }
    Ok(())
}
