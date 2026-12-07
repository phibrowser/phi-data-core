//! Historical identity reservations, decoded by the original lifecycle owners.
//! These records never grant a claim, deletion ACK or current transport authority.
use super::*;
use phi_core::pin_identity::Key;

const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

#[derive(Clone, Eq, PartialEq)]
pub(in crate::data) struct Reference {
    pub kind: u8,
    pub operation: OperationId,
    pub digest: [u8; 32],
    pub revision: StoreRevision,
    pub key: Key,
}
/// Some arrival/request validators also consult these owners. Run before those
/// cross-record reads, not only when exporting the individual references.
pub(in crate::data) fn preflight(db: &Connection) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE (kind IN(27,28,29) OR (kind=31 AND format_version IN (18,19))) AND length(evidence)>?)", [wire::MAX_MESSAGE_BYTES as i64], |r|r.get::<_,bool>(0))? {
        return Err(Error::UnsupportedState);
    }
    Ok(())
}
impl Reference {
    pub fn bytes(&self) -> usize {
        1 + 16 + 32 + 8 + 8 + self.key.encode().len()
    }
}

/// Each decoder retains its existing Store, metadata, epoch and source checks.
/// Unlike current transport history, reservations include prior enrollments.
pub(in crate::data::pins) fn read(
    db: &Connection,
    kind: u8,
    cutoff: Option<StoreRevision>,
    mut decode: impl FnMut(&Connection, &rusqlite::Row<'_>) -> Result<(i64, i64, Key), Error>,
) -> Result<Vec<Reference>, Error> {
    if !(27..=29).contains(&kind) {
        return Err(Error::InvalidData);
    }
    let mut q = db.prepare(&format!("SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=?1 AND (?2 IS NULL OR expected_revision<=?2) ORDER BY operation_uuid"))?;
    let mut rows = q.query(params![kind, cutoff.map(StoreRevision::get)])?;
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    while let Some(row) = rows.next()? {
        let length: i64 = row.get(14)?;
        if length < 0 || length > wire::MAX_MESSAGE_BYTES as i64 {
            return Err(Error::UnsupportedState);
        }
        let (epoch, revision, key) = decode(db, row)?;
        if !seen.insert((epoch, key.clone(), revision)) {
            return Err(Error::InvalidData);
        }
        let reference = Reference {
            kind,
            operation: OperationId::from_bytes(
                row.get::<_, Vec<u8>>(0)?
                    .try_into()
                    .map_err(|_| Error::InvalidData)?,
            ),
            digest: row
                .get::<_, Vec<u8>>(11)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
            revision: StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
            key,
        };
        remaining = remaining
            .checked_sub(reference.bytes())
            .ok_or(Error::UnsupportedState)?;
        result.push(reference);
    }
    Ok(result)
}
pub(in crate::data) fn capture(
    db: &Connection,
    cutoff: Option<StoreRevision>,
) -> Result<Vec<Reference>, Error> {
    preflight(db)?;
    let mut result = page::orphans::reservations(db, cutoff)?;
    result.extend(expiry::reservations(db, cutoff)?);
    result.extend(expiry::owner_purge::reservations(db, cutoff)?);
    result.extend(crate::data::scope_conversion::runtime_reservations(
        db, cutoff,
    )?);
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    for reference in &result {
        remaining = remaining
            .checked_sub(reference.bytes())
            .ok_or(Error::UnsupportedState)?;
    }
    Ok(result)
}
