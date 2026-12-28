//! A newer live Profile ends the sync authority of an exactly completed physical
//! deletion. Its old receipt and native basename remain reserved independently.
use super::*;
use phi_core::{projection, sync::prepared::EntityKey, wire::updates};

pub(super) const MAGIC: &[u8] = b"phi-profile-delete-successor-v3\0";
#[derive(Clone)]
pub(super) struct Successor {
    deleted_version: i64,
    deleted_at: i64,
    revision: i64,
    sequence: i64,
    raw: Vec<u8>,
    payload: Vec<u8>,
}
fn blob(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let value = input.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[n..];
    Ok(value)
}
impl Successor {
    pub(super) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        Ok(Self {
            deleted_version: i64::from_be_bytes(take(input)?),
            deleted_at: i64::from_be_bytes(take(input)?),
            revision: i64::from_be_bytes(take(input)?),
            sequence: i64::from_be_bytes(take(input)?),
            raw: blob(input)?,
            payload: blob(input)?,
        })
    }
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        for v in [
            self.deleted_version,
            self.deleted_at,
            self.revision,
            self.sequence,
        ] {
            out.extend(v.to_be_bytes());
        }
        for b in [&self.raw, &self.payload] {
            out.extend((b.len() as u64).to_be_bytes());
            out.extend(b);
        }
    }
}
pub(in crate::data) fn recreate(
    db: &Connection,
    key: &EntityKey,
    incoming: &updates::Entity,
    payload: &[u8],
    deleted_version: i64,
    deleted_at: i64,
) -> Result<(), Error> {
    let mut found = None;
    for r in mapped::records(db)? {
        if r.e.successor.is_none()
            && r.e
                .mapping
                .as_ref()
                .is_some_and(|m| m.remote.as_bytes() == key.identity)
            && mapped::current_epoch(db, &r)?
            && found.replace(r).is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    let (revision, sequence) = header(db)?;
    let successor = Successor {
        deleted_version,
        deleted_at,
        revision: revision.checked_add(1).ok_or(Error::Exhausted)?,
        sequence: sequence.checked_add(1).ok_or(Error::Exhausted)?,
        raw: incoming.raw.clone(),
        payload: payload.to_vec(),
    };
    // A Profile that this device took out of the account ends the same way
    // (`removal`): a newer live version is an account Profile that this
    // device does not have.
    let Some(mut r) = found else {
        return removal::succeed(db, key, successor);
    };
    if r.stage != Stage::Completed {
        return Err(Error::InvalidData);
    }
    r.e.successor = Some(successor);
    r.write(db)
}
pub(super) fn validate(db: &Connection, r: &Record) -> Result<(), Error> {
    let Some(s) = &r.e.successor else {
        return Ok(());
    };
    let mapping = r.e.mapping.as_ref().ok_or(Error::InvalidData)?;
    if r.stage != Stage::Completed {
        return Err(Error::InvalidData);
    }
    validate_successor(
        db,
        s,
        &mapping.remote,
        r.e.completed_revision.ok_or(Error::InvalidData)?,
        r.e.completed_sequence.ok_or(Error::InvalidData)?,
        mapped::current_epoch(db, r)?,
    )
}
/// The successor of a completed record that held the mapping to `remote`
/// and completed at `revision` and `sequence`; `current` when the record
/// belongs to the store's current enrollment.
pub(super) fn validate_successor(
    db: &Connection,
    s: &Successor,
    remote: &phi_core::ids::ProfileUuid,
    revision: i64,
    sequence: i64,
    current: bool,
) -> Result<(), Error> {
    let key = EntityKey {
        kind: projection::Kind::Profile,
        identity: remote.as_bytes().to_vec(),
    };
    let incoming = updates::decode_entity(&s.raw).map_err(|_| Error::InvalidData)?;
    let payload = wire::PhiEntity::decode(&s.payload).map_err(|_| Error::InvalidData)?;
    let (high_revision, high_sequence) = header(db)?;
    if s.deleted_at < 0
        || s.deleted_version < 0
        || incoming.deleted
        || incoming.id.is_empty()
        || incoming.version <= s.deleted_version
        || incoming.tag != key.tag().map_err(|_| Error::InvalidData)?
        || EntityKey::from_payload(&s.payload).map_err(|_| Error::InvalidData)? != key
        || projection::validate_known_scalars(&payload).is_err()
        || s.revision <= revision
        || s.revision > high_revision
        || s.sequence <= sequence
        || s.sequence > high_sequence
    {
        return Err(Error::InvalidData);
    }
    if current {
        let raw: Option<Vec<u8>> = db
            .query_row(
                "SELECT envelope FROM unreadable_arrivals WHERE tag_hash=? AND server_version=?",
                params![incoming.tag, incoming.version],
                |r| r.get(0),
            )
            .optional()?;
        if !raw
            .map(|raw| sync::arrivals::decode(&raw))
            .transpose()?
            .is_some_and(|es| es.iter().any(|e| e.raw == s.raw))
            || !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6 AND identity=?)",
                [&key.identity],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
