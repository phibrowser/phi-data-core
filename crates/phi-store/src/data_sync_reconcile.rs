//! Pull evidence can permanently fence an old versioned CAS request without
//! asserting that it succeeded. A create has no permanent CAS fence: a late
//! create can resurrect a later tombstone, so it must retain its uncertainty.
use super::*;
use phi_core::{ids::BatchId, projection::Kind, sync::prepared::Snapshot};

const MAGIC: &[u8] = b"phi-sync-superseded-v1\0";

pub(in crate::data) struct Proof<'a> {
    #[allow(dead_code)] // Retained transport evidence, not an acknowledgement.
    pub previous_response: Option<&'a [u8]>,
    pub entries: Vec<updates::Entity>,
}

fn fences(snapshot: &Snapshot, entity: &updates::Entity) -> Result<bool, Error> {
    Ok(matches!(
        snapshot.key.kind,
        Kind::Settings | Kind::Profile | Kind::Space | Kind::Rule
    ) && !snapshot.deleted
        && snapshot.base_server_version > 0
        && snapshot.base_server_id.as_deref() == Some(entity.id.as_str())
        && entity.version > snapshot.base_server_version
        && entity.tag == snapshot.key.tag().map_err(|_| Error::InvalidData)?
        && !entity.deleted
        && !entity.ciphertext.is_empty())
}

pub(in crate::data) fn proof(j: &journal::Journal) -> Result<Proof<'_>, Error> {
    let bytes = j.response.as_deref().ok_or(Error::InvalidData)?;
    let rest = bytes.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let n = u32::from_be_bytes(
        rest.get(..4)
            .ok_or(Error::InvalidData)?
            .try_into()
            .map_err(|_| Error::InvalidData)?,
    );
    let rest = &rest[4..];
    let (previous_response, rest) = if n == u32::MAX {
        (None, rest)
    } else {
        let n = n as usize;
        (
            Some(rest.get(..n).ok_or(Error::InvalidData)?),
            rest.get(n..).ok_or(Error::InvalidData)?,
        )
    };
    let entries = arrivals::decode(rest)?;
    if entries.len() != j.artifact.record().entries.len() {
        return Err(Error::InvalidData);
    }
    for (entry, evidence) in j.artifact.record().entries.iter().zip(&entries) {
        if !fences(&entry.snapshot, evidence)? {
            return Err(Error::InvalidData);
        }
    }
    Ok(Proof {
        previous_response,
        entries,
    })
}

pub(super) fn validate_evidence(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    for entity in proof(j)?.entries {
        let envelope: Option<Vec<u8>> = db.query_row(
            "SELECT envelope FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",
            params![j.artifact.request().birthday(), entity.tag, entity.version], |r| r.get(0),
        ).optional()?;
        let Some(raw) = envelope else {
            return Err(Error::InvalidData);
        };
        // Later supersession or contradictory bytes at this version may change
        // its disposition. Neither erases the already observed version fence.
        if arrivals::decode(&raw)?.iter().all(|e| e.raw != entity.raw) {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

fn evidence(db: &Connection, j: &journal::Journal) -> Result<Option<Vec<u8>>, Error> {
    let mut entities = vec![];
    let mut size = MAGIC.len() + 4 + j.response.as_ref().map_or(0, Vec::len);
    for entry in &j.artifact.record().entries {
        let s = &entry.snapshot;
        if !matches!(
            s.key.kind,
            Kind::Settings | Kind::Profile | Kind::Space | Kind::Rule
        ) || s.deleted
            || s.base_server_version == 0
        {
            return Ok(None);
        }
        let tag = s.key.tag().map_err(|_| Error::InvalidData)?;
        if db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND disposition IN (0,8)) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)", params![tag,tag], |r|r.get::<_,bool>(0))? {
            return Ok(None);
        }
        let current: Option<(String, i64)> = db.query_row(
            "SELECT server_id,server_version FROM entity_cursors WHERE kind=? AND identity=? AND server_id IS NOT NULL AND server_payload IS NOT NULL AND server_version>?",
            params![s.key.kind as u8,s.key.identity,s.base_server_version], |r|Ok((r.get(0)?,r.get(1)?)),
        ).optional()?;
        let Some((id, version)) = current else {
            return Ok(None);
        };
        if Some(&id) != s.base_server_id.as_ref() {
            return Ok(None);
        }
        let raw:Option<Vec<u8>>=db.query_row("SELECT envelope FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=? AND disposition IN (1,6,10)",params![j.artifact.request().birthday(),tag,version],|r|r.get(0)).optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let mut decoded = arrivals::decode(&raw)?;
        if decoded.len() != 1 {
            return Ok(None);
        }
        let entity = decoded.pop().ok_or(Error::InvalidData)?;
        if !fences(s, &entity)? {
            return Ok(None);
        }
        size = size.checked_add(raw.len()).ok_or(Error::InvalidData)?;
        if size > wire::MAX_MESSAGE_BYTES {
            return Ok(None);
        }
        entities.push(entity.raw);
    }
    let mut out = MAGIC.to_vec();
    let len = j.response.as_ref().map_or(u32::MAX, |b| b.len() as u32);
    out.extend_from_slice(&len.to_be_bytes());
    if let Some(old) = &j.response {
        out.extend_from_slice(old);
    }
    out.extend_from_slice(&arrivals::encode(&entities)?);
    if out.len() > wire::MAX_MESSAGE_BYTES {
        return Ok(None);
    }
    Ok(Some(out))
}

pub(super) fn apply(
    db: &Connection,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut q = db.prepare(
        "SELECT batch_uuid FROM prepared_batches WHERE status=1 ORDER BY batch_uuid LIMIT 200001",
    )?;
    let batches: Vec<Vec<u8>> = q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    if batches.len() > 200_000 {
        return Err(Error::InvalidData);
    }
    for batch in batches {
        let batch = BatchId::from_bytes(batch.try_into().map_err(|_| Error::InvalidData)?);
        let mut j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        let Some(evidence) = evidence(db, &j)? else {
            continue;
        };
        j.status = journal::Status::SupersededByPull;
        j.response = Some(evidence);
        journal::save(
            db,
            &j,
            journal::Status::OutcomeUnknown,
            j.attempt,
            &mut after_row,
        )?;
    }
    Ok(())
}
