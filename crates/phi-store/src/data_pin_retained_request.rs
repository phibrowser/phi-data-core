//! Immutable processed live-request authority, never permission to associate.
use super::*;
use crate::data::sync::{journal, rebatch};
use phi_core::{ids::BatchId, wire::commits::Outcome};
use sha2::{Digest, Sha256};

#[derive(Clone, Eq, PartialEq)]
pub(super) struct Source {
    batch: BatchId,
    digest: [u8; 32],
    response: [u8; 32],
    revision: i64,
    pub base: Option<(String, i64)>,
    pub observed: Option<(String, i64)>,
    pub invalid: bool,
    pub high: i64,
}
impl Source {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.batch.as_bytes());
        out.extend(self.digest);
        out.extend(self.response);
        out.extend(self.revision.to_be_bytes());
        for bound in [&self.base, &self.observed] {
            out.push(u8::from(bound.is_some()));
            if let Some((server, version)) = bound {
                field(out, server.as_bytes());
                out.extend(version.to_be_bytes());
            }
        }
        out.push(u8::from(self.invalid));
        out.extend(self.high.to_be_bytes());
    }
    pub fn decode(input: &mut Reader<'_>, cutoff: i64) -> Result<Self, Error> {
        let batch = BatchId::from_bytes(input.take()?);
        let digest = input.take()?;
        let response = input.take()?;
        let revision = input.number()?;
        let mut bound = || -> Result<_, Error> {
            if !input.flag()? {
                return Ok(None);
            }
            let server = input.text()?;
            let version = input.number()?;
            if server.is_empty() || version < 0 {
                return Err(Error::InvalidData);
            }
            Ok(Some((server, version)))
        };
        let base = bound()?;
        let observed = bound()?;
        let invalid = input.flag()?;
        let high = input.number()?;
        if revision < 1
            || revision >= cutoff
            || high < 0
            || (invalid && observed.is_some())
            || base.as_ref().is_some_and(|(_, v)| *v == 0)
        {
            return Err(Error::InvalidData);
        }
        Ok(Self {
            batch,
            digest,
            response,
            revision,
            base,
            observed,
            invalid,
            high,
        })
    }
}
fn extract(j: &journal::Journal, key: &Key, local: &LocalTabId) -> Result<Option<Source>, Error> {
    if j.status != journal::Status::Processed {
        return Ok(None);
    }
    let response = j.response.as_ref().ok_or(Error::InvalidData)?;
    let outcomes = j
        .artifact
        .request()
        .decode_response(response)
        .map_err(|_| Error::InvalidData)?;
    let record = j.artifact.record();
    for (entry, outcome) in record.entries.iter().zip(outcomes) {
        let sent = &entry.snapshot;
        if sent.key.kind != phi_core::projection::Kind::Pin
            || sent.key.identity != key.encode()
            || sent.local_claim.as_deref() != Some(local.as_str())
            || sent.deleted
        {
            continue;
        }
        let invalid = match outcome {
            Outcome::InvalidMessage => true,
            Outcome::Conflict { .. } => false,
            _ => continue,
        };
        let payload = cursors::payload(sent.projection.as_deref().ok_or(Error::InvalidData)?, key)?;
        return Ok(Some(Source {
            batch: record.context.batch,
            digest: record.request_digest,
            response: Sha256::digest(response).into(),
            revision: sent.local_revision,
            base: sent
                .base_server_id
                .as_ref()
                .map(|id| (id.clone(), sent.base_server_version)),
            observed: journal::conflict_pair(sent, &outcome),
            invalid,
            high: phi_core::projection::logical_max(&payload).unwrap_or(0),
        }));
    }
    Ok(None)
}
pub(super) fn capture(
    db: &Connection,
    key: &Key,
    local: &LocalTabId,
    store: StoreId,
    birthday: &str,
    epoch: i64,
) -> Result<Option<Source>, Error> {
    let observed: Option<(String,i64)> = db.query_row("SELECT server_id,server_version FROM entity_cursors WHERE kind=4 AND identity=? AND server_id IS NOT NULL AND server_payload IS NULL",[key.encode()],|r| Ok((r.get(0)?,r.get(1)?))).optional()?;
    let mut q = db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=2 AND b.birthday=?1 AND b.enrollment_epoch=?2 AND c.kind=4 AND c.identity=?3 AND c.local_claim=?4 AND c.is_deleted=0 AND c.status IN(2,4) ORDER BY b.batch_uuid")?;
    let mut result: Option<Source> = None;
    for batch in q.query_map(
        params![birthday, epoch, key.encode(), local.as_str()],
        |r| r.get::<_, Vec<u8>>(0),
    )? {
        let j = journal::read(
            db,
            BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        rebatch::validate(db, &j)?;
        if j.artifact.record().context.store != store {
            return Err(Error::InvalidData);
        }
        let Some(source) = extract(&j, key, local)? else {
            return Err(Error::InvalidData);
        };
        if observed
            .as_ref()
            .is_some_and(|bound| source.observed.as_ref() != Some(bound))
        {
            continue;
        }
        // Preserve the strongest old accepted CAS bound for supersession checks.
        // It still requires the original landed input or accepted ACK separately.
        if result.as_ref().is_none_or(|old| {
            source.base.as_ref().map_or(0, |(_, v)| *v) > old.base.as_ref().map_or(0, |(_, v)| *v)
        }) {
            result = Some(source);
        }
    }
    Ok(result)
}
pub(super) fn verify(
    db: &Connection,
    source: &Source,
    key: &Key,
    local: &LocalTabId,
    store: StoreId,
    birthday: &str,
    epoch: i64,
) -> Result<(), Error> {
    let j = journal::read(db, source.batch)?.ok_or(Error::InvalidData)?;
    rebatch::validate(db, &j)?;
    if j.artifact.record().context.store != store
        || j.artifact.record().context.enrollment_epoch != epoch
        || j.artifact.request().birthday() != birthday
        || extract(&j, key, local)?.as_ref() != Some(source)
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
