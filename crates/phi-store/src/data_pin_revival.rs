//! Read-only origin proof for rejected Pin revival and subsequent local removal.
//! A journal explains missing baselines; it does not grant new publication.
use super::*;
use phi_core::{sync::prepared::Snapshot, wire::commits::Outcome};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::data::pins) struct Origin {
    pub server: String,
    pub version: i64,
}

fn death(db: &Connection, key: &Key, server: &str, version: i64) -> Result<Option<Origin>, Error> {
    if version <= 0 {
        return Ok(None);
    }
    if publication::tombstones::terminal_at(db, key, server, version)? {
        return Ok(Some(Origin {
            server: server.into(),
            version,
        }));
    }
    let tag = entity_key(key).tag().map_err(|_| Error::InvalidData)?;
    let raw:Option<Vec<u8>>=db.query_row("SELECT envelope FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_version=? AND reason IN(4,5) AND disposition IN(2,7,8)",params![tag,version],|r|r.get(0)).optional()?;
    Ok(raw
        .as_deref()
        .map(crate::data::sync::arrivals::decode)
        .transpose()?
        .and_then(|entries| {
            entries
                .iter()
                .any(|e| e.deleted && e.id == server && e.version == version && e.tag == tag)
                .then(|| Origin {
                    server: server.into(),
                    version,
                })
        }))
}
fn sent_origin(db: &Connection, key: &Key, sent: &Snapshot) -> Result<Option<Origin>, Error> {
    let Some(server) = &sent.base_server_id else {
        return Ok(None);
    };
    if sent.deleted || sent.local_claim.is_none() || sent.key != entity_key(key) {
        return Ok(None);
    }
    death(db, key, server, sent.base_server_version)
}

pub(in crate::data::pins) fn origin(db: &Connection, key: &Key) -> Result<Option<Origin>, Error> {
    type State = (Option<String>, Option<String>, i64, bool);
    let state:Option<State>=db.query_row("SELECT local_claim,server_id,server_version,server_payload IS NULL AND reconciled_payload IS NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND deleted_before_publish=0 AND hidden=0 AND refused=0 AND purged=0 AND ((pending_delete=0 AND deleted_at_ms IS NOT NULL AND ((local_claim IS NULL AND pending_outbound IS NULL) OR (local_claim IS NOT NULL AND pending_outbound IS NOT NULL))) OR (pending_delete=1 AND delete_decided_at IS NOT NULL AND deleted_at_ms IS NULL AND local_claim IS NULL AND pending_outbound IS NULL)) FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let Some((local, server, version, true)) = state else {
        return Ok(None);
    };
    if let Some((server, version)) = publication::tombstones::unassociated::prior(db, key)? {
        return Ok(Some(Origin { server, version }));
    }
    if let Some((server, version)) = super::super::orphans::current(db, key)? {
        return Ok(Some(Origin { server, version }));
    }
    if let Some(server) = &server
        && let Some(origin) = death(db, key, server, version)?
    {
        return Ok(Some(origin));
    }
    let mut q=db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid JOIN sync_state s ON s.singleton=1 WHERE b.status=2 AND b.birthday=s.birthday AND b.enrollment_epoch=s.enrollment_epoch AND c.kind=4 AND c.identity=?1 AND c.is_deleted=0 AND c.local_claim IS NOT NULL AND (?2 IS NULL OR c.local_claim=?2) AND c.status IN(2,4)")?;
    let mut result: Option<Origin> = None;
    for raw in q.query_map(params![key.encode(), local], |r| r.get::<_, Vec<u8>>(0))? {
        let j = journal::read(
            db,
            BatchId::from_bytes(raw?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
            let sent = &entry.snapshot;
            if sent.key != entity_key(key)
                || local
                    .as_ref()
                    .is_some_and(|id| sent.local_claim.as_ref() != Some(id))
            {
                continue;
            }
            let matches = match &outcome {
                Outcome::InvalidMessage => server.is_none() && version == 0,
                Outcome::Conflict { .. } => journal::conflict_pair(sent, &outcome)
                    .is_some_and(|(id, v)| server.as_ref() == Some(&id) && version == v),
                _ => false,
            };
            if matches && let Some(origin) = sent_origin(db, key, sent)? {
                if result
                    .as_ref()
                    .is_some_and(|old| old.version == origin.version && old.server != origin.server)
                {
                    return Err(Error::RecoveryRequired);
                }
                if result
                    .as_ref()
                    .is_none_or(|old| old.version < origin.version)
                {
                    result = Some(origin);
                }
            }
        }
    }
    Ok(result)
}
