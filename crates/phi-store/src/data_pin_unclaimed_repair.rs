//! Explicit first associations. A recorded choice is required; source/key and
//! complete-component checks remain owned by the enclosing application plan.
use super::*;
use phi_core::pin_identity::{allocation, projection};

pub(super) fn plan(
    db: &Connection,
    pending: &Pending,
    rows: &[Row],
    cursors: &[cursors::Cursor],
    keys: &[(LocalTabId, Key)],
    arrival: &allocation::Arrival,
) -> Result<ResolvedArrival, Error> {
    let record = &pending.record;
    if pending.decision.is_none() || !pending.is_pending() {
        return Err(Error::UnsupportedState);
    }
    let source = record
        .unclaimed_source(arrival)
        .ok_or(Error::UnsupportedState)?;
    let row = rows
        .iter()
        .find(|r| r.id == source.row)
        .ok_or(Error::UnsupportedState)?;
    if !owner_available(db, &row.owner)?
        || !keys
            .iter()
            .any(|(id, key)| id == &row.id && key == &source.identity)
        || keys
            .iter()
            .any(|(id, key)| id != &row.id && phi_core::pin_identity::conflicts(key, &arrival.key))
        || cursors.iter().any(|c| {
            c.claim.as_ref() == Some(&row.id)
                || phi_core::pin_identity::conflicts(&c.key, &arrival.key)
        })
    {
        return Err(Error::UnsupportedState);
    }
    // Completed requests and retired/deletion records still reserve a former
    // identity. A cursor's physical absence cannot erase its history.
    publication::tombstones::validate_local_history(db)?;
    if choice_reservations::capture(db)?.blocks(&row.id, &arrival.key) {
        return Err(Error::UnsupportedState);
    }
    for sql in [
        "SELECT DISTINCT identity FROM prepared_commits WHERE kind=4",
        "SELECT DISTINCT identity FROM live_rejections WHERE kind=4",
        "SELECT DISTINCT target_identity FROM lifecycle_journals WHERE kind IN(24,26,27,28,29)",
    ] {
        let mut q = db.prepare(sql)?;
        for bytes in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            let key = Key::decode(&bytes?).map_err(|_| Error::InvalidData)?;
            if phi_core::pin_identity::conflicts(&key, &arrival.key) {
                return Err(Error::UnsupportedState);
            }
        }
    }
    let retained: Vec<_> = record
        .component()
        .pins
        .iter()
        .flat_map(|p| &p.arrivals)
        .filter(|a| a.key == arrival.key)
        .collect();
    if retained.iter().any(|a| a.server_id != arrival.server_id) {
        return Err(Error::UnsupportedState);
    }
    let newest = retained
        .iter()
        .max_by_key(|a| a.version)
        .ok_or(Error::InvalidData)?;
    let tag = phi_core::merge::client_tag_hash(&arrival.key.client_tag());
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)",
        [&tag],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::UnsupportedState);
    }
    type Raw = (String, String, i64, Vec<u8>, i64, Option<i64>, i64);
    let held: Option<Raw> = db.query_row("SELECT birthday,server_id,server_version,envelope,reason,inferred_kind,disposition FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1",[&tag],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
    let Some((birthday, server, version, raw, 3, Some(4), 0)) = held else {
        return Err(Error::UnsupportedState);
    };
    let newest_key = pin_repairs::arrival_key(newest);
    let envelope = record
        .evidence()
        .iter()
        .find(|e| e.kind == pin_repairs::EvidenceKind::IncomingEnvelope && e.key == newest_key)
        .ok_or(Error::InvalidData)?;
    let entries = crate::data::sync::arrivals::decode(&raw)?;
    if birthday.is_empty()
        || server != newest.server_id.as_str()
        || version != newest.version.get()
        || entries.len() != 1
        || entries[0].raw != envelope.bytes
    {
        return Err(Error::UnsupportedState);
    }
    let mut result = ResolvedArrival {
        key: pin_repairs::arrival_key(arrival),
        row: row.id.clone(),
        origin: ArrivalOrigin::Unclaimed { birthday },
        projected: None,
        reconciled: None,
    };
    if arrival.version < newest.version {
        return Ok(result);
    }
    let bytes = &record
        .evidence()
        .iter()
        .find(|e| e.kind == pin_repairs::EvidenceKind::IncomingPayload && e.key == result.key)
        .ok_or(Error::InvalidData)?
        .bytes;
    cursors::payload(bytes, &arrival.key).map_err(|_| Error::UnsupportedState)?;
    let incoming = Seed::new(bytes.clone()).map_err(|_| Error::InvalidData)?;
    let partner = row
        .partner
        .as_ref()
        .map(|id| {
            keys.iter()
                .find(|(row, _)| row == id)
                .map(|(_, k)| k)
                .ok_or(Error::UnsupportedState)
        })
        .transpose()?;
    let mut local = arrivals::project_local(db, row, &source.identity, row.seed.as_ref(), partner)?;
    if source.identity != arrival.key {
        // Retarget only the explicitly admitted tuple. Project first against
        // its original seed so field intent and unknown carriers survive.
        let mut entity = local.entity().clone();
        let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
            return Err(Error::InvalidData);
        };
        pin.pin_uuid = arrival.key.lineage().into();
        pin.owner = arrival.key.owner().clone();
        local = Seed::new(entity.encode()).map_err(|_| Error::InvalidData)?;
    }
    let merged =
        projection::merge_arrival(&local, &incoming).map_err(|_| Error::UnsupportedState)?;
    result.projected = Some(local.payload().to_vec());
    result.reconciled = Some(merged.reconciled.payload().to_vec());
    Ok(result)
}
