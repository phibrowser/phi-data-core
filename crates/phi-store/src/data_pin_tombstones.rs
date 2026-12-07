//! Versioned Pin deletion publication and original-decision receipt ownership.
use super::*;
use crate::data::sync::journal;
use phi_core::ids::BatchId;
#[path = "data_pin_tombstone_capture.rs"]
mod capture;
#[path = "data_pin_unassociated.rs"]
pub(in crate::data) mod unassociated;

fn entity(key: &Key) -> EntityKey {
    EntityKey {
        kind: Kind::Pin,
        identity: key.encode(),
    }
}
pub(super) fn snapshot(
    db: &Connection,
    context: ScopeContext,
    entity: &EntityKey,
    gates: &crate::data::repairs::Gates,
) -> Result<Option<Snapshot>, Error> {
    let key = key(entity)?;
    type Cursor = (Option<String>, i64, Option<i64>, bool);
    let saved: Option<Cursor>=db.query_row("SELECT server_id,server_version,delete_decided_at,pending_delete=1 AND local_claim IS NULL AND pending_outbound IS NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND deleted_before_publish=0 AND deleted_at_ms IS NULL AND hidden=0 AND refused=0 AND purged=0 FROM entity_cursors WHERE kind=4 AND identity=?",[&entity.identity],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let Some((Some(server), version, stamp, true)) = saved else {
        return Ok(None);
    };
    if version <= 0
        || crate::data::sync::arrivals::held_for_key(db, entity)?
        || gates.footprint(&[], std::slice::from_ref(&key)).is_some()
    {
        return Ok(None);
    }
    let Some(decision) = local_deletion::latest(db, &key)? else {
        return Ok(None);
    };
    if stamp != Some(decision.stamp) {
        return Err(Error::InvalidData);
    }
    // A durable source deletion remains eligible after its owner disappears or
    // scope conversion changes the active global scope. It has no live-parent
    // publication dependency. Stable global scope/generation still gates it.
    Ok(Some(Snapshot {
        key: entity.clone(),
        local_claim: None,
        projection: None,
        local_revision: decision.revision,
        base_server_id: Some(server),
        base_server_version: version,
        scope_generation: Some(context.generation.get()),
        deleted: true,
        dependencies: vec![],
    }))
}
fn current(db: &Connection, sent: &Snapshot) -> Result<local_deletion::Decision, Error> {
    let context = context(db)?.ok_or(Error::StaleSession)?;
    let gates = crate::data::repairs::load(db, header(db)?.0)?;
    if snapshot(db, context, &sent.key, &gates)?.as_ref() != Some(sent) {
        return Err(Error::StaleSession);
    }
    local_deletion::latest(db, &key(&sent.key)?)?.ok_or(Error::RecoveryRequired)
}
pub(in crate::data) fn fits(db: &Connection, snapshots: &[Snapshot]) -> Result<bool, Error> {
    capture::fits(db, snapshots)
}
pub(in crate::data) fn record(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    capture::record(db, j)
}
pub(in crate::data) fn dispatchable(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    capture::read(db, j).map(|_| ())
}

fn captured(
    db: &Connection,
    j: &journal::Journal,
    sent: &Snapshot,
) -> Result<local_deletion::Decision, Error> {
    let key = key(&sent.key)?;
    if !sent.deleted {
        return Err(Error::InvalidData);
    }
    capture::read(db, j)?
        .into_iter()
        .find(|c| c.identity == key && c.revision == sent.local_revision)
        .ok_or(Error::InvalidData)
}

pub(in crate::data) fn accepted(
    db: &Connection,
    j: &journal::Journal,
    sent: &Snapshot,
    server: &commits::ServerIdentity,
    now: i64,
) -> Result<(), Error> {
    let decision = captured(db, j, sent)?;
    type State = (Option<String>, i64, Option<Vec<u8>>, bool, Option<i64>);
    let (id, version, payload, pending, stamp): State = db.query_row("SELECT server_id,server_version,server_payload,pending_delete,delete_decided_at FROM entity_cursors WHERE kind=4 AND identity=?", [&sent.key.identity], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
    if version > server.version {
        return Ok(());
    }
    if version == server.version
        && (payload.is_some() || id.as_ref().is_some_and(|id| id != &server.id))
    {
        return Err(Error::RecoveryRequired);
    }
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let cursor = cursors
        .iter()
        .find(|c| c.key == decision.identity)
        .ok_or(Error::InvalidData)?;
    let terminal = cursor.claim.is_none()
        && pending
        && stamp == Some(decision.stamp)
        && local_deletion::latest(db, &decision.identity)?.as_ref() == Some(&decision);
    // The exact old receipt may advance its association, but cannot erase a
    // later row/decision. Capture that row against its old carrier first.
    let outbound = cursor
        .claim
        .as_ref()
        .and_then(|id| rows.iter().find(|r| &r.id == id))
        .map(|row| arrivals::project(db, &rows, &cursors, row, cursor))
        .transpose()?;
    db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=NULL,server_provenance=NULL,reconciled_payload=NULL,reconciled_provenance=NULL,pending_outbound=?,pending_delete=CASE WHEN ? THEN 0 ELSE pending_delete END,delete_rejections=CASE WHEN ? THEN 0 ELSE delete_rejections END,deleted_at_ms=CASE WHEN ? THEN ? ELSE deleted_at_ms END WHERE kind=4 AND identity=?",params![server.id,server.version,outbound.as_ref().map(|s|s.payload()),terminal,terminal,terminal || outbound.is_some(),now.max(0),sent.key.identity])?;
    Ok(())
}

pub(in crate::data) fn invalid(
    db: &Connection,
    j: &journal::Journal,
    sent: &Snapshot,
    now: i64,
) -> Result<(), Error> {
    let decision = captured(db, j, sent)?;
    if local_deletion::latest(db, &decision.identity)?.as_ref() != Some(&decision) {
        return Ok(());
    }
    let count: Option<i64>=db.query_row("SELECT delete_rejections FROM entity_cursors WHERE kind=4 AND identity=? AND pending_delete=1 AND local_claim IS NULL AND delete_decided_at=? AND server_id IS ? AND server_version=?",params![sent.key.identity,decision.stamp,sent.base_server_id,sent.base_server_version],|r|r.get(0)).optional()?;
    let Some(count) = count else { return Ok(()) };
    if !(0..3).contains(&count) {
        return Err(Error::InvalidData);
    }
    if count == 2 {
        db.execute("UPDATE entity_cursors SET pending_delete=0,server_payload=NULL,server_provenance=NULL,reconciled_payload=NULL,reconciled_provenance=NULL,pending_outbound=NULL,pending_inbound=NULL,pending_tombstone=0,deleted_at_ms=? WHERE kind=4 AND identity=?",params![now.max(0),sent.key.identity])?;
    }
    db.execute(
        "UPDATE entity_cursors SET delete_rejections=? WHERE kind=4 AND identity=?",
        params![count + 1, sent.key.identity],
    )?;
    Ok(())
}

pub(in crate::data) fn harvest(
    db: &Connection,
    sent: &Snapshot,
    outcome: &commits::Outcome,
) -> Result<(), Error> {
    if !sent.deleted {
        return Err(Error::InvalidData);
    }
    let Some((server, version)) = journal::conflict_pair(sent, outcome) else {
        return Ok(());
    };
    // A tombstone conflict keeps the original local decision and preserves
    // comparison history; the observed association is not a baseline ACK.
    db.execute("UPDATE entity_cursors SET reconciled_payload=coalesce(reconciled_payload,server_payload),reconciled_provenance=CASE WHEN reconciled_payload IS NULL THEN server_provenance ELSE reconciled_provenance END,server_id=?,server_version=?,server_payload=NULL,server_provenance=NULL WHERE kind=4 AND identity=? AND (server_version<? OR (server_version=? AND (server_id IS NULL OR (server_id=? AND server_payload IS NULL))))",params![server,version,sent.key.identity,version,version,server])?;
    Ok(())
}

struct Receipt {
    decision: local_deletion::Decision,
    base_id: Option<String>,
    base_version: i64,
    outcome: commits::Outcome,
}
fn receipts(db: &Connection, key: &Key) -> Result<Vec<Receipt>, Error> {
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid JOIN sync_state s ON s.singleton=1 WHERE b.status=2 AND b.birthday=s.birthday AND b.enrollment_epoch=s.enrollment_epoch AND c.kind=4 AND c.identity=? AND c.is_deleted=1")?;
    let mut result = Vec::new();
    for batch in q.query_map([key.encode()], |r| r.get::<_, Vec<u8>>(0))? {
        let j = journal::read(
            db,
            BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (e, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
            if e.snapshot.key != entity(key) || !e.snapshot.deleted {
                continue;
            }
            // A generic imported request has no typed local deletion authority.
            // Missing evidence from our own captured request is checked by the
            // capture validator; unrelated historical artifacts are not proof.
            if local_deletion::at(db, key, e.snapshot.local_revision)?.is_none() {
                continue;
            }
            result.push(Receipt {
                decision: captured(db, &j, &e.snapshot)?,
                base_id: e.snapshot.base_server_id.clone(),
                base_version: e.snapshot.base_server_version,
                outcome,
            });
        }
    }
    Ok(result)
}

/// A typed local terminal boundary: accepted death or three exact rejections of
/// one original decision. The latter is give-up policy, not server absence.
pub(in crate::data::pins) fn terminal_at(
    db: &Connection,
    key: &Key,
    server: &str,
    version: i64,
) -> Result<bool, Error> {
    let receipts = receipts(db, key)?;
    if receipts.iter().any(|r|matches!(&r.outcome,commits::Outcome::Accepted(s) if s.id==server && s.version==version)) {return Ok(true)}
    let mut invalid = BTreeMap::<i64, (usize, i64)>::new();
    for r in &receipts {
        if r.outcome == commits::Outcome::InvalidMessage {
            let (count, version) = invalid.entry(r.decision.revision).or_default();
            *count += 1;
            *version = (*version).max(r.base_version);
        }
    }
    Ok(receipts.iter().any(|r| {
        r.outcome == commits::Outcome::InvalidMessage
            && r.base_id.as_deref() == Some(server)
            && r.base_version == version
            && invalid[&r.decision.revision].0 >= 3
            && invalid[&r.decision.revision].1 == version
    }))
}
/// Request captures and local-finalization receipts reserve only the exact
/// original decisions they reference. A kind-25 target is a batch UUID, never a
/// Pin key. This check grants no request completion or current cursor authority.
pub(in crate::data) fn validate_local_history(db: &Connection) -> Result<(), Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN(25,26)) OR EXISTS(SELECT 1 FROM prepared_commits p JOIN lifecycle_journals l ON l.kind=24 AND l.target_identity=p.identity AND l.expected_revision=p.local_revision WHERE p.kind=4 AND p.is_deleted=1)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN(24,25,26) AND length(evidence)>?)", [wire::MAX_MESSAGE_BYTES as i64], |r| r.get::<_, bool>(0))? {
        return Err(Error::UnsupportedState);
    }
    local_deletion::validate(db)?;
    capture::validate(db)?;
    unassociated::validate(db)
}

pub(in crate::data) fn validate(db: &Connection) -> Result<(), Error> {
    capture::validate(db)?;
    unassociated::validate(db)?;
    page::orphans::validate(db)?;
    page::expiry::validate(db)?;
    // Every current terminal cursor needs an actual death or exact policy/
    // request receipt, including orphans with no original local decision.
    // Historical receipts and a plausible larger version are insufficient.
    let mut q=db.prepare("SELECT identity,delete_decided_at,delete_rejections,server_id,server_version,local_claim FROM entity_cursors c WHERE c.kind=4 AND c.deleted_at_ms IS NOT NULL AND c.deleted_before_publish=0")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = Key::decode(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        if unassociated::current_terminal(db, &key)? {
            continue;
        }
        if page::deletions::origin(db, &key)?.is_none() {
            return Err(Error::InvalidData);
        }
        // Actual remote death clears the local decision stamp. A locally
        // acknowledged terminal decision retains it and must use that exact
        // incarnation, even when two original stamps saturated to the same HLC.
        if let Some(stamp) = row.get::<_, Option<i64>>(1)?
            && row.get::<_, i64>(2)? == 0
            && row.get::<_, Option<String>>(5)?.is_none()
        {
            let decision = local_deletion::latest(db, &key)?.ok_or(Error::InvalidData)?;
            let server = row.get::<_, Option<String>>(3)?;
            let version = row.get::<_, i64>(4)?;
            if stamp!=decision.stamp || !receipts(db,&key)?.iter().any(|r|r.decision==decision && matches!(&r.outcome,commits::Outcome::Accepted(s) if Some(s.id.as_str())==server.as_deref() && s.version==version)) {
                return Err(Error::InvalidData);
            }
        }
    }
    let mut q=db.prepare("SELECT identity,delete_rejections,delete_decided_at,pending_delete,deleted_at_ms,local_claim,server_id,server_version,server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NULL AND pending_inbound IS NULL AND pending_tombstone=0 FROM entity_cursors WHERE kind=4 AND delete_rejections<>0")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = Key::decode(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        let count: i64 = row.get(1)?;
        let decision = local_deletion::latest(db, &key)?.ok_or(Error::InvalidData)?;
        let date: Option<i64> = row.get(4)?;
        let server: Option<String> = row.get(6)?;
        let version: i64 = row.get(7)?;
        let receipts = receipts(db, &key)?;
        let rejected: Vec<_> = receipts
            .iter()
            .filter(|r| r.decision == decision && r.outcome == commits::Outcome::InvalidMessage)
            .collect();
        if !(1..=3).contains(&count)
            || row.get::<_, Option<i64>>(2)? != Some(decision.stamp)
            || row.get::<_, bool>(3)? != (count < 3)
            || date.is_some() != (count == 3)
            || date.is_some_and(|v| v < 0)
            || row.get::<_, Option<String>>(5)?.is_some()
            || server.is_none()
            || version <= 0
            || (count == 3 && !row.get::<_, bool>(8)?)
            || rejected.len() < count as usize
            || (count == 3
                && rejected
                    .iter()
                    .max_by_key(|r| r.base_version)
                    .is_none_or(|r| r.base_version != version || r.base_id != server))
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

/// Retirement retains the original decision and highest rejected CAS boundary.
/// It cannot borrow a receipt from another incarnation with the same HLC stamp.
pub(in crate::data::pins) fn historical_terminal(
    db: &Connection,
    key: &Key,
    revision: i64,
    stamp: i64,
    server: &str,
    version: i64,
    count: u8,
) -> Result<bool, Error> {
    let Some(decision) = local_deletion::at(db, key, revision)? else {
        return Ok(false);
    };
    if decision.stamp != stamp {
        return Ok(false);
    }
    let receipts = receipts(db, key)?;
    let matching: Vec<_> = receipts.iter().filter(|r| r.decision == decision).collect();
    if count == 0 {
        return Ok(matching.iter().any(|r|matches!(&r.outcome,commits::Outcome::Accepted(s) if s.id==server && s.version==version)));
    }
    if count != 3 {
        return Ok(false);
    }
    let rejected: Vec<_> = matching
        .into_iter()
        .filter(|r| r.outcome == commits::Outcome::InvalidMessage)
        .collect();
    Ok(rejected.len() >= 3
        && rejected
            .iter()
            .max_by_key(|r| r.base_version)
            .is_some_and(|r| r.base_version == version && r.base_id.as_deref() == Some(server)))
}

/// An owner purge may precede the terminal third rejection. Retain the exact
/// original decision's processed attempts without declaring server absence.
pub(in crate::data::pins) fn historical_rejections(
    db: &Connection,
    key: &Key,
    revision: i64,
    stamp: i64,
    server: &str,
    version: i64,
    count: u8,
) -> Result<bool, Error> {
    if count == 3 {
        return historical_terminal(db, key, revision, stamp, server, version, count);
    }
    if !matches!(count, 1 | 2) || server.is_empty() || version <= 0 {
        return Ok(false);
    }
    let Some(decision) = local_deletion::at(db, key, revision)? else {
        return Ok(false);
    };
    Ok(decision.stamp == stamp
        && receipts(db, key)?
            .iter()
            .filter(|r| r.decision == decision && r.outcome == commits::Outcome::InvalidMessage)
            .count()
            >= usize::from(count))
}
