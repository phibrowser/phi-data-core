//! Versioned local tombstones retain their original deletion incarnation.
//! A rejection is never acceptance and cannot retire a newer local decision.
use super::*;
use crate::data::deletion::evidence as local_evidence;
use phi_core::{ids::BatchId, sync::prepared::Snapshot, wire::commits};

#[path = "data_sync_bookmark_delete_capture.rs"]
mod capture;
#[path = "data_sync_bookmark_delete_graph.rs"]
mod graph;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Rejected {
    id: BookmarkUuid,
    revision: i64,
    decision: i64,
    parent: Option<BookmarkUuid>,
    batches: [BatchId; 3],
}

/// B8 may leave rejected descendants on the account. No local IDs, titles,
/// URLs or account identities are exposed by this bounded diagnostic view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BookmarkDeletionWarning {
    pub batch: BatchId,
    pub rejected_descendants: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BookmarkDeletionWarningCursor {
    revision: i64,
    batch: BatchId,
}
impl BookmarkDeletionWarningCursor {
    /// A cursor that a host hands back (ABI 1.48). The Store accepts it only
    /// at the revision it names; any other is `StaleSession`.
    pub fn new(revision: i64, batch: BatchId) -> Self {
        Self { revision, batch }
    }
    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub fn batch(&self) -> BatchId {
        self.batch
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BookmarkDeletionWarnings {
    pub warnings: Vec<BookmarkDeletionWarning>,
    pub after: Option<BookmarkDeletionWarningCursor>,
    pub more: bool,
}
impl Store<'_, '_> {
    /// Scan at most 100 attempted requests. Rebatch children use the original
    /// captured decision. Prepared or abandoned unsent work emits no warning.
    /// A write invalidates pagination: restart with None on StaleSession.
    pub fn bookmark_deletion_warnings(
        &self,
        token: MountToken,
        after: Option<BookmarkDeletionWarningCursor>,
    ) -> Result<BookmarkDeletionWarnings, Error> {
        self.ready(token)?;
        let revision = header(&self.db)?.0;
        if after.is_some_and(|cursor| cursor.revision != revision) {
            return Err(Error::StaleSession);
        }
        let mut q = self.db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits p ON b.batch_uuid=p.batch_uuid WHERE b.status IN(1,2,3) AND b.enrollment_epoch=(SELECT enrollment_epoch FROM sync_state WHERE singleton=1) AND p.kind=3 AND p.is_deleted=1 AND b.batch_uuid>? ORDER BY b.batch_uuid LIMIT 101")?;
        let ids = q
            .query_map(
                [after
                    .as_ref()
                    .map_or(&[][..], |cursor| cursor.batch.as_bytes().as_slice())],
                |r| r.get::<_, Vec<u8>>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut report = BookmarkDeletionWarnings {
            warnings: Vec::new(),
            after,
            more: ids.len() > 100,
        };
        for id in ids.into_iter().take(100) {
            let batch = BatchId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
            let j = journal::read(&self.db, batch)?.ok_or(Error::InvalidData)?;
            let mut exceptions = BTreeSet::new();
            for entry in &j.artifact.record().entries {
                let proof = captured(&self.db, &j, &entry.snapshot)?;
                graph::validate(
                    &self.db,
                    &proof,
                    j.artifact.record().context.enrollment_epoch,
                )?;
                exceptions.extend(proof.exceptions.into_iter().map(|e| (e.id, e.revision)));
            }
            if !exceptions.is_empty() {
                report.warnings.push(BookmarkDeletionWarning {
                    batch,
                    rejected_descendants: exceptions.len(),
                });
            }
            report.after = Some(BookmarkDeletionWarningCursor { revision, batch });
        }
        Ok(report)
    }
}

pub(super) fn snapshot(
    db: &Connection,
    k: &EntityKey,
    c: &state::Cursor,
) -> Result<Option<Snapshot>, Error> {
    let id = BookmarkUuid::from_utf8(&k.identity).map_err(|_| Error::InvalidData)?;
    if graph::exceptions(db, &id)?.is_none() {
        return Ok(None);
    }
    eligible_snapshot(db, k, c)
}
fn eligible_snapshot(
    db: &Connection,
    k: &EntityKey,
    c: &state::Cursor,
) -> Result<Option<Snapshot>, Error> {
    if !c.pending_delete
        || c.local.is_some()
        || c.deleted_at.is_some()
        || c.deleted_before_publish
        || c.blocked
        || c.pending.is_some()
        || !c.comparable()
        || c.server_id.is_none()
        || c.version <= 0
        || metadata::publication::held(db, k)?
    {
        return Ok(None);
    }
    let id = BookmarkUuid::from_utf8(&k.identity).map_err(|_| Error::InvalidData)?;
    // A nil baseline cannot establish deletion ancestry. The one ordinary
    // exception is an already confirmed remote death: deleting its surviving
    // local row only cancels an unpublished revival, never a live account row.
    if c.baseline.is_none() && !confirmed_remote_death(db, &id, c)? {
        return Ok(None);
    }
    let Some(decision) = local_evidence::latest(db, &id)? else {
        return Ok(None);
    };
    if c.delete_stamp != Some(decision.stamp) {
        return Err(Error::InvalidData);
    }
    Ok(Some(Snapshot {
        key: k.clone(),
        local_claim: None,
        projection: None,
        local_revision: decision.revision,
        base_server_id: c.server_id.clone(),
        base_server_version: c.version,
        scope_generation: None,
        deleted: true,
        dependencies: vec![],
    }))
}

pub(super) fn confirmed_remote_death(
    db: &Connection,
    id: &BookmarkUuid,
    c: &state::Cursor,
) -> Result<bool, Error> {
    if c.server.is_some() || c.pending.is_some() || c.server_id.is_none() || c.version <= 0 {
        return Ok(false);
    }
    let raw: Option<(String,i64,i64,i64,Vec<u8>)> = db.query_row("SELECT server_id,server_version,reason,disposition,envelope FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1", [key(id).tag().map_err(|_|Error::InvalidData)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    let Some((server, version, 5, 7, raw)) = raw else {
        return Ok(false);
    };
    Ok(c.server_id.as_ref() == Some(&server)
        && c.version == version
        && arrivals::decode(&raw)?.iter().any(|e| {
            e.deleted
                && e.id == server
                && e.version == version
                && e.tag == key(id).tag().expect("validated identity")
        }))
}

pub(in crate::data::sync) fn candidates(
    db: &Connection,
    attempted: &BTreeSet<Vec<u8>>,
    retry: Option<&BTreeSet<Vec<u8>>>,
    budget: usize,
    reserved: Option<&BTreeSet<Vec<u8>>>,
    allow_overflow: bool,
) -> Result<(Vec<Vec<u8>>, bool), Error> {
    use phi_core::sync::owned_queue::{self, Graph};
    let cursors = state::cursors(db)?;
    let forest = graph::Forest::load(db, &cursors)?;
    let mut deleted = Graph::default();
    let mut rejected = BTreeMap::new();
    for (id, c) in &cursors {
        if !c.pending_delete || c.deleted_at.is_some() {
            continue;
        }
        let name = id.as_str().to_owned();
        deleted.candidates.push(name.clone());
        rejected.insert(name.clone(), 0);
        if let Some(raw) = &c.baseline {
            let b = decoded(raw, id)?;
            let parent = value(&b.parent_uuid).str();
            if !parent.is_empty() {
                deleted.parents.insert(name, parent.into());
            }
        }
    }
    let selection = owned_queue::select(
        &Graph::default(),
        &deleted,
        &rejected,
        if reserved.is_some() {
            usize::MAX
        } else {
            budget
        },
    )
    .map_err(|_| Error::RecoveryRequired)?;
    if reserved.is_none()
        && (budget == 0 || (!allow_overflow && selection.tombstones.len() > budget))
    {
        return Ok((Vec::new(), false));
    }
    let mut blocked = false;
    let mut out = Vec::new();
    for name in selection.tombstones {
        let id = BookmarkUuid::new(name).map_err(|_| Error::InvalidData)?;
        if attempted.contains(id.as_bytes())
            || retry.is_some_and(|keys| !keys.contains(id.as_bytes()))
            || reserved.is_some_and(|keys| !keys.contains(id.as_bytes()))
        {
            continue;
        }
        if !forest.ready(&id) || eligible_snapshot(db, &key(&id), &cursors[&id])?.is_none() {
            blocked = true;
            continue;
        }
        out.push(id.as_bytes().to_vec());
    }
    Ok((out, blocked))
}

pub(in crate::data::sync) fn fits(db: &Connection, s: &[Snapshot]) -> Result<bool, Error> {
    capture::fits(db, s)
}
pub(in crate::data::sync) fn record(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    capture::record(db, j)
}
fn captured(
    db: &Connection,
    j: &journal::Journal,
    s: &Snapshot,
) -> Result<capture::Capture, Error> {
    capture::read(db, j)?
        .into_iter()
        .find(|c| s.key == key(&c.id) && s.deleted && s.local_revision == c.revision)
        .ok_or(Error::InvalidData)
}
fn same_decision(db: &Connection, proof: &capture::Capture) -> Result<bool, Error> {
    Ok(local_evidence::latest(db, &proof.id)?
        .is_some_and(|d| d.revision == proof.revision && d.stamp == proof.decision))
}
pub(in crate::data::sync) fn dispatchable(
    db: &Connection,
    j: &journal::Journal,
) -> Result<(), Error> {
    if matches_current(db, j)? {
        Ok(())
    } else {
        Err(Error::StaleSession)
    }
}
pub(in crate::data::sync) fn matches_current(
    db: &Connection,
    j: &journal::Journal,
) -> Result<bool, Error> {
    for entry in &j.artifact.record().entries {
        let proof = captured(db, j, &entry.snapshot)?;
        if j.status != journal::Status::OutcomeUnknown {
            if !same_decision(db, &proof)? {
                return Ok(false);
            }
            match capture::current(db, &entry.snapshot) {
                Ok(current) if current == proof => {}
                Ok(_) | Err(Error::StaleSession) => return Ok(false),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(true)
}
pub(in crate::data::sync) fn accepted(
    db: &Connection,
    j: &journal::Journal,
    sent: &Snapshot,
    server: &commits::ServerIdentity,
    now: i64,
) -> Result<(), Error> {
    let proof = captured(db, j, sent)?;
    let mut c = state::read(db, &proof.id)?.ok_or(Error::InvalidData)?;
    if c.version > server.version {
        return Ok(());
    }
    if c.version == server.version
        && (c.server.is_some() || c.server_id.as_ref().is_some_and(|old| old != &server.id))
    {
        return Err(Error::RecoveryRequired);
    }
    // Accepted transport may advance the association, but retirement belongs
    // only to this exact local deletion. Never recreate or remove a newer row.
    let terminal = c.local.is_none()
        && c.pending_delete
        && c.delete_stamp == Some(proof.decision)
        && same_decision(db, &proof)?;
    c.server_id = Some(server.id.clone());
    c.version = server.version;
    c.server = None;
    c.server_source = None;
    c.pending = None;
    c.pending_owner = None;
    if terminal {
        c.baseline = None;
        c.baseline_source = None;
        c.outbound = None;
        c.pending_delete = false;
        c.delete_stamp = None;
        c.deleted_at = Some(now.max(0));
    }
    state::put(db, &proof.id, &c)?;
    if terminal {
        db.execute(
            "UPDATE entity_cursors SET delete_rejections=0 WHERE kind=3 AND identity=?",
            [proof.id.as_bytes()],
        )?;
    }
    Ok(())
}
pub(in crate::data::sync) fn invalid(
    db: &Connection,
    j: &journal::Journal,
    sent: &Snapshot,
    now: i64,
) -> Result<(), Error> {
    let proof = captured(db, j, sent)?;
    let mut c = state::read(db, &proof.id)?.ok_or(Error::InvalidData)?;
    if !c.pending_delete
        || c.local.is_some()
        || c.blocked
        || c.delete_stamp != Some(proof.decision)
        || !same_decision(db, &proof)?
        || c.version != sent.base_server_version
        || c.server_id != sent.base_server_id
    {
        return Ok(());
    }
    let count: i64 = db.query_row(
        "SELECT delete_rejections FROM entity_cursors WHERE kind=3 AND identity=?",
        [proof.id.as_bytes()],
        |r| r.get(0),
    )?;
    if !(0..3).contains(&count) {
        return Err(Error::InvalidData);
    }
    let count = count + 1;
    if count == 3 {
        c.pending_delete = false;
        c.server = None;
        c.server_source = None;
        c.baseline = None;
        c.baseline_source = None;
        c.outbound = None;
        c.pending = None;
        c.pending_owner = None;
        c.deleted_at = Some(now.max(0));
        state::put(db, &proof.id, &c)?;
    }
    db.execute(
        "UPDATE entity_cursors SET delete_rejections=? WHERE kind=3 AND identity=?",
        params![count, proof.id.as_bytes()],
    )?;
    Ok(())
}
pub(in crate::data::sync) fn harvest(
    db: &Connection,
    sent: &Snapshot,
    outcome: &commits::Outcome,
) -> Result<(), Error> {
    let Some((server, version)) = journal::conflict_pair(sent, outcome) else {
        return Ok(());
    };
    let id = BookmarkUuid::from_utf8(&sent.key.identity).map_err(|_| Error::InvalidData)?;
    let c = state::read(db, &id)?.ok_or(Error::InvalidData)?;
    if c.version > version
        || (c.version == version
            && (c.server_id.as_ref().is_some_and(|old| old != &server)
                || (c.server_id.as_ref() == Some(&server) && c.server.is_some())))
    {
        return Ok(());
    }
    // Conflict proves neither deletion nor a new comparison baseline. Clear
    // the old server payload when its tuple advances: otherwise a real death
    // at that version would look like an equal-version live contradiction.
    // The reconciled baseline and original local decision remain unchanged.
    if c.pending.is_some() {
        db.execute("UPDATE unreadable_arrivals SET disposition=0 WHERE tag_hash=? AND inferred_kind=3 AND reason=3 AND disposition=10", [sent.key.tag().map_err(|_| Error::InvalidData)?])?;
    }
    db.execute(
        "UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=NULL,server_provenance=NULL,pending_inbound=NULL,pending_owner_uuid=NULL WHERE kind=3 AND identity=?",
        params![server, version, id.as_bytes()],
    )?;
    Ok(())
}

fn processed(db: &Connection, id: &BookmarkUuid) -> Result<Vec<journal::Journal>, Error> {
    let mut q = db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits p ON b.batch_uuid=p.batch_uuid WHERE b.status=2 AND p.kind=3 AND p.identity=? AND p.is_deleted=1 AND b.enrollment_epoch=(SELECT enrollment_epoch FROM sync_state WHERE singleton=1)")?;
    q.query_map([id.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?
        .map(|batch| {
            let batch = BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?);
            journal::read(db, batch)?.ok_or(Error::InvalidData)
        })
        .collect()
}
fn invalid_receipts(db: &Connection, id: &BookmarkUuid, c: &state::Cursor) -> Result<i64, Error> {
    let mut count = 0;
    for j in processed(db, id)? {
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (e, o) in j.artifact.record().entries.iter().zip(outcomes) {
            if e.snapshot.key == key(id)
                && e.snapshot.deleted
                && o == commits::Outcome::InvalidMessage
            {
                let proof = captured(db, &j, &e.snapshot)?;
                if c.delete_stamp == Some(proof.decision) && same_decision(db, &proof)? {
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}
pub(super) fn accepted_association(
    db: &Connection,
    id: &BookmarkUuid,
    c: &state::Cursor,
) -> Result<bool, Error> {
    for j in processed(db, id)? {
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (e, o) in j.artifact.record().entries.iter().zip(outcomes) {
            if e.snapshot.key == key(id)
                && e.snapshot.deleted
                && matches!(o, commits::Outcome::Accepted(server) if Some(server.id.as_str())==c.server_id.as_deref() && server.version==c.version)
            {
                let proof = captured(db, &j, &e.snapshot)?;
                if same_decision(db, &proof)? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}
pub(super) fn rejected_terminal(
    db: &Connection,
    id: &BookmarkUuid,
    c: &state::Cursor,
) -> Result<bool, Error> {
    let count: i64 = db.query_row(
        "SELECT delete_rejections FROM entity_cursors WHERE kind=3 AND identity=?",
        [id.as_bytes()],
        |r| r.get(0),
    )?;
    if count != 3 {
        return Ok(false);
    }
    graph::rejected(db, id, c)?;
    Ok(true)
}
pub(super) fn validate_expired_rejection(
    db: &Connection,
    id: &BookmarkUuid,
    revision: i64,
    c: &state::Cursor,
) -> Result<(), Error> {
    let decision = local_evidence::at(db, id, revision)?.ok_or(Error::InvalidData)?;
    graph::rejected_at(db, id, c, &decision).map(|_| ())
}
pub(super) fn validate_historical_rejections(
    db: &Connection,
    id: &BookmarkUuid,
    revision: i64,
    c: &state::Cursor,
    count: i64,
) -> Result<(), Error> {
    let decision = local_evidence::at(db, id, revision)?.ok_or(Error::InvalidData)?;
    if c.delete_stamp != Some(decision.stamp) || !(1..=3).contains(&count) {
        return Err(Error::InvalidData);
    }
    let mut actual = 0;
    for j in processed(db, id)? {
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (e, o) in j.artifact.record().entries.iter().zip(outcomes) {
            if e.snapshot.key == key(id)
                && e.snapshot.deleted
                && o == commits::Outcome::InvalidMessage
            {
                let p = captured(db, &j, &e.snapshot)?;
                if p.revision == revision && p.decision == decision.stamp {
                    actual += 1;
                }
            }
        }
    }
    if actual != count {
        return Err(Error::InvalidData);
    }
    if count == 3 {
        graph::rejected_at(db, id, c, &decision)?;
    }
    Ok(())
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    capture::validate(db)?;
    let mut q = db.prepare("SELECT identity,delete_rejections FROM entity_cursors WHERE kind=3 AND delete_rejections<>0")?;
    for row in q.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))? {
        let (id, count) = row?;
        let id = BookmarkUuid::from_utf8(&id).map_err(|_| Error::InvalidData)?;
        let c = state::read(db, &id)?.ok_or(Error::InvalidData)?;
        if !(1..=3).contains(&count)
            || c.local.is_some()
            || c.server_id.is_none()
            || c.version <= 0
            || c.delete_stamp.is_none()
            || c.pending_delete != (count < 3)
            || c.deleted_at.is_some() != (count == 3)
            || invalid_receipts(db, &id, &c)? != count
        {
            return Err(Error::InvalidData);
        }
        if count == 3 {
            graph::rejected(db, &id, &c)?;
        }
    }
    Ok(())
}
