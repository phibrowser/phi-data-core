//! Exact split lineage for a first-attempt 413 to a commit request. Any 413
//! counts, the service's typed gzip-size rejection and a generic one alike
//! (the owner's decision of 2026-12-11): HTTP 413 refuses the request before
//! it is processed, and every split entry keeps its client tag, base version
//! and exact bytes, so even a parent that was applied after all could only
//! meet the service's identical-content replay or a version conflict, never a
//! second copy. Unknown older attempts are deliberately ineligible for this
//! recovery.
use super::*;
use journal::{Journal, Status};
use phi_core::{
    ids::BatchId,
    sync::{
        http,
        prepared::{Artifact, Context},
    },
};

const MAX_DEPTH: usize = 5;
/// The retained evidence of a split after a 413 that is not the service's
/// typed rejection: this prefix, the parent's request digest, then the exact
/// body of the answer. A typed rejection is kept as its body alone, as before.
const GENERIC_413: &[u8] = b"phi-sync-rebatch-generic-413-v1\0";

/// What a split keeps as its parent's rejection, if the answer can be kept.
fn evidence(j: &Journal, response: &[u8]) -> Option<Vec<u8>> {
    if http::service_size_rejection(413, response) {
        return Some(response.to_vec());
    }
    let digest = j.artifact.record().request_digest;
    let n = GENERIC_413.len() + digest.len() + response.len();
    (n <= wire::MAX_MESSAGE_BYTES).then(|| [GENERIC_413, &digest, response].concat())
}
fn kept(j: &Journal, evidence: &[u8]) -> bool {
    if http::service_size_rejection(413, evidence) {
        return true;
    }
    evidence
        .strip_prefix(GENERIC_413)
        .and_then(|rest| rest.strip_prefix(&j.artifact.record().request_digest[..]))
        .is_some()
}

fn supported(j: &Journal) -> bool {
    let entries = &j.artifact.record().entries;
    entries.first().is_some_and(|first| {
        matches!(
            first.snapshot.key.kind,
            phi_core::projection::Kind::Profile
                | phi_core::projection::Kind::Space
                | phi_core::projection::Kind::Bookmark
                | phi_core::projection::Kind::Pin
                | phi_core::projection::Kind::Rule
        ) && entries
            .iter()
            .all(|e| e.snapshot.key.kind == first.snapshot.key.kind)
    })
}

pub(super) fn eligible(j: &Journal, status: u16, response: &[u8]) -> bool {
    supported(j)
        && j.status == Status::OutcomeUnknown
        && j.attempt == 1
        && j.processed_attempt.is_none()
        && j.artifact.record().entries.len() > 1
        && status == 413
        && evidence(j, response).is_some()
}
pub(super) fn proof(j: &Journal) -> Result<(), Error> {
    if !supported(j)
        || j.attempt != 1
        || j.processed_attempt.is_some()
        || j.artifact.record().entries.len() < 2
        || !j.response.as_deref().is_some_and(|b| kept(j, b))
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
fn child(parent: &Journal, side: usize) -> Result<Artifact, Error> {
    if side > 1 {
        return Err(Error::InvalidData);
    }
    let record = parent.artifact.record();
    let mut hash = Sha256::new();
    hash.update(b"phi-sync-rebatch-child-v1\0");
    hash.update(record.request_digest);
    hash.update([side as u8]);
    let digest = hash.finalize();
    let id: [u8; 16] = digest[..16].try_into().map_err(|_| Error::InvalidData)?;
    let context = Context {
        batch: BatchId::from_bytes(id),
        request: OperationId::from_bytes(id),
        ..record.context
    };
    let n = record.entries.len();
    let range = if side == 0 { 0..n / 2 } else { n / 2..n };
    parent
        .artifact
        .subset(context, range)
        .map_err(|_| Error::InvalidData)
}
fn children(db: &Connection, parent: &Journal) -> Result<[Journal; 2], Error> {
    proof(parent)?;
    let mut found = Vec::new();
    for side in 0..2 {
        let expected = child(parent, side)?;
        let actual =
            journal::read(db, expected.record().context.batch)?.ok_or(Error::InvalidData)?;
        if expected.record() != actual.artifact.record() {
            return Err(Error::InvalidData);
        }
        found.push(actual);
    }
    let n: i64 = db.query_row(
        "SELECT count(*) FROM prepared_batches WHERE parent_batch_uuid=?",
        [parent.artifact.record().context.batch.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    if n != 2 {
        return Err(Error::InvalidData);
    }
    found.try_into().map_err(|_| Error::InvalidData)
}
/// Checks immutable binding and the whole ancestry with an explicit depth bound.
/// Local journal decoding stays nonrecursive so transactional child insertion
/// can precede the final, atomic parent transition.
pub(in crate::data) fn validate(db: &Connection, j: &Journal) -> Result<(), Error> {
    if j.status == Status::Rebatched {
        children(db, j)?;
    }
    let mut parent_id = j.artifact.record().context.parent;
    let mut record = j.artifact.record().clone();
    let mut seen = BTreeSet::new();
    seen.insert(*record.context.batch.as_bytes());
    for _ in 0..MAX_DEPTH {
        let Some(id) = parent_id else {
            return Ok(());
        };
        if !seen.insert(*id.as_bytes()) {
            return Err(Error::InvalidData);
        }
        let parent = journal::read(db, id)?.ok_or(Error::InvalidData)?;
        if parent.status != Status::Rebatched {
            return Err(Error::InvalidData);
        }
        if !children(db, &parent)?
            .iter()
            .any(|c| c.artifact.record() == &record)
        {
            return Err(Error::InvalidData);
        }
        record = parent.artifact.into_record();
        parent_id = record.context.parent;
    }
    if parent_id.is_some() {
        Err(Error::InvalidData)
    } else {
        Ok(())
    }
}

/// A request that a core before the split on any 413 held: its only attempt
/// got a 413 that was not the service's typed rejection (or the typed one
/// for a kind that did not split then), and the journal was kept `Oversized`
/// with the answer. Every condition of a split at response time holds for it
/// but the status: the first and only attempt, nothing processed, more than
/// one entry, a supported kind, and an answer that the evidence form keeps.
/// An `Oversized` request after an earlier uncertain attempt has a later
/// attempt number and stays held, as does a batch of one.
pub(in crate::data) fn recoverable(j: &Journal) -> bool {
    supported(j)
        && j.status == Status::Oversized
        && j.attempt == 1
        && j.processed_attempt.is_none()
        && j.artifact.record().entries.len() > 1
        && j.response
            .as_deref()
            .is_some_and(|r| evidence(j, r).is_some())
}

/// Run only inside the owning lifecycle transaction. Row hooks include both
/// complete child journals and the retained original rejection.
pub(in crate::data) fn apply(
    db: &Connection,
    j: Journal,
    response: &[u8],
    after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if !eligible(&j, 413, response) {
        return Err(Error::InvalidData);
    }
    let evidence = evidence(&j, response).ok_or(Error::InvalidData)?;
    split(db, j, evidence, Status::OutcomeUnknown, after)
}

/// Split a held request (`recoverable`) without a new request, as `apply`
/// splits one when its answer arrives: the same children, evidence form,
/// order and depth bound, in the caller's one lifecycle transaction. A store
/// that holds the result mounts as one that split at response time does.
pub(in crate::data) fn recover(
    db: &Connection,
    j: Journal,
    after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if !recoverable(&j) {
        return Err(Error::InvalidData);
    }
    let response = j.response.as_deref().ok_or(Error::InvalidData)?;
    let evidence = evidence(&j, response).ok_or(Error::InvalidData)?;
    split(db, j, evidence, Status::Oversized, after)
}

fn split(
    db: &Connection,
    mut j: Journal,
    evidence: Vec<u8>,
    previous: Status,
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    validate(db, &j)?;
    let mut row = 0;
    for side in 0..2 {
        let next = Journal::new(child(&j, side)?);
        let operation = next.artifact.record().context.request;
        if enrollment::contains(db, operation)? || read_receipt(db, operation)?.is_some()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=? OR request_uuid=?) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?)", params![operation.as_bytes().as_slice(),operation.as_bytes().as_slice(),operation.as_bytes().as_slice()], |r|r.get::<_,bool>(0))? {
            return Err(Error::OperationIdConflict);
        }
        journal::insert(db, &next, |_| {
            after(row)?;
            row += 1;
            Ok(())
        })?;
    }
    j.status = Status::Rebatched;
    j.response = Some(evidence);
    journal::save(db, &j, previous, 1, |_| {
        after(row)?;
        row += 1;
        Ok(())
    })?;
    validate(db, &j)
}

fn terminal(db: &Connection, j: &Journal, depth: usize) -> Result<bool, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::InvalidData);
    }
    Ok(match j.status {
        Status::Processed
        | Status::SupersededByPull
        | Status::AbandonedUnsent
        | Status::WithdrawnUnsent => true,
        Status::Rebatched => {
            let [left, right] = children(db, j)?;
            terminal(db, &left, depth + 1)? && terminal(db, &right, depth + 1)?
        }
        Status::Prepared | Status::OutcomeUnknown | Status::Oversized => false,
    })
}
pub(in crate::data) fn ordered(db: &Connection, j: &Journal) -> Result<bool, Error> {
    validate(db, j)?;
    let mut parent_id = j.artifact.record().context.parent;
    let mut id = j.artifact.record().context.batch;
    for _ in 0..MAX_DEPTH {
        let Some(parent_id_value) = parent_id else {
            return Ok(true);
        };
        let parent = journal::read(db, parent_id_value)?.ok_or(Error::InvalidData)?;
        let [left, right] = children(db, &parent)?;
        if id == right.artifact.record().context.batch && !terminal(db, &left, 0)? {
            return Ok(false);
        }
        id = parent_id_value;
        parent_id = parent.artifact.record().context.parent;
    }
    if parent_id.is_some() {
        Err(Error::InvalidData)
    } else {
        Ok(true)
    }
}
