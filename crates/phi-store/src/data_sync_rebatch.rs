//! Exact split lineage for a first-attempt rejection before command dispatch.
//! Unknown older attempts are deliberately ineligible for this recovery.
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
        && http::service_size_rejection(status, response)
}
pub(super) fn proof(j: &Journal) -> Result<(), Error> {
    if !supported(j)
        || j.attempt != 1
        || j.processed_attempt.is_some()
        || j.artifact.record().entries.len() < 2
        || !j
            .response
            .as_deref()
            .is_some_and(|b| http::service_size_rejection(413, b))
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

/// Run only inside the owning lifecycle transaction. Row hooks include both
/// complete child journals and the retained original rejection.
pub(in crate::data) fn apply(
    db: &Connection,
    mut j: Journal,
    response: &[u8],
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if !eligible(&j, 413, response) {
        return Err(Error::InvalidData);
    }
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
    j.response = Some(response.to_vec());
    journal::save(db, &j, Status::OutcomeUnknown, 1, |_| {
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
