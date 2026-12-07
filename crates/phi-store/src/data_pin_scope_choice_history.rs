//! Exact chosen identities survive cancellation, completion and row retirement.
//! Catalog validation checks earlier source dependencies without recursive reads.
use super::*;
use phi_core::{pin_identity::Key, pins::scope::repair::LocalIdentity};

#[derive(Clone, Eq, PartialEq)]
pub(in crate::data::scope_conversion) struct Reservation {
    pub source: OperationId,
    pub source_digest: [u8; 32],
    pub transition: OperationId,
    pub operation: OperationId,
    pub digest: [u8; 32],
    pub revision: StoreRevision,
    pub sequence: i64,
    pub pins: Vec<ChosenPin>,
}
#[derive(Clone, Eq, PartialEq)]
pub(in crate::data::scope_conversion) struct ChosenPin {
    pub row: LocalTabId,
    pub identity: LocalIdentity,
    pub key: Option<Key>,
}
impl Reservation {
    pub fn bytes(&self) -> Result<usize, Error> {
        let mut remaining = wire::MAX_MESSAGE_BYTES;
        budget::spend(&mut remaining, 16 + 32 + 16 + 16 + 32 + 8 + 8 + 8)?;
        for p in &self.pins {
            let profile = match &p.identity.owner {
                Owner::Space { profile, .. } => profile.as_str().len(),
                _ => 0,
            };
            budget::spend(
                &mut remaining,
                64 + p.row.as_str().len()
                    + p.identity.owner.canonical_key().1.len()
                    + profile
                    + p.identity.lineage.as_str().len()
                    + p.key.as_ref().map_or(0, |k| k.encode().len()),
            )?;
        }
        Ok(wire::MAX_MESSAGE_BYTES - remaining)
    }
}
pub(super) fn catalog(db: &Connection, records: &[Record]) -> Result<Vec<Reservation>, Error> {
    let mut references = Vec::new();
    for record in records {
        let Some(choice) = decision::load(db, record)? else {
            if record.completed.is_some() {
                return Err(Error::InvalidData);
            }
            continue;
        };
        decision::check_receipt(db, &choice)?;
        let bindings: BTreeMap<_, _> = record
            .source
            .runtime
            .bindings
            .iter()
            .map(|(o, w)| (o, w))
            .collect();
        let mut pins = Vec::new();
        for pin in choice.plan.created() {
            let key = bindings
                .get(&pin.identity.owner)
                .ok_or(Error::InvalidData)?
                .as_ref()
                .map(|owner| {
                    Key::new(
                        phi_core::pin_identity::local_lineage_key(pin.identity.lineage.as_str()),
                        owner.clone(),
                    )
                    .map_err(invalid)
                })
                .transpose()?;
            pins.push(ChosenPin {
                row: pin.row.clone(),
                identity: pin.identity.clone(),
                key,
            });
        }
        pins.sort_by(|a, b| a.row.cmp(&b.row));
        let reference = Reservation {
            source: record.id(),
            source_digest: record.digest(),
            transition: record.source.pending.operation,
            operation: choice.plan.operation(),
            digest: Sha256::digest(choice.encode()).into(),
            revision: choice.revision,
            sequence: choice.sequence,
            pins,
        };
        reference.bytes()?;
        references.push(reference);
    }
    references.sort_by_key(|r| r.operation);
    if references
        .windows(2)
        .any(|w| w[0].operation >= w[1].operation)
    {
        return Err(Error::InvalidData);
    }
    // A missing source cannot turn an existing decision into an empty catalog.
    let count: i64 = db.query_row(
        "SELECT count(*) FROM lifecycle_journals WHERE kind=36",
        [],
        |r| r.get(0),
    )?;
    if usize::try_from(count).map_err(invalid)? != references.len() {
        return Err(Error::InvalidData);
    }
    Ok(references)
}
fn at(
    references: &[Reservation],
    excluded_decision: Option<OperationId>,
    cutoff: Option<(StoreRevision, i64)>,
) -> Result<Vec<Reservation>, Error> {
    let mut result = Vec::new();
    let mut remaining = wire::MAX_MESSAGE_BYTES - 8;
    for r in references.iter().filter(|r| {
        Some(r.operation) != excluded_decision
            && cutoff.is_none_or(|(view, seq)| r.revision <= view && r.sequence < seq)
    }) {
        budget::spend(&mut remaining, r.bytes()?)?;
        result.push(r.clone());
    }
    Ok(result)
}
pub(super) fn verify_sources(db: &Connection, records: &[Record]) -> Result<(), Error> {
    let references = catalog(db, records)?;
    for r in records {
        // Legacy source encodings retain their original interpretation. They
        // cannot become current without recapturing the new reservation set.
        if !r.source.completed_repairs.choices.is_empty()
            && r.source.completed_repairs.choices
                != at(&references, None, Some((r.source.view, r.source.sequence)))?
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
pub(in crate::data::scope_conversion) fn capture(
    db: &Connection,
    excluded_decision: Option<OperationId>,
    cutoff: Option<(StoreRevision, i64)>,
) -> Result<Vec<Reservation>, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN(35,36))",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(vec![]);
    }
    let records = read_all(db)?;
    at(&catalog(db, &records)?, excluded_decision, cutoff)
}

/// Only the exact decision for an unchanged complete source may be consumed by
/// that source. Superseded choices, including those in the same transition,
/// remain reservations. Comparing the captured reference set prevents an older
/// source from hiding newly recorded history.
pub(in crate::data::scope_conversion) fn for_source(
    db: &Connection,
    plan: &Plan,
) -> Result<Vec<Reservation>, Error> {
    let records = read_all(db)?;
    let references = catalog(db, &records)?;
    if let Some(record) = records
        .iter()
        .rev()
        .find(|r| r.source.pending == plan.pending)
        && record.completed.is_none()
        && record.ended.is_none()
        && let Some(choice) = references.iter().find(|r| r.source == record.id())
    {
        let mut candidate = plan.clone();
        candidate.version = 9;
        candidate.sealed = false;
        candidate.stamp = None;
        candidate.wall = 0;
        candidate.repair = None;
        candidate.request = source_request(plan.request.store, &plan.pending);
        candidate.after.clear();
        candidate.allocations.clear();
        candidate.completed_repairs.choices = at(&references, Some(choice.operation), None)?;
        if context(&candidate) == context(&record.source) {
            return Ok(candidate.completed_repairs.choices);
        }
    }
    at(&references, None, None)
}
