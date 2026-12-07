//! A newer complete case supersedes retained evidence without claiming that the
//! older arrivals were applied. Links are forward-only durable dependencies.
use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Superseded {
    pub successor: OperationId,
    pub successor_digest: [u8; 32],
    pub revision: StoreRevision,
    pub sequence: StorageSequence,
}

impl Superseded {
    pub(super) fn validate(
        &self,
        record: &Record,
        decision: Option<&RecordedDecision>,
    ) -> Result<(), RecordError> {
        if self.successor == record.case()
            || self.revision.get() <= record.view().get().saturating_add(1)
            || self.sequence.get() <= 0
            || decision.is_some_and(|d| self.revision <= d.revision || self.sequence <= d.sequence)
        {
            return Err(RecordError::InvalidPlan);
        }
        Ok(())
    }
}

/// Original physical evidence and allocation roles cannot disappear when a
/// refreshed plan receives different candidate ordinals or a new context digest.
/// This initial owner admits newer arrivals with the same source/target tuples;
/// graph/identity changes require their separately validated conversion owner.
///
/// M5 slice S6j11 (the coordinator's ruling on the implementer's finding):
/// S6i's rule applies to the sources too. A source row that only moved since
/// the old record was staged (its local place and the write's bookkeeping,
/// `pin_evidence::same_but_place`; every other cell, its identity, signature
/// and partner equal) is still the old record's source, and its member's
/// revision and index follow it. Another device's Pin that lands between the
/// halves of a pair moves the second half; before S6j11 the refresh of the
/// pair's case by that half's first copy was refused, and the copy stayed held
/// for good.
pub(crate) fn complete_successor(old: &Record, next: &Record) -> bool {
    old.store() == next.store()
        && old.case() != next.case()
        && old.context().generation == next.context().generation
        && old.component().sources.iter().all(|s| {
            next.component()
                .sources
                .iter()
                .any(|n| n == s || moved_only(s, n))
        })
        && old.component().pins.iter().all(|p| {
            next.component().pins.iter().any(|n| {
                p.allocation.base == n.allocation.base
                    && p.allocation.target == n.allocation.target
                    && p.allocation.members.iter().all(|m| {
                        n.allocation.members.iter().any(|v| {
                            m.row == v.row
                                && m.source_row == v.source_row
                                && ((m.source_revision == v.source_revision && m.index == v.index)
                                    || source_moved(old, next, &m.source_row))
                                && m.source_identity == v.source_identity
                                && m.base == v.base
                                && m.signature.equivalent(&v.signature)
                        })
                    })
            })
        })
        && old
            .component()
            .external
            .iter()
            .all(|r| next.component().external.contains(r))
        && old
            .evidence()
            .iter()
            .filter(|e| e.kind == EvidenceKind::Cursor)
            .all(|e| next.evidence().contains(e))
        && old
            .component()
            .pins
            .iter()
            .flat_map(|p| &p.arrivals)
            .all(|a| {
                next.component()
                    .pins
                    .iter()
                    .flat_map(|p| &p.arrivals)
                    .any(|n| {
                        n.key == a.key
                            && n.server_id == a.server_id
                            && (n.version > a.version || n == a)
                    })
            })
        && (has_newer_arrival(old, next.component().pins.iter().flat_map(|p| &p.arrivals))
            || has_first_arrival(old, next.component().pins.iter().flat_map(|p| &p.arrivals))
            || has_new_context(old, next))
}

/// Whether the source `next` is the source `old` after a move alone (slice
/// S6j11): the same row, identity, signature and partner, and an image that
/// differs at most in the row's place and the write's bookkeeping.
fn moved_only(
    old: &pin_identity::components::RowEvidence,
    next: &pin_identity::components::RowEvidence,
) -> bool {
    old.row == next.row
        && old.identity == next.identity
        && old.signature == next.signature
        && old.partner == next.partner
        && pin_evidence::same_but_place(&old.original, &next.original)
}

/// Whether the source row `row` of `old` is a source of `next` after a move
/// alone (`moved_only`).
fn source_moved(old: &Record, next: &Record, row: &LocalTabId) -> bool {
    old.component()
        .sources
        .iter()
        .any(|s| &s.row == row && next.component().sources.iter().any(|n| moved_only(s, n)))
}

/// Whether `next` is `old` with only landed context added (M5 slice S6g; the
/// implementer's design under the coordinator's rulings): the same pins,
/// bindings, external references and reasons, every source and evidence item
/// of `old`, and for each added source exactly one added live cursor that
/// claims it, while no binding names the added source. Such a source is a
/// Pin that landed as an ordinary Pin of the account and that the account's
/// split of three or four panes names beside the case's member; nothing of it
/// is decided by the case (`pin_settlement::derive_unit`).
pub(crate) fn has_new_context(old: &Record, next: &Record) -> bool {
    let (o, n) = (old.component(), next.component());
    let added: Vec<_> = n
        .sources
        .iter()
        .filter(|s| !o.sources.contains(s))
        .collect();
    let context: Vec<_> = next
        .evidence()
        .iter()
        .filter(|e| !old.evidence().contains(e))
        .collect();
    !added.is_empty()
        && o.pins == n.pins
        && o.bindings == n.bindings
        && o.external == n.external
        && o.reasons == n.reasons
        && o.sources.iter().all(|s| n.sources.contains(s))
        && n.sources.len() == o.sources.len() + added.len()
        && old.evidence().iter().all(|e| next.evidence().contains(e))
        && context.len() == added.len()
        && added.iter().all(|s| {
            !n.bindings.iter().any(|b| b.sources.contains(&s.row))
                && context.iter().any(|e| {
                    e.kind == EvidenceKind::Cursor
                        && super::cursor::decode_bound(next, e)
                            .is_ok_and(|image| image.claim == s.row && image.key == s.identity)
                })
        })
}

/// Whether `incoming` holds the first copy of a Pin that `old` holds with no
/// arrival (M5 slice S5b): the later half of a pair whose halves arrived on
/// two pages. Exact identity only: an alias keeps its hold.
pub(crate) fn has_first_arrival<'a>(
    old: &Record,
    incoming: impl Iterator<Item = &'a a::Arrival>,
) -> bool {
    let waiting: Vec<_> = old
        .component()
        .pins
        .iter()
        .filter(|p| p.arrivals.is_empty())
        .map(|p| &p.allocation.target)
        .collect();
    incoming
        .into_iter()
        .any(|next| waiting.iter().any(|key| **key == next.key))
}

pub(crate) fn has_newer_arrival<'a>(
    old: &Record,
    incoming: impl Iterator<Item = &'a a::Arrival>,
) -> bool {
    incoming.into_iter().any(|next| {
        let mut previous: Vec<_> = old
            .component()
            .pins
            .iter()
            .flat_map(|p| &p.arrivals)
            .filter(|a| a.key == next.key && a.server_id == next.server_id)
            .map(|a| a.version)
            .collect();
        previous.extend(
            old.evidence()
                .iter()
                .filter(|e| e.kind == EvidenceKind::Cursor)
                .filter_map(|e| super::cursor::decode_bound(old, e).ok())
                .filter(|c| c.key == next.key && c.server == next.server_id)
                .map(|c| c.version),
        );
        !previous.is_empty() && previous.iter().all(|version| *version < next.version)
    })
}

pub(super) fn validate_link(old: &Pending, next: &Pending) -> Result<(), Error> {
    let link = old.superseded.as_ref().ok_or(Error::StaleEvidence)?;
    link.validate(&old.record, old.decision.as_ref())
        .map_err(Error::Record)?;
    if next.record.case() != link.successor
        || next.record.digest() != link.successor_digest
        || next.created_sequence != link.sequence
        || next.record.view().get() != link.revision.get() - 1
        || link.sequence <= old.created_sequence
        || !complete_successor(&old.record, &next.record)
    {
        return Err(Error::StaleEvidence);
    }
    Ok(())
}

pub(crate) fn supersede_in_page(
    db: &Connection,
    replacements: &[(Pending, Record)],
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if db.is_autocommit() {
        return Err(Error::StaleEvidence);
    }
    let (view, sequence): (i64, i64) = db.query_row(
        "SELECT view_revision,storage_commit_sequence FROM store_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let revision = StoreRevision::new(view)
        .map_err(|_| Error::StaleEvidence)?
        .next()
        .map_err(|_| Error::Exhausted)?;
    let sequence = StorageSequence::new(sequence.checked_add(1).ok_or(Error::Exhausted)?)
        .map_err(|_| Error::Exhausted)?;
    for (i, (old, next)) in replacements.iter().enumerate() {
        if !old.is_pending()
            || old.created_sequence >= sequence
            || next.view().get() != view
            || !complete_successor(&old.record, next)
        {
            return Err(Error::StaleEvidence);
        }
        let link = Superseded {
            successor: next.case(),
            successor_digest: next.digest(),
            revision,
            sequence,
        };
        link.validate(&old.record, old.decision.as_ref())
            .map_err(Error::Record)?;
        // The new record is not readable until the surrounding page advances
        // its header; bind its exact inserted bytes without bypassing that rule.
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM pin_identity_repairs WHERE operation_uuid=? AND status=0 AND created_sequence=? AND evidence_digest=? AND case_record=?)",params![next.case().as_bytes().as_slice(),sequence.get(),next.digest().as_slice(),next.encode()],|r|r.get::<_,bool>(0))? {
            return Err(Error::StaleEvidence);
        }
        let (status, previous) = match &old.decision {
            Some(d) => (1, d.encode(&old.record)),
            None => (0, old.record.encode()),
        };
        let bytes = link.encode(&old.record, old.decision.as_ref());
        if db.execute("UPDATE pin_identity_repairs SET status=3,resolution_digest=?,resolution_operation=NULL,case_record=? WHERE operation_uuid=? AND status=? AND case_record=? AND evidence_digest=? AND created_sequence=?",params![Sha256::digest(&bytes).as_slice(),bytes,old.record.case().as_bytes().as_slice(),status,previous,old.record.digest().as_slice(),old.created_sequence.get()])?!=1 {
            return Err(Error::StaleEvidence);
        }
        after(i)?;
    }
    Ok(())
}
