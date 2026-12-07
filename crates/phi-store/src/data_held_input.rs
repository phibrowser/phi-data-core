//! Held input by reason (M5 W5, obligation O31; the design is the
//! implementer's). Counts only: how many items of the account's data the
//! store holds, per family and per reason, inbound (received and not landed)
//! and outbound (changed here and not accepted by the account). No content,
//! identity, envelope or secret leaves this read. Every reason is a durable
//! state that the Store already keeps and names; the read invents none and
//! decides nothing. Design: docs/architecture.md, "Read models".
use super::*;
use read::Family;
use std::collections::BTreeMap;

/// Why the store holds a received item instead of landing it.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum InboundHold {
    /// A server version that the domain key or the decoder of this build
    /// cannot open (ledger reason 1).
    Unreadable,
    /// A server version that decrypts to a kind this build does not know
    /// (ledger reason 2).
    UnknownKind,
    /// A readable server version that waits for its family's landing
    /// (ledger reason 3): its owner, its scope or its parent cannot take it
    /// yet. A Pin copy parked for another pinned-tab scope is not counted.
    AwaitingLanding,
    /// Different bytes at one server version (ledger reason 4): no version
    /// wins until a newer one arrives.
    Contradictory,
    /// A Pin whose lineage fails the native guard (ledger reason 6).
    InvalidPinIdentity,
    /// A deletion that the account made and that waits to be applied here
    /// (`pending_tombstone`).
    DeletionDeferred,
    /// A Space that waits for the mapping of its Profile
    /// (`held_global_profile`).
    AwaitingProfile,
    /// A Pin that waits for its split partner (`pending_partner_lineage`).
    AwaitingPartner,
    /// A received version that its family's landing parked on the entry's
    /// cursor until this device can apply it (`pending_inbound`).
    Parked,
    /// An open Pin identity repair case (`pin_identity_repairs`).
    PinRepair,
    /// The account's value of a setting that this build cannot apply; a
    /// stand-in is in force (`setting_values.held_remote`).
    UnsupportedValue,
}

/// Why the store has not yet had a change of this device accepted.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OutboundHold {
    /// The account rejected the change three times; it is not sent again
    /// (`live_rejections.blocked_reason`).
    Stopped,
    /// The account rejected the change; it is sent again after a fresh pull
    /// (`live_rejections.rejection_count` 1 or 2).
    Rejected,
    /// A request that the service refused as too large (batch status 3).
    Oversized,
    /// A request that was sent and whose outcome is unknown (batch status 1).
    OutcomeUnknown,
    /// A deletion made here that the account has not acknowledged
    /// (`pending_delete`).
    DeletionWaiting,
    /// A change staged for publication (`pending_outbound`), or for Settings
    /// an edit of a key that waits for acceptance (`pending_intent`).
    EditWaiting,
}

/// One reason in one family. Inbound, `family` is an `Option<Family>`:
/// `None` when the store cannot tell the family of a server version that it
/// cannot read. Outbound it is a `Family`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Count<F, R> {
    pub family: F,
    pub reason: R,
    pub count: u64,
}

/// What the store holds at one view revision. Counts of zero are left out;
/// the lists are ordered by reason, then family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldInput {
    pub store: StoreId,
    pub revision: StoreRevision,
    /// Held Pin input that waits for landing was left out because no page
    /// of this mount classified it yet: a copy parked for another scope
    /// cannot be told from other held input before that. A round's pull
    /// classifies it.
    pub pin_input_unclassified: bool,
    pub inbound: Vec<Count<Option<Family>, InboundHold>>,
    pub outbound: Vec<Count<Family, OutboundHold>>,
}

fn family(kind: Option<i64>) -> Option<Family> {
    match kind? {
        1 => Some(Family::Settings),
        2 => Some(Family::Spaces),
        3 => Some(Family::Bookmarks),
        4 => Some(Family::Pins),
        5 => Some(Family::Rules),
        6 => Some(Family::Profiles),
        _ => None,
    }
}

fn count(value: i64) -> Result<u64, Error> {
    u64::try_from(value).map_err(|_| Error::InvalidData)
}

/// The raw ledger: dispositions 0 (held) and 8 (a contradiction after a
/// matched deletion), as `arrivals::held` counts them.
fn ledger(
    db: &Connection,
    out: &mut Vec<Count<Option<Family>, InboundHold>>,
) -> Result<bool, Error> {
    let classified = pins::dormant::classified(db)?;
    let dormant = if classified {
        pins::dormant::count(db)?
    } else {
        0
    };
    let mut unclassified = false;
    let mut q = db.prepare("SELECT inferred_kind,reason,count(*) FROM unreadable_arrivals WHERE disposition IN (0,8) GROUP BY inferred_kind,reason")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let kind: Option<i64> = row.get(0)?;
        let reason = match row.get::<_, i64>(1)? {
            1 => InboundHold::Unreadable,
            2 => InboundHold::UnknownKind,
            3 => InboundHold::AwaitingLanding,
            4 => InboundHold::Contradictory,
            6 => InboundHold::InvalidPinIdentity,
            // Retained tombstone evidence is never held (mount validation).
            _ => return Err(Error::InvalidData),
        };
        let mut n = count(row.get(2)?)?;
        if reason == InboundHold::AwaitingLanding && kind == Some(4) {
            if classified {
                n = n.checked_sub(count(dormant)?).ok_or(Error::InvalidData)?;
            } else {
                unclassified |= n > 0;
                n = 0;
            }
        }
        out.push(Count {
            family: family(kind),
            reason,
            count: n,
        });
    }
    Ok(unclassified)
}

fn cursors(
    db: &Connection,
    out: &mut Vec<Count<Option<Family>, InboundHold>>,
) -> Result<(), Error> {
    // One reason per entry: the first that applies.
    let mut q = db.prepare("SELECT kind,CASE WHEN pending_tombstone<>0 THEN 1 WHEN held_global_profile IS NOT NULL THEN 2 WHEN pending_partner_lineage IS NOT NULL THEN 3 ELSE 4 END AS hold,count(*) FROM entity_cursors WHERE pending_tombstone<>0 OR held_global_profile IS NOT NULL OR pending_partner_lineage IS NOT NULL OR pending_inbound IS NOT NULL GROUP BY kind,hold")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let reason = match row.get::<_, i64>(1)? {
            1 => InboundHold::DeletionDeferred,
            2 => InboundHold::AwaitingProfile,
            3 => InboundHold::AwaitingPartner,
            _ => InboundHold::Parked,
        };
        out.push(Count {
            family: family(row.get(0)?),
            reason,
            count: count(row.get(2)?)?,
        });
    }
    for (sql, family, reason) in [
        (
            "SELECT count(*) FROM pin_identity_repairs WHERE status IN (0,1)",
            Family::Pins,
            InboundHold::PinRepair,
        ),
        (
            "SELECT count(*) FROM setting_values WHERE held_remote IS NOT NULL",
            Family::Settings,
            InboundHold::UnsupportedValue,
        ),
    ] {
        out.push(Count {
            family: Some(family),
            reason,
            count: count(db.query_row(sql, [], |r| r.get(0))?)?,
        });
    }
    Ok(())
}

fn outbound(db: &Connection, out: &mut Vec<Count<Family, OutboundHold>>) -> Result<(), Error> {
    // One reason per entity of the account's data: the first that applies.
    let mut q = db.prepare(
        "WITH keys(kind,identity) AS (\
         SELECT kind,identity FROM live_rejections WHERE blocked_reason IS NOT NULL OR rejection_count>0 \
         UNION SELECT c.kind,c.identity FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE b.status IN (1,3) \
         UNION SELECT kind,identity FROM entity_cursors WHERE pending_delete<>0 OR pending_outbound IS NOT NULL) \
         SELECT kind,CASE \
         WHEN EXISTS(SELECT 1 FROM live_rejections r WHERE r.kind=k.kind AND r.identity=k.identity AND r.blocked_reason IS NOT NULL) THEN 1 \
         WHEN EXISTS(SELECT 1 FROM live_rejections r WHERE r.kind=k.kind AND r.identity=k.identity AND r.rejection_count>0) THEN 2 \
         WHEN EXISTS(SELECT 1 FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE c.kind=k.kind AND c.identity=k.identity AND b.status=3) THEN 3 \
         WHEN EXISTS(SELECT 1 FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE c.kind=k.kind AND c.identity=k.identity AND b.status=1) THEN 4 \
         WHEN EXISTS(SELECT 1 FROM entity_cursors e WHERE e.kind=k.kind AND e.identity=k.identity AND e.pending_delete<>0) THEN 5 \
         ELSE 6 END AS hold,count(*) FROM keys k GROUP BY kind,hold",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let reason = match row.get::<_, i64>(1)? {
            1 => OutboundHold::Stopped,
            2 => OutboundHold::Rejected,
            3 => OutboundHold::Oversized,
            4 => OutboundHold::OutcomeUnknown,
            5 => OutboundHold::DeletionWaiting,
            _ => OutboundHold::EditWaiting,
        };
        out.push(Count {
            family: family(row.get(0)?).ok_or(Error::InvalidData)?,
            reason,
            count: count(row.get(2)?)?,
        });
    }
    // Settings are one entity on the wire; an edit is counted by its key.
    out.push(Count {
        family: Family::Settings,
        reason: OutboundHold::EditWaiting,
        count: count(db.query_row(
            "SELECT count(*) FROM setting_values WHERE pending_intent IS NOT NULL",
            [],
            |r| r.get(0),
        )?)?,
    });
    Ok(())
}

/// Adds counts of one reason and family together, drops zeros and orders
/// the list by reason, then family.
fn settle<F: Copy + Ord, R: Copy + Ord>(
    counts: Vec<Count<F, R>>,
) -> Result<Vec<Count<F, R>>, Error> {
    let mut merged: BTreeMap<(R, F), u64> = BTreeMap::new();
    for c in counts {
        let total = merged.entry((c.reason, c.family)).or_default();
        *total = total.checked_add(c.count).ok_or(Error::InvalidData)?;
    }
    Ok(merged
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|((reason, family), count)| Count {
            family,
            reason,
            count,
        })
        .collect())
}

impl Store<'_, '_> {
    /// Counts the held input in one read transaction. It needs the current
    /// mount token and writes nothing durable.
    pub fn held_input(&self, token: MountToken) -> Result<HeldInput, Error> {
        self.ready(token)?;
        let transaction = self.db.unchecked_transaction()?;
        let (revision, _) = header(&transaction)?;
        let mut inbound = Vec::new();
        let pin_input_unclassified = ledger(&transaction, &mut inbound)?;
        cursors(&transaction, &mut inbound)?;
        let mut held = Vec::new();
        outbound(&transaction, &mut held)?;
        Ok(HeldInput {
            store: token.store(),
            revision: StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
            pin_input_unclassified,
            inbound: settle(inbound)?,
            outbound: settle(held)?,
        })
    }
}
