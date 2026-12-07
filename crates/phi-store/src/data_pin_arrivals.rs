//! Evaluate retained arrivals without releasing a component gate or changing its
//! original rows. No unacknowledged candidate can borrow an established cursor.
use super::*;
use crate::pin_repairs::{
    self, ArrivalDisposition as D, ArrivalHold as H, ArrivalPreview, EvidenceKind,
    PreviewedArrival, Record,
};
use phi_core::{
    pin_identity::{Seed, projection as p},
    projection,
};

fn equivalent(a: &Seed, b: &Seed) -> Result<bool, Error> {
    let compare = |s: &Seed| {
        projection::comparison(
            s.payload(),
            projection::Kind::Pin,
            projection::Encoding {
                source: projection::Source::Core,
                version: 1,
            },
        )
        .map_err(|_| Error::InvalidData)
    };
    Ok(compare(a)? == compare(b)?)
}

pub(in crate::data) fn preview(db: &Connection, record: &Record) -> Result<ArrivalPreview, Error> {
    let (revision, _) = header(db)?;
    let generation = crate::data::pin_scope::physical_repair::capture(db, record)?
        .scope
        .generation;
    // Revalidate every source image/reservation in this same read snapshot.
    super::super::repairs::load(db, revision)?;
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let incoming_evidence: BTreeMap<_, _> = record
        .evidence()
        .iter()
        .filter(|e| e.kind == EvidenceKind::IncomingPayload)
        .map(|e| (e.key.as_slice(), e.bytes.as_slice()))
        .collect();
    let mut grouped = BTreeMap::new();
    for arrival in record.component().pins.iter().flat_map(|p| &p.arrivals) {
        grouped
            .entry(arrival.key.encode())
            .or_insert_with(Vec::new)
            .push(arrival.clone());
    }
    let mut previews = Vec::new();
    for (identity, mut arrivals) in grouped {
        arrivals.sort_by(|a, b| {
            pin_repairs::arrival_key(a)
                .cmp(&pin_repairs::arrival_key(b))
                .then_with(|| a.signature.parts().cmp(&b.signature.parts()))
        });
        // Several candidates can retain the same arrival. Its evidence key,
        // not the presentation spelling of an equivalent signature, is unique.
        arrivals.dedup_by(|a, b| pin_repairs::arrival_key(a) == pin_repairs::arrival_key(b));
        let payloads = arrivals
            .iter()
            .map(|a| {
                let key = pin_repairs::arrival_key(a);
                let bytes = incoming_evidence
                    .get(key.as_slice())
                    .ok_or(Error::InvalidData)?;
                Seed::new(bytes.to_vec()).map_err(|_| Error::InvalidData)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Record validation binds one exact payload to each key/ID/version;
        // duplicates from several component members were removed above. The
        // whole identity stays pending if its retained server IDs disagree.
        let mut hold = arrivals
            .iter()
            .any(|a| a.server_id != arrivals[0].server_id)
            .then_some(H::ServerAssociationChanged);
        let cursor = cursors.iter().find(|c| c.key == arrivals[0].key);
        let claim = cursor.and_then(|c| c.claim.as_ref());
        type History = (Option<String>, i64, Option<Vec<u8>>);
        let history: Option<History> = db.query_row(
            "SELECT server_id,server_version,server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
            [&identity], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        ).optional()?;
        let established = history.as_ref().filter(|(id, version, bytes)| {
            id.as_ref().is_some_and(|s| !s.is_empty()) && *version > 0 && bytes.is_some()
        });
        if claim.is_none() || established.is_none() {
            hold.get_or_insert(H::UnestablishedIdentity);
        }
        let row = claim.and_then(|id| rows.iter().find(|r| &r.id == id));
        if let Some((id, version, bytes)) = established {
            if id.as_deref() != Some(arrivals[0].server_id.as_str()) {
                hold = Some(H::ServerAssociationChanged);
            } else {
                let baseline = Seed::new(bytes.clone().ok_or(Error::InvalidData)?)
                    .map_err(|_| Error::InvalidData)?;
                for (arrival, payload) in arrivals.iter().zip(&payloads) {
                    if arrival.version.get() == *version && !equivalent(&baseline, payload)? {
                        hold = Some(H::ContradictoryVersion);
                    }
                }
            }
        }
        let maximum = arrivals
            .iter()
            .map(|a| a.version.get())
            .max()
            .ok_or(Error::InvalidData)?;
        for (arrival, incoming) in arrivals.into_iter().zip(payloads) {
            let disposition = if let Some(reason) = hold {
                D::Retained(reason)
            } else if arrival.version.get() < maximum
                || established.is_some_and(|(_, version, _)| arrival.version.get() < *version)
            {
                D::Superseded
            } else {
                let row = row.ok_or(Error::InvalidData)?;
                let cursor = cursor.ok_or(Error::InvalidData)?;
                // Unsupported payloads remain evidence, including invalid rank
                // or URL. They cannot become a new reconciled baseline.
                if cursors::payload(incoming.payload(), incoming.key()).is_err() {
                    D::Retained(H::UnsupportedPayload)
                } else {
                    match project(db, &rows, &cursors, row, cursor) {
                        Ok(local) => match p::merge_arrival(&local, &incoming) {
                            Ok(result) => D::Merge {
                                row: row.id.clone(),
                                row_revision: StoreRevision::new(row.revision)
                                    .map_err(|_| Error::InvalidData)?,
                                result: Box::new(result),
                            },
                            Err(_) => D::Retained(H::UnsupportedPayload),
                        },
                        Err(Error::UnsupportedState) => D::Retained(H::UnprojectableLocal),
                        Err(error) => return Err(error),
                    }
                }
            };
            previews.push(PreviewedArrival {
                arrival,
                disposition,
            });
        }
    }
    previews.sort_by_key(|p| pin_repairs::arrival_key(&p.arrival));
    Ok(ArrivalPreview {
        case: record.case(),
        evidence_digest: record.digest(),
        view: StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
        generation,
        arrivals: previews,
    })
}

pub(super) fn project(
    db: &Connection,
    rows: &[Row],
    cursors: &[cursors::Cursor],
    row: &Row,
    cursor: &cursors::Cursor,
) -> Result<Seed, Error> {
    let baseline = cursor.seed.as_ref().ok_or(Error::UnsupportedState)?;
    if baseline.awaiting_partner() && row.partner.is_some() {
        return Err(Error::UnsupportedState);
    }
    let partner = row
        .partner
        .as_ref()
        .map(|id| {
            if let Some(c) = cursors.iter().find(|c| c.claim.as_ref() == Some(id)) {
                return Ok(c.key.clone());
            }
            let r = rows
                .iter()
                .find(|r| &r.id == id)
                .ok_or(Error::InvalidData)?;
            repair_key(db, &cursors::partner_lineage(rows, cursors, id)?, &r.owner)?
                .ok_or(Error::UnsupportedState)
        })
        .transpose()?;
    project_resolved(db, row, cursor, partner.as_ref())
}

/// The caller resolves physical partners in the same immutable account view.
pub(super) fn project_resolved(
    db: &Connection,
    row: &Row,
    cursor: &cursors::Cursor,
    partner: Option<&phi_core::pin_identity::Key>,
) -> Result<Seed, Error> {
    let baseline = cursor.seed.as_ref().ok_or(Error::UnsupportedState)?;
    project_local(db, row, &cursor.key, Some(baseline), partner)
}

pub(super) fn project_local(
    db: &Connection,
    row: &Row,
    key: &phi_core::pin_identity::Key,
    baseline: Option<&Seed>,
    partner: Option<&phi_core::pin_identity::Key>,
) -> Result<Seed, Error> {
    if baseline.is_some_and(Seed::awaiting_partner) && row.partner.is_some() {
        return Err(Error::UnsupportedState);
    }
    let rank = row.rank.as_ref().ok_or(Error::UnsupportedState)?;
    let (source, created, layout): (i64, TimestampValue, Option<String>) = db.query_row(
        "SELECT source,created_at,layout FROM tab_rows WHERE local_id=?",
        [row.id.as_str()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let panes = unit_lineages(db, row)?;
    p::project(
        key,
        p::Local {
            title: &row.content.title,
            url: &row.content.url,
            partner: if baseline.is_some_and(Seed::awaiting_partner) {
                p::Partner::AwaitingLocal
            } else {
                p::Partner::Resolved(partner)
            },
            rank,
            // PinKind.project uses Int32(truncatingIfNeeded: local.source).
            source: source as i32,
            created_at_ms: created
                .0
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .map_err(|_| Error::UnsupportedState)?,
            intents: &row.intent,
            panes: &panes,
            layout: layout.as_deref(),
        },
        baseline,
        None,
    )
    .map_err(|_| Error::UnsupportedState)
}

/// The wire lineages of the members of a row's split of three or four panes,
/// in pane order (wider splits slice 6): each member's claimed identity, else
/// its normalized local lineage. Empty for a row in no such split.
pub(in crate::data) fn unit_lineages(db: &Connection, row: &Row) -> Result<Vec<String>, Error> {
    let Some((anchor, _)) = &row.unit else {
        return Ok(Vec::new());
    };
    let mut q = db.prepare("SELECT t.pin_lineage,c.identity FROM tab_rows t LEFT JOIN entity_cursors c ON c.kind=4 AND c.local_claim=t.local_id WHERE t.row_kind=3 AND t.split_anchor=? ORDER BY t.split_slot")?;
    let rows = q.query_map([anchor.as_str()], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
    })?;
    let mut out = Vec::new();
    for member in rows {
        let (lineage, identity) = member?;
        out.push(match identity {
            Some(identity) => phi_core::pin_identity::local_lineage_key(
                phi_core::pin_identity::Key::decode(&identity)
                    .map_err(|_| Error::InvalidData)?
                    .lineage(),
            ),
            None => phi_core::pin_identity::local_lineage_key(
                std::str::from_utf8(&lineage).map_err(|_| Error::InvalidData)?,
            ),
        });
    }
    Ok(out)
}
