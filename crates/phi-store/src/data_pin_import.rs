//! The import of another browser's pinned entries (`ImportPins`, M5,
//! 2026-11-17). Each listed owner's copies are planned by the core's
//! `pins::plan_create` as `CreatePins` plans them for that owner, against the
//! same snapshot, with the identities that the core mints for the import: a
//! physical ID for each entry, owner and page, and a lineage for each entry
//! and page shared across the owners. `Store::execute` writes each owner's
//! copies with `apply_create`. Added beside the accepted commands.
use super::*;
use phi_core::{bookmarks::import::RowFate, pins::import::ImportPins};

/// Each owner's copies, as the mutation of its `CreatePins`.
pub(in crate::data) struct Plan {
    pub creates: Vec<Mutation>,
    /// The written rows' IDs in answer order.
    pub ids: Vec<LocalTabId>,
}

pub(in crate::data) fn plan(
    db: &Connection,
    request: &Request,
    command: &ImportPins,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if let Err(reason) = command.check() {
        return Ok(Err(reason));
    }
    let (revision, _) = header(db)?;
    let Some((actual, generation)) = scope(db, revision)? else {
        return Ok(Err(Rejection::InvalidState));
    };
    // Each owner as `CreatePins` checks its owner, in list order.
    for owner in &command.owners {
        if generation != owner.scope_generation {
            return Ok(Err(Rejection::StaleScope));
        }
        if actual != owner.owner.scope() {
            return Ok(Err(Rejection::WrongOwner));
        }
        if !owner_available(db, &owner.owner)? {
            return Ok(Err(Rejection::UnavailableOwner));
        }
    }
    let rows = read(db)?;
    let geometry: Vec<_> = rows
        .iter()
        .map(|r| pins::Row {
            id: r.id.clone(),
            lineage: r.lineage.clone(),
            owner: r.owner.clone(),
            dormant: r.dormant,
            index: r.index,
            split_partner: r.partner.clone(),
            split_unit: r.unit.clone(),
            rank: r.rank.clone(),
        })
        .collect();
    let snapshot = pins::Snapshot::new(&geometry, actual).map_err(|_| Error::InvalidData)?;
    let choices = choice_reservations::capture(db)?;
    // Every named row reserves its physical ID and its lineage for its
    // owner, also a skipped entry's and a dropped page's, as `CreatePins`
    // checks its own.
    for (entry, owner, second) in command.rows() {
        let id = phi_core::ids::generate_local_tab_id(
            request.store,
            request.operation,
            command.row_ordinal(entry, owner, second),
        );
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
            [id.as_str()],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(Err(Rejection::InvalidState));
        }
        let lineage = phi_core::ids::generate_pin_lineage(
            request.store,
            request.operation,
            ImportPins::lineage_ordinal(entry, second),
        );
        let owner = &command.owners[owner].owner;
        if cursors::reserved(db, lineage.as_str(), owner)?
            || choices.reserves_local(&id, owner, &lineage)
            || repair_key(
                db,
                &phi_core::pin_identity::local_lineage_key(lineage.as_str()),
                owner,
            )?
            .is_some_and(|key| choices.blocks(&id, &key))
        {
            return Ok(Err(Rejection::InvalidState));
        }
    }
    let mut creates = Vec::new();
    for copies in command.creates() {
        let allocated: Vec<_> = copies
            .rows
            .iter()
            .map(|(entry, second)| {
                (
                    phi_core::ids::generate_local_tab_id(
                        request.store,
                        request.operation,
                        command.row_ordinal(*entry, copies.owner, *second),
                    ),
                    phi_core::ids::generate_pin_lineage(
                        request.store,
                        request.operation,
                        ImportPins::lineage_ordinal(*entry, *second),
                    ),
                )
            })
            .collect();
        match pins::plan_create(&snapshot, &copies.create, &allocated) {
            Ok(plan) => creates.push(Mutation::CreatePins(Box::new(plan))),
            Err(pins::Error::InvalidUrl) => return Ok(Err(Rejection::InvalidUrl)),
            Err(pins::Error::InvalidRank) => return Ok(Err(Rejection::InvalidRank)),
            Err(_) => return Ok(Err(Rejection::InvalidState)),
        }
    }
    // A command whose every entry is skipped writes nothing but its receipt.
    if creates.is_empty() {
        return Ok(Ok(None));
    }
    let floor = rows
        .iter()
        .flat_map(|r| {
            [
                r.stamp,
                r.intent.max_stamp().unwrap_or(0),
                r.rank.as_ref().map_or(0, |v| v.stamp()),
            ]
        })
        .max()
        .unwrap_or(0);
    Ok(Ok(Some(Planned {
        mutation: Mutation::ImportPins(Box::new(Plan {
            creates,
            ids: created(request, command),
        })),
        overwritten: Some(floor),
    })))
}

/// The written rows' IDs in answer order: for each kept entry, for each
/// owner, the first page and the second when it is kept.
fn created(request: &Request, command: &ImportPins) -> Vec<LocalTabId> {
    let fates: Vec<RowFate> = command.fates();
    command
        .rows()
        .into_iter()
        .filter(|(entry, _, second)| {
            !(fates[*entry].skipped || (*second && fates[*entry].second_pane_dropped))
        })
        .map(|(entry, owner, second)| {
            phi_core::ids::generate_local_tab_id(
                request.store,
                request.operation,
                command.row_ordinal(entry, owner, second),
            )
        })
        .collect()
}
