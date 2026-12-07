//! The import of a browser's bookmarks, one chunk at a time
//! (`ImportBookmarks`, M5, 2026-11-17). The Store lets `plan_import` place
//! each row that the chunk does not skip with the planners of `CreateFolder`
//! and `CreateBookmark`; `Store::execute` writes the rows with the writers of
//! those commands, then each row's imported `source`. Added beside the
//! accepted commands.
use super::*;
use phi_core::bookmarks::import::{ImportBookmarks, ImportStep, plan_import};

/// The rows of a chunk that are written, each with its `source`.
pub(super) struct Plan {
    pub steps: Vec<ImportStep>,
    pub sources: Vec<(phi_core::ids::LocalTabId, i64)>,
}

pub(super) fn plan(
    db: &Connection,
    request: &Request,
    command: &ImportBookmarks,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if let Err(reason) = command.check() {
        return Ok(Err(reason));
    }
    // One ID for each row, skipped or not; all tab families reserve physical
    // IDs, as `CreatePins` checks them.
    let mut ids = Vec::with_capacity(command.rows.len());
    for ordinal in 0..command.rows.len() as u64 {
        let id = phi_core::ids::generate_local_tab_id(request.store, request.operation, ordinal);
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
            [id.as_str()],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(Err(Rejection::InvalidState));
        }
        ids.push(id);
    }
    let snapshot = movement::snapshot(db)?;
    let planned = match plan_import(&snapshot.rows, &snapshot.roots, command, &ids) {
        Ok(planned) => planned,
        Err(reason) => return Ok(Err(reason)),
    };
    // A chunk whose every row is skipped writes nothing but its receipt.
    if planned.is_empty() {
        return Ok(Ok(None));
    }
    let sources = planned
        .iter()
        .map(|(ordinal, step)| (step.id().clone(), command.rows[*ordinal].source))
        .collect();
    Ok(Ok(Some(Planned {
        mutation: Mutation::Import(Box::new(Plan {
            steps: planned.into_iter().map(|(_, step)| step).collect(),
            sources,
        })),
        overwritten: Some(snapshot.max_stamp),
    })))
}

/// Writes each row's imported `source`, which is published with the row.
pub(super) fn apply_sources(
    db: &Connection,
    sources: &[(phi_core::ids::LocalTabId, i64)],
) -> Result<(), Error> {
    for (id, source) in sources {
        if db.execute(
            "UPDATE tab_rows SET source=? WHERE local_id=?",
            params![source, id.as_str()],
        )? != 1
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
