//! Refuse an oversized complete proof before copying large rows or assets.
//! All accounting is read-only; no subset becomes an applied conversion.
use super::*;
use std::cell::Cell;

/// The planner's size-refusal reason, carried by the conversion plan itself
/// (owner decision 2026-10-31). Each planning stage resets it before running and
/// sets it when its budget refuses, so only the final stage's reason remains.
/// It grants no authority, is never encoded and is read only by the follower's
/// wait classification.
#[derive(Clone, Default)]
pub(in crate::data) struct SizeProbe(Cell<bool>);
impl SizeProbe {
    pub fn reset(&self) {
        self.0.set(false);
    }
    pub fn refused(&self) -> bool {
        self.0.get()
    }
    /// Record a size refusal and return the ordinary planner refusal.
    pub fn over(&self) -> Error {
        self.0.set(true);
        blocked()
    }
}
/// Run one planning stage with a fresh reason: a refusal recorded by an earlier
/// fallback stage never labels a later stage's different refusal.
pub(in crate::data) fn staged<T>(
    probe: &SizeProbe,
    stage: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    probe.reset();
    stage()
}
/// [`spend`] that records a refusal on `probe`.
pub(in crate::data) fn spend_for(
    probe: &SizeProbe,
    remaining: &mut usize,
    bytes: usize,
) -> Result<(), Error> {
    *remaining = remaining.checked_sub(bytes).ok_or_else(|| probe.over())?;
    Ok(())
}
/// [`source`] that records a refusal on `probe`.
pub(super) fn source_for(
    probe: &SizeProbe,
    inventory: &Inventory,
    before: &[Vec<u8>],
) -> Result<usize, Error> {
    source(inventory, before).map_err(|error| match error {
        Error::UnsupportedState => probe.over(),
        error => error,
    })
}
pub(super) fn registered(db: &Connection, id: u32, filter: &str) -> Result<usize, Error> {
    let table = crate::schema::data_tables()
        .into_iter()
        .find(|t| t.id == id)
        .ok_or(Error::InvalidData)?;
    let variable = table
        .columns
        .iter()
        .filter(|c| {
            matches!(
                c.kind,
                crate::digest::ValueType::Text | crate::digest::ValueType::Blob
            )
        })
        .map(|c| format!("COALESCE(length(CAST(\"{}\" AS BLOB)),0)", c.name))
        .collect::<Vec<_>>()
        .join("+");
    // Each registered cell includes a column ID and type byte; text/blob
    // values additionally retain at least their original byte length.
    let lower: i64 = db.query_row(
        &format!(
            "SELECT count(*)*?1+COALESCE(sum({variable}),0) FROM {} WHERE {filter}",
            table.name
        ),
        [i64::try_from(table.columns.len() * 5).map_err(invalid)?],
        |r| r.get(0),
    )?;
    let lower = usize::try_from(lower).map_err(|_| blocked())?;
    if lower > wire::MAX_MESSAGE_BYTES {
        return Err(blocked());
    }
    Ok(lower)
}
pub(super) fn capture(db: &Connection) -> Result<(), Error> {
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    spend(&mut remaining, registered(db, 6, "row_kind=3")?)?;
    spend(
        &mut remaining,
        registered(
            db,
            7,
            "tab_id IN(SELECT local_id FROM tab_rows WHERE row_kind=3)",
        )?,
    )
}
pub(super) fn inventory(db: &Connection) -> Result<(), Error> {
    let lower:i64=db.query_row("SELECT COALESCE((SELECT sum(8+length(CAST(local_id AS BLOB))) FROM profiles),0)+COALESCE((SELECT sum(16+length(CAST(local_id AS BLOB))+length(CAST(profile_id AS BLOB))) FROM spaces),0)",[],|r|r.get(0))?;
    if lower < 0 || lower > wire::MAX_MESSAGE_BYTES as i64 {
        return Err(blocked());
    }
    Ok(())
}
/// Whether the conversion source itself is over the 16 MiB budget, by the same
/// read-only lower bounds its capture stages apply before copying anything: Pin
/// rows and assets, the Profile/Space inventory, Pin runtime cursors and
/// mappings, held Pin inputs and individual repair case records. Read-only; for
/// the follower's wait classification only (R-g5-1: a size refusal anywhere in
/// scope planning is classified as `RequestSize` before any coarse observation).
pub(super) fn source_over(db: &Connection) -> Result<bool, Error> {
    let over = |result: Result<(), Error>| match result {
        Ok(()) => Ok(false),
        Err(Error::UnsupportedState) => Ok(true),
        Err(error) => Err(error),
    };
    if over(capture(db))? || over(inventory(db))? {
        return Ok(true);
    }
    for (id, filter) in [(15, "kind=4"), (16, "kind=4"), (13, "1"), (14, "1")] {
        if over(registered(db, id, filter).map(|_| ()))? {
            return Ok(true);
        }
    }
    let held: i64 = db.query_row("SELECT COALESCE(sum(8+length(envelope)),0) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",[],|r|r.get(0))?;
    let case: i64 = db.query_row(
        "SELECT COALESCE(max(length(case_record)),0) FROM pin_identity_repairs",
        [],
        |r| r.get(0),
    )?;
    let max = wire::MAX_MESSAGE_BYTES as i64;
    Ok(held < 0 || held > max || case < 0 || case > max)
}
pub(super) fn source(inventory: &Inventory, before: &[Vec<u8>]) -> Result<usize, Error> {
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    spend(&mut remaining, 16)?;
    for p in &inventory.profiles {
        spend(&mut remaining, 8 + p.as_str().len())?;
    }
    for (s, p) in &inventory.spaces {
        spend(&mut remaining, 16 + s.as_str().len() + p.as_str().len())?;
    }
    for raw in before {
        spend(&mut remaining, 8 + raw.len())?;
    }
    Ok(remaining)
}
pub(super) fn spend(remaining: &mut usize, bytes: usize) -> Result<(), Error> {
    *remaining = remaining.checked_sub(bytes).ok_or_else(blocked)?;
    Ok(())
}
