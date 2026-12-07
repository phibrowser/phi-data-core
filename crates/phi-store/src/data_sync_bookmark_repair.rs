//! Freeze the reviewed location projection once after physical survivor lifting.
use super::*;

#[derive(Clone, Copy)]
pub(in super::super) struct Clock {
    pub wall: i64,
    pub offset: i64,
    pub high: i64,
}
pub(super) fn apply(
    db: &Connection,
    plans: &PagePlan<'_>,
    new_yields: &BTreeSet<BookmarkUuid>,
    owners: &state::Owners,
    clock: Clock,
    revision: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<Option<i64>, Error> {
    let (plan, forest) = (plans.logical, plans.physical);
    let by_id: BTreeMap<_, _> = forest.rows.iter().map(|r| (&r.tree.id, r)).collect();
    let by_identity: BTreeMap<_, _> = forest
        .rows
        .iter()
        .filter_map(|r| r.identity.as_ref().map(|id| (id, r)))
        .collect();
    let mut changed = forest.lifted.clone();
    for id in plan.lifted.iter().chain(new_yields) {
        if let Some(row) = by_identity.get(id) {
            changed.insert(row.tree.id.clone());
        }
    }
    let mut high = None;
    for local in changed {
        let row = by_id.get(&local).ok_or(Error::InvalidData)?;
        let (raw, saved): (Option<TimestampValue>, Option<i64>) = db.query_row(
            "SELECT location_edited_at,location_stamp FROM tab_rows WHERE local_id=?",
            [local.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let fresh = forest.location_repairs.contains(&local);
        let raw = if fresh {
            Some(TimestampValue(LocalTimestamp::from_unix_milliseconds(
                clock.wall,
            )))
        } else {
            raw
        };
        let baseline: Option<Vec<u8>> = if let Some(id) = &row.identity {
            db.query_row(
                "SELECT reconciled_payload FROM entity_cursors WHERE kind=3 AND identity=?",
                [id.as_bytes()],
                |r| r.get(0),
            )?
        } else {
            None
        };
        let base = baseline
            .as_deref()
            .map(|b| decoded(b, row.identity.as_ref().ok_or(Error::InvalidData)?))
            .transpose()?;
        let parent = row
            .tree
            .parent
            .as_ref()
            .and_then(|p| by_id.get(p))
            .ok_or(Error::InvalidData)?;
        let same = base.as_ref().is_some_and(|b| match &parent.identity {
            Some(id) => value(&b.parent_uuid).str() == id.as_str(),
            None => {
                parent.tree.parent.is_none()
                    && value(&b.parent_uuid).str().is_empty()
                    && state::space_id(&row.tree.owner.space)
                        .ok()
                        .and_then(|s| owners.forward.get(&s))
                        .is_some_and(|owner| value(&b.space_uuid).str() == owner.as_str())
            }
        });
        let stamp = if same {
            merge::bookmark_location_stamp(base.as_ref().ok_or(Error::InvalidData)?)
        } else if let Some(raw) = raw {
            let wall = raw
                .0
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .map_err(|_| Error::Clock)?;
            let floor = base
                .as_ref()
                .map_or(clock.high, merge::bookmark_location_stamp);
            let derived =
                phi_core::clock::edit_stamp(phi_core::clock::corrected(wall, clock.offset), floor);
            // A previously accepted Core intent may already exceed its raw
            // wall time due to another observed clock. Never move it backwards.
            if base.is_some() && !fresh {
                derived.max(saved.unwrap_or(i64::MIN))
            } else {
                derived
            }
        } else if base.is_some() {
            phi_core::clock::edit_stamp(
                phi_core::clock::corrected(clock.wall, clock.offset),
                clock.high,
            )
        } else {
            0
        };
        db.execute("UPDATE tab_rows SET location_stamp=?,location_edited_at=CASE WHEN ? THEN ? ELSE location_edited_at END,updated_at=CASE WHEN ? THEN ? ELSE updated_at END,revision=? WHERE local_id=?",params![stamp,fresh,raw,fresh,raw,revision,local.as_str()])?;
        if row.identity.is_some() {
            bookmark_projection::refresh(db, local.as_str())?;
        }
        high = Some(high.map_or(stamp, |old: i64| old.max(stamp)));
        after()?;
    }
    Ok(high)
}
