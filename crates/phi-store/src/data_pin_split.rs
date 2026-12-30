//! Atomic pairing/reassignment/unpairing of complete local pin components,
//! and the forming, widening, shrinking, reordering and dissolving of splits of
//! three or four panes. A change of a published partner takes a stamp and
//! split intent; a change of membership, slot or layout alone is local.
use super::*;

struct Change {
    binding: pins::SplitBinding,
    layout: Option<String>,
    wire_value: Option<String>,
    /// Slice 6 (the wire of Mac 461fd42d): the member list and orientation
    /// this change publishes, when they differ from what the row states now.
    panes_value: Option<String>,
    layout_value: Option<String>,
    /// The row leaves every split: its orientation intent is dropped and the
    /// baseline's value re-emitted, as the Mac does for a Pin in no split.
    drop_layout: bool,
    /// The row does not stay in its split: that split's icon goes.
    drop_split_icon: bool,
    intent: Intents,
    carrier: Option<wire::SettingValue>,
}
pub(in crate::data) struct SplitPlan {
    changes: Vec<Change>,
}
impl SplitPlan {
    pub(in crate::data) fn repair_rows(&self) -> Vec<LocalTabId> {
        self.changes
            .iter()
            .flat_map(|change| {
                std::iter::once(change.binding.id.clone()).chain(change.binding.partner.clone())
            })
            .collect()
    }
}

pub(in crate::data) fn plan_split(
    db: &Connection,
    command: &pins::SetPinSplit,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let (revision, _) = header(db)?;
    let Some((actual, generation)) = scope(db, revision)? else {
        return Ok(Err(Rejection::InvalidState));
    };
    if generation != command.scope_generation {
        return Ok(Err(Rejection::StaleScope));
    }
    if command.owner.scope() != actual {
        return Ok(Err(Rejection::WrongOwner));
    }
    let rows = read(db)?;
    for id in std::iter::once(&command.id)
        .chain(command.partner.iter())
        .chain(command.panes.iter())
    {
        let Some(row) = rows.iter().find(|r| &r.id == id) else {
            return Ok(Err(Rejection::NotFound));
        };
        if row.owner != command.owner {
            return Ok(Err(Rejection::WrongOwner));
        }
        if row.dormant {
            return Ok(Err(Rejection::InvalidState));
        }
    }
    if !owner_available(db, &command.owner)? {
        return Ok(Err(Rejection::UnavailableOwner));
    }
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
    let bindings = match pins::plan_split(&snapshot, command) {
        Ok(b) => b,
        Err(_) => return Ok(Err(Rejection::InvalidState)),
    };
    let cursor = cursors::read(db)?;
    let layout_of = |id: &LocalTabId| -> Result<Option<String>, Error> {
        Ok(db.query_row(
            "SELECT layout FROM tab_rows WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )?)
    };
    // The member lineages of every requested unit, in slot order.
    let mut units: BTreeMap<LocalTabId, Vec<(u8, LocalTabId)>> = BTreeMap::new();
    for binding in &bindings {
        if let Some((anchor, slot)) = &binding.unit {
            units
                .entry(anchor.clone())
                .or_default()
                .push((*slot, binding.id.clone()));
        }
    }
    let mut unit_text = BTreeMap::new();
    for (anchor, mut members) in units {
        members.sort();
        let lineages = members
            .iter()
            .map(|(_, id)| cursors::partner_lineage(&rows, &cursor, id))
            .collect::<Result<Vec<_>, _>>()?;
        unit_text.insert(
            anchor,
            phi_core::split_wire::encode_pane_lineages(&lineages),
        );
    }
    let mut changes = Vec::new();
    for binding in bindings {
        let row = rows
            .iter()
            .find(|r| r.id == binding.id)
            .ok_or(Error::InvalidData)?;
        let old_layout = layout_of(&row.id)?;
        // A solo's layout is cleared; a pair member keeps its own under
        // `Keep`; every member of a wider split takes one layout.
        let layout = match &binding.layout {
            pins::BindingLayout::Cleared => None,
            pins::BindingLayout::Own => old_layout.clone(),
            pins::BindingLayout::Of(id) => layout_of(id)?,
            pins::BindingLayout::Set(layout) => Some(layout.clone()),
        };
        let waiting = cursors::waiting_lineage(row, &cursor);
        let lineage = |id: &LocalTabId| cursors::partner_lineage(&rows, &cursor, id);
        let previous = waiting.clone().unwrap_or(
            row.partner
                .as_ref()
                .map(lineage)
                .transpose()?
                .unwrap_or_default(),
        );
        let next = binding
            .partner
            .as_ref()
            .map(lineage)
            .transpose()?
            .unwrap_or_default();
        let carrier = cursor
            .iter()
            .find(|c| c.claim.as_ref() == Some(&row.id))
            .and_then(|c| c.carrier.as_ref())
            .and_then(|p| p.split_partner_uuid.clone())
            .or_else(|| {
                row.seed.as_ref().and_then(|s| match &s.entity().kind {
                    Some(wire::EntityKind::PinTab(p)) => p.split_partner_uuid.clone(),
                    _ => None,
                })
            });
        // What the row states now for the two split fields: its intent, else
        // its retained baseline (claimed cursor or row seed).
        let stated = |field: Field| -> Option<wire::SettingValue> {
            row.intent.get(field).cloned().or_else(|| {
                let base = cursor
                    .iter()
                    .find(|c| c.claim.as_ref() == Some(&row.id))
                    .and_then(|c| c.carrier.clone())
                    .or_else(|| {
                        row.seed.as_ref().and_then(|s| match &s.entity().kind {
                            Some(wire::EntityKind::PinTab(p)) => Some(p.clone()),
                            _ => None,
                        })
                    })?;
                match field {
                    Field::SplitPanes => base.split_pane_uuids,
                    _ => base.split_layout,
                }
            })
        };
        let differs = |field: Field, wanted: &str| {
            let stated = stated(field);
            (stated.as_ref().map_or("", wire::SettingValue::str) != wanted
                && (stated.is_some() || !wanted.is_empty()))
            .then(|| wanted.to_owned())
        };
        let panes_text = binding
            .unit
            .as_ref()
            .and_then(|(anchor, _)| unit_text.get(anchor).cloned())
            .unwrap_or_default();
        let in_split = binding.partner.is_some() || binding.unit.is_some();
        let layout_value = in_split
            .then(|| {
                let wanted = phi_core::split_wire::wire_layout(layout.as_deref());
                // Slice S6j5: a half whose published partner changes to a new
                // one states its layout even when it is the default (`""`),
                // so that the anchor's copy decides the pair on every device;
                // before, a half that never had a layout published no field,
                // and the receiver kept its own. Completing a wait (the same
                // logical partner) states nothing new.
                if binding.partner.is_some()
                    && next != previous
                    && stated(Field::SplitLayout).is_none()
                {
                    Some(wanted.to_owned())
                } else {
                    differs(Field::SplitLayout, wanted)
                }
            })
            .flatten();
        let panes_value = differs(Field::SplitPanes, &panes_text);
        // A member whose own place is unchanged still states its unit's new
        // list when another member moved (slice 6).
        if binding.partner == row.partner
            && binding.unit == row.unit
            && layout == old_layout
            && waiting.is_none()
            && panes_value.is_none()
        {
            continue;
        }
        changes.push(Change {
            panes_value,
            layout_value,
            drop_layout: !in_split && row.intent.get(Field::SplitLayout).is_some(),
            drop_split_icon: !in_split
                || match (&row.partner, &binding.partner) {
                    (Some(old), Some(new)) => old != new,
                    (None, _) => row.unit.is_none(),
                    (Some(_), None) => false,
                },
            binding,
            layout,
            wire_value: (next != previous).then_some(next),
            intent: row.intent.clone(),
            carrier,
        });
    }
    if changes.is_empty() {
        return Ok(Ok(None));
    }
    let needs_stamp = changes
        .iter()
        .any(|r| r.wire_value.is_some() || r.panes_value.is_some() || r.layout_value.is_some());
    let floor = rows
        .iter()
        .flat_map(|r| {
            [
                r.stamp,
                r.intent.max_stamp().unwrap_or(0),
                r.rank.as_ref().map_or(0, |r| r.stamp()),
                r.seed
                    .as_ref()
                    .and_then(|s| phi_core::projection::logical_max(s.entity()))
                    .unwrap_or(0),
            ]
        })
        .chain(cursor.iter().map(|c| c.high))
        .max()
        .unwrap_or(0);
    Ok(Ok(Some(Planned {
        mutation: Mutation::SetPinSplit(Box::new(SplitPlan { changes })),
        overwritten: needs_stamp.then_some(floor),
    })))
}

pub(in crate::data) enum SplitStage {
    Row(usize),
    Intent(usize),
}
pub(in crate::data) fn apply_split(
    db: &Connection,
    plan: &SplitPlan,
    stamp: Option<i64>,
    date: LocalTimestamp,
    revision: i64,
    mut after: impl FnMut(SplitStage) -> Result<(), Error>,
) -> Result<(), Error> {
    if stamp.is_some()
        != plan
            .changes
            .iter()
            .any(|c| c.wire_value.is_some() || c.panes_value.is_some() || c.layout_value.is_some())
    {
        return Err(Error::InvalidData);
    }
    // Every changed membership is cleared first, so the slot index never sees
    // two rows in one slot while panes are reordered or units re-formed.
    for change in &plan.changes {
        db.execute(
            "UPDATE tab_rows SET split_anchor=NULL,split_slot=NULL WHERE local_id=? AND split_anchor IS NOT NULL",
            [change.binding.id.as_str()],
        )?;
    }
    for (index, change) in plan.changes.iter().enumerate() {
        let (anchor, slot) = match &change.binding.unit {
            Some((anchor, slot)) => (Some(anchor.as_str()), Some(i64::from(*slot))),
            None => (None, None),
        };
        db.execute(
            "UPDATE tab_rows SET split_partner=?,split_anchor=?,split_slot=?,layout=?,updated_at=?,revision=? WHERE local_id=?",
            params![
                change.binding.partner.as_ref().map(LocalTabId::as_str),
                anchor,
                slot,
                change.layout,
                TimestampValue(date),
                revision,
                change.binding.id.as_str()
            ],
        )?;
        if change.drop_split_icon {
            row_icons::clear_split(db, &change.binding.id)?;
        }
        after(SplitStage::Row(index))?;
        let mut intent = change.intent.clone();
        let mut written = false;
        if let Some(value) = &change.wire_value {
            intent
                .edit(
                    Field::SplitPartner,
                    value.clone(),
                    stamp.ok_or(Error::InvalidData)?,
                    change.carrier.as_ref(),
                )
                .map_err(|_| Error::InvalidData)?;
            written = true;
        }
        // Slice 6: the member list and orientation intents. The projection
        // carries the latest server payload's unknown fields into them.
        for (field, value) in [
            (Field::SplitPanes, &change.panes_value),
            (Field::SplitLayout, &change.layout_value),
        ] {
            if let Some(value) = value {
                intent
                    .edit(field, value.clone(), stamp.ok_or(Error::InvalidData)?, None)
                    .map_err(|_| Error::InvalidData)?;
                written = true;
            }
        }
        if change.drop_layout {
            intent.remove(Field::SplitLayout);
            written = true;
        }
        if written {
            db.execute(
                "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
                params![ContentIntentValue(intent), change.binding.id.as_str()],
            )?;
        }
        cursors::clear_wait(db, &change.binding.id)?;
        after(SplitStage::Intent(index))?;
    }
    Ok(())
}
