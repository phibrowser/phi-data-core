//! Atomic local pin movement, retaining source evidence without moving a cursor.
use super::*;
use phi_core::pin_identity::Seed;

struct LinkIntent {
    value: String,
    intent: Intents,
    carrier: Option<wire::SettingValue>,
}
pub(in crate::data) struct TransferPlan {
    plan: pins::TransferPlan,
    pub created: Vec<LocalTabId>,
    seeds: BTreeMap<LocalTabId, Option<Seed>>,
    links: BTreeMap<LocalTabId, LinkIntent>,
}
impl TransferPlan {
    pub(in crate::data) fn repair_rows(&self) -> Vec<LocalTabId> {
        self.plan
            .copies
            .iter()
            .flat_map(|c| [c.source.clone(), c.id.clone()])
            .chain(self.plan.removed.iter().cloned())
            .chain(self.plan.placements.iter().map(|p| p.id.clone()))
            .chain(
                self.plan
                    .links
                    .iter()
                    .flat_map(|l| [l.id.clone(), l.partner.clone()]),
            )
            .collect()
    }
    pub(in crate::data) fn repair_claims(
        &self,
        db: &Connection,
    ) -> Result<Vec<phi_core::pin_identity::Key>, Error> {
        let rows = read(db)?;
        let cursors = cursors::read(db)?;
        let mut keys = Vec::new();
        for copy in &self.plan.copies {
            let lineage = cursors::partner_lineage(&rows, &cursors, &copy.source)?;
            if let Some(key) = repair_key(db, &lineage, &copy.owner)? {
                keys.push(key);
            }
        }
        Ok(keys)
    }
}
fn refusal(error: pins::Error) -> Rejection {
    match error {
        pins::Error::SourceNotFound => Rejection::NotFound,
        pins::Error::InactiveOwner => Rejection::WrongOwner,
        pins::Error::InvalidRank => Rejection::InvalidRank,
        _ => Rejection::InvalidState,
    }
}
pub(in crate::data) fn plan_transfer(
    db: &Connection,
    request: &Request,
    command: &pins::TransferRequest,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let (revision, _) = header(db)?;
    let Some((actual, generation)) = scope(db, revision)? else {
        return Ok(Err(Rejection::InvalidState));
    };
    if generation != command.scope_generation {
        return Ok(Err(Rejection::StaleScope));
    }
    let command = &command.transfer;
    let rows = read(db)?;
    let cursor = cursors::read(db)?;
    let Some(row) = rows.iter().find(|r| r.id == command.id) else {
        return Ok(Err(Rejection::NotFound));
    };
    if row.owner != command.source
        || command.source.scope() != actual
        || command.target.scope() != actual
    {
        return Ok(Err(Rejection::WrongOwner));
    }
    if row.dormant {
        return Ok(Err(Rejection::InvalidState));
    }
    if !owner_available(db, &command.source)? || !owner_available(db, &command.target)? {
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
    let unit = match snapshot.transfer_unit(command) {
        Ok(unit) => unit,
        Err(e) => return Ok(Err(refusal(e))),
    };
    let mut ids = Vec::new();
    if command.source != command.target {
        for ordinal in 0..unit.len() {
            let id = phi_core::ids::generate_local_tab_id(
                request.store,
                request.operation,
                ordinal as u64,
            );
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [id.as_str()],
                |r| r.get::<_, bool>(0),
            )? {
                return Ok(Err(Rejection::InvalidState));
            }
            ids.push(id);
        }
    }
    let plan = match pins::plan_transfer(&snapshot, command, &ids) {
        Ok(Some(plan)) => plan,
        Ok(None) => return Ok(Ok(None)),
        Err(e) => return Ok(Err(refusal(e))),
    };
    let mut seeds = BTreeMap::new();
    let choices = choice_reservations::capture(db)?;
    for copy in &plan.copies {
        let source = rows
            .iter()
            .find(|r| r.id == copy.source)
            .ok_or(Error::InvalidData)?;
        let lineage = cursors::partner_lineage(&rows, &cursor, &source.id)?;
        if cursors::reserved(db, &lineage, &copy.owner)?
            || choices.reserves_local(&copy.id, &copy.owner, &source.lineage)
            || repair_key(db, &lineage, &copy.owner)?
                .is_some_and(|key| choices.blocks(&copy.id, &key))
        {
            return Ok(Err(Rejection::InvalidState));
        }
        let seed = cursor
            .iter()
            .find(|c| c.claim.as_ref() == Some(&source.id))
            .and_then(|c| c.seed.clone())
            .or_else(|| source.seed.clone());
        seeds.insert(copy.id.clone(), seed);
    }
    let mut links = BTreeMap::new();
    for link in &plan.links {
        let source_id = |id: &LocalTabId| {
            plan.copies
                .iter()
                .find(|c| &c.id == id)
                .map(|c| c.source.clone())
                .unwrap_or_else(|| id.clone())
        };
        let id = source_id(&link.id);
        let source = rows.iter().find(|r| r.id == id).ok_or(Error::InvalidData)?;
        let previous = cursors::waiting_lineage(source, &cursor).unwrap_or(
            source
                .partner
                .as_ref()
                .map(|id| cursors::partner_lineage(&rows, &cursor, id))
                .transpose()?
                .unwrap_or_default(),
        );
        let value = cursors::partner_lineage(&rows, &cursor, &source_id(&link.partner))?;
        if value != previous {
            let carrier = cursor
                .iter()
                .find(|c| c.claim.as_ref() == Some(&id))
                .and_then(|c| c.carrier.as_ref())
                .and_then(|p| p.split_partner_uuid.clone())
                .or_else(|| {
                    source.seed.as_ref().and_then(|s| {
                        if let Some(wire::EntityKind::PinTab(pin)) = &s.entity().kind {
                            pin.split_partner_uuid.clone()
                        } else {
                            None
                        }
                    })
                });
            links.insert(
                link.id.clone(),
                LinkIntent {
                    value,
                    intent: source.intent.clone(),
                    carrier,
                },
            );
        }
    }
    let needs_stamp = !plan.copies.is_empty()
        || !links.is_empty()
        || plan
            .placements
            .iter()
            .any(|p| p.rank_changed && !p.rank_derived);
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
        mutation: Mutation::TransferPin(Box::new(TransferPlan {
            plan,
            created: ids,
            seeds,
            links,
        })),
        overwritten: needs_stamp.then_some(floor),
    })))
}

pub(in crate::data) enum TransferStage {
    Copy(usize),
    Asset(usize),
    Link(usize),
    Intent(usize),
    Cursor(usize),
    Delete(usize),
    Placement(usize),
}
pub(in crate::data) fn apply_transfer(
    db: &Connection,
    transfer: &TransferPlan,
    stamp: Option<i64>,
    date: LocalTimestamp,
    revision: i64,
    mut after: impl FnMut(TransferStage) -> Result<(), Error>,
) -> Result<(), Error> {
    let old = read(db)?;
    let plan = &transfer.plan;
    for (index, copy) in plan.copies.iter().enumerate() {
        // The admitted schema fixes every column. Copy all source values, then
        // explicitly replace only physical identity/owner/revision/seed. This
        // includes raw dates, local metadata and future registered local fields.
        let statement = db.prepare("SELECT * FROM tab_rows LIMIT 0")?;
        let fields: Vec<_> = statement
            .column_names()
            .into_iter()
            .map(|name| match name {
                "local_id" => ":id".into(),
                "profile_id" => ":profile".into(),
                "space_ref_kind" => ":space_kind".into(),
                "space_id" => ":space".into(),
                "pin_owner_kind" => ":owner_kind".into(),
                "pin_owner_id" => ":owner".into(),
                "revision" => ":revision".into(),
                "pin_projection_seed" => ":seed".into(),
                // A copied member of a wider split names the copied anchor
                // and keeps its slot; any other copy has no membership.
                "split_anchor" => ":anchor".into(),
                "split_slot" => ":slot".into(),
                _ => format!("\"{name}\""),
            })
            .collect();
        let sql = format!(
            "INSERT INTO tab_rows ({}) SELECT {} FROM tab_rows WHERE local_id=:source AND row_kind=3",
            statement
                .column_names()
                .into_iter()
                .map(|n| format!("\"{n}\""))
                .collect::<Vec<_>>()
                .join(","),
            fields.join(",")
        );
        let (owner_kind, owner) = copy.owner.canonical_key();
        let (profile, space_kind, space) = match &copy.owner {
            Owner::App => (None, None, None),
            Owner::Profile(p) => (Some(p.as_str()), None, None),
            Owner::Space {
                profile,
                space: SpaceRef::Default,
            } => (Some(profile.as_str()), Some(0), None),
            Owner::Space {
                profile,
                space: SpaceRef::Space(s),
            } => (Some(profile.as_str()), Some(1), Some(s.as_str())),
        };
        let seed = transfer
            .seeds
            .get(&copy.id)
            .ok_or(Error::InvalidData)?
            .clone()
            .map(PinSeedValue);
        let membership = plan.memberships.iter().find(|m| m.id == copy.id);
        let anchor = membership.map(|m| m.anchor.as_str());
        let slot = membership.map(|m| i64::from(m.slot));
        if db.execute(&sql,rusqlite::named_params!{":id":copy.id.as_str(),":profile":profile,":space_kind":space_kind,":space":space,":owner_kind":i64::from(owner_kind),":owner":owner,":revision":revision,":seed":seed,":anchor":anchor,":slot":slot,":source":copy.source.as_str()})?!=1 {return Err(Error::InvalidData)}
        after(TransferStage::Copy(index))?;
        db.execute("INSERT INTO tab_assets(tab_id,pane,format,bytes,width,height) SELECT ?,pane,format,bytes,width,height FROM tab_assets WHERE tab_id=?",params![copy.id.as_str(),copy.source.as_str()])?;
        after(TransferStage::Asset(index))?;
    }
    for (index, link) in plan.links.iter().enumerate() {
        db.execute(
            "UPDATE tab_rows SET split_partner=?,revision=? WHERE local_id=?",
            params![link.partner.as_str(), revision, link.id.as_str()],
        )?;
        after(TransferStage::Link(index))?;
        if let Some(change) = transfer.links.get(&link.id) {
            let stamp = stamp.ok_or(Error::InvalidData)?;
            let mut intent = change.intent.clone();
            intent
                .edit(
                    Field::SplitPartner,
                    change.value.clone(),
                    stamp,
                    change.carrier.as_ref(),
                )
                .map_err(|_| Error::InvalidData)?;
            db.execute(
                "UPDATE tab_rows SET content_intent=?,updated_at=? WHERE local_id=?",
                params![
                    ContentIntentValue(intent),
                    TimestampValue(date),
                    link.id.as_str()
                ],
            )?;
        }
        cursors::clear_wait(db, &link.id)?;
        after(TransferStage::Intent(index))?;
    }
    for (index, id) in plan.removed.iter().enumerate() {
        let row = old.iter().find(|r| &r.id == id).ok_or(Error::InvalidData)?;
        let wall = date
            .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::Clock)?;
        cursors::delete(
            db,
            row,
            stamp.ok_or(Error::InvalidData)?,
            wall,
            date,
            revision,
        )?;
        after(TransferStage::Cursor(index))?;
        db.execute("DELETE FROM tab_assets WHERE tab_id=?", [id.as_str()])?;
        db.execute(
            "DELETE FROM tab_rows WHERE local_id=? AND row_kind=3",
            [id.as_str()],
        )?;
        after(TransferStage::Delete(index))?;
    }
    for (index, placement) in plan.placements.iter().enumerate() {
        apply_placement(db, placement, stamp.unwrap_or(0), date, revision)?;
        after(TransferStage::Placement(index))?;
    }
    Ok(())
}
