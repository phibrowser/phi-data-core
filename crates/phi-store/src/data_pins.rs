//! Stable-scope local pin transactions. Conversion and repair remain fenced.
#[path = "data_pin_arrivals.rs"]
mod arrivals;
#[path = "data_pin_landing.rs"]
mod page;
pub(super) use page::deletions::validate_receipt as validate_deletion_receipt;

pub(super) fn has_deletion_origin(db: &Connection, identity: &[u8]) -> Result<bool, Error> {
    let key = phi_core::pin_identity::Key::decode(identity).map_err(|_| Error::InvalidData)?;
    Ok(page::deletions::origin(db, &key)?.is_some())
}
pub(super) use page::coherent_link;
pub(super) use page::expiry;
pub(super) use page::plan_repairs as plan_page_repairs;
pub(super) use page::remote_row;
#[cfg(test)]
pub(super) use page::same_but_place;
pub(super) use page::{Incoming as PageIncoming, apply as land_page};
pub(super) use page::{dead_lineage, dormant};
pub(super) use page::{finish_matches as finish_page_matches, form_b_bindings, validate_matches};
pub(super) use page::{
    land_preceding, land_source_deaths, land_source_echoes, land_source_partners,
    land_source_rejections, land_source_revivals,
};
#[cfg(test)]
pub(super) use page::{partner_tags, tag_record};
pub(super) use page::{plan_revocations, revoke_yielded};
#[path = "data_pin_cursors.rs"]
mod cursors;
pub(super) use cursors::owner as wire_owner;
pub(super) use cursors::payload as validate_payload;
#[path = "data_pin_choice_reservations.rs"]
pub(super) mod choice_reservations;
#[path = "data_pin_ended_backups.rs"]
pub(super) mod ended_backups;
#[path = "data_pin_guest.rs"]
pub(super) mod guest;
#[path = "data_pin_import.rs"]
pub(super) mod import;
#[path = "data_pin_kept_backups.rs"]
pub(super) mod kept_backups;
#[path = "data_pin_kept_deaths.rs"]
pub(super) mod kept_deaths;
#[path = "data_pin_late_deaths.rs"]
pub(super) mod late_deaths;
#[path = "data_pin_local_deletion.rs"]
pub(super) mod local_deletion;
#[path = "data_pin_publication.rs"]
pub(super) mod publication;
#[path = "data_pin_retained.rs"]
pub(super) mod retained;
#[path = "data_pin_retired_history.rs"]
pub(super) mod retired_history;
#[path = "data_pin_split.rs"]
mod split;
#[path = "data_pin_transfer.rs"]
mod transfer;
use super::*;
use crate::values::{ContentIntentValue, PinSeedValue, RankValue};
pub(super) use arrivals::preview;
#[path = "data_pin_application.rs"]
mod application;
pub(super) use application::{
    ApplicationPlan, ApplicationStage, Sides, apply_repair, build_settlement, finish_repair,
    finish_settlement, finish_unit, finish_unit_member, kept_copies_present, kept_members_pending,
    kept_partner_pending, landed_source, occupancy, place_unit, plan_application,
};
use phi_core::{
    ids::{Generation, LocalTabId, PinLineage},
    local_intent::{Field, Intents},
    pins::{self, Content, Owner, Scope},
};
pub(super) use split::{SplitPlan, SplitStage, apply_split, plan_split};
use std::collections::{BTreeMap, BTreeSet};
pub(super) use transfer::{TransferPlan, TransferStage, apply_transfer, plan_transfer};

struct Row {
    id: LocalTabId,
    lineage: PinLineage,
    index: i64,
    rank: Option<phi_core::rank::StoredRank>,
    owner: Owner,
    dormant: bool,
    partner: Option<LocalTabId>,
    /// Membership in a split of three or four panes: anchor and pane slot.
    unit: Option<(LocalTabId, u8)>,
    content: Content,
    /// Legacy title/URL aggregate, independent of accepted split intent.
    stamp: i64,
    intent: Intents,
    revision: i64,
    seed: Option<phi_core::pin_identity::Seed>,
}
pub(super) struct Plan {
    id: LocalTabId,
    edit: pins::EditPlan,
    title_changed: bool,
    url_changed: bool,
    intent: Intents,
    carrier: Option<wire::PinTabEntity>,
}
impl Plan {
    pub(super) fn repair_rows(&self) -> Vec<LocalTabId> {
        vec![self.id.clone()]
    }
}
pub(super) fn repair_key(
    db: &Connection,
    lineage: &str,
    owner: &Owner,
) -> Result<Option<phi_core::pin_identity::Key>, Error> {
    cursors::owner(db, owner)?
        .map(|owner| {
            phi_core::pin_identity::Key::new(lineage.into(), owner).map_err(|_| Error::InvalidData)
        })
        .transpose()
}
pub(super) fn repair_identities(
    db: &Connection,
) -> Result<Vec<(LocalTabId, phi_core::pin_identity::Key)>, Error> {
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let mut identities = Vec::new();
    for row in &rows {
        let key = if let Some(cursor) = cursors.iter().find(|c| c.claim.as_ref() == Some(&row.id)) {
            Some(cursor.key.clone())
        } else {
            let lineage = cursors::partner_lineage(&rows, &cursors, &row.id)?;
            repair_key(db, &lineage, &row.owner)?
        };
        if let Some(key) = key {
            identities.push((row.id.clone(), key));
        }
    }
    Ok(identities)
}
pub(super) fn repair_reserved_keys(
    db: &Connection,
) -> Result<Vec<phi_core::pin_identity::Key>, Error> {
    let mut keys: Vec<_> = repair_identities(db)?
        .into_iter()
        .map(|(_, key)| key)
        .collect();
    keys.extend(cursors::read(db)?.into_iter().map(|c| c.key));
    keys.extend(choice_reservations::capture(db)?.keys().cloned());
    Ok(keys)
}
fn scope(db: &Connection, revision: i64) -> Result<Option<(Scope, Generation)>, Error> {
    type Fields = (i64, i64, i64, i64, Option<Vec<u8>>, Option<Vec<u8>>);
    let fields:Option<Fields>=db.query_row("SELECT actual_pin_scope,desired_pin_scope,scope_generation,desired_revision,default_space_uuid,pending_scope_operation FROM data_settings WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
    let Some((actual, desired, generation, desired_revision, _default_role, pending)) = fields
    else {
        return Ok(None);
    };
    if desired_revision > revision {
        return Err(Error::InvalidData);
    }
    if desired != actual || pending.is_some() {
        return Err(Error::UnsupportedState);
    }
    let scope = match actual {
        0 => Scope::App,
        1 => Scope::Profile,
        2 => Scope::Space,
        _ => return Err(Error::InvalidData),
    };
    Ok(Some((
        scope,
        Generation::new(generation).map_err(|_| Error::InvalidData)?,
    )))
}
fn read(db: &Connection) -> Result<Vec<Row>, Error> {
    let mut query=db.prepare("SELECT local_id,profile_id,space_ref_kind,space_id,pin_owner_kind,pin_owner_id,pin_lineage,pin_dormant,split_partner,title,url,needs_metadata,content_stamp,content_intent,revision,parent_id,sync_uuid,local_index,rank,pin_projection_seed,split_anchor,split_slot FROM tab_rows WHERE row_kind=3")?;
    let mut results = query.query([])?;
    let mut rows = Vec::new();
    while let Some(row) = results.next()? {
        let id = LocalTabId::new(row.get(0)?).map_err(|_| Error::InvalidData)?;
        let profile = row
            .get::<_, Option<String>>(1)?
            .map(LocalProfileId::new)
            .transpose()
            .map_err(|_| Error::InvalidData)?;
        let space_kind: Option<i64> = row.get(2)?;
        let space_id: Option<String> = row.get(3)?;
        let owner_id: String = row.get(5)?;
        let owner = match (row.get::<_, i64>(4)?, profile, space_kind, space_id) {
            (0, None, None, None) if owner_id.is_empty() => Owner::App,
            (1, Some(profile), None, None) if owner_id == profile.as_str() => {
                Owner::Profile(profile)
            }
            (2, Some(profile), Some(0), None) if owner_id == "default-space" => Owner::Space {
                profile,
                space: SpaceRef::Default,
            },
            (2, Some(profile), Some(1), Some(space)) if owner_id == space => Owner::Space {
                profile,
                space: SpaceRef::Space(LocalSpaceId::new(space).map_err(|_| Error::InvalidData)?),
            },
            _ => return Err(Error::InvalidData),
        };
        let lineage =
            PinLineage::from_utf8(&row.get::<_, Vec<u8>>(6)?).map_err(|_| Error::InvalidData)?;
        if row.get::<_, Option<String>>(15)?.is_some()
            || row.get::<_, Option<Vec<u8>>>(16)?.is_some()
        {
            return Err(Error::InvalidData);
        }
        rows.push(Row {
            id,
            lineage,
            index: row.get(17)?,
            rank: row.get::<_, Option<RankValue>>(18)?.map(|v| v.0),
            owner,
            dormant: row.get(7)?,
            partner: row
                .get::<_, Option<String>>(8)?
                .map(LocalTabId::new)
                .transpose()
                .map_err(|_| Error::InvalidData)?,
            unit: match (
                row.get::<_, Option<String>>(20)?,
                row.get::<_, Option<i64>>(21)?,
            ) {
                (None, None) => None,
                // The slot range is the CHECK's and admission's; a value
                // that does not fit a slot at all is invalid data.
                (Some(anchor), Some(slot)) => Some((
                    LocalTabId::new(anchor).map_err(|_| Error::InvalidData)?,
                    u8::try_from(slot).map_err(|_| Error::InvalidData)?,
                )),
                _ => return Err(Error::InvalidData),
            },
            content: Content {
                title: row.get(9)?,
                url: row.get(10)?,
                needs_metadata: row.get(11)?,
            },
            stamp: row.get::<_, Option<i64>>(12)?.unwrap_or(0),
            intent: row
                .get::<_, Option<ContentIntentValue>>(13)?
                .map(|v| v.0)
                .unwrap_or_default(),
            revision: row.get(14)?,
            seed: row.get::<_, Option<PinSeedValue>>(19)?.map(|v| v.0),
        });
    }
    let cursors = cursors::read(db)?;
    for row in &mut rows {
        if row.rank.is_none() {
            row.rank = cursors
                .iter()
                .find(|c| c.claim.as_ref() == Some(&row.id))
                .and_then(|c| c.effective.as_ref())
                .and_then(|p| p.rank.clone())
                .or_else(|| {
                    row.seed.as_ref().and_then(|s| {
                        if let Some(wire::EntityKind::PinTab(p)) = &s.entity().kind {
                            p.rank.clone()
                        } else {
                            None
                        }
                    })
                })
                .map(phi_core::rank::StoredRank::from_wire);
        }
    }
    Ok(rows)
}
pub(super) fn validate(db: &Connection, revision: i64) -> Result<i64, Error> {
    // A receipt-backed desired transition retains the original actual rows.
    // Only admission uses actual scope; command/page/publication still require
    // scope() to report a stable actual/desired pair.
    let stable = super::pin_scope::state(db)?.map(|s| (s.actual, s.generation));
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    if !rows.is_empty() && stable.is_none() {
        return Err(Error::UnsupportedState);
    }
    let by_id: BTreeMap<_, _> = rows.iter().map(|r| (&r.id, r)).collect();
    let mut inbound = BTreeSet::new();
    let mut live_identities = BTreeSet::new();
    let mut high = cursors::validate(db, &rows, &cursors)?;
    // A bookmark/local-metadata operation may never modify pin split intent.
    if db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows a JOIN tab_rows b ON a.split_partner=b.local_id WHERE (a.row_kind=3)<>(b.row_kind=3))",[],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData)}
    for row in &rows {
        let lineage = phi_core::pin_identity::local_lineage_key(row.lineage.as_str());
        if !phi_core::pin_identity::accepts_lineage(&lineage) {
            return Err(Error::UnsupportedState);
        }
        if !row.dormant && !live_identities.insert((row.owner.canonical_key(), lineage)) {
            return Err(Error::UnsupportedState);
        }
        if row.revision > revision {
            return Err(Error::InvalidData);
        }
        if let Owner::Space {
            profile,
            space: SpaceRef::Space(space),
        } = &row.owner
        {
            let owner: String = db.query_row(
                "SELECT profile_id FROM spaces WHERE local_id=?",
                [space.as_str()],
                |r| r.get(0),
            )?;
            // Inactive Space-shaped backups keep their original Profile tag
            // when the Space is rebound in App/Profile scope.
            if stable.as_ref().map(|s| s.0) == Some(Scope::Space) && owner != profile.as_str() {
                return Err(Error::InvalidData);
            }
        }
        if row.dormant {
            // Dormancy records the last conversion, not the current inventory.
            // Later Space creation/rebinding must not discard or invalidate it.
            if !matches!(&row.owner, Owner::Profile(_))
                || stable.as_ref().map(|s| s.0) != Some(Scope::Space)
            {
                return Err(Error::InvalidData);
            }
        }
        if let Some(partner) = &row.partner {
            let other = by_id.get(partner).ok_or(Error::InvalidData)?;
            if partner == &row.id
                || other.owner != row.owner
                || other.dormant != row.dormant
                || other.partner.as_ref().is_some_and(|id| id != &row.id)
                || !inbound.insert(partner)
            {
                return Err(Error::UnsupportedState);
            }
        }
        for (field, value) in row.intent.iter() {
            let expected = match field {
                Field::Title => row.content.title.clone(),
                Field::Url => row.content.url.clone(),
                Field::SplitPartner => row
                    .partner
                    .as_ref()
                    .map(|id| cursors::partner_lineage(&rows, &cursors, id))
                    .transpose()?
                    .unwrap_or_default(),
                // Slice 6: a member list or orientation intent is published
                // only while it states the current value (the projection
                // re-emits the baseline otherwise), so landing may move the
                // row away from it; it is not held to the row here.
                Field::SplitPanes | Field::SplitLayout => {
                    high = high.max(value.updated_at_ms);
                    continue;
                }
                _ => return Err(Error::UnsupportedState),
            };
            // Split intent has its own accepted time. Native split edits do
            // not change the title/URL edit date or its aggregate stamp.
            if value.str() != expected
                || (field != Field::SplitPartner && value.updated_at_ms > row.stamp)
            {
                return Err(Error::InvalidData);
            }
            high = high.max(value.updated_at_ms);
        }
        high = high.max(row.stamp);
    }
    validate_units(&rows)?;
    Ok(high)
}
/// Pin graph admission of the splits of three or four panes (schema 11). SQL
/// already refuses a slot without an anchor, a slot out of range, a member
/// that is no Pin or has a partner link, an anchor outside slot 0, a dangling
/// anchor and duplicate slots. Admission refuses the unit shapes SQL cannot
/// express, and again those a writer could have bypassed: a unit of fewer
/// than three or more than four rows, slots that are not exactly `0..n`, an
/// anchor outside slot 0, members of different owners (owner kind and ID,
/// Profile, Space reference) or dormancy, a member with a partner link and a
/// partner link naming a member. A pair is always the partner-link form,
/// never a two-row unit.
fn validate_units(rows: &[Row]) -> Result<(), Error> {
    let mut units: BTreeMap<&LocalTabId, Vec<(u8, &Row)>> = BTreeMap::new();
    for row in rows {
        if let Some((anchor, slot)) = &row.unit {
            units.entry(anchor).or_default().push((*slot, row));
        }
    }
    let members: BTreeSet<_> = units
        .values()
        .flat_map(|m| m.iter().map(|(_, r)| &r.id))
        .collect();
    if rows.iter().any(|r| {
        (r.unit.is_some() && r.partner.is_some())
            || r.partner.as_ref().is_some_and(|p| members.contains(p))
    }) {
        return Err(Error::UnsupportedState);
    }
    for (anchor, mut members) in units {
        members.sort_by_key(|(slot, _)| *slot);
        let first = members[0].1;
        if !(3..=4).contains(&members.len())
            || members
                .iter()
                .enumerate()
                .any(|(index, (slot, _))| usize::from(*slot) != index)
            || &first.id != anchor
            || members
                .iter()
                .any(|(_, r)| r.owner != first.owner || r.dormant != first.dormant)
        {
            return Err(Error::UnsupportedState);
        }
    }
    Ok(())
}
/// The Pins of a Profile that leaves the account (`profile_deletion::removal`):
/// every Profile-scope Pin of `local` that a cursor claims has its account
/// record deleted as the user's deletion of the Pin records it (the next
/// round publishes the tombstone), while its row stays, unclaimed, under the
/// Profile. Runs before the Profile's mapping is removed: the decision names
/// the identity that the mapped owner gives. A row that no cursor claims has
/// no account record and is left as it is.
pub(super) fn detach_profile_pins(
    db: &Connection,
    local: &LocalProfileId,
    stamp: i64,
    date: LocalTimestamp,
    revision: i64,
) -> Result<usize, Error> {
    let wall = date
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| Error::Clock)?;
    let claimed: std::collections::BTreeSet<LocalTabId> = cursors::read(db)?
        .into_iter()
        .filter_map(|c| c.claim)
        .collect();
    let mut detached = 0;
    for row in read(db)? {
        if matches!(&row.owner, Owner::Profile(owner) if owner == local)
            && claimed.contains(&row.id)
        {
            cursors::delete(db, &row, stamp, wall, date, revision)?;
            detached += 1;
        }
    }
    Ok(detached)
}
pub(super) fn retain_cleanup_seeds(db: &Connection) -> Result<(), Error> {
    for cursor in cursors::read(db)? {
        if let Some(id) = cursor.claim {
            let seed = cursor.seed.ok_or(Error::InvalidData)?;
            if db.execute(
                "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=? AND row_kind=3",
                params![PinSeedValue(seed), id.as_str()],
            )? != 1
            {
                return Err(Error::InvalidData);
            }
        }
    }
    Ok(())
}
pub(super) fn plan(
    db: &Connection,
    command: &pins::Edit,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let (revision, _) = header(db)?;
    let Some((scope, generation)) = scope(db, revision)? else {
        return Ok(Err(Rejection::InvalidState));
    };
    if command.scope_generation != generation {
        return Ok(Err(Rejection::StaleScope));
    }
    let Some(row) = read(db)?.into_iter().find(|r| r.id == command.id) else {
        return Ok(Err(Rejection::NotFound));
    };
    if row.owner != command.owner || row.owner.scope() != scope {
        return Ok(Err(Rejection::WrongOwner));
    }
    if row.dormant {
        return Ok(Err(Rejection::InvalidState));
    }
    if !owner_available(db, &row.owner)? {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    let cursor = cursors::read(db)?
        .into_iter()
        .find(|c| c.claim.as_ref() == Some(&row.id));
    let floor = row
        .stamp
        .max(row.intent.max_stamp().unwrap_or(0))
        .max(cursor.as_ref().map_or(0, |c| c.high));
    let carrier = cursor.and_then(|c| c.carrier).or_else(|| {
        row.seed.as_ref().and_then(|s| {
            if let Some(wire::EntityKind::PinTab(pin)) = &s.entity().kind {
                Some(pin.clone())
            } else {
                None
            }
        })
    });
    Ok(
        pins::plan_edit(&row.content, command.title.as_deref(), command.url.as_ref())
            .map_err(|error| match error {
                pins::Error::InvalidUrl => Rejection::InvalidUrl,
                _ => Rejection::InvalidState,
            })
            .map(|edit| {
                edit.map(|edit| {
                    let title_changed = edit.content.title != row.content.title;
                    let url_changed = edit.content.url != row.content.url;
                    Planned {
                        overwritten: edit.content_changed.then_some(floor),
                        mutation: Mutation::EditPin(Box::new(Plan {
                            id: row.id,
                            edit,
                            title_changed,
                            url_changed,
                            intent: row.intent,
                            carrier,
                        })),
                    }
                })
            }),
    )
}
/// The gates of a local-only write to one Pin (its last-seen time): those of
/// `EditPin` without the command's own owner and generation, which a device
/// mark does not name. A pending scope choice, a Pin that is dormant or of
/// another than the actual scope, and an unavailable owner refuse it.
pub(super) fn seen_gate(db: &Connection, id: &str) -> Result<Result<(), Rejection>, Error> {
    if pin_scope::state(db)?.is_some_and(|s| s.pending.is_some()) {
        return Ok(Err(Rejection::StaleScope));
    }
    let (revision, _) = header(db)?;
    let Some((scope, _)) = scope(db, revision)? else {
        return Ok(Err(Rejection::InvalidState));
    };
    let Some(row) = read(db)?.into_iter().find(|r| r.id.as_str() == id) else {
        return Ok(Err(Rejection::NotFound));
    };
    if row.dormant || row.owner.scope() != scope {
        return Ok(Err(Rejection::InvalidState));
    }
    if !owner_available(db, &row.owner)? {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    Ok(Ok(()))
}
fn owner_available(db: &Connection, owner: &Owner) -> Result<bool, Error> {
    Ok(match owner {
        Owner::App => true,
        Owner::Profile(profile) => db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
            [profile.as_str()],
            |r| r.get(0),
        )?,
        Owner::Space { profile, space } => writable_owner(db, profile, space)?,
    })
}
pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    stamp: Option<i64>,
    date: LocalTimestamp,
    revision: i64,
    after_row: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    if plan.edit.content_changed != stamp.is_some() {
        return Err(Error::InvalidData);
    }
    let content = &plan.edit.content;
    db.execute("UPDATE tab_rows SET title=?,url=?,needs_metadata=?,updated_at=?,revision=?,content_stamp=CASE WHEN ? THEN ? ELSE content_stamp END,content_edited_at=CASE WHEN ? THEN ? ELSE content_edited_at END WHERE local_id=?",params![content.title,content.url,content.needs_metadata,TimestampValue(date),revision,stamp.is_some(),stamp,stamp.is_some(),TimestampValue(date),plan.id.as_str()])?;
    after_row()?;
    if let Some(stamp) = stamp {
        let mut intent = plan.intent.clone();
        for (changed, field, value) in [
            (plan.title_changed, Field::Title, &content.title),
            (plan.url_changed, Field::Url, &content.url),
        ] {
            if changed {
                intent
                    .edit(
                        field,
                        value.clone(),
                        stamp,
                        plan.carrier.as_ref().and_then(|p| match field {
                            Field::Title => p.title.as_ref(),
                            Field::Url => p.url.as_ref(),
                            _ => None,
                        }),
                    )
                    .map_err(|_| Error::InvalidData)?;
            }
        }
        db.execute(
            "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
            params![ContentIntentValue(intent), plan.id.as_str()],
        )?;
    }
    Ok(())
}

pub(super) fn plan_create(
    db: &Connection,
    request: &Request,
    command: &pins::Create,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let (revision, _) = header(db)?;
    let Some((actual, generation)) = scope(db, revision)? else {
        return Ok(Err(Rejection::InvalidState));
    };
    if generation != command.scope_generation {
        return Ok(Err(Rejection::StaleScope));
    }
    if actual != command.owner.scope() {
        return Ok(Err(Rejection::WrongOwner));
    }
    if !owner_available(db, &command.owner)? {
        return Ok(Err(Rejection::UnavailableOwner));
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
    let mut allocated = Vec::with_capacity(command.entries.len());
    for ordinal in 0..command.entries.len() {
        let ordinal = u64::try_from(ordinal).map_err(|_| Error::Exhausted)?;
        let id = phi_core::ids::generate_local_tab_id(request.store, request.operation, ordinal);
        // All tab families reserve physical IDs, even when absent from pin geometry.
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
            [id.as_str()],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(Err(Rejection::InvalidState));
        }
        let lineage =
            phi_core::ids::generate_pin_lineage(request.store, request.operation, ordinal);
        if cursors::reserved(db, lineage.as_str(), &command.owner)?
            || choices.reserves_local(&id, &command.owner, &lineage)
            || repair_key(
                db,
                &phi_core::pin_identity::local_lineage_key(lineage.as_str()),
                &command.owner,
            )?
            .is_some_and(|key| choices.blocks(&id, &key))
        {
            return Ok(Err(Rejection::InvalidState));
        }
        allocated.push((id, lineage));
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
    Ok(pins::plan_create(&snapshot, command, &allocated)
        .map_err(|error| match error {
            pins::Error::InvalidUrl => Rejection::InvalidUrl,
            pins::Error::InvalidRank => Rejection::InvalidRank,
            _ => Rejection::InvalidState,
        })
        .map(|p| {
            Some(Planned {
                mutation: Mutation::CreatePins(Box::new(p)),
                overwritten: Some(floor),
            })
        }))
}

pub(super) enum CreateStage {
    Row(usize),
    Link(usize),
    Intent(usize),
    Neighbor(usize),
}
pub(super) fn plan_delete(
    db: &Connection,
    command: &pins::Delete,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let (revision, _) = header(db)?;
    let Some((actual, generation)) = scope(db, revision)? else {
        return Ok(Err(Rejection::InvalidState));
    };
    if generation != command.scope_generation {
        return Ok(Err(Rejection::StaleScope));
    }
    let rows = read(db)?;
    let Some(row) = rows.iter().find(|r| r.id == command.id) else {
        return Ok(Err(Rejection::NotFound));
    };
    if row.owner != command.owner || row.owner.scope() != actual {
        return Ok(Err(Rejection::WrongOwner));
    }
    if row.dormant {
        return Ok(Err(Rejection::InvalidState));
    }
    if !owner_available(db, &row.owner)? {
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
    let floor = rows
        .iter()
        .flat_map(|r| {
            [
                r.stamp,
                r.intent.max_stamp().unwrap_or(0),
                r.rank.as_ref().map_or(0, |v| v.stamp()),
            ]
        })
        .chain(cursors::read(db)?.iter().map(|c| c.high))
        .max()
        .unwrap_or(0);
    let planned = if command.only_this_pane {
        pins::plan_delete_pane(&snapshot, &command.owner, &command.id)
    } else {
        pins::plan_delete_unit(&snapshot, &command.owner, &command.id)
    };
    Ok(planned
        .map_err(|e| match e {
            pins::Error::InvalidRank => Rejection::InvalidRank,
            _ => Rejection::InvalidState,
        })
        .map(|plan| {
            Some(Planned {
                mutation: Mutation::DeletePin(Box::new(plan)),
                overwritten: Some(floor),
            })
        }))
}
pub(super) enum DeleteStage {
    Cursor(usize),
    Assets(usize),
    Row(usize),
    Relink(usize),
    Neighbor(usize),
}
/// A survivor's split intent after one pane of its split is deleted: written
/// only when its published partner changes (three to two: each names the
/// other; two to one: `""`), under the command stamp. A unit of four that
/// becomes three keeps publishing `""` and writes none.
struct RelinkIntent {
    value: String,
    carrier: Option<wire::SettingValue>,
}
fn relink_intents(
    db: &Connection,
    rows: &[Row],
    relinks: &[pins::Relink],
) -> Result<Vec<Option<RelinkIntent>>, Error> {
    let cursor = cursors::read(db)?;
    relinks
        .iter()
        .map(|relink| {
            let row = rows
                .iter()
                .find(|r| r.id == relink.id)
                .ok_or(Error::InvalidData)?;
            let lineage = |id: &LocalTabId| cursors::partner_lineage(rows, &cursor, id);
            let previous = match cursors::waiting_lineage(row, &cursor) {
                Some(waiting) => waiting,
                None => row
                    .partner
                    .as_ref()
                    .map(lineage)
                    .transpose()?
                    .unwrap_or_default(),
            };
            let value = relink
                .partner
                .as_ref()
                .map(lineage)
                .transpose()?
                .unwrap_or_default();
            if value == previous {
                return Ok(None);
            }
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
            Ok(Some(RelinkIntent { value, carrier }))
        })
        .collect()
}
pub(super) fn apply_delete(
    db: &Connection,
    plan: &pins::DeletePlan,
    stamp: i64,
    date: LocalTimestamp,
    revision: i64,
    mut after: impl FnMut(DeleteStage) -> Result<(), Error>,
) -> Result<(), Error> {
    let rows = read(db)?;
    // Partner lineages are those of the rows before any row leaves.
    let intents = relink_intents(db, &rows, &plan.relinks)?;
    let wall = date
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| Error::Clock)?;
    for (index, id) in plan.removed.iter().enumerate() {
        let row = rows
            .iter()
            .find(|r| &r.id == id)
            .ok_or(Error::InvalidData)?;
        cursors::delete(db, row, stamp, wall, date, revision)?;
        after(DeleteStage::Cursor(index))?;
        db.execute("DELETE FROM tab_assets WHERE tab_id=?", [id.as_str()])?;
        after(DeleteStage::Assets(index))?;
        db.execute(
            "DELETE FROM tab_rows WHERE local_id=? AND row_kind=3",
            [id.as_str()],
        )?;
        after(DeleteStage::Row(index))?;
    }
    // The deleted row has freed its slot, and the relinks come in pane order:
    // each survivor moves into the slot vacated before it, or under a new
    // anchor when pane 0 left, so the slot index never sees two rows in one.
    for (index, (relink, intent)) in plan.relinks.iter().zip(&intents).enumerate() {
        let (anchor, slot) = match &relink.unit {
            Some((anchor, slot)) => (Some(anchor.as_str()), Some(i64::from(*slot))),
            None => (None, None),
        };
        if db.execute(
            "UPDATE tab_rows SET split_partner=?,split_anchor=?,split_slot=?,layout=CASE WHEN ? THEN NULL ELSE layout END,updated_at=?,revision=? WHERE local_id=? AND row_kind=3",
            params![
                relink.partner.as_ref().map(LocalTabId::as_str),
                anchor,
                slot,
                relink.clear_layout,
                TimestampValue(date),
                revision,
                relink.id.as_str()
            ],
        )? != 1
        {
            return Err(Error::InvalidData);
        }
        if relink.clear_layout {
            row_icons::clear_split(db, &relink.id)?;
        }
        let survivor = rows
            .iter()
            .find(|r| r.id == relink.id)
            .ok_or(Error::InvalidData)?;
        let mut next = survivor.intent.clone();
        let mut written = false;
        if let Some(change) = intent {
            next.edit(
                Field::SplitPartner,
                change.value.clone(),
                stamp,
                change.carrier.as_ref(),
            )
            .map_err(|_| Error::InvalidData)?;
            written = true;
        }
        // Slice 6 (the wire of Mac 461fd42d): the survivors' member list. Four
        // to three states the three lineages; three to two states `""` beside
        // the pair's partners (the Mac's close path writes the two survivors
        // as a pair and its publication clears their list); a pair to a solo
        // drops the orientation intent (the Mac re-emits the baseline's).
        let panes = match &relink.unit {
            Some((anchor, _)) => {
                let mut members: Vec<_> = plan
                    .relinks
                    .iter()
                    .filter_map(|r| match &r.unit {
                        Some((a, slot)) if a == anchor => Some((*slot, r.id.clone())),
                        _ => None,
                    })
                    .collect();
                members.sort();
                let cursor = cursors::read(db)?;
                let lineages = members
                    .iter()
                    .map(|(_, id)| cursors::partner_lineage(&rows, &cursor, id))
                    .collect::<Result<Vec<_>, _>>()?;
                phi_core::split_wire::encode_pane_lineages(&lineages)
            }
            None => String::new(),
        };
        let carriers = cursors::read(db)?;
        let stated = next.get(Field::SplitPanes).cloned().or_else(|| {
            carriers
                .iter()
                .find(|c| c.claim.as_ref() == Some(&survivor.id))
                .and_then(|c| c.carrier.as_ref())
                .map(|p| p.split_pane_uuids.clone())
                .unwrap_or_else(|| {
                    survivor.seed.as_ref().and_then(|s| match &s.entity().kind {
                        Some(wire::EntityKind::PinTab(p)) => p.split_pane_uuids.clone(),
                        _ => None,
                    })
                })
        });
        if stated.as_ref().map_or("", wire::SettingValue::str) != panes
            && (stated.is_some() || !panes.is_empty())
        {
            next.edit(Field::SplitPanes, panes, stamp, None)
                .map_err(|_| Error::InvalidData)?;
            written = true;
        }
        if relink.clear_layout && next.get(Field::SplitLayout).is_some() {
            next.remove(Field::SplitLayout);
            written = true;
        }
        if written {
            db.execute(
                "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
                params![ContentIntentValue(next), relink.id.as_str()],
            )?;
        }
        cursors::clear_wait(db, &relink.id)?;
        after(DeleteStage::Relink(index))?;
    }
    for (index, p) in plan.placements.iter().enumerate() {
        apply_placement(db, p, stamp, date, revision)?;
        after(DeleteStage::Neighbor(index))?;
    }
    Ok(())
}
/// A Space cascade deletes the complete tagged domain, including dormant rows.
/// Reuse the pin owner so a known but never-claimed tuple retains cancellation
/// history; raw cursor UPDATEs would miss those tuples and retained seed keys.
pub(super) fn cascade_space_cursors(
    db: &Connection,
    local: &str,
    stamp: i64,
    wall: i64,
    date: LocalTimestamp,
    revision: i64,
) -> Result<(), Error> {
    let (kind, id) = if local == "default-space" {
        (0, "")
    } else {
        (1, local)
    };
    let ids=db.prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 AND space_ref_kind=? AND coalesce(space_id,'')=?")?.query_map(params![kind,id],|r|r.get::<_,String>(0))?.collect::<Result<std::collections::BTreeSet<_>,_>>()?;
    for row in read(db)? {
        if ids.contains(row.id.as_str()) {
            cursors::delete(db, &row, stamp, wall, date, revision)?;
        }
    }
    Ok(())
}
pub(super) fn apply_create(
    db: &Connection,
    plan: &pins::CreatePlan,
    stamp: i64,
    date: LocalTimestamp,
    revision: i64,
    mut after: impl FnMut(CreateStage) -> Result<(), Error>,
) -> Result<(), Error> {
    use phi_core::rank::StoredRank;
    for (index, pin) in plan.created.iter().enumerate() {
        let (owner_kind, owner_id) = pin.owner.canonical_key();
        let (profile, space_kind, space_id) = match &pin.owner {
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
        let placement = plan
            .placements
            .iter()
            .find(|p| p.id == pin.id)
            .ok_or(Error::InvalidData)?;
        let rank = RankValue(
            StoredRank::new(placement.rank.clone().ok_or(Error::InvalidData)?, 0)
                .map_err(|_| Error::InvalidData)?,
        );
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_lineage,pin_dormant,content_edited_at,content_stamp,location_stamp,rank,pin_owner_kind,pin_owner_id,revision) VALUES(?,3,1,?,?,?,?,?,0,'default',0,0,0,?,?,?,?,0,?,?,0,?,?,?,?)",params![pin.id.as_str(),pin.content.title,pin.content.url,placement.index,TimestampValue(date),TimestampValue(date),profile,space_kind,space_id,pin.lineage.as_bytes(),TimestampValue(date),stamp,rank,i64::from(owner_kind),owner_id,revision])?;
        after(CreateStage::Row(index))?;
    }
    // Every row exists before installing references. Failure still rolls back
    // the entire data transaction, including links, neighbors and the receipt.
    for (index, pin) in plan.created.iter().enumerate() {
        // A member of a created split of three or four panes publishes as a
        // solo (its split intent below is `""`); its membership is local.
        let (anchor, slot) = match &pin.unit {
            Some((anchor, slot)) => (Some(anchor.as_str()), Some(i64::from(*slot))),
            None => (None, None),
        };
        db.execute(
            "UPDATE tab_rows SET split_partner=?,layout=?,split_anchor=?,split_slot=? WHERE local_id=?",
            params![
                pin.partner.as_ref().map(LocalTabId::as_str),
                pin.layout,
                anchor,
                slot,
                pin.id.as_str()
            ],
        )?;
        after(CreateStage::Link(index))?;
        let partner = pin
            .partner
            .as_ref()
            .map(|id| {
                plan.created
                    .iter()
                    .find(|r| &r.id == id)
                    .ok_or(Error::InvalidData)
                    .map(|r| phi_core::pin_identity::local_lineage_key(r.lineage.as_str()))
            })
            .transpose()?
            .unwrap_or_default();
        let in_split = !partner.is_empty() || pin.unit.is_some();
        let mut intent = Intents::default();
        for (field, value) in [
            (Field::Title, pin.content.title.clone()),
            (Field::Url, pin.content.url.clone()),
            (Field::SplitPartner, partner),
        ] {
            intent
                .edit(field, value, stamp, None)
                .map_err(|_| Error::InvalidData)?;
        }
        // Slice 6 (the wire of Mac 461fd42d): a member of a created split of
        // three or four panes states the members' lineages in pane order, and
        // a Pin in a split its orientation when it is not side by side; the
        // fields stay absent otherwise, as the Mac leaves them.
        if let Some((anchor, _)) = &pin.unit {
            let mut members: Vec<_> = plan
                .created
                .iter()
                .filter_map(|r| match &r.unit {
                    Some((a, slot)) if a == anchor => Some((
                        *slot,
                        phi_core::pin_identity::local_lineage_key(r.lineage.as_str()),
                    )),
                    _ => None,
                })
                .collect();
            members.sort();
            let lineages: Vec<_> = members.into_iter().map(|(_, l)| l).collect();
            intent
                .edit(
                    Field::SplitPanes,
                    phi_core::split_wire::encode_pane_lineages(&lineages),
                    stamp,
                    None,
                )
                .map_err(|_| Error::InvalidData)?;
        }
        let layout = phi_core::split_wire::wire_layout(pin.layout.as_deref());
        if in_split && !layout.is_empty() {
            intent
                .edit(Field::SplitLayout, layout.to_owned(), stamp, None)
                .map_err(|_| Error::InvalidData)?;
        }
        db.execute(
            "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
            params![ContentIntentValue(intent), pin.id.as_str()],
        )?;
        after(CreateStage::Intent(index))?;
    }
    for (index, p) in plan
        .placements
        .iter()
        .filter(|p| !plan.created.iter().any(|r| r.id == p.id))
        .enumerate()
    {
        apply_placement(db, p, stamp, date, revision)?;
        after(CreateStage::Neighbor(index))?;
    }
    Ok(())
}
fn apply_placement(
    db: &Connection,
    p: &pins::Placement,
    stamp: i64,
    date: LocalTimestamp,
    revision: i64,
) -> Result<(), Error> {
    use phi_core::rank::StoredRank;
    db.execute("UPDATE tab_rows SET local_index=?,revision=?,updated_at=CASE WHEN ? THEN ? ELSE updated_at END WHERE local_id=?",params![p.index,revision,p.rank_changed&&!p.rank_derived,TimestampValue(date),p.id.as_str()])?;
    if p.rank_changed {
        let old: Option<RankValue> = db.query_row(
            "SELECT rank FROM tab_rows WHERE local_id=?",
            [p.id.as_str()],
            |r| r.get(0),
        )?;
        let carrier = cursors::read(db)?
            .into_iter()
            .find(|c| c.claim.as_ref().is_some_and(|id| id == &p.id))
            .and_then(|c| c.carrier)
            .and_then(|p| p.rank);
        let seed: Option<PinSeedValue> = db.query_row(
            "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
            [p.id.as_str()],
            |r| r.get(0),
        )?;
        let source = carrier.or_else(|| {
            seed.and_then(|s| {
                if let Some(wire::EntityKind::PinTab(p)) = &s.0.entity().kind {
                    p.rank.clone()
                } else {
                    None
                }
            })
        });
        let mut rank = StoredRank::new(
            p.rank.clone().ok_or(Error::InvalidData)?,
            if p.rank_derived { 0 } else { stamp },
        )
        .map_err(|_| Error::InvalidData)?
        .as_wire()
        .clone();
        if let Some(source) = source {
            rank.unknown = source.unknown;
        } else if let Some(old) = old {
            rank.unknown.clone_from(&old.0.as_wire().unknown);
        }
        db.execute(
            "UPDATE tab_rows SET rank=? WHERE local_id=?",
            params![RankValue(StoredRank::from_wire(rank)), p.id.as_str()],
        )?;
    }
    Ok(())
}
