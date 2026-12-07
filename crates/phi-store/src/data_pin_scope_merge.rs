//! Kind-31 plan version 23 (M5 slice 4b): a widening merges copies of one Pin
//! that differ only in data that lives on this device, as the legacy client
//! does (owner decisions of 2026-11-19). The merge key is the legacy client's
//! (content, partner lineage and content, split layout, unit members in pane
//! order) plus the wire class of each copy's synced payload; one copy, the
//! representative (the first source), keeps its device data; the title and URL
//! follow the latest stamp per field; a candidate whose target identity is the
//! live claim of a retired backup takes over that backup's row and claim.
//! Everything here is derived from the conversion's own evidence, so seal,
//! mount and the ID read recompute it byte for byte.
use super::*;
use phi_core::{
    local_intent::{Field, Intents},
    pin_identity::{self, Key, Seed},
    wire::{Message, SettingValue},
};
use rusqlite::types::{Value, ValueRef};

pub(in crate::data) const VERSION: u8 = 23;
/// Kind-31 plan version 24 (M5 slice S6b; the coordinator's ruling I4 on the
/// implementer's design): version 23 with one more rule, planned only where
/// version 23 is blocked. A claimed backup of the target scope that no
/// candidate takes over and that the follower did not end (its fate cannot be
/// proven: open point 55, item 4) is kept unchanged with its claim, instead of
/// leaving the choice pending. Nothing is published for it.
pub(in crate::data) const KEPT_VERSION: u8 = 24;
/// Whether `version` plans under the merge rule (versions 23 and 24).
pub(in crate::data) fn is_merge(version: u8) -> bool {
    version == VERSION || version == KEPT_VERSION
}

/// Cells a merge never compares: the mechanical ones, device data (override
/// title, dates, source, icon, flags, last seen), stamps and intents, the seed
/// (compared through the wire class), the cells the merge key decides (title,
/// URL, layout) and place (rank, split slot). Assets are device data too. Every
/// other cell, including a column added later, must be equal.
const NOT_COMPARED: [u32; 32] = [
    1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20, 21, 22, 23, 24, 26, 27, 28, 29, 31,
    32, 33, 34, 35, 36, 38, 39,
];

/// What a merge compares of one source image.
pub(super) fn projection(
    image: &pin_evidence::DecodedImage<'_>,
) -> Result<Vec<(u32, Value)>, Error> {
    image
        .pin()
        .iter()
        .filter(|c| !NOT_COMPARED.contains(&c.id()))
        .map(|c| Ok((c.id(), Value::try_from(c.value()).map_err(invalid)?)))
        .collect()
}

/// The wire class of a source row: its seed (claimed cursor's or the row's own)
/// without the identity (lineage spelling, owner), the per-field stamps and
/// values of title, URL, split partner and rank, `source` and `created_at`.
/// The merge reconciles those (values equal by the key, stamps per field,
/// device data from the representative); what is left is the unknown fields,
/// field presence and the awaiting-partner flag. Empty for a row without seed.
pub(super) fn wire_class(seed: Option<&Seed>) -> Result<Vec<u8>, Error> {
    let Some(seed) = seed else {
        return Ok(Vec::new());
    };
    let mut entity = seed.entity().clone();
    let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
        return Err(Error::InvalidData);
    };
    pin.pin_uuid = String::new();
    pin.owner = wire::PinOwner::App;
    // The member list and the layout (wider splits slice 6) are compared by
    // the merge key's local members and layout, as the legacy client compares
    // them: copies equal there and different only in those fields' stamps are
    // merged, keeping the representative's.
    for field in [
        &mut pin.title,
        &mut pin.url,
        &mut pin.split_partner_uuid,
        &mut pin.rank,
        &mut pin.split_pane_uuids,
        &mut pin.split_layout,
    ]
    .into_iter()
    .flatten()
    {
        field.updated_at_ms = 0;
        field.value = None;
    }
    pin.source = 0;
    pin.created_at_ms = 0;
    let mut class = vec![1, u8::from(seed.awaiting_partner())];
    class.extend(entity.encode());
    Ok(class)
}
/// A row's class under the merge rule: its [`wire_class`] and then (slice 4c)
/// its own layout, so a pair carries its partner's layout and both sides of a
/// pair split alike. The Pin page owner uses the same class for a merge after a
/// cleanup of the sync setup.
pub(in crate::data) fn row_class(
    seed: Option<&Seed>,
    layout: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let mut class = wire_class(seed)?;
    if let Some(layout) = layout {
        class.push(0xff);
        class.extend(layout.as_bytes());
    }
    Ok(class)
}

fn intents(image: &pin_evidence::DecodedImage<'_>) -> Result<Intents, Error> {
    match cell(image, 35)? {
        ValueRef::Null => Ok(Intents::default()),
        ValueRef::Blob(raw) => Intents::decode(raw).map_err(invalid),
        _ => Err(Error::InvalidData),
    }
}
fn seed_field(seed: &Seed, field: Field) -> Result<Option<SettingValue>, Error> {
    let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
        return Err(Error::InvalidData);
    };
    Ok(match field {
        Field::Title => pin.title.clone(),
        Field::Url => pin.url.clone(),
        Field::SplitPartner => pin.split_partner_uuid.clone(),
        Field::SplitPanes => pin.split_pane_uuids.clone(),
        Field::SplitLayout => pin.split_layout.clone(),
        _ => None,
    })
}
fn timestamp_ms(image: &pin_evidence::DecodedImage<'_>, id: u32) -> Result<Option<i64>, Error> {
    match cell(image, id)? {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(raw) => LocalTimestamp::decode(raw)
            .map_err(invalid)?
            .to_wire_milliseconds(phi_core::timestamp::MillisecondRounding::NearestTiesAwayFromZero)
            .map(Some)
            .map_err(|_| blocked()),
        _ => Err(Error::InvalidData),
    }
}
fn optional_integer(image: &pin_evidence::DecodedImage<'_>, id: u32) -> Result<Option<i64>, Error> {
    match cell(image, id)? {
        ValueRef::Null => Ok(None),
        ValueRef::Integer(v) => Ok(Some(v)),
        _ => Err(Error::InvalidData),
    }
}

/// One copy that a merged candidate is made of, in source order (the
/// representative first).
pub(super) struct Copy<'a> {
    pub image: pin_evidence::DecodedImage<'a>,
    pub seed: Option<&'a Seed>,
}

/// The merged cells of one candidate: per-field title and URL, intents, the
/// latest content stamp and last seen. `baseline` is the projection the merged
/// row will be published against: the taken-over cursor's seed, or else the
/// representative's seed. `taken` is the taken-over backup's image, whose
/// stamps join the merge and whose device data loses to the representative.
/// `partner` is the merged row's split partner lineage (empty for none) when a
/// takeover makes the baseline differ from the representative's own.
pub(super) fn cells(
    copies: &[Copy<'_>],
    baseline: Option<&Seed>,
    taken: Option<&pin_evidence::DecodedImage<'_>>,
    partner: Option<&str>,
) -> Result<BTreeMap<u32, Value>, Error> {
    let representative = copies.first().ok_or(Error::InvalidData)?;
    let original = intents(&representative.image)?;
    let mut merged = Intents::default();
    let mut changes = BTreeMap::new();
    for (field, id) in [(Field::Title, 4), (Field::Url, 5)] {
        let mut winner: Option<SettingValue> = None;
        for copy in copies {
            let effective = match intents(&copy.image)?.get(field) {
                Some(v) => Some(v.clone()),
                None => copy
                    .seed
                    .map(|s| seed_field(s, field))
                    .transpose()?
                    .flatten(),
            };
            if let Some(v) = effective
                && winner
                    .as_ref()
                    .is_none_or(|w| v.updated_at_ms > w.updated_at_ms)
            {
                winner = Some(v);
            }
        }
        let base = baseline
            .map(|s| seed_field(s, field))
            .transpose()?
            .flatten();
        let value = match (winner, base) {
            // Neither a payload nor an intent: an unsynced copy keeps its cell.
            (None, None) => continue,
            (Some(w), Some(b)) if w.updated_at_ms > b.updated_at_ms => {
                merged.carry(field, &w).map_err(|_| blocked())?;
                w.str().to_owned()
            }
            (Some(w), None) => {
                merged.carry(field, &w).map_err(|_| blocked())?;
                w.str().to_owned()
            }
            (_, Some(b)) => b.str().to_owned(),
        };
        if Some(value.as_str()) != text_cell(&representative.image, id)? {
            changes.insert(id, Value::Text(value));
        }
    }
    // The split structure follows the representative. Against its own
    // baseline its intent stays; against a taken-over baseline the partner is
    // restated when it differs.
    let own = original.get(Field::SplitPartner).cloned().or(representative
        .seed
        .map(|s| seed_field(s, Field::SplitPartner))
        .transpose()?
        .flatten());
    match (taken, partner) {
        (Some(_), Some(current)) => {
            let base = baseline
                .map(|s| seed_field(s, Field::SplitPartner))
                .transpose()?
                .flatten();
            let same = |v: &SettingValue| pin_identity::local_lineages_equal(v.str(), current);
            if !(base.as_ref().is_some_and(same) || base.is_none() && current.is_empty()) {
                let v = own.filter(same).ok_or_else(blocked)?;
                merged
                    .carry(Field::SplitPartner, &v)
                    .map_err(|_| blocked())?;
            }
        }
        (Some(_), None) => return Err(Error::InvalidData),
        (None, _) => {
            if let Some(v) = original.get(Field::SplitPartner) {
                merged
                    .carry(Field::SplitPartner, v)
                    .map_err(|_| blocked())?;
            }
        }
    }
    // The member list and the layout (wider splits slice 6) follow the
    // representative like its partner: its pending intent stays; against a
    // taken-over baseline that states another value, its own is restated.
    for field in [Field::SplitPanes, Field::SplitLayout] {
        let own = original.get(field).cloned().or(representative
            .seed
            .map(|s| seed_field(s, field))
            .transpose()?
            .flatten());
        let carried = match taken {
            Some(_) => {
                let base = baseline
                    .map(|s| seed_field(s, field))
                    .transpose()?
                    .flatten();
                own.filter(|v| base.as_ref().is_none_or(|b| b.str() != v.str()))
            }
            None => original.get(field).cloned(),
        };
        if let Some(v) = carried {
            merged.carry(field, &v).map_err(|_| blocked())?;
        }
    }
    if merged != original {
        changes.insert(
            35,
            if merged.is_empty() {
                Value::Null
            } else {
                Value::Blob(merged.encode().map_err(|_| blocked())?)
            },
        );
    }
    // The latest content stamp (with its edit date) and the latest last seen
    // over every copy and the taken-over row; the representative wins ties.
    let images = copies.iter().map(|c| &c.image).chain(taken);
    let mut content: Option<(i64, &pin_evidence::DecodedImage<'_>)> = None;
    let mut seen: Option<(i64, &pin_evidence::DecodedImage<'_>)> = None;
    for image in images {
        if let Some(stamp) = optional_integer(image, 28)?
            && content.is_none_or(|(s, _)| stamp > s)
        {
            content = Some((stamp, image));
        }
        if let Some(at) = timestamp_ms(image, 22)?
            && seen.is_none_or(|(s, _)| at > s)
        {
            seen = Some((at, image));
        }
    }
    for (pick, ids) in [(content, &[28u32, 26][..]), (seen, &[22u32][..])] {
        if let Some((_, image)) = pick {
            for id in ids {
                let value = cell(image, *id)?;
                if value != cell(&representative.image, *id)? {
                    changes.insert(*id, Value::try_from(value).map_err(invalid)?);
                }
            }
        }
    }
    Ok(changes)
}

/// The merged row's seed cell: the representative's seed, already on the
/// target lineage, re-keyed to the target owner when that owner is bound (as
/// a new claim's publication re-keys it).
pub(super) fn rekeyed(seed: &Seed, owner: Option<&wire::PinOwner>) -> Result<Seed, Error> {
    let Some(owner) = owner else {
        return Ok(seed.clone());
    };
    let mut entity = seed.entity().clone();
    let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
        return Err(Error::InvalidData);
    };
    pin.owner = owner.clone();
    let next = Seed::new(entity.encode()).map_err(invalid)?;
    if seed.awaiting_partner() {
        next.with_awaiting_partner().map_err(invalid)
    } else {
        Ok(next)
    }
}

/// The live claims that candidates take over: each candidate whose target wire
/// identity is the key of a live cursor claiming a retired backup of the
/// target scope keeps that backup's row ID (candidate index → row). A backup
/// that two candidates name, or a candidate that names two, takes over nothing.
pub(super) fn takeovers(
    plan: &Plan,
    staged: &scope::ScopeStaging,
    allocations: &[scope::allocation::Allocation],
) -> Result<BTreeMap<usize, LocalTabId>, Error> {
    let retired: BTreeSet<_> = staged.retired_backups.iter().collect();
    let mut claims = Vec::new();
    for raw in &plan.runtime.cursors {
        let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        if retired.contains(&cursor.claim) {
            claims.push((cursor.key, cursor.claim));
        }
    }
    let mut pairs = Vec::new();
    for allocation in allocations {
        let i = usize::try_from(allocation.candidate).map_err(invalid)?;
        let Some(owner) = plan
            .runtime
            .bindings
            .iter()
            .find(|(o, _)| o.canonical_key() == allocation.owner.canonical_key())
            .and_then(|(_, w)| w.clone())
        else {
            continue;
        };
        let key = Key::new(
            pin_identity::local_lineage_key(allocation.target.as_str()),
            owner,
        )
        .map_err(invalid)?;
        for (claim_key, row) in &claims {
            if pin_identity::conflicts(claim_key, &key) {
                pairs.push((i, row.clone()));
            }
        }
    }
    let once = |f: &dyn Fn(&(usize, LocalTabId)) -> String| {
        let mut count = BTreeMap::new();
        for pair in &pairs {
            *count.entry(f(pair)).or_insert(0) += 1;
        }
        count
    };
    let by_candidate = once(&|(i, _)| i.to_string());
    let by_row = once(&|(_, row)| row.as_str().to_owned());
    Ok(pairs
        .iter()
        .filter(|(i, row)| by_candidate[&i.to_string()] == 1 && by_row[row.as_str()] == 1)
        .cloned()
        .collect())
}

/// Retired backups that the conversion keeps as they are (slice 4c): a backup
/// of the target scope claimed by a live cursor that no candidate takes over,
/// whose lineage still lives in an owner this device does not have (a held Pin
/// input of the lineage whose owner no local owner is bound to). A row of a
/// split is kept only with every row of its split. The copy that this device cannot convert proves the Pin alive,
/// so its claim returns unchanged instead of blocking the conversion; a
/// device that holds the copy converts it and takes the same identity over.
///
/// Under version 24 (slice S6b) every such backup is kept, whether or not a
/// copy proves it alive: a backup that the follower could not end has a fate
/// the store cannot prove, and keeping it deletes nothing (open point 55,
/// item 4). The cost: a Pin deleted in every copy this device knows comes back
/// once at the wider scope, until a device that can prove the deletion ends
/// the entity (its tombstone then lands here as an ordinary death).
pub(super) fn kept(
    plan: &Plan,
    rows: &[ScopeRow],
    staged: &scope::ScopeStaging,
    taken: &BTreeMap<usize, LocalTabId>,
) -> Result<BTreeSet<LocalTabId>, Error> {
    let mut kept = BTreeSet::new();
    let every = plan.version == KEPT_VERSION;
    if plan.inputs.records.is_empty() && !every {
        return Ok(kept);
    }
    let held = if plan.inputs.records.is_empty() {
        Vec::new()
    } else {
        plan.inputs.held_pins()?
    };
    let bound: Vec<&wire::PinOwner> = plan
        .runtime
        .bindings
        .iter()
        .filter_map(|(_, w)| w.as_ref())
        .collect();
    let taken: BTreeSet<_> = taken.values().collect();
    for raw in &plan.runtime.cursors {
        let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        if !staged.retired_backups.contains(&cursor.claim) || taken.contains(&cursor.claim) {
            continue;
        }
        if !rows.iter().any(|r| r.row.id == cursor.claim) {
            continue;
        }
        if every
            || held.iter().any(|pin| {
                pin_identity::local_lineages_equal(&pin.pin_uuid, cursor.key.lineage())
                    && !bound.contains(&&pin.owner)
            })
        {
            kept.insert(cursor.claim);
        }
    }
    let mut listed: Vec<_> = kept.into_iter().collect();
    let shapes: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.row.id.clone(),
                r.row.split_partner.clone(),
                r.row.split_unit.as_ref().map(|(anchor, _)| anchor.clone()),
            )
        })
        .collect();
    crate::data::pins::ended_backups::whole_splits(&shapes, &mut listed);
    Ok(listed.into_iter().collect())
}

#[cfg(test)]
#[path = "data_pin_scope_merge_wire_class_tests.rs"]
mod wire_class_tests;
