//! Local Space content, independent of enrollment and account identity.
use super::*;
use crate::values::{MetadataIntentValue, MetadataSeedValue};
use phi_core::{
    commands::{EditSpace, RebindSpace},
    metadata_intent::{Field, Intents, Kind, Seed},
    wire::{EntityKind, PhiEntity, Scalar, SettingValue, SpaceEntity},
};

const FIELDS: [Field; 7] = [
    Field::Name,
    Field::Color,
    Field::Icon,
    Field::Rank,
    Field::Theme,
    Field::OpacityLight,
    Field::OpacityDark,
];
const INTENT_FIELDS: [Field; 8] = [
    Field::Name,
    Field::Color,
    Field::Icon,
    Field::LocalProfile,
    Field::Rank,
    Field::Theme,
    Field::OpacityLight,
    Field::OpacityDark,
];
fn field(s: &SpaceEntity, f: Field) -> &Option<SettingValue> {
    match f {
        Field::Name => &s.name,
        Field::Color => &s.color_hex,
        Field::Icon => &s.icon_name,
        Field::LocalProfile => &s.profile_uuid,
        Field::Rank => &s.rank,
        Field::Theme => &s.theme_id,
        Field::OpacityLight => &s.overlay_opacity_light,
        Field::OpacityDark => &s.overlay_opacity_dark,
    }
}
fn field_mut(s: &mut SpaceEntity, f: Field) -> &mut Option<SettingValue> {
    match f {
        Field::Name => &mut s.name,
        Field::Color => &mut s.color_hex,
        Field::Icon => &mut s.icon_name,
        Field::LocalProfile => &mut s.profile_uuid,
        Field::Rank => &mut s.rank,
        Field::Theme => &mut s.theme_id,
        Field::OpacityLight => &mut s.overlay_opacity_light,
        Field::OpacityDark => &mut s.overlay_opacity_dark,
    }
}
fn space(e: &PhiEntity) -> Result<&SpaceEntity, Error> {
    match &e.kind {
        Some(EntityKind::Space(s)) => Ok(s),
        _ => Err(Error::InvalidData),
    }
}
struct State {
    intent: Intents,
    seed: Option<Seed>,
    revision: i64,
}
fn read(db: &Connection, local: &str) -> Result<Option<State>, Error> {
    let state = db
        .query_row(
            "SELECT intent,projection_seed,revision FROM space_local_state WHERE local_id=?",
            [local],
            |r| {
                Ok(State {
                    intent: r
                        .get::<_, Option<MetadataIntentValue>>(0)?
                        .map(|v| v.0)
                        .unwrap_or_else(|| Intents::new(Kind::Space)),
                    seed: r.get::<_, Option<MetadataSeedValue>>(1)?.map(|v| v.0),
                    revision: r.get(2)?,
                })
            },
        )
        .optional()?;
    if state.as_ref().is_some_and(|s| {
        s.intent.kind() != Kind::Space || s.seed.as_ref().is_some_and(|s| s.kind() != Kind::Space)
    }) {
        return Err(Error::InvalidData);
    }
    Ok(state)
}
fn write(db: &Connection, local: &str, state: &State) -> Result<(), Error> {
    if state.intent.is_empty() && state.seed.is_none() {
        db.execute("DELETE FROM space_local_state WHERE local_id=?", [local])?;
    } else {
        let intent = (!state.intent.is_empty()).then(|| MetadataIntentValue(state.intent.clone()));
        let seed = state.seed.clone().map(MetadataSeedValue);
        db.execute("INSERT INTO space_local_state VALUES(?,?,?,?) ON CONFLICT(local_id) DO UPDATE SET intent=excluded.intent,projection_seed=excluded.projection_seed,revision=excluded.revision",params![local,intent,seed,state.revision])?;
    }
    Ok(())
}
/// Gives the account's default Space what it lacks of a guest's looks, as far
/// as they never leave the device: the theme (which is local for this Space
/// alone), the slider, the saturations and the palette. The name, the colour,
/// the icon and the opacities are in the Space's entity; they stay as they
/// are, also when nobody edited them yet, because a value of the guest would
/// have the same stamp zero as the account's own that is still to arrive.
/// Answers whether something was filled.
pub(super) fn fill_default(
    db: &Connection,
    guest: &Connection,
    looks: &super::read::Space,
    revision: i64,
) -> Result<bool, Error> {
    let id = phi_core::commands::InitializeAccount::SPACE_ID;
    let own_theme = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM space_preferences WHERE space_id=? AND key='theme')",
        [id],
        |r| r.get(0),
    )?;
    let mut filled = super::space_presentation::copy(guest, looks.id.as_str(), db, id, own_theme)?;
    if let Some(theme) = &looks.appearance.theme
        && !own_theme
    {
        db.execute(
            "INSERT INTO space_preferences(space_id,key,text_value) VALUES(?,'theme',?)",
            params![id, theme],
        )?;
        filled = true;
    }
    if filled {
        db.execute(
            "UPDATE spaces SET revision=? WHERE local_id=?",
            params![revision, id],
        )?;
    }
    Ok(filled)
}
/// Test-only: takes both opacities out of a Space's seed, as a legacy
/// client's baseline of a Space without a raw override carries none.
#[cfg(test)]
pub(super) fn drop_seed_opacity(db: &Connection, local: &str) {
    let mut state = read(db, local).unwrap().unwrap();
    let mut entity = state.seed.as_ref().unwrap().entity().clone();
    if let Some(EntityKind::Space(s)) = &mut entity.kind {
        s.overlay_opacity_light = None;
        s.overlay_opacity_dark = None;
    }
    state.seed = Some(Seed::from_payload(&entity.encode()).unwrap());
    write(db, local, &state).unwrap();
}
fn baseline(db: &Connection, local: &str) -> Result<Option<PhiEntity>, Error> {
    let bytes: Option<Vec<u8>>=db.query_row("SELECT coalesce(pending_outbound,reconciled_payload) FROM entity_cursors WHERE kind=2 AND local_claim=?",[local],|r|r.get(0)).optional()?.flatten();
    bytes
        .map(|b| PhiEntity::decode(&b).map_err(|_| Error::InvalidData))
        .transpose()
}

fn binding(db: &Connection, intent: &Intents) -> Result<Option<SettingValue>, Error> {
    let Some(value) = intent.get(Field::LocalProfile) else {
        return Ok(None);
    };
    let Some(Scalar::String(local)) = &value.value else {
        return Err(Error::InvalidData);
    };
    let global: Option<Vec<u8>> = db.query_row("SELECT m.global_uuid FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=? AND p.availability=0",[local],|r|r.get(0)).optional()?;
    global
        .map(|b| {
            let mut mapped = value.clone();
            mapped.value = Some(Scalar::String(
                String::from_utf8(b).map_err(|_| Error::InvalidData)?,
            ));
            Ok(mapped)
        })
        .transpose()
}
/// An unresolved local binding remains durable. It cannot be represented by an
/// old account UUID, and must settle before either landing or publication.
pub(super) fn binding_parked(db: &Connection, local: &str) -> Result<bool, Error> {
    let Some(state) = read(db, local)? else {
        return Ok(false);
    };
    Ok(state.intent.get(Field::LocalProfile).is_some() && binding(db, &state.intent)?.is_none())
}

pub(super) fn reviewed_existing(
    db: &Connection,
    local: &str,
    operation: OperationId,
    revision: i64,
) -> Result<(), Error> {
    let mut state = read(db, local)?.unwrap_or(State {
        intent: Intents::new(Kind::Space),
        seed: None,
        revision,
    });
    state
        .intent
        .await_reviewed_fields(
            operation,
            StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
        )
        .map_err(|_| Error::InvalidData)?;
    state.revision = revision;
    db.execute(
        "UPDATE spaces SET revision=? WHERE local_id=?",
        params![revision, local],
    )?;
    write(db, local, &state)
}
pub(super) fn reviewed_field_pending(
    db: &Connection,
    local: &str,
    field: Field,
) -> Result<bool, Error> {
    Ok(read(db, local)?.is_some_and(|s| s.intent.awaiting_reviewed_field(field)))
}
pub(super) fn review_pending(db: &Connection, local: &str) -> Result<bool, Error> {
    Ok(read(db, local)?.is_some_and(|s| s.intent.pending_review().is_some()))
}

pub(super) struct Plan {
    pub(super) local: String,
    edits: Vec<(Field, Scalar)>,
    state: State,
    carrier: Option<PhiEntity>,
}
struct Row {
    name: String,
    color: String,
    icon: String,
    visibility: i64,
    availability: i64,
}
pub(super) fn plan(
    db: &Connection,
    command: &EditSpace,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let row=db.query_row("SELECT s.name,s.color_hex,s.icon_name,s.visibility,p.availability FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE s.local_id=?",[command.id.as_str()],|r|Ok(Row{name:r.get(0)?,color:r.get(1)?,icon:r.get(2)?,visibility:r.get(3)?,availability:r.get(4)?})).optional()?;
    let Some(Row {
        name,
        color,
        icon,
        visibility,
        availability,
    }) = row
    else {
        return Ok(Err(Rejection::NotFound));
    };
    if visibility != 0
        || availability != 0
        || command.id.as_str() == "incognito-space"
        || command.id.as_str().starts_with("space.incognito")
        || !space_deletion::writable(db, command.id.as_str())?
    {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    let edits = [
        (Field::Name, &command.name, name),
        (Field::Color, &command.color_hex, color),
        (Field::Icon, &command.icon_name, icon),
    ]
    .into_iter()
    .filter_map(|(f, desired, old)| {
        desired
            .as_ref()
            .filter(|s| !phi_core::text::content_equal(s, &old))
            .map(|s| (f, s.clone()))
    })
    .collect::<Vec<_>>();
    if edits.is_empty() {
        return Ok(Ok(None));
    }
    planned(db, command.id.as_str(), edits, false)
}

pub(super) fn plan_rebind(
    db: &Connection,
    command: &RebindSpace,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if command.id.as_str() == "default-space" {
        return Ok(Err(Rejection::InvalidState));
    }
    let owner: Option<String> = db
        .query_row(
            "SELECT profile_id FROM spaces WHERE local_id=?",
            [command.id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    let Some(owner) = owner else {
        return Ok(Err(Rejection::NotFound));
    };
    let current = LocalProfileId::new(owner.clone()).map_err(|_| Error::InvalidData)?;
    if command.id.as_str() == "incognito-space"
        || command.id.as_str().starts_with("space.incognito")
        || !writable_owner(db, &current, &SpaceRef::Space(command.id.clone()))?
        || !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
            [command.profile.as_str()],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    if owner == command.profile.as_str() {
        return Ok(Ok(None));
    }
    planned(
        db,
        command.id.as_str(),
        vec![(Field::LocalProfile, command.profile.as_str().into())],
        true,
    )
}

fn planned(
    db: &Connection,
    local: &str,
    edits: Vec<(Field, String)>,
    rebind: bool,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    Ok(field_plan(db, local, edits)?.map(|(plan, floor)| {
        Some(Planned {
            mutation: if rebind {
                Mutation::RebindSpace(Box::new(plan))
            } else {
                Mutation::EditSpace(Box::new(plan))
            },
            overwritten: Some(floor),
        })
    }))
}
pub(super) fn field_plan(
    db: &Connection,
    local: &str,
    edits: Vec<(Field, String)>,
) -> Result<Result<(Plan, i64), Rejection>, Error> {
    scalar_plan(
        db,
        local,
        edits
            .into_iter()
            .map(|(f, v)| (f, Scalar::String(v)))
            .collect(),
    )
}
pub(super) fn scalar_plan(
    db: &Connection,
    local: &str,
    edits: Vec<(Field, Scalar)>,
) -> Result<Result<(Plan, i64), Rejection>, Error> {
    let state = read(db, local)?.unwrap_or(State {
        intent: Intents::new(Kind::Space),
        seed: None,
        revision: 0,
    });
    let carrier = baseline(db, local)?.or_else(|| state.seed.as_ref().map(|s| s.entity().clone()));
    let mut probe = state.intent.clone();
    for (f, value) in &edits {
        if probe
            .edit(
                *f,
                value.clone(),
                i64::MAX,
                carrier
                    .as_ref()
                    .map(space)
                    .transpose()?
                    .and_then(|s| field(s, *f).as_ref()),
            )
            .is_err()
        {
            return Ok(Err(Rejection::InvalidState));
        }
    }
    let floor = state
        .intent
        .max_stamp()
        .unwrap_or(0)
        .max(state.seed.as_ref().map_or(0, Seed::max_stamp))
        .max(
            carrier
                .as_ref()
                .and_then(phi_core::projection::logical_max)
                .unwrap_or(0),
        );
    Ok(Ok((
        Plan {
            local: local.into(),
            edits,
            state,
            carrier,
        },
        floor,
    )))
}

/// Current completed rank, independent of mapping and pending inbound work.
pub(super) fn rank(db: &Connection, local: &str) -> Result<Option<SettingValue>, Error> {
    let state = read(db, local)?;
    if let Some(value) = state.as_ref().and_then(|s| s.intent.get(Field::Rank)) {
        return Ok(Some(value.clone()));
    }
    let base = baseline(db, local)?;
    let a = base
        .as_ref()
        .map(space)
        .transpose()?
        .and_then(|s| s.rank.as_ref());
    let b = state
        .as_ref()
        .and_then(|s| s.seed.as_ref())
        .map(|s| space(s.entity()))
        .transpose()?
        .and_then(|s| s.rank.as_ref());
    Ok(match (a, b) {
        (Some(a), Some(b)) => Some(phi_core::merge::lww(a, b).clone()),
        (a, b) => a.or(b).cloned(),
    })
}
pub(super) fn plan_rank(
    db: &Connection,
    local: &str,
    value: String,
) -> Result<Result<(Plan, i64), Rejection>, Error> {
    field_plan(db, local, vec![(Field::Rank, value)])
}
pub(super) fn apply_intent(
    db: &Connection,
    plan: &Plan,
    stamp: i64,
    revision: i64,
) -> Result<(), Error> {
    let mut state = State {
        intent: plan.state.intent.clone(),
        seed: plan.state.seed.clone(),
        revision,
    };
    for (f, value) in &plan.edits {
        let carrier = plan
            .carrier
            .as_ref()
            .map(space)
            .transpose()?
            .and_then(|s| field(s, *f).as_ref());
        state
            .intent
            .edit(*f, value.clone(), stamp, carrier)
            .map_err(|_| Error::InvalidData)?;
    }
    if state.seed.is_none() {
        state.seed = plan
            .carrier
            .as_ref()
            .map(|p| Seed::from_payload(&p.encode()).map_err(|_| Error::InvalidData))
            .transpose()?;
    }
    write(db, &plan.local, &state)
}

pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    stamp: i64,
    date: LocalTimestamp,
    revision: i64,
    after_row: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let mut state = State {
        intent: plan.state.intent.clone(),
        seed: plan.state.seed.clone(),
        revision,
    };
    for (f, value) in &plan.edits {
        let column = match f {
            Field::Name => "name",
            Field::Color => "color_hex",
            Field::Icon => "icon_name",
            Field::LocalProfile => "profile_id",
            _ => return Err(Error::InvalidData),
        };
        let Scalar::String(text) = value else {
            return Err(Error::InvalidData);
        };
        db.execute(
            &format!("UPDATE spaces SET {column}=?,updated_at=?,revision=? WHERE local_id=?"),
            params![text, TimestampValue(date), revision, plan.local],
        )?;
        if *f == Field::LocalProfile {
            super::space_binding::retag(db, &plan.local, text, revision)?;
            // The accepted local binding replaces the previously held remote
            // owner. The cursor payload is retained for exact request history;
            // projection translates the new local intent through current maps.
            db.execute("UPDATE entity_cursors SET held_global_profile=NULL,held_local_profile=NULL WHERE kind=2 AND local_claim=?", [&plan.local])?;
        }
        let carrier = plan
            .carrier
            .as_ref()
            .map(space)
            .transpose()?
            .and_then(|s| field(s, *f).as_ref());
        state
            .intent
            .edit(*f, value.clone(), stamp, carrier)
            .map_err(|_| Error::InvalidData)?;
    }
    after_row()?;
    if state.seed.is_none() {
        state.seed = plan
            .carrier
            .as_ref()
            .map(|p| Seed::from_payload(&p.encode()).map_err(|_| Error::InvalidData))
            .transpose()?;
    }
    write(db, &plan.local, &state)
}

/// Account identity comes only from the authorized cursor. An authored local
/// Profile binding resolves through current mappings; a seed's old binding is
/// never reused as mapping authority.
pub(super) fn project(
    db: &Connection,
    local: &str,
    base: &PhiEntity,
    incoming: bool,
) -> Result<PhiEntity, Error> {
    let Some(state) = read(db, local)? else {
        return Ok(base.clone());
    };
    let mut out = base.clone();
    let Some(EntityKind::Space(s)) = &mut out.kind else {
        return Err(Error::InvalidData);
    };
    for f in FIELDS {
        if f == Field::Theme && s.space_uuid == "default-space" {
            continue;
        }

        if state.intent.awaiting_reviewed_field(f) {
            continue;
        }
        let seeded = state
            .seed
            .as_ref()
            .map(|s| space(s.entity()))
            .transpose()?
            .and_then(|s| field(s, f).as_ref());
        let authored = state.intent.get(f);
        let candidate = authored.or(seeded);
        if let Some(candidate) = candidate {
            let value = if incoming || authored.is_none() {
                phi_core::merge::lww(candidate, wire::value(field(s, f))).clone()
            } else {
                candidate.clone()
            };
            *field_mut(s, f) = Some(value);
        }
    }
    if let Some(candidate) = binding(db, &state.intent)? {
        s.profile_uuid = Some(if incoming {
            phi_core::merge::lww(&candidate, wire::value(&s.profile_uuid)).clone()
        } else {
            candidate
        });
    }
    phi_core::projection::carry_unknown(&out, Some(base), None).map_err(|_| Error::InvalidData)
}
/// Build an attributable first projection without authoring an edit. The caller
/// supplies the authorized account identity and a previously planned rank.
pub(super) fn initial_projection(
    db: &Connection,
    local: &str,
    global: &str,
    rank: SettingValue,
) -> Result<Option<PhiEntity>, Error> {
    let Some(state) = read(db, local)? else {
        return Ok(None);
    };
    if state.intent.pending_review().is_some() {
        return Ok(None);
    }
    let (name, color, icon, profile, created): (String, String, String, String, TimestampValue) =
        db.query_row(
            "SELECT name,color_hex,icon_name,profile_id,created_at FROM spaces WHERE local_id=?",
            [local],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
    let mut entity = state
        .seed
        .as_ref()
        .map(|s| s.entity().clone())
        .unwrap_or(PhiEntity {
            kind: Some(EntityKind::Space(SpaceEntity::default())),
            ..Default::default()
        });
    let Some(EntityKind::Space(out)) = &mut entity.kind else {
        return Err(Error::InvalidData);
    };
    for f in FIELDS {
        if f == Field::Rank {
            continue;
        }
        if f == Field::Theme && global == "default-space" {
            out.theme_id = None;
            continue;
        }
        let expected = match f {
            Field::Name => Scalar::String(name.clone()),
            Field::Color => Scalar::String(color.clone()),
            Field::Icon => Scalar::String(icon.clone()),
            Field::Theme => {
                Scalar::String(super::space_theme::read(db, local)?.unwrap_or_default())
            }
            Field::OpacityLight | Field::OpacityDark => {
                let raw = super::space_opacity::read(db, local, f)?;
                let Ok(value) = phi_core::legacy_metadata::raw_opacity_milli(raw) else {
                    return Ok(None);
                };
                Scalar::Int(value)
            }
            _ => return Err(Error::InvalidData),
        };
        let candidate = if let Some(authored) = state.intent.get(f) {
            authored.clone()
        } else if let Some(seed) = &state.seed {
            let old = wire::value(field(space(seed.entity())?, f));
            // An opacity that the seed lacks (a legacy client's baseline
            // carries none when the Space has no raw override) beside a local
            // "no override" stays absent, as the seed has it, instead of
            // being compared as 0 (the coordinator's ruling of 2026-12-03;
            // the design is the implementer's).
            if old.value.is_none()
                && matches!(f, Field::OpacityLight | Field::OpacityDark)
                && expected == Scalar::Int(-1)
            {
                continue;
            }
            let mut value = old.clone();
            value.value = Some(match f {
                Field::OpacityLight | Field::OpacityDark => Scalar::Int(old.integer()),
                _ => Scalar::String(old.str().into()),
            });
            value
        } else {
            return Ok(None);
        };
        // A negative wire opacity means no raw override; retain its exact value.
        let same = candidate.value == Some(expected.clone())
            || (matches!(f, Field::OpacityLight | Field::OpacityDark)
                && expected == Scalar::Int(-1)
                && candidate.integer() < 0);
        if !same {
            return Ok(None);
        }
        *field_mut(out, f) = Some(candidate);
    }
    out.space_uuid = global.into();
    out.rank = Some(rank);
    out.created_at_ms = created
        .0
        .to_wire_milliseconds(phi_core::timestamp::MillisecondRounding::TowardZero)
        .map_err(|_| Error::InvalidData)?;
    if global == "default-space" {
        out.profile_uuid = None;
    } else if let Some(value) = binding(db, &state.intent)? {
        out.profile_uuid = Some(value);
    } else {
        // A retained seed supplies the stamp, never the current mapping.
        if state.intent.get(Field::LocalProfile).is_some() {
            return Ok(None);
        }
        let Some(seed) = &state.seed else {
            return Ok(None);
        };
        let Some(mapped) = db.query_row("SELECT m.global_uuid FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=? AND p.availability=0",[&profile],|r|r.get::<_,Vec<u8>>(0)).optional()? else { return Ok(None) };
        let mut value = wire::value(&space(seed.entity())?.profile_uuid).clone();
        value.value = Some(Scalar::String(
            String::from_utf8(mapped).map_err(|_| Error::InvalidData)?,
        ));
        out.profile_uuid = Some(value);
    }
    Ok(Some(entity))
}
pub(super) fn save_initial_seed(
    db: &Connection,
    local: &str,
    entity: &PhiEntity,
) -> Result<(), Error> {
    let mut state = read(db, local)?.ok_or(Error::InvalidData)?;
    state.seed = Some(Seed::from_payload(&entity.encode()).map_err(|_| Error::InvalidData)?);
    write(db, local, &state)
}
pub(super) fn matches_initial_seed(
    db: &Connection,
    local: &str,
    bytes: &[u8],
) -> Result<bool, Error> {
    Ok(read(db, local)?
        .and_then(|s| s.seed)
        .is_some_and(|s| s.entity().encode() == bytes))
}

pub(super) fn retains_raw(
    db: &Connection,
    local: &str,
    f: Field,
    winner: &SettingValue,
) -> Result<bool, Error> {
    Ok(read(db, local)?
        .as_ref()
        .and_then(|s| s.intent.get(f))
        .is_some_and(|v| v.value == winner.value && v.updated_at_ms == winner.updated_at_ms))
}

pub(super) fn landed(
    db: &Connection,
    local: &str,
    entity: &PhiEntity,
    revision: i64,
) -> Result<(), Error> {
    let Some(mut state) = read(db, local)? else {
        return Ok(());
    };
    let current = space(entity)?;
    let version = StoreRevision::new(state.revision).map_err(|_| Error::InvalidData)?;
    for f in INTENT_FIELDS {
        if let Some(authored) = state.intent.get(f).cloned() {
            let winner = wire::value(field(current, f));
            let projected = if f == Field::LocalProfile {
                binding(db, &state.intent)?.ok_or(Error::InvalidData)?
            } else {
                authored.clone()
            };
            if projected.value != winner.value || projected.updated_at_ms != winner.updated_at_ms {
                state.intent.acknowledge(f, &authored, version, version);
            }
        }
    }
    state.intent.land_reviewed_fields();
    state.seed = Some(Seed::from_payload(&entity.encode()).map_err(|_| Error::InvalidData)?);
    state.revision = revision;
    write(db, local, &state)
}
/// Exact request revision is required even when the clock has saturated and
/// the user has changed A -> B -> A while an older A request was in flight.
pub(super) fn accepted(
    db: &Connection,
    snapshot: &phi_core::sync::prepared::Snapshot,
) -> Result<bool, Error> {
    let Some(local) = snapshot.local_claim.as_deref() else {
        return Ok(false);
    };
    let Some(mut state) = read(db, local)? else {
        return Ok(false);
    };
    let revision: i64 = db.query_row(
        "SELECT revision FROM spaces WHERE local_id=?",
        [local],
        |r| r.get(0),
    )?;
    if revision != snapshot.local_revision || state.revision > snapshot.local_revision {
        return Ok(false);
    }
    let bytes = snapshot.projection.as_deref().ok_or(Error::InvalidData)?;
    let entity = PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
    let s = space(&entity)?;
    let revision = StoreRevision::new(revision).map_err(|_| Error::InvalidData)?;
    for f in INTENT_FIELDS {
        if let Some(authored) = state.intent.get(f).cloned() {
            let sent = wire::value(field(s, f));
            let projected = if f == Field::LocalProfile {
                binding(db, &state.intent)?
            } else {
                Some(authored.clone())
            };
            if projected
                .as_ref()
                .is_some_and(|v| v.value == sent.value && v.updated_at_ms == sent.updated_at_ms)
            {
                state.intent.acknowledge(f, &authored, revision, revision);
            }
        }
    }
    state.seed = Some(Seed::from_payload(bytes).map_err(|_| Error::InvalidData)?);
    write(db, local, &state)?;
    Ok(state.intent.is_empty())
}
pub(super) fn retain_cleanup_seeds(db: &Connection) -> Result<(), Error> {
    let mut q=db.prepare("SELECT c.local_claim,coalesce(c.pending_outbound,c.reconciled_payload),s.revision FROM entity_cursors c JOIN spaces s ON s.local_id=c.local_claim WHERE c.kind=2 AND coalesce(c.pending_outbound,c.reconciled_payload) IS NOT NULL")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let local: String = row.get(0)?;
        let bytes: Vec<u8> = row.get(1)?;
        let mut state = read(db, &local)?.unwrap_or(State {
            intent: Intents::new(Kind::Space),
            seed: None,
            revision: row.get(2)?,
        });
        // Pending inbound is not a completed local projection. Its fields must
        // not silently become accepted local data when an account is retired.
        state.seed = Some(Seed::from_payload(&bytes).map_err(|_| Error::InvalidData)?);
        write(db, &local, &state)?;
    }
    // Cleanup abandons pending account choices before their parent is retired.
    let mut q = db.prepare("SELECT local_id FROM space_local_state")?;
    let locals = q
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for local in locals {
        let mut state = read(db, &local)?.ok_or(Error::InvalidData)?;
        if state.intent.pending_review().is_some() {
            state.intent.cancel_reviewed_fields();
            state.revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
            db.execute(
                "UPDATE spaces SET revision=? WHERE local_id=?",
                params![state.revision, local],
            )?;
            write(db, &local, &state)?;
        }
    }
    Ok(())
}
pub(super) fn validate(db: &Connection, revision: i64) -> Result<i64, Error> {
    let mut q=db.prepare("SELECT l.local_id,s.name,s.color_hex,s.icon_name,s.revision,s.profile_id FROM space_local_state l JOIN spaces s ON s.local_id=l.local_id")?;
    let mut rows = q.query([])?;
    let mut high = 0;
    let mut reviewed_spaces = None;
    while let Some(row) = rows.next()? {
        let local: String = row.get(0)?;
        let state = read(db, &local)?.ok_or(Error::InvalidData)?;
        let model_revision: i64 = row.get(4)?;
        if state.revision < 0 || state.revision > model_revision || model_revision > revision {
            return Err(Error::InvalidData);
        }
        if state.intent.is_empty() && state.seed.is_none() {
            return Err(Error::InvalidData);
        }
        if let Some(reviewed) = state.intent.pending_review() {
            if reviewed.revision().get() > state.revision {
                return Err(Error::InvalidData);
            }
            if reviewed_spaces.is_none() {
                reviewed_spaces = Some(pairing::ReviewedSpaces::load(db)?);
            }
            reviewed_spaces
                .as_ref()
                .ok_or(Error::InvalidData)?
                .validate(db, &local, reviewed)?;
        }
        for (f, v) in state.intent.retained_iter() {
            if matches!(f, Field::OpacityLight | Field::OpacityDark) {
                let raw = super::space_opacity::read(db, &local, f)?;
                let milli = phi_core::legacy_metadata::raw_opacity_milli(raw)
                    .map_err(|_| Error::InvalidData)?;
                if v.value != Some(Scalar::Int(milli)) {
                    return Err(Error::InvalidData);
                }
                continue;
            }
            if f == Field::Theme && local != "default-space" {
                let theme = super::space_theme::read(db, &local)?.unwrap_or_default();
                if v.value != Some(Scalar::String(theme)) {
                    return Err(Error::InvalidData);
                }
                continue;
            }
            let column = match f {
                Field::Name => 1,
                Field::Color => 2,
                Field::Icon => 3,
                Field::LocalProfile if local != "default-space" => 5,
                // Rank is owned by this state; raw strip indices are a projection.
                Field::Rank => continue,
                _ => return Err(Error::UnsupportedState),
            };
            if v.value != Some(Scalar::String(row.get(column)?)) {
                return Err(Error::InvalidData);
            }
        }
        high = high
            .max(state.intent.max_stamp().unwrap_or(0))
            .max(state.seed.as_ref().map_or(0, Seed::max_stamp));
    }
    Ok(high)
}
