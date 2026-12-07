//! Pinned legacy Space/Profile snapshot reconstruction for attributable intent.
//!
//! These inputs retain legacy wire strings, presence and raw numbers. They are
//! neither host commands nor publication admission. The importer must validate
//! identity/mapping/eligibility and retain original evidence. New core commands
//! stamp when committed; a publishing loop must not call this with a fresh time.
//! Apply the shared unknown carrier after reconstruction, before comparison.
use crate::{
    clock, merge, rank, text,
    timestamp::{LocalTimestamp, MillisecondRounding},
    wire::{ProfileEntity, Scalar, SettingValue, SpaceEntity, value},
};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default)]
pub struct ProfileCursor {
    pub blocked: bool,
    pub baseline: Option<ProfileEntity>,
    pub pending: Option<ProfileEntity>,
    pub local_name_at_baseline: Option<String>,
    pub converged_local_name: Option<String>,
}
#[derive(Clone, Debug)]
pub struct Profile {
    pub mapped_uuid: Option<String>,
    pub display_name: String,
    pub created_at_ms: i64,
    pub cursor: Option<ProfileCursor>,
}
#[derive(Clone, Debug, Default)]
pub struct SpaceCursor {
    pub blocked: bool,
    pub baseline: Option<SpaceEntity>,
    pub pending: Option<SpaceEntity>,
    pub held_for_local_profile: Option<String>,
    pub held_profile: Option<String>,
}
#[derive(Clone, Debug)]
pub struct Space {
    pub mapped_uuid: Option<String>,
    pub local_profile: String,
    pub mapped_profile: Option<String>,
    pub name: String,
    pub color_hex: String,
    pub icon_name: String,
    pub theme_id: Option<String>,
    pub opacity_light: Option<f64>,
    pub opacity_dark: Option<f64>,
    pub created: LocalTimestamp,
    pub cursor: Option<SpaceCursor>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    OpacityRange,
    TimestampRange,
    Rank(rank::RankError),
}

fn stamped(
    mut local: SettingValue,
    baseline: Option<&SettingValue>,
    pending: Option<&SettingValue>,
    now: i64,
) -> SettingValue {
    let signature = merge::value_signature(&local);
    local.updated_at_ms =
        if let Some(baseline) = baseline.filter(|b| merge::value_signature(b) == signature) {
            baseline.updated_at_ms
        } else if let Some(pending) = pending.filter(|p| merge::value_signature(p) == signature) {
            pending.updated_at_ms
        } else {
            clock::edit_stamp(now, pending.or(baseline).map_or(0, |v| v.updated_at_ms))
        };
    local
}
pub fn profile(local: &Profile, now: i64) -> Option<ProfileEntity> {
    let uuid = local
        .mapped_uuid
        .as_deref()
        .filter(|uuid| !uuid.is_empty())?;
    let cursor = local.cursor.as_ref();
    if cursor.is_some_and(|c| c.blocked) {
        return None;
    }
    let baseline = cursor.and_then(|c| c.baseline.as_ref());
    let pending = baseline.and_then(|_| cursor.and_then(|c| c.pending.as_ref()));
    let name = if let Some(baseline) = baseline {
        if let Some(pending) = pending.filter(|_| {
            cursor
                .and_then(|c| c.converged_local_name.as_ref())
                .is_some_and(|name| text::content_equal(name, &local.display_name))
        }) {
            value(&pending.name).clone()
        } else if cursor
            .and_then(|c| c.local_name_at_baseline.as_ref())
            .is_none_or(|name| text::content_equal(name, &local.display_name))
        {
            value(&baseline.name).clone()
        } else {
            stamped(
                SettingValue::string(&local.display_name, 0),
                Some(value(&baseline.name)),
                pending.map(|p| value(&p.name)),
                now,
            )
        }
    } else {
        SettingValue::string(&local.display_name, 0)
    };
    Some(ProfileEntity {
        profile_uuid: uuid.into(),
        name: Some(name),
        created_at_ms: local.created_at_ms,
        ..Default::default()
    })
}

/// Exact legacy Double multiply-then-round, with checked conversion in place of
/// Swift's trap. Negative values are retained, not clamped to slider bounds.
pub fn opacity_milli(value: Option<f64>) -> Result<i64, Error> {
    let Some(value) = value else { return Ok(-1) };
    let rounded = (value * 1000.0).round();
    if !rounded.is_finite()
        || !(-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&rounded)
    {
        return Err(Error::OpacityRange);
    }
    Ok(rounded as i64)
}
/// Convert preserved source numbers with the same native Double semantics.
pub fn raw_opacity_milli(value: Option<crate::numeric::RawNumber>) -> Result<i64, Error> {
    opacity_milli(value.map(|n| match n {
        crate::numeric::RawNumber::Integer(v) => v as f64,
        crate::numeric::RawNumber::Binary64(b) => f64::from_bits(b),
        crate::numeric::RawNumber::Binary32(b) => f32::from_bits(b) as f64,
    }))
}
fn baseline(local: &Space) -> Option<&SpaceEntity> {
    local.cursor.as_ref().and_then(|c| c.baseline.as_ref())
}
fn baseline_rank(local: &Space) -> Option<&str> {
    baseline(local)
        .map(|b| value(&b.rank).str())
        .filter(|r| rank::is_legal(r))
}
/// Input order is the already-filtered legacy user-Space strip order. A pending
/// arrival or hidden/deleted/refused cursor excludes the entire row. A missing
/// Profile mapping is checked after rank allocation, as in the pinned snapshot.
pub fn spaces(locals: &[Space], now: i64) -> Result<BTreeMap<String, SpaceEntity>, Error> {
    let eligible: Vec<_> = locals
        .iter()
        .filter_map(|local| {
            let uuid = local.mapped_uuid.as_deref()?;
            (!local.cursor.as_ref().is_some_and(|c| c.blocked)).then_some((uuid, local))
        })
        .collect();
    let order: Vec<_> = eligible
        .iter()
        .map(|(uuid, local)| rank::RankedItem {
            uuid: (*uuid).into(),
            rank: baseline_rank(local).map(str::to_owned),
        })
        .collect();
    let ranks = rank::assign(&order).map_err(Error::Rank)?;
    let mut output = BTreeMap::new();
    for (uuid, local) in eligible {
        let baseline = baseline(local);
        let cursor = local.cursor.as_ref();
        let pending = baseline.and_then(|_| cursor.and_then(|c| c.pending.as_ref()));
        let field = |local: SettingValue, get: fn(&SpaceEntity) -> &Option<SettingValue>| {
            Some(stamped(
                local,
                baseline.map(|b| value(get(b))),
                pending.map(|p| value(get(p))),
                now,
            ))
        };
        let rank = ranks
            .get(uuid)
            .map(String::as_str)
            .or_else(|| baseline_rank(local))
            .unwrap_or("V");
        let rank_stamp = if baseline.is_none() {
            0
        } else if ranks.contains_key(uuid) {
            if let Some(pending) =
                pending.filter(|p| text::content_equal(value(&p.rank).str(), rank))
            {
                value(&pending.rank).updated_at_ms
            } else {
                clock::edit_stamp(
                    now,
                    pending
                        .or(baseline)
                        .map_or(0, |e| value(&e.rank).updated_at_ms),
                )
            }
        } else {
            baseline.map_or(0, |b| value(&b.rank).updated_at_ms)
        };
        let mut entity = SpaceEntity {
            space_uuid: uuid.into(),
            name: field(SettingValue::string(&local.name, 0), |e| &e.name),
            icon_name: field(SettingValue::string(&local.icon_name, 0), |e| &e.icon_name),
            color_hex: field(SettingValue::string(&local.color_hex, 0), |e| &e.color_hex),
            rank: Some(SettingValue::string(rank, rank_stamp)),
            ..Default::default()
        };
        if uuid != "default-space" {
            let held = cursor
                .filter(|c| {
                    c.held_for_local_profile
                        .as_ref()
                        .is_some_and(|p| text::content_equal(p, &local.local_profile))
                })
                .and_then(|c| c.held_profile.as_ref())
                .zip(baseline);
            entity.profile_uuid = if let Some((held, baseline)) = held {
                Some(SettingValue::string(
                    held,
                    value(&baseline.profile_uuid).updated_at_ms,
                ))
            } else if let Some(profile) = &local.mapped_profile {
                field(SettingValue::string(profile, 0), |e| &e.profile_uuid)
            } else {
                continue;
            };
            entity.theme_id = field(
                SettingValue::string(local.theme_id.as_deref().unwrap_or(""), 0),
                |e| &e.theme_id,
            );
        }
        entity.overlay_opacity_light = field(
            SettingValue {
                value: Some(Scalar::Int(opacity_milli(local.opacity_light)?)),
                ..Default::default()
            },
            |e| &e.overlay_opacity_light,
        );
        entity.overlay_opacity_dark = field(
            SettingValue {
                value: Some(Scalar::Int(opacity_milli(local.opacity_dark)?)),
                ..Default::default()
            },
            |e| &e.overlay_opacity_dark,
        );
        entity.created_at_ms = local
            .created
            .to_wire_milliseconds(MillisecondRounding::TowardZero)
            .map_err(|_| Error::TimestampRange)?;
        output.insert(uuid.into(), entity);
    }
    Ok(output)
}
