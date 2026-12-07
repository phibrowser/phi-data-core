//! Frozen Mac owned-kind projection stamps for attributable legacy pending edits.
//! New core commands reserve logical stamps when accepted; they must never call
//! these wall-date derivations again at publication time. No clock is persisted
//! here: the importer/owner must reserve every resulting stamp before landing it.
use crate::{
    clock, merge, text,
    timestamp::{self, LocalTimestamp, MillisecondRounding},
    wire::*,
};

#[derive(Clone, Copy, Debug)]
pub struct OwnedDates {
    pub created: LocalTimestamp,
    pub content: Option<LocalTimestamp>,
}
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    pub now: i64,
    pub high_water: i64,
    pub wall_offset: i64,
}
fn corrected(date: LocalTimestamp, context: Clock) -> Result<i64, timestamp::Error> {
    Ok(clock::corrected(
        date.to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)?,
        context.wall_offset,
    ))
}
fn restamp(field: &mut Option<SettingValue>, baseline: &Option<SettingValue>, edit: i64) {
    let stamp = if merge::value_signature(value(field)) == merge::value_signature(value(baseline)) {
        value(baseline).updated_at_ms
    } else {
        clock::edit_stamp(edit, value(baseline).updated_at_ms)
    };
    field.get_or_insert_default().updated_at_ms = stamp;
}
fn stamp(field: &mut Option<SettingValue>, stamp: i64) {
    field.get_or_insert_default().updated_at_ms = stamp;
}
fn same_location(left: &BookmarkEntity, right: &BookmarkEntity) -> bool {
    let a = value(&left.parent_uuid).str();
    let b = value(&right.parent_uuid).str();
    if a.is_empty() && b.is_empty() {
        text::content_equal(
            value(&left.space_uuid).str(),
            value(&right.space_uuid).str(),
        )
    } else {
        !a.is_empty() && !b.is_empty() && text::content_equal(a, b)
    }
}

pub fn bookmark(
    projected: &BookmarkEntity,
    baseline: Option<&BookmarkEntity>,
    dates: OwnedDates,
    location: Option<LocalTimestamp>,
    rank: &str,
    context: Clock,
) -> Result<BookmarkEntity, timestamp::Error> {
    let mut out = projected.clone();
    out.rank = Some(SettingValue::string(rank, 0));
    let content = corrected(dates.content.unwrap_or(dates.created), context)?;
    let location = location.map(|date| corrected(date, context)).transpose()?;
    let Some(baseline) = baseline else {
        let created = clock::edit_stamp(content, context.high_water);
        let located = location
            .map(|time| clock::edit_stamp(time, context.high_water))
            .unwrap_or(0);
        stamp(&mut out.space_uuid, located);
        stamp(&mut out.parent_uuid, located);
        for field in [
            &mut out.title,
            &mut out.url,
            &mut out.secondary_url,
            &mut out.secondary_title,
        ] {
            stamp(field, created);
        }
        return Ok(out);
    };
    out.created_at_ms = merge::created_at(out.created_at_ms, baseline.created_at_ms);
    if baseline.source != 0 {
        out.source = baseline.source;
    }
    if !value(&out.parent_uuid).str().is_empty() {
        out.space_uuid = Some(value(&baseline.space_uuid).clone());
    }
    let baseline_location = merge::bookmark_location_stamp(baseline);
    let located = if same_location(&out, baseline) {
        baseline_location
    } else {
        location
            .map(|time| clock::edit_stamp(time, baseline_location))
            .unwrap_or(context.now)
    };
    stamp(&mut out.space_uuid, located);
    stamp(&mut out.parent_uuid, located);
    restamp(&mut out.rank, &baseline.rank, context.now);
    for (local, remote) in [
        (&mut out.title, &baseline.title),
        (&mut out.url, &baseline.url),
        (&mut out.secondary_url, &baseline.secondary_url),
        (&mut out.secondary_title, &baseline.secondary_title),
    ] {
        restamp(local, remote, content);
    }
    Ok(out)
}

pub fn pin(
    projected: &PinTabEntity,
    baseline: Option<&PinTabEntity>,
    dates: OwnedDates,
    rank: &str,
    context: Clock,
) -> Result<PinTabEntity, timestamp::Error> {
    let mut out = projected.clone();
    out.rank = Some(SettingValue::string(rank, 0));
    let content = corrected(dates.content.unwrap_or(dates.created), context)?;
    if value(&out.split_partner_uuid).str().is_empty()
        && let Some(baseline) = baseline
        && !value(&baseline.split_partner_uuid).str().is_empty()
    {
        out.split_partner_uuid = Some(value(&baseline.split_partner_uuid).clone());
    }
    let Some(baseline) = baseline else {
        let created = clock::edit_stamp(content, context.high_water);
        stamp(&mut out.title, created);
        stamp(&mut out.url, created);
        stamp(&mut out.split_partner_uuid, context.now);
        return Ok(out);
    };
    out.created_at_ms = merge::created_at(out.created_at_ms, baseline.created_at_ms);
    if baseline.source != 0 {
        out.source = baseline.source;
    }
    restamp(&mut out.rank, &baseline.rank, context.now);
    restamp(&mut out.title, &baseline.title, content);
    restamp(&mut out.url, &baseline.url, content);
    restamp(
        &mut out.split_partner_uuid,
        &baseline.split_partner_uuid,
        context.now,
    );
    Ok(out)
}

fn rule_content(rule: &mut UrlRuleEntity, time: i64) {
    for field in [&mut rule.host, &mut rule.path_prefix, &mut rule.ask] {
        stamp(field, time);
    }
}
pub fn rule(
    projected: &UrlRuleEntity,
    baseline: Option<&UrlRuleEntity>,
    dates: OwnedDates,
    target: Option<LocalTimestamp>,
    rank: &str,
    context: Clock,
) -> Result<UrlRuleEntity, timestamp::Error> {
    let mut out = projected.clone();
    out.rank = Some(SettingValue::string(rank, 0));
    let content = corrected(dates.content.unwrap_or(dates.created), context)?;
    let target = corrected(target.unwrap_or(dates.created), context)?;
    let Some(baseline) = baseline else {
        rule_content(&mut out, clock::edit_stamp(content, context.high_water));
        stamp(
            &mut out.target_space_uuid,
            clock::edit_stamp(target, context.high_water),
        );
        return Ok(out);
    };
    out.created_at_ms = merge::created_at(out.created_at_ms, baseline.created_at_ms);
    if baseline.source != 0 {
        out.source = baseline.source;
    }
    let content =
        if merge::url_rule_content_signature(&out) == merge::url_rule_content_signature(baseline) {
            value(&baseline.host).updated_at_ms
        } else {
            clock::edit_stamp(content, value(&baseline.host).updated_at_ms)
        };
    rule_content(&mut out, content);
    if merge::value_signature(value(&out.target_space_uuid))
        != merge::value_signature(value(&baseline.target_space_uuid))
    {
        stamp(
            &mut out.target_space_uuid,
            clock::edit_stamp(target, value(&baseline.target_space_uuid).updated_at_ms),
        );
        stamp(&mut out.rank, context.now);
    } else {
        stamp(
            &mut out.target_space_uuid,
            value(&baseline.target_space_uuid).updated_at_ms,
        );
        restamp(&mut out.rank, &baseline.rank, context.now);
    }
    Ok(out)
}
