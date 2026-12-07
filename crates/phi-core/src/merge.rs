//! Pure legacy conflict rules. Admission, identity validation and deletion are
//! separate responsibilities: merging alone does not authorize materialization.

use crate::wire::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha1::{Digest, Sha1};
use unicode_segmentation::UnicodeSegmentation;
#[path = "unicode_number.rs"]
mod unicode_number;

pub fn source(left: i32, right: i32) -> i32 {
    match (left, right) {
        (0, r) => r,
        (l, 0) => l,
        (l, r) => l.min(r),
    }
}
pub fn created_at(left: i64, right: i64) -> i64 {
    [left, right]
        .into_iter()
        .filter(|v| *v > 0)
        .min()
        .unwrap_or(0)
}
pub fn lww<'a>(left: &'a SettingValue, right: &'a SettingValue) -> &'a SettingValue {
    match left.updated_at_ms.cmp(&right.updated_at_ms) {
        std::cmp::Ordering::Less => right,
        std::cmp::Ordering::Greater => left,
        std::cmp::Ordering::Equal => {
            if left.encode() < right.encode() {
                right
            } else {
                left
            }
        }
    }
}
fn field(left: &Option<SettingValue>, right: &Option<SettingValue>) -> Option<SettingValue> {
    Some(lww(value(left), value(right)).clone())
}
pub fn value_signature(value: &SettingValue) -> Vec<u8> {
    let mut stripped = value.clone();
    stripped.updated_at_ms = 0;
    stripped.encode()
}
fn signatures(fields: &[&Option<SettingValue>]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend(value_signature(value(f)));
        out.push(0);
    }
    out
}
/// A field that is absent until first used (Mac 461fd42d, the wider splits):
/// assigned only when one side carries it, so two absent sides stay absent and
/// the bytes of every item that never used it are unchanged.
fn present_field(
    left: &Option<SettingValue>,
    right: &Option<SettingValue>,
    merged: &mut Option<SettingValue>,
) {
    if left.is_some() || right.is_some() {
        *merged = field(left, right);
    }
}
/// The Mac signs these fields by their text only, so absent and `""` agree.
fn texts(out: &mut Vec<u8>, fields: &[&Option<SettingValue>]) {
    for (index, f) in fields.iter().enumerate() {
        if index > 0 {
            out.push(0);
        }
        out.extend_from_slice(value(f).str().as_bytes());
    }
}
fn max_stamp(fields: &[&Option<SettingValue>]) -> i64 {
    fields
        .iter()
        .map(|f| value(f).updated_at_ms)
        .max()
        .unwrap_or(0)
}
fn identity(left: &str, right: &str) -> String {
    if left.is_empty() {
        right.to_owned()
    } else {
        left.to_owned()
    }
}

pub fn settings(local: &SettingEntity, remote: &SettingEntity) -> SettingEntity {
    // This legacy kind starts from LOCAL, including its top-level unknowns.
    let mut merged = local.clone();
    for (key, rv) in &remote.values {
        let winner = merged.values.get(key).map_or(rv, |lv| lww(lv, rv)).clone();
        merged.values.insert(key.clone(), winner);
    }
    merged
}

macro_rules! merge_fields {
    ($m:ident, $l:ident, $r:ident; $( $f:ident ),* $(,)?) => { $( $m.$f = field(&$l.$f, &$r.$f); )* }
}

pub fn space(local: &SpaceEntity, remote: &SpaceEntity) -> SpaceEntity {
    let mut merged = remote.clone();
    merged.space_uuid = identity(&local.space_uuid, &remote.space_uuid);
    merge_fields!(merged, local, remote; name, icon_name, color_hex, rank, overlay_opacity_light, overlay_opacity_dark);
    if local.profile_uuid.is_some() || remote.profile_uuid.is_some() {
        merged.profile_uuid = field(&local.profile_uuid, &remote.profile_uuid);
    }
    if local.theme_id.is_some() || remote.theme_id.is_some() {
        merged.theme_id = field(&local.theme_id, &remote.theme_id);
    }
    merged.created_at_ms = created_at(local.created_at_ms, remote.created_at_ms);
    merged
}

/// Frozen Mac Agent-Space predicate. Swift Character.isNumber examines the first
/// scalar of each extended grapheme, including numeric ideographs and fractions.
/// A combining suffix is part of that character; it is not a separate non-digit.
pub fn space_refuses(entity: &SpaceEntity) -> bool {
    if value(&entity.icon_name).str() != "emoji:1F916" {
        return false;
    }
    match value(&entity.color_hex).str() {
        "#5856D6" => return true,
        "#8E8E93" => {}
        _ => return false,
    }
    let name = value(&entity.name).str();
    let mut characters = name.graphemes(true);
    characters.next() == Some("R")
        && characters.clone().next().is_some()
        && characters.all(|character| {
            character
                .chars()
                .next()
                .is_some_and(unicode_number::is_number)
        })
}

pub fn bookmark_location_stamp(e: &BookmarkEntity) -> i64 {
    if value(&e.parent_uuid).str().is_empty() {
        value(&e.space_uuid).updated_at_ms
    } else {
        value(&e.parent_uuid).updated_at_ms
    }
}
fn bookmark_ballot(e: &BookmarkEntity) -> SettingValue {
    let parent = value(&e.parent_uuid).str();
    let location = if parent.is_empty() {
        format!("s\0{}", value(&e.space_uuid).str())
    } else {
        format!("p\0{parent}")
    };
    SettingValue::string(location, bookmark_location_stamp(e))
}
pub fn bookmark(local: &BookmarkEntity, remote: &BookmarkEntity) -> BookmarkEntity {
    let mut merged = remote.clone();
    merged.bookmark_uuid = identity(&local.bookmark_uuid, &remote.bookmark_uuid);
    let lb = bookmark_ballot(local);
    let rb = bookmark_ballot(remote);
    let winner = if *lww(&lb, &rb) == lb { local } else { remote };
    if lb == rb {
        merge_fields!(merged, local, remote; space_uuid, parent_uuid);
    } else {
        merged.space_uuid = winner.space_uuid.clone();
        merged.parent_uuid = winner.parent_uuid.clone();
    }
    let stamp = bookmark_location_stamp(winner);
    merged.space_uuid.get_or_insert_default().updated_at_ms = stamp;
    merged.parent_uuid.get_or_insert_default().updated_at_ms = stamp;
    merged.rank = if lb.str() == rb.str() {
        field(&local.rank, &remote.rank)
    } else {
        winner.rank.clone()
    };
    merge_fields!(merged, local, remote; title, url, secondary_url, secondary_title);
    present_field(
        &local.split_extra_panes,
        &remote.split_extra_panes,
        &mut merged.split_extra_panes,
    );
    present_field(
        &local.split_layout,
        &remote.split_layout,
        &mut merged.split_layout,
    );
    merged.source = source(local.source, remote.source);
    merged.created_at_ms = created_at(local.created_at_ms, remote.created_at_ms);
    merged
}
pub fn bookmark_content_signature(e: &BookmarkEntity) -> Vec<u8> {
    let mut out = signatures(&[&e.title, &e.url, &e.secondary_url, &e.secondary_title]);
    out.push(u8::from(e.is_folder));
    texts(&mut out, &[&e.split_extra_panes, &e.split_layout]);
    out
}
pub fn bookmark_content_stamp(e: &BookmarkEntity) -> i64 {
    max_stamp(&[
        &e.title,
        &e.url,
        &e.secondary_url,
        &e.secondary_title,
        &e.split_extra_panes,
        &e.split_layout,
    ])
}

pub fn pin(local: &PinTabEntity, remote: &PinTabEntity) -> PinTabEntity {
    let mut merged = remote.clone();
    merged.pin_uuid = identity(&local.pin_uuid, &remote.pin_uuid);
    merge_fields!(merged, local, remote; rank, title, url, split_partner_uuid);
    present_field(
        &local.split_pane_uuids,
        &remote.split_pane_uuids,
        &mut merged.split_pane_uuids,
    );
    present_field(
        &local.split_layout,
        &remote.split_layout,
        &mut merged.split_layout,
    );
    merged.source = source(local.source, remote.source);
    merged.created_at_ms = created_at(local.created_at_ms, remote.created_at_ms);
    merged
}
pub fn pin_owner_key(e: &PinTabEntity) -> &str {
    match &e.owner {
        PinOwner::App => "app",
        PinOwner::Space(s) | PinOwner::Profile(s) => s,
    }
}
pub fn pin_identity(e: &PinTabEntity) -> String {
    if e.pin_uuid.is_empty() {
        String::new()
    } else {
        format!("{}:{}", e.pin_uuid, pin_owner_key(e))
    }
}
pub fn pin_content_signature(e: &PinTabEntity) -> Vec<u8> {
    let mut out = signatures(&[&e.title, &e.url, &e.split_partner_uuid]);
    texts(&mut out, &[&e.split_pane_uuids, &e.split_layout]);
    out
}
pub fn pin_content_stamp(e: &PinTabEntity) -> i64 {
    max_stamp(&[
        &e.title,
        &e.url,
        &e.split_partner_uuid,
        &e.split_pane_uuids,
        &e.split_layout,
    ])
}
pub fn pin_location_stamp(e: &PinTabEntity) -> i64 {
    value(&e.rank).updated_at_ms
}

fn url_rule_ballot(e: &UrlRuleEntity) -> SettingValue {
    SettingValue::string(
        format!(
            "{}\0{}\0{}",
            value(&e.host).str(),
            value(&e.path_prefix).str(),
            u8::from(value(&e.ask).flag())
        ),
        value(&e.host).updated_at_ms,
    )
}
pub fn url_rule(local: &UrlRuleEntity, remote: &UrlRuleEntity) -> UrlRuleEntity {
    let mut merged = remote.clone();
    merged.rule_uuid = identity(&local.rule_uuid, &remote.rule_uuid);
    let lb = url_rule_ballot(local);
    let rb = url_rule_ballot(remote);
    let winner = if *lww(&lb, &rb) == lb { local } else { remote };
    if lb == rb {
        merge_fields!(merged, local, remote; host, path_prefix, ask);
    } else {
        merged.host = winner.host.clone();
        merged.path_prefix = winner.path_prefix.clone();
        merged.ask = winner.ask.clone();
    }
    let stamp = value(&winner.host).updated_at_ms;
    merged.host.get_or_insert_default().updated_at_ms = stamp;
    merged.path_prefix.get_or_insert_default().updated_at_ms = stamp;
    merged.ask.get_or_insert_default().updated_at_ms = stamp;
    let target = lww(
        value(&local.target_space_uuid),
        value(&remote.target_space_uuid),
    );
    merged.target_space_uuid = Some(target.clone());
    merged.rank = if value(&local.target_space_uuid).str() == value(&remote.target_space_uuid).str()
    {
        field(&local.rank, &remote.rank)
    } else {
        Some(
            value(if *target == *value(&local.target_space_uuid) {
                &local.rank
            } else {
                &remote.rank
            })
            .clone(),
        )
    };
    merged.source = source(local.source, remote.source);
    merged.created_at_ms = created_at(local.created_at_ms, remote.created_at_ms);
    merged
}
pub fn url_rule_content_signature(e: &UrlRuleEntity) -> Vec<u8> {
    signatures(&[&e.host, &e.path_prefix, &e.ask])
}
pub fn url_rule_content_stamp(e: &UrlRuleEntity) -> i64 {
    value(&e.host).updated_at_ms
}
pub fn url_rule_location_stamp(e: &UrlRuleEntity) -> i64 {
    value(&e.target_space_uuid).updated_at_ms
}

pub fn profile(local: &ProfileEntity, remote: &ProfileEntity) -> ProfileEntity {
    let mut merged = remote.clone();
    merged.profile_uuid = identity(&local.profile_uuid, &remote.profile_uuid);
    merged.name = field(&local.name, &remote.name);
    merged.created_at_ms = created_at(local.created_at_ms, remote.created_at_ms);
    merged
}

/// Legacy Chromium identity hash, never an authentication or integrity primitive.
pub fn client_tag_hash(tag: &str) -> String {
    let mut hash = Sha1::new();
    hash.update([0x82, 0x7d, 0]);
    hash.update(tag.as_bytes());
    STANDARD.encode(hash.finalize())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeError {
    UnsupportedKind,
    DifferentKind,
    DifferentIdentity,
    FolderTypeChanged,
}

/// Checked wire-level operation for the initial bridge. Host/store admission
/// gates are still required before publishing or materializing the result.
pub fn envelope(local: &PhiEntity, remote: &PhiEntity) -> Result<PhiEntity, MergeError> {
    use EntityKind::*;
    fn same_id(a: &str, b: &str) -> Result<(), MergeError> {
        if !a.is_empty() && !b.is_empty() && a != b {
            Err(MergeError::DifferentIdentity)
        } else {
            Ok(())
        }
    }
    let kind = match (&local.kind, &remote.kind) {
        (Some(Setting(l)), Some(Setting(r))) => Setting(settings(l, r)),
        (Some(Space(l)), Some(Space(r))) => {
            same_id(&l.space_uuid, &r.space_uuid)?;
            Space(space(l, r))
        }
        (Some(Bookmark(l)), Some(Bookmark(r))) => {
            same_id(&l.bookmark_uuid, &r.bookmark_uuid)?;
            if l.is_folder != r.is_folder {
                return Err(MergeError::FolderTypeChanged);
            }
            Bookmark(bookmark(l, r))
        }
        (Some(PinTab(l)), Some(PinTab(r))) => {
            same_id(&l.pin_uuid, &r.pin_uuid)?;
            if l.owner != r.owner {
                return Err(MergeError::DifferentIdentity);
            }
            PinTab(pin(l, r))
        }
        (Some(UrlRule(l)), Some(UrlRule(r))) => {
            same_id(&l.rule_uuid, &r.rule_uuid)?;
            UrlRule(url_rule(l, r))
        }
        (Some(Profile(l)), Some(Profile(r))) => {
            same_id(&l.profile_uuid, &r.profile_uuid)?;
            Profile(profile(l, r))
        }
        (None, _) | (_, None) => return Err(MergeError::UnsupportedKind),
        _ => return Err(MergeError::DifferentKind),
    };
    Ok(PhiEntity {
        kind: Some(kind),
        unknown: remote.unknown.clone(),
    })
}
