//! Read-only Bookmark projection from accepted content/location/rank intent.
//! The owner resolves actual parents and Spaces and authorizes publication.
//! Neither a missing mapping nor a missing stamp may become a root/time fallback.
use crate::{
    ids::{BookmarkUuid, SpaceUuid},
    merge, pin_identity, projection,
    rank::{self, StoredRank},
    split_wire, text, url_input,
    wire::{self, BookmarkEntity, EntityKind, Message, PhiEntity, SettingValue, value},
};

#[derive(Clone, Copy)]
pub struct Local<'a> {
    pub folder: bool,
    pub owner: &'a SpaceUuid,
    /// None is a proven physical Space root attachment. An unresolved local
    /// parent must be held by the owner, never represented as None here.
    pub parent: Option<&'a BookmarkUuid>,
    pub title: &'a str,
    pub url: &'a str,
    pub secondary_url: Option<&'a str>,
    pub secondary_title: Option<&'a str>,
    pub rank: &'a StoredRank,
    pub source: i32,
    pub created_at_ms: i64,
    /// Only used without a retained local/reconciled content projection.
    pub creation_stamp: Option<i64>,
    /// Accepted location intent or the owner's once-reserved structural repair.
    /// It is not a raw date or permission to reserve time while projecting.
    pub location_stamp: Option<i64>,
    /// Panes 3 and 4 in pane order (wider splits, Mac `461fd42d`); they are
    /// published only with a second pane.
    pub extra_panes: &'a [split_wire::ExtraPane],
    /// The local split layout (`None`, `"vertical"` or another value).
    pub layout: Option<&'a str>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Identity,
    UnsupportedValue,
    MissingIntent,
    InconsistentIntent,
    InvalidParent,
    Limit,
    Encoding,
}
fn entity(e: &PhiEntity) -> &BookmarkEntity {
    let Some(EntityKind::Bookmark(b)) = &e.kind else {
        unreachable!()
    };
    b
}
fn decode(raw: &[u8], key: &BookmarkUuid, folder: bool) -> Result<PhiEntity, Error> {
    let e = PhiEntity::decode(raw).map_err(|_| Error::Encoding)?;
    projection::validate_known_scalars(&e).map_err(|_| Error::UnsupportedValue)?;
    let Some(EntityKind::Bookmark(b)) = &e.kind else {
        return Err(Error::Identity);
    };
    if b.bookmark_uuid != key.as_str() {
        return Err(Error::Identity);
    }
    if b.is_folder != folder {
        return Err(Error::UnsupportedValue);
    }
    Ok(e)
}
fn same_location(b: &BookmarkEntity, l: Local<'_>) -> bool {
    match l.parent {
        Some(p) => value(&b.parent_uuid).str() == p.as_str(),
        None => {
            value(&b.parent_uuid).str().is_empty() && value(&b.space_uuid).str() == l.owner.as_str()
        }
    }
}

/// Project only accepted intent. `intent` is the independently stamped pending
/// content carrier; saved row location/rank intent overlays it because parent
/// identities may have been unresolved when the local command committed.
/// Exact old carriers remain unchanged. The latest server supplies unknowns,
/// with reconciled fallback only when no server exists. Server values alone
/// cannot authorize unlanded content or invent a creation intent.
pub fn project(
    key: &BookmarkUuid,
    local: Local<'_>,
    baseline: Option<&[u8]>,
    server: Option<&[u8]>,
    intent: Option<&[u8]>,
) -> Result<PhiEntity, Error> {
    let mut bytes = 0usize;
    for n in [
        key.as_str().len(),
        local.owner.as_str().len(),
        local.parent.map_or(0, |p| p.as_str().len()),
        local.title.len(),
        local.url.len(),
        local.secondary_url.map_or(0, str::len),
        local.secondary_title.map_or(0, str::len),
        local.rank.encode().len(),
        baseline.map_or(0, <[u8]>::len),
        server.map_or(0, <[u8]>::len),
        intent.map_or(0, <[u8]>::len),
    ] {
        bytes = bytes.checked_add(n).ok_or(Error::Limit)?;
        if bytes > wire::MAX_MESSAGE_BYTES {
            return Err(Error::Limit);
        }
    }
    if !pin_identity::accepts_owned_id(key.as_str()) {
        return Err(Error::Identity);
    }
    if local.parent.is_some_and(|p| {
        !pin_identity::accepts_owned_id(p.as_str()) || text::content_equal(p.as_str(), key.as_str())
    }) {
        return Err(Error::InvalidParent);
    }
    if local.rank.legal_value().is_none()
        || (!local.folder && !url_input::accepts_legacy_wire(local.url))
    {
        return Err(Error::UnsupportedValue);
    }
    let baseline = baseline.map(|b| decode(b, key, local.folder)).transpose()?;
    let server = server.map(|b| decode(b, key, local.folder)).transpose()?;
    let intent = intent.map(|b| decode(b, key, local.folder)).transpose()?;
    let base = baseline.as_ref().map(entity);
    let pending = intent.as_ref().map(entity);
    let previous = pending.or(base);
    let field = |current: &str,
                 saved: Option<&Option<SettingValue>>|
     -> Result<Option<SettingValue>, Error> {
        if let Some(saved) = saved {
            if value(saved).str() != current {
                return Err(if pending.is_some() {
                    Error::InconsistentIntent
                } else {
                    Error::MissingIntent
                });
            }
            return Ok(saved.clone());
        }
        Ok(Some(SettingValue::string(
            current,
            local.creation_stamp.ok_or(Error::MissingIntent)?,
        )))
    };
    let mut b = previous.cloned().unwrap_or_else(|| BookmarkEntity {
        bookmark_uuid: key.as_str().into(),
        is_folder: local.folder,
        ..Default::default()
    });
    b.title = field(local.title, previous.map(|v| &v.title))?;
    b.url = field(local.url, previous.map(|v| &v.url))?;
    b.secondary_url = field(
        local.secondary_url.unwrap_or(""),
        previous.map(|v| &v.secondary_url),
    )?;
    b.secondary_title = field(
        local.secondary_title.unwrap_or(""),
        previous.map(|v| &v.secondary_title),
    )?;
    // The split fields of Mac 461fd42d. They change on the wire only through a
    // command's intent (the pending carrier) or an arrival: a carrier whose
    // value equals the local one is used, the pending one first; a local value
    // that no carrier states (written by landing, or by this device before the
    // fields were synced) re-emits the previous carrier unchanged; a first
    // publication states a value other than the default with the creation
    // stamp. Absent stays absent until first used.
    let split = local.secondary_url.is_some() && !local.folder;
    let panes = if split { local.extra_panes } else { &[] };
    let wanted_layout = if split {
        split_wire::wire_layout(local.layout)
    } else {
        ""
    };
    let chosen = |of: fn(&BookmarkEntity) -> &Option<SettingValue>,
                  equal: &dyn Fn(&SettingValue) -> bool,
                  wanted: String|
     -> Result<Option<SettingValue>, Error> {
        for carrier in [pending, base].into_iter().flatten() {
            if let Some(value) = of(carrier).as_ref().filter(|v| equal(v)) {
                return Ok(Some(value.clone()));
            }
        }
        if let Some(previous) = previous {
            return Ok(of(previous).clone());
        }
        if wanted.is_empty() {
            return Ok(None);
        }
        Ok(Some(SettingValue::string(
            wanted,
            local.creation_stamp.ok_or(Error::MissingIntent)?,
        )))
    };
    b.split_extra_panes = chosen(
        |e| &e.split_extra_panes,
        &|v| split_wire::extra_panes(&Some(v.clone())).as_slice() == panes,
        split_wire::encode_extra_panes(panes),
    )?;
    b.split_layout = chosen(
        |e| &e.split_layout,
        &|v| v.str() == wanted_layout,
        wanted_layout.to_owned(),
    )?;
    // Equal locations retain the accepted baseline unit, independent of raw
    // dates. A descendant's containing Space is diagnostic, not a move.
    if let Some(base) = base.filter(|b| same_location(b, local)) {
        b.space_uuid = base.space_uuid.clone();
        b.parent_uuid = base.parent_uuid.clone();
    } else if let Some(stamp) = local.location_stamp {
        let space = if local.parent.is_some() {
            previous
                .map(|p| value(&p.space_uuid).str())
                .unwrap_or(local.owner.as_str())
        } else {
            local.owner.as_str()
        };
        b.space_uuid = Some(SettingValue::string(space, stamp));
        b.parent_uuid = Some(SettingValue::string(
            local.parent.map_or("", BookmarkUuid::as_str),
            stamp,
        ));
    } else if let Some(pending) = pending.filter(|p| same_location(p, local)) {
        b.space_uuid = pending.space_uuid.clone();
        b.parent_uuid = pending.parent_uuid.clone();
    } else {
        return Err(Error::MissingIntent);
    }
    b.rank = Some(local.rank.as_wire().clone());
    b.source = base
        .or(pending)
        .filter(|b| b.source != 0)
        .map_or(local.source, |b| b.source);
    b.created_at_ms = base.map_or(local.created_at_ms, |b| {
        merge::created_at(local.created_at_ms, b.created_at_ms)
    });
    if let Some(pending) = pending {
        b.created_at_ms = merge::created_at(b.created_at_ms, pending.created_at_ms);
    }
    let raw = PhiEntity {
        kind: Some(EntityKind::Bookmark(b)),
        unknown: intent
            .as_ref()
            .or(baseline.as_ref())
            .map_or_else(Vec::new, |p| p.unknown.clone()),
    };
    let out = projection::carry_unknown(&raw, server.as_ref(), baseline.as_ref())
        .map_err(|_| Error::Encoding)?;
    let encoded = out.encode();
    if encoded.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::Limit);
    }
    // Typed rank/unknown carriers cannot smuggle a second known field that
    // changes meaning when the prepared request is decoded by the peer.
    if PhiEntity::decode(&encoded).map_err(|_| Error::Encoding)? != out {
        return Err(Error::Encoding);
    }
    if !rank::is_legal(value(&entity(&out).rank).str()) {
        return Err(Error::UnsupportedValue);
    }
    Ok(out)
}
