//! Versioned baseline comparison and unknown carriers, separate from raw storage,
//! domain admission, per-kind local builders and exact encrypted retry bytes.
use crate::wire::*;
use std::collections::BTreeSet;
use unicode_normalization::UnicodeNormalization;

#[path = "projection_shape.rs"]
mod shape;
pub use shape::{ScalarKind, ScalarMismatch, validate_known_scalars};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Settings = 1,
    Space = 2,
    Bookmark = 3,
    Pin = 4,
    Rule = 5,
    Profile = 6,
}
impl Kind {
    pub fn from_number(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Settings),
            2 => Ok(Self::Space),
            3 => Ok(Self::Bookmark),
            4 => Ok(Self::Pin),
            5 => Ok(Self::Rule),
            6 => Ok(Self::Profile),
            _ => Err(Error::UnknownKind),
        }
    }
    pub fn of(entity: &PhiEntity) -> Result<Self, Error> {
        match &entity.kind {
            Some(EntityKind::Setting(_)) => Ok(Self::Settings),
            Some(EntityKind::Space(_)) => Ok(Self::Space),
            Some(EntityKind::Bookmark(_)) => Ok(Self::Bookmark),
            Some(EntityKind::PinTab(_)) => Ok(Self::Pin),
            Some(EntityKind::UrlRule(_)) => Ok(Self::Rule),
            Some(EntityKind::Profile(_)) => Ok(Self::Profile),
            None => Err(Error::UnknownKind),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Source {
    Mac = 1,
    Windows = 2,
    Core = 3,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Encoding {
    pub source: Source,
    pub version: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Decode(DecodeError),
    UnknownKind,
    KindMismatch,
    IdentityMismatch,
    UnsupportedEncoding,
    AmbiguousSettingsKeys,
}

/// Private construction prevents unsupported representations from being used as
/// proof of an owed merge. Original bytes remain the caller's preservation data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Comparison {
    bytes: Vec<u8>,
}
impl Comparison {
    pub const FORMAT: u32 = 1;
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub fn comparison(bytes: &[u8], kind: Kind, encoding: Encoding) -> Result<Comparison, Error> {
    if encoding.version != 1 {
        return Err(Error::UnsupportedEncoding);
    }
    let entity = PhiEntity::decode(bytes).map_err(Error::Decode)?;
    if Kind::of(&entity)? != kind {
        return Err(Error::KindMismatch);
    }
    validate_map_keys(&entity)?;
    let mut bytes = b"phi-payload-comparison-v1\0".to_vec();
    bytes.push(kind as u8);
    bytes.extend(entity.encode());
    Ok(Comparison { bytes })
}

fn validate_map_keys(entity: &PhiEntity) -> Result<(), Error> {
    if let Some(EntityKind::Setting(settings)) = &entity.kind {
        validate_settings_keys(settings.values.keys().map(String::as_str))?;
    }
    Ok(())
}

/// Validate row or payload keys without serializing all setting values. The
/// caller retains original spellings; canonical collisions cannot be collapsed.
pub fn validate_settings_keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> Result<(), Error> {
    let mut canonical = BTreeSet::new();
    for key in keys {
        if !canonical.insert(key.nfc().collect::<String>()) {
            return Err(Error::AmbiguousSettingsKeys);
        }
    }
    Ok(())
}

/// Apply a complete known-field projection over the latest server unknown
/// carrier, falling back only when server is absent. Settings preserve keys not
/// mentioned by the local overlay, including future/unsupported values. Missing
/// ordinary fields stay absent unless an unknown-only message must carry data.
/// No identities are minted. Explicit local known values/stamps are never
/// replaced; unmentioned settings retain the carrier's complete value.
pub fn carry_unknown(
    local: &PhiEntity,
    server: Option<&PhiEntity>,
    reconciled: Option<&PhiEntity>,
) -> Result<PhiEntity, Error> {
    let kind = Kind::of(local)?;
    validate_map_keys(local)?;
    let Some(carrier) = server.or(reconciled) else {
        return Ok(local.clone());
    };
    if Kind::of(carrier)? != kind {
        return Err(Error::KindMismatch);
    }
    validate_map_keys(carrier)?;
    let mut result = local.clone();
    result.unknown.clone_from(&carrier.unknown);
    fn field(local: &mut Option<SettingValue>, remote: &Option<SettingValue>) {
        let unknown = remote
            .as_ref()
            .map(|v| v.unknown.clone())
            .unwrap_or_default();
        if let Some(local) = local {
            local.unknown = unknown;
        } else if !unknown.is_empty() {
            local.get_or_insert_default().unknown = unknown;
        }
    }
    fn identity(left: &str, right: &str) -> Result<(), Error> {
        if left == right {
            return Ok(());
        }
        // UUID rendering case does not change an already validated identity.
        // Non-UUID fixture/legacy strings only match byte-for-byte; this helper
        // does not authorize an invalid wire identity for materialization.
        match (crate::ids::parse_uuid(left), crate::ids::parse_uuid(right)) {
            (Ok(left), Ok(right)) if left == right => Ok(()),
            _ => Err(Error::IdentityMismatch),
        }
    }
    macro_rules! fields {($local:ident,$remote:ident;$($field:ident),+)=>{{
        $local.unknown.clone_from(&$remote.unknown);
        $(field(&mut $local.$field,&$remote.$field);)+
    }}}
    match (result.kind.as_mut(), carrier.kind.as_ref()) {
        (Some(EntityKind::Setting(local)), Some(EntityKind::Setting(remote))) => {
            local.unknown.clone_from(&remote.unknown);
            for (key, value) in &mut local.values {
                value.unknown = remote
                    .values
                    .get(key)
                    .map(|v| v.unknown.clone())
                    .unwrap_or_default();
            }
            for (key, value) in &remote.values {
                local
                    .values
                    .entry(key.clone())
                    .or_insert_with(|| value.clone());
            }
        }
        (Some(EntityKind::Space(local)), Some(EntityKind::Space(remote))) => {
            identity(&local.space_uuid, &remote.space_uuid)?;
            fields!(local,remote;name,icon_name,color_hex,rank,profile_uuid,theme_id,overlay_opacity_light,overlay_opacity_dark);
        }
        (Some(EntityKind::Bookmark(local)), Some(EntityKind::Bookmark(remote))) => {
            identity(&local.bookmark_uuid, &remote.bookmark_uuid)?;
            fields!(local,remote;space_uuid,parent_uuid,rank,title,url,secondary_url,secondary_title,split_extra_panes,split_layout);
        }
        (Some(EntityKind::PinTab(local)), Some(EntityKind::PinTab(remote))) => {
            identity(&local.pin_uuid, &remote.pin_uuid)?;
            match (&local.owner, &remote.owner) {
                (PinOwner::App, PinOwner::App) => {}
                (PinOwner::Space(a), PinOwner::Space(b))
                | (PinOwner::Profile(a), PinOwner::Profile(b)) => identity(a, b)?,
                _ => return Err(Error::IdentityMismatch),
            }
            fields!(local,remote;rank,title,url,split_partner_uuid,split_pane_uuids,split_layout);
        }
        (Some(EntityKind::UrlRule(local)), Some(EntityKind::UrlRule(remote))) => {
            identity(&local.rule_uuid, &remote.rule_uuid)?;
            fields!(local,remote;host,path_prefix,ask,target_space_uuid,rank);
        }
        (Some(EntityKind::Profile(local)), Some(EntityKind::Profile(remote))) => {
            identity(&local.profile_uuid, &remote.profile_uuid)?;
            fields!(local,remote;name);
        }
        _ => return Err(Error::KindMismatch),
    }
    validate_map_keys(&result)?;
    Ok(result)
}

/// Observe only logical LWW stamps. Creation/retention dates and identity values
/// are intentionally excluded; deletion decisions are supplied by store rows.
pub fn logical_max(entity: &PhiEntity) -> Option<i64> {
    macro_rules! max {($entity:ident;$($field:ident),+)=>{
        [$(&$entity.$field),+].into_iter().filter_map(|v|v.as_ref().map(|v|v.updated_at_ms)).max()
    }}
    match entity.kind.as_ref()? {
        EntityKind::Setting(e) => e.values.values().map(|v| v.updated_at_ms).max(),
        EntityKind::Space(e) => {
            max!(e;name,icon_name,color_hex,rank,profile_uuid,theme_id,overlay_opacity_light,overlay_opacity_dark)
        }
        EntityKind::Bookmark(e) => {
            max!(e;space_uuid,parent_uuid,rank,title,url,secondary_url,secondary_title,split_extra_panes,split_layout)
        }
        EntityKind::PinTab(e) => {
            max!(e;rank,title,url,split_partner_uuid,split_pane_uuids,split_layout)
        }
        EntityKind::UrlRule(e) => max!(e;host,path_prefix,ask,target_space_uuid,rank),
        EntityKind::Profile(e) => max!(e;name),
    }
}
