//! First rows of a store that empty-account activation built. One command
//! writes a Profile row for every listed native Profile, the owner's default
//! bookmark root, the default Space with its provenance, the local Pin scope
//! state and the ordinary setting registers. Design and native
//! reference: docs/migration-design.md, "First rows of an empty account".
use super::*;
use phi_core::{
    commands::InitializeAccount,
    ids::{LocalTabId, generate_local_profile_guid, generate_local_tab_id},
    metadata_intent::Seed,
    wire::{EntityKind, PhiEntity, Scalar, SettingValue, SpaceEntity},
};
use std::collections::BTreeMap;

pub(super) struct Plan {
    owner: LocalProfileId,
    pub root: LocalTabId,
    root_title: String,
    /// Local ID, model GUID, trimmed display name and scope (1 for a
    /// device-only Profile), in the command's order.
    profiles: Vec<(LocalProfileId, String, Option<String>, i64)>,
    seed: Seed,
    preferences: phi_core::settings::CapturedPreferences,
}

/// The untouched default Space's provenance. Its values are derived, not a
/// user's edit, so every field carries stamp zero: an account edit always wins
/// and two fresh devices publish identical bytes. The initial projection reads
/// neither rank, theme nor Profile binding from a default Space's seed. The
/// replace of a device's data seeds the same (`local_replace`).
pub(in crate::data) fn seed() -> Result<Seed, Error> {
    let opacity = SettingValue {
        value: Some(Scalar::Int(-1)),
        updated_at_ms: 0,
        ..SettingValue::default()
    };
    let entity = PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: InitializeAccount::SPACE_ID.into(),
            name: Some(SettingValue::string(InitializeAccount::SPACE_NAME, 0)),
            color_hex: Some(SettingValue::string(InitializeAccount::SPACE_COLOR_HEX, 0)),
            icon_name: Some(SettingValue::string(InitializeAccount::SPACE_ICON_NAME, 0)),
            overlay_opacity_light: Some(opacity.clone()),
            overlay_opacity_dark: Some(opacity),
            ..SpaceEntity::default()
        })),
        ..PhiEntity::default()
    };
    Seed::from_payload(&entity.encode()).map_err(|_| Error::InvalidData)
}

/// Only a store that no importer, command or sync round has written to.
pub(super) fn pristine(db: &Connection) -> Result<bool, Error> {
    let used: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profiles) OR EXISTS(SELECT 1 FROM spaces) \
         OR EXISTS(SELECT 1 FROM tab_rows) OR EXISTS(SELECT 1 FROM bookmark_roots) \
         OR EXISTS(SELECT 1 FROM profile_mappings) OR EXISTS(SELECT 1 FROM space_mappings) \
         OR EXISTS(SELECT 1 FROM entity_cursors) OR EXISTS(SELECT 1 FROM setting_values) \
         OR EXISTS(SELECT 1 FROM store_meta WHERE imported_manifest_digest IS NOT NULL OR migration_uuid IS NOT NULL)",
        [],
        |r| r.get(0),
    )?;
    Ok(!used)
}

pub(super) fn plan(
    db: &Connection,
    request: &Request,
    command: &InitializeAccount,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if !pristine(db)? {
        return Ok(Err(Rejection::InvalidState));
    }
    if command.profiles.is_empty()
        || command.root_title.is_empty()
        || command.root_title.len() > wire::MAX_MESSAGE_BYTES
    {
        return Ok(Err(Rejection::InvalidState));
    }
    // The same inventory validation as every later native enumeration.
    let inventory = phi_core::sync::profiles::Locals {
        assignable: command
            .profiles
            .iter()
            .map(|p| phi_core::pairing::profiles::Local {
                id: p.id.clone(),
                name: p.name.clone(),
                is_default: p.id.as_str() == "Default",
            })
            .collect(),
        mappings: BTreeMap::new(),
        pending: BTreeMap::new(),
    };
    if inventory.validate().is_err() {
        return Ok(Err(Rejection::InvalidState));
    }
    if !command.profiles.iter().any(|p| p.id == command.owner) {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    let limit = wire::MAX_MESSAGE_BYTES / 4;
    let mut profiles = Vec::with_capacity(command.profiles.len());
    for (ordinal, profile) in command.profiles.iter().enumerate() {
        let name = pairing::native_profiles::trimmed_name(&profile.name);
        if profile.id.as_str().len() > limit || name.len() > limit {
            return Ok(Err(Rejection::InvalidState));
        }
        let ordinal = u64::try_from(ordinal).map_err(|_| Error::Exhausted)?;
        // A device-only mark is followed as at every later list
        // (`profile_reconcile`), except on the `Default` Profile and on the
        // owner of the default Space, where it is refused.
        let device_only =
            profile.device_only && profile.id.as_str() != "Default" && profile.id != command.owner;
        profiles.push((
            profile.id.clone(),
            generate_local_profile_guid(request.store, request.operation, ordinal),
            (!name.is_empty()).then(|| name.to_owned()),
            i64::from(device_only),
        ));
    }
    Ok(Ok(Some(Planned {
        mutation: Mutation::InitializeAccount(Box::new(Plan {
            owner: command.owner.clone(),
            root: generate_local_tab_id(request.store, request.operation, 0),
            root_title: command.root_title.clone(),
            profiles,
            seed: seed()?,
            preferences: command.preferences.clone(),
        })),
        // No user edit happens here, so no logical time is reserved.
        overwritten: None,
    })))
}

pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    date: LocalTimestamp,
    revision: i64,
    after_rows: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    // Admission is re-read inside the write transaction.
    if !pristine(db)? {
        return Err(Error::RecoveryRequired);
    }
    for (id, guid, name, scope) in &plan.profiles {
        db.execute(
            "INSERT INTO profiles(local_id,guid,display_name,sync_uuid,created_at,availability,revision,scope) VALUES(?,?,?,NULL,?,0,?,?)",
            params![id.as_str(), guid, name, TimestampValue(date), revision, scope],
        )?;
    }
    // The raw defaults of a `CreateSpace` root, under the Profile's default alias.
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,content_stamp,location_stamp,revision) VALUES(?,2,3,?,?,0,?,?,0,'default',0,0,0,?,0,NULL,0,0,0,?)",params![plan.root.as_str(),plan.root_title,phi_core::bookmarks::creation::FOLDER_URL,TimestampValue(date),TimestampValue(date),plan.owner.as_str(),revision])?;
    db.execute(
        "INSERT INTO bookmark_roots(profile_id,space_ref_kind,space_ref_id,root_id) VALUES(?,0,'',?)",
        params![plan.owner.as_str(), plan.root.as_str()],
    )?;
    db.execute("INSERT INTO spaces(local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision) VALUES(?,?,?,?,?,0,0,?,?,0,?)",params![InitializeAccount::SPACE_ID,plan.owner.as_str(),InitializeAccount::SPACE_NAME,InitializeAccount::SPACE_COLOR_HEX,InitializeAccount::SPACE_ICON_NAME,TimestampValue(date),TimestampValue(date),revision])?;
    // The local Pin scope state at its native default: Profile scope,
    // generation zero. Pin commands need the row, and a native store reads
    // this default when it has none. A row that a scope request already wrote
    // is kept.
    db.execute(
        "INSERT INTO data_settings(singleton,actual_pin_scope,desired_pin_scope,scope_generation,desired_revision) VALUES(1,1,1,0,0) ON CONFLICT(singleton) DO NOTHING",
        [],
    )?;
    // The setting registers of an account without history: the host's captured
    // values as derived seeds, which never beat an account value.
    settings::seed(db, &plan.preferences, revision)?;
    after_rows()?;
    db.execute(
        "INSERT INTO space_local_state VALUES(?,NULL,?,?)",
        params![
            InitializeAccount::SPACE_ID,
            crate::values::MetadataSeedValue(plan.seed.clone()),
            revision
        ],
    )?;
    Ok(())
}
