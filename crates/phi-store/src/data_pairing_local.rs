//! Coherent, exact local review evidence. Retained rows are never rewritten here.
use super::{NativeProfile, Refusal, View};
use crate::data::{Error, pairing::native_profiles::Effect, pairing_preview::AccountPreview};
use phi_core::{
    commands::SpaceRef,
    ids::{LocalProfileId, LocalSpaceId, ProfileUuid},
    merge::space_refuses,
    numeric::RawNumber,
    pairing::{profiles, spaces},
    timestamp::LocalTimestamp,
    wire::{SettingValue, SpaceEntity},
};
use rusqlite::{
    Connection,
    types::{Value, ValueRef},
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BYTES: usize = phi_core::wire::MAX_MESSAGE_BYTES;
const MAX_ROWS: usize = 200_000;
/// A device-only Profile (`scope=1`) and its Spaces take no part in a
/// pairing: they are not review evidence, as the native list without them is
/// the pairing's list. Their mappings and states do not exist.
const QUERIES: [&str; 9] = [
    "SELECT local_id,guid,display_name,sync_uuid,created_at,availability,revision FROM profiles WHERE scope=0 ORDER BY local_id",
    "SELECT local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision FROM spaces WHERE profile_id NOT IN (SELECT local_id FROM profiles WHERE scope=1) ORDER BY display_order,local_id",
    "SELECT space_id,key,text_value,raw_number FROM space_preferences WHERE space_id NOT IN (SELECT s.local_id FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE p.scope=1) ORDER BY space_id,key",
    "SELECT local_id,global_uuid,mapping_revision,provenance FROM profile_mappings ORDER BY local_id",
    "SELECT local_ref_kind,local_ref_id,global_uuid,mapping_revision,provenance FROM space_mappings ORDER BY local_ref_kind,local_ref_id",
    "SELECT * FROM data_settings ORDER BY singleton",
    "SELECT * FROM sync_state ORDER BY singleton",
    "SELECT local_id,intent,projection_seed,revision FROM profile_local_state WHERE local_id NOT IN (SELECT local_id FROM profiles WHERE scope=1) ORDER BY local_id",
    "SELECT local_id,intent,projection_seed,revision FROM space_local_state WHERE local_id NOT IN (SELECT s.local_id FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE p.scope=1) ORDER BY local_id",
];
#[derive(Clone, Debug, PartialEq)]
pub(super) struct State {
    tables: Vec<Vec<Vec<Value>>>,
}
fn refused(reason: Refusal) -> Error {
    Error::PairingReview(reason)
}
fn text(row: &[Value], at: usize) -> Result<&str, Error> {
    match &row[at] {
        Value::Text(s) => Ok(s),
        _ => Err(Error::InvalidData),
    }
}
fn integer(row: &[Value], at: usize) -> Result<i64, Error> {
    match row[at] {
        Value::Integer(n) => Ok(n),
        _ => Err(Error::InvalidData),
    }
}
fn optional_text(row: &[Value], at: usize) -> Result<Option<&str>, Error> {
    if row[at] == Value::Null {
        Ok(None)
    } else {
        text(row, at).map(Some)
    }
}
fn blob(row: &[Value], at: usize) -> Result<&[u8], Error> {
    match &row[at] {
        Value::Blob(v) => Ok(v),
        _ => Err(Error::InvalidData),
    }
}
fn account_name(row: &[Value], at: usize) -> Result<ProfileUuid, Error> {
    ProfileUuid::from_utf8(blob(row, at)?).map_err(|_| Error::InvalidData)
}
fn date(row: &[Value], at: usize) -> Result<LocalTimestamp, Error> {
    LocalTimestamp::decode(blob(row, at)?).map_err(|_| Error::InvalidData)
}
fn read_table(
    db: &Connection,
    query: &str,
    budget: &mut usize,
    count: &mut usize,
) -> Result<Vec<Vec<Value>>, Error> {
    let mut stmt = db.prepare(query)?;
    let columns = stmt.column_count();
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        *count = count
            .checked_add(1)
            .filter(|n| *n <= MAX_ROWS)
            .ok_or_else(|| refused(Refusal::TooLarge))?;
        let mut cells = Vec::with_capacity(columns);
        for column in 0..columns {
            let value = row.get_ref(column)?;
            let size = match value {
                ValueRef::Blob(b) | ValueRef::Text(b) => b.len(),
                ValueRef::Null | ValueRef::Integer(_) => 0,
                ValueRef::Real(_) => return Err(Error::InvalidData),
            };
            *budget = budget
                .checked_add(size)
                .and_then(|n| n.checked_add(8))
                .filter(|n| *n <= MAX_BYTES)
                .ok_or_else(|| refused(Refusal::TooLarge))?;
            cells.push(match value {
                ValueRef::Text(v) => Value::Text(
                    std::str::from_utf8(v)
                        .map_err(|_| Error::InvalidData)?
                        .into(),
                ),
                ValueRef::Blob(v) => Value::Blob(v.into()),
                ValueRef::Integer(n) => Value::Integer(n),
                ValueRef::Null => Value::Null,
                ValueRef::Real(_) => unreachable!(),
            });
        }
        out.push(cells);
    }
    Ok(out)
}
impl State {
    /// Canonical commitment to every retained SQLite cell, including excluded
    /// rows, NULL, storage class, raw dates/numbers and mapping provenance.
    pub(super) fn fingerprint(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        let has_metadata = self.tables[7..].iter().any(|t| !t.is_empty());
        h.update(if has_metadata {
            b"phi-pairing-local-state-v2\0"
        } else {
            b"phi-pairing-local-state-v1\0"
        });
        let tables = if has_metadata {
            &self.tables[..]
        } else {
            &self.tables[..7]
        };
        h.update((tables.len() as u64).to_be_bytes());
        for table in tables {
            h.update((table.len() as u64).to_be_bytes());
            for row in table {
                h.update((row.len() as u64).to_be_bytes());
                for cell in row {
                    match cell {
                        Value::Null => h.update([0]),
                        Value::Integer(n) => {
                            h.update([1]);
                            h.update(n.to_be_bytes());
                        }
                        Value::Text(s) => {
                            h.update([2]);
                            h.update((s.len() as u64).to_be_bytes());
                            h.update(s.as_bytes());
                        }
                        Value::Blob(b) => {
                            h.update([3]);
                            h.update((b.len() as u64).to_be_bytes());
                            h.update(b);
                        }
                        // Capture rejects REAL; retaining its bits here keeps
                        // this commitment total without a panic if extended.
                        Value::Real(n) => {
                            h.update([4]);
                            h.update(n.to_bits().to_be_bytes());
                        }
                    }
                }
            }
        }
        h.finalize().into()
    }
    pub(super) fn capture(db: &Connection) -> Result<Self, Error> {
        let tx = db.unchecked_transaction()?;
        let state = Self::capture_in(&tx)?;
        tx.commit()?;
        Ok(state)
    }
    pub(super) fn capture_in(db: &Connection) -> Result<Self, Error> {
        validate_preferences(db)?;
        let mut budget = 0;
        let mut count = 0;
        let tables = QUERIES
            .iter()
            .map(|q| read_table(db, q, &mut budget, &mut count))
            .collect::<Result<_, _>>()?;
        Ok(Self { tables })
    }
    pub(super) fn view(
        &self,
        native: &[NativeProfile],
        remote: &AccountPreview,
        creations: &[Effect],
    ) -> Result<View, Error> {
        let mut size = 0usize;
        if native.len() > MAX_ROWS {
            return Err(refused(Refusal::TooLarge));
        }
        let mut names = BTreeMap::new();
        for p in native {
            size = size
                .checked_add(p.id.as_str().len())
                .and_then(|n| n.checked_add(p.name.len()))
                .and_then(|n| n.checked_add(16))
                .filter(|n| *n <= MAX_BYTES)
                .ok_or_else(|| refused(Refusal::TooLarge))?;
            if names.insert(p.id.clone(), p.name.clone()).is_some() {
                return Err(refused(Refusal::InventoryMismatch));
            }
        }
        let mut active = BTreeSet::new();
        for row in &self.tables[0] {
            if text(row, 1)?.is_empty() {
                return Err(Error::InvalidData);
            }
            if row[3] != Value::Null {
                account_name(row, 3)?;
            }
            if row[4] != Value::Null {
                date(row, 4)?;
            }
            if integer(row, 5)? != 0 {
                continue;
            }
            let id = LocalProfileId::new(text(row, 0)?.into()).map_err(|_| Error::InvalidData)?;
            let name = names
                .get(&id)
                .ok_or_else(|| refused(Refusal::InventoryMismatch))?;
            if optional_text(row, 2)?.is_some_and(|stored| stored != name) {
                return Err(refused(Refusal::InventoryMismatch));
            }
            active.insert(id);
        }
        for effect in creations {
            let id = effect.local.as_ref().ok_or(Error::InvalidData)?;
            if names.contains_key(id) && !active.insert(id.clone()) {
                return Err(Error::InvalidData);
            }
        }
        if active.len() != names.len() {
            return Err(refused(Refusal::InventoryMismatch));
        }
        let profiles = profiles::Snapshot {
            locals: native
                .iter()
                .map(|p| profiles::Local {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    is_default: p.id.as_str() == "Default",
                })
                .collect(),
            remotes: remote.profiles().to_vec(),
        };
        // Validate exact identities, canonical aliases and all default roles now,
        // even before the UI supplies any choices.
        profiles::Model::new(profiles.clone(), BTreeMap::new(), BTreeMap::new())
            .map_err(Error::ProfileChoice)?;
        let mut remote_names: BTreeMap<_, _> = remote
            .profiles()
            .iter()
            .filter_map(|p| p.name.as_ref().map(|n| (p.id.clone(), n.clone())))
            .collect();
        let remote_owners: BTreeSet<_> = remote
            .spaces()
            .spaces()
            .iter()
            .map(|s| &s.profile)
            .collect();
        for row in &self.tables[3] {
            let id = LocalProfileId::new(text(row, 0)?.into()).map_err(|_| Error::InvalidData)?;
            let global = account_name(row, 1)?;
            if remote_owners.contains(&global)
                && let Some(name) = names.get(&id)
            {
                remote_names.entry(global).or_insert_with(|| name.clone());
            }
        }
        let mut preferences: BTreeMap<&str, Vec<&Vec<Value>>> = BTreeMap::new();
        for row in &self.tables[2] {
            preferences.entry(text(row, 0)?).or_default().push(row);
        }
        let mut locals = Vec::new();
        for row in &self.tables[1] {
            let id = text(row, 0)?;
            // The native wizard applies identity exclusions only. Hidden rows
            // remain review evidence; ordinary edit/publication gates differ.
            if id.starts_with("space.incognito") {
                continue;
            }
            let name = text(row, 2)?;
            let color = text(row, 3)?;
            let icon = text(row, 4)?;
            if space_refuses(&SpaceEntity {
                name: Some(SettingValue::string(name, 0)),
                icon_name: Some(SettingValue::string(icon, 0)),
                color_hex: Some(SettingValue::string(color, 0)),
                ..Default::default()
            }) {
                continue;
            }
            let profile =
                LocalProfileId::new(text(row, 1)?.into()).map_err(|_| Error::InvalidData)?;
            if !active.contains(&profile) {
                return Err(refused(Refusal::InventoryMismatch));
            }
            let mut local = spaces::Local {
                id: if id == spaces::DEFAULT_UUID {
                    SpaceRef::Default
                } else {
                    SpaceRef::Space(LocalSpaceId::new(id.into()).map_err(|_| Error::InvalidData)?)
                },
                profile,
                name: name.into(),
                color: color.into(),
                icon: icon.into(),
                sort_order: integer(row, 5)?,
                created: date(row, 7)?,
                theme: None,
                light: None,
                dark: None,
            };
            for p in preferences.get(id).into_iter().flatten() {
                match text(p, 1)? {
                    "theme" => local.theme = Some(text(p, 2)?.into()),
                    "opacity.light" => {
                        local.light =
                            Some(RawNumber::decode(blob(p, 3)?).map_err(|_| Error::InvalidData)?)
                    }
                    "opacity.dark" => {
                        local.dark =
                            Some(RawNumber::decode(blob(p, 3)?).map_err(|_| Error::InvalidData)?)
                    }
                    _ => {}
                }
            }
            locals.push(local);
        }
        let spaces = spaces::Snapshot {
            locals,
            remotes: remote.spaces().spaces().to_vec(),
            local_profile_names: names,
            remote_profile_names: remote_names,
            skipped_entities: remote.spaces().skipped_entities(),
        };
        spaces::Model::new(spaces.clone(), BTreeMap::new()).map_err(Error::SpaceChoice)?;
        Ok(View { profiles, spaces })
    }
}

/// Known keys have checked types. Other preferences remain exact inert evidence.
pub(super) fn validate_preferences(db: &Connection) -> Result<(), Error> {
    let invalid:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM space_preferences p WHERE length(CAST(p.key AS BLOB))=0 OR (p.space_id<>'default-space' AND NOT EXISTS(SELECT 1 FROM spaces s WHERE s.local_id=p.space_id)) OR (p.key='theme' AND p.text_value IS NULL) OR (p.key IN ('opacity.light','opacity.dark') AND p.raw_number IS NULL))",[],|r|r.get(0))?;
    if invalid {
        return Err(refused(Refusal::InvalidPreferences));
    }
    let mut stmt =
        db.prepare("SELECT raw_number FROM space_preferences WHERE raw_number IS NOT NULL")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let ValueRef::Blob(bytes) = row.get_ref(0)? else {
            return Err(refused(Refusal::InvalidPreferences));
        };
        RawNumber::decode(bytes).map_err(|_| refused(Refusal::InvalidPreferences))?;
    }
    Ok(())
}
