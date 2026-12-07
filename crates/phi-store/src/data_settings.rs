//! Local setting registers and explicit edits. Ordinary settings land through
//! the sync child module; coupled owner transitions and import remain fenced.
use super::*;
use phi_core::{
    settings::{EditError, Key, Ownership},
    wire::{Scalar, SettingValue},
};
#[path = "data_default_space.rs"]
pub(in crate::data) mod default_space;
#[path = "data_pin_scope_settings.rs"]
pub(in crate::data) mod pin_scope;
#[path = "data_settings_sync.rs"]
pub(super) mod sync;

pub(super) struct Plan {
    key: Key,
    value: SettingValue,
    /// A store made before the key (the eleventh setting, `newTabsAtTop`,
    /// slice 6) has no register for it: the edit creates the register.
    absent: bool,
}

#[derive(Clone)]
struct Row {
    key: String,
    value: SettingValue,
    adoption: i64,
    pending: Option<SettingValue>,
    applicability: i64,
    held: Option<SettingValue>,
    stand_in: Option<SettingValue>,
    revision: i64,
}

fn account_seed(row: &Row) -> bool {
    default_space::account_seed(row) || pin_scope::account_seed(row)
}

fn decode_value(bytes: &[u8]) -> Result<SettingValue, Error> {
    let Some((&1, payload)) = bytes.split_first() else {
        return Err(Error::UnsupportedState);
    };
    SettingValue::decode(payload).map_err(|_| Error::InvalidData)
}
fn encode_value(value: &SettingValue) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend(value.encode());
    bytes
}
fn rows(db: &Connection) -> Result<Vec<Row>, Error> {
    let mut statement = db.prepare("SELECT key,value_kind,bool_value,integer_value,text_value,stamp,stamped_signature,applicability,adoption_state,pending_intent,held_remote,stand_in,revision FROM setting_values ORDER BY key")?;
    let mut query = statement.query([])?;
    let mut rows = Vec::new();
    while let Some(row) = query.next()? {
        let scalar = match row.get::<_, i64>(1)? {
            0 => None,
            1 => Some(Scalar::Bool(row.get(2)?)),
            2 => Some(Scalar::Int(row.get(3)?)),
            3 => Some(Scalar::String(row.get(4)?)),
            _ => return Err(Error::UnsupportedState),
        };
        let signature: Vec<u8> = row.get(6)?;
        let mut value = SettingValue::decode(&signature).map_err(|_| Error::InvalidData)?;
        if value.updated_at_ms != 0 || value.value != scalar {
            // An unconverted/mismatched legacy sidecar is not a coherent current
            // register. Preserve its source evidence; never repair it on mount.
            return Err(Error::UnsupportedState);
        }
        value.updated_at_ms = row.get(5)?;
        let optional = |column| -> Result<Option<SettingValue>, Error> {
            row.get::<_, Option<Vec<u8>>>(column)?
                .as_deref()
                .map(decode_value)
                .transpose()
        };
        rows.push(Row {
            key: row.get(0)?,
            value,
            adoption: row.get(8)?,
            pending: optional(9)?,
            applicability: row.get(7)?,
            held: optional(10)?,
            stand_in: optional(11)?,
            revision: row.get(12)?,
        });
    }
    Ok(rows)
}

/// Writes the ten ordinary preferences as derived seeds: the captured value at
/// stamp zero, no intent and adoption tag 0. Only for a store whose account
/// history is genuinely absent; the caller proves that.
pub(super) fn seed(
    db: &Connection,
    captured: &phi_core::settings::CapturedPreferences,
    revision: i64,
) -> Result<(), Error> {
    for (key, value) in captured.seeds() {
        write_row(
            db,
            &Row {
                key: key.as_str().into(),
                value,
                adoption: 0,
                pending: None,
                applicability: 0,
                held: None,
                stand_in: None,
                revision,
            },
        )?;
    }
    Ok(())
}

/// The ordinary preferences that have a register, in key order, each with its
/// account value. A value that the key does not accept (an unknown scalar or
/// one of a later version) is `None`: the register keeps it, and nothing here
/// turns it into a default. Neither the pending intent nor the stored display
/// is part of this view.
pub(super) fn preferences(db: &Connection) -> Result<Vec<(Key, Option<Scalar>)>, Error> {
    let mut shown = Vec::new();
    for row in rows(db)? {
        if let Some(key) = Key::from_wire(&row.key)
            && key.ownership() == Ownership::Preference
        {
            shown.push((key, row.value.value.filter(|value| key.accepts(value))));
        }
    }
    // A store whose first rows predate a key (the eleventh setting,
    // `newTabsAtTop`, slice 6) shows the key's default until an edit or an
    // arrival writes its register. A store without first rows shows nothing.
    if !shown.is_empty() {
        for key in phi_core::settings::ALL {
            if key.postdates_first_rows() && !shown.iter().any(|(k, _)| *k == key) {
                shown.push((key, key.default_value()));
            }
        }
    }
    shown.sort_by_key(|(key, _)| *key);
    Ok(shown)
}

pub(super) fn validate(db: &Connection, revision: i64) -> Result<i64, Error> {
    let rows = rows(db)?;
    phi_core::projection::validate_settings_keys(rows.iter().map(|row| row.key.as_str()))
        .map_err(|_| Error::UnsupportedState)?;
    let mut high = sync::validate(db)?;
    default_space::validate_mirror(db)?;
    pin_scope::validate_mirror(db, revision)?;
    for row in rows {
        if row.revision > revision {
            return Err(Error::InvalidData);
        }
        let key = Key::from_wire(&row.key);
        if key == Some(Key::PinScope) {
            pin_scope::validate_row(&row)?;
            high = high.max(row.value.updated_at_ms);
            continue;
        }
        if key == Some(Key::DefaultSpaceRole) {
            default_space::validate_row(&row)?;
            high = high.max(row.value.updated_at_ms);
            continue;
        }
        if key.is_some_and(|k| k.ownership() != Ownership::Preference) {
            return Err(Error::UnsupportedState); // Coupled owner transitions are not implemented yet.
        }
        let supported =
            key.is_some_and(|key| row.value.value.as_ref().is_some_and(|v| key.accepts(v)));
        match row.adoption {
            0 if supported
                && row.value.updated_at_ms == 0
                && row.value.unknown.is_empty()
                && row.pending.is_none() => {}
            2 if row.pending.is_none() => {}
            3 if supported
                && row.value.updated_at_ms > 0
                && row.pending.as_ref() == Some(&row.value) => {}
            1 => return Err(Error::UnsupportedState), // Attributable import needs its own validator.
            _ => return Err(Error::InvalidData),
        }
        if let Some(stand_in) = &row.stand_in
            && (stand_in.updated_at_ms != 0
                || !stand_in.unknown.is_empty()
                || !key.is_some_and(|key| stand_in.value.as_ref().is_some_and(|v| key.accepts(v))))
        {
            return Err(Error::InvalidData);
        }
        match row.applicability {
            0 if row.held.is_none() => {} // Not projected; the last display may remain as fallback.
            1 if supported
                && row.held.is_none()
                && row.stand_in.as_ref().and_then(|v| v.value.as_ref())
                    == row.value.value.as_ref() => {}
            2 if row.held.as_ref() == Some(&row.value) && row.stand_in.is_some() => {}
            _ => return Err(Error::InvalidData),
        }
        high = high.max(row.value.updated_at_ms);
    }
    Ok(high)
}

fn write_row(db: &Connection, row: &Row) -> Result<(), Error> {
    let (kind, boolean, integer, text) = match &row.value.value {
        None => (0, None, None, None),
        Some(Scalar::Bool(v)) => (1, Some(*v), None, None),
        Some(Scalar::Int(v)) => (2, None, Some(*v), None),
        Some(Scalar::String(v)) => (3, None, None, Some(v.as_str())),
    };
    db.execute("INSERT INTO setting_values(key,value_kind,bool_value,integer_value,text_value,stamp,stamped_signature,applicability,adoption_state,pending_intent,held_remote,stand_in,revision) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET value_kind=excluded.value_kind,bool_value=excluded.bool_value,integer_value=excluded.integer_value,text_value=excluded.text_value,real_value=NULL,raw_value=NULL,stamp=excluded.stamp,stamped_signature=excluded.stamped_signature,applicability=excluded.applicability,adoption_state=excluded.adoption_state,pending_intent=excluded.pending_intent,held_remote=excluded.held_remote,stand_in=excluded.stand_in,revision=excluded.revision",params![row.key,kind,boolean,integer,text,row.value.updated_at_ms,phi_core::merge::value_signature(&row.value),row.applicability,row.adoption,row.pending.as_ref().map(encode_value),row.held.as_ref().map(encode_value),row.stand_in.as_ref().map(encode_value),row.revision])?;
    Ok(())
}

pub(super) fn plan(
    db: &Connection,
    key: Key,
    requested: &Scalar,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if key.ownership() != Ownership::Preference {
        return Ok(Err(Rejection::InvalidState));
    }
    let rows = rows(db)?;
    let absent = !rows.iter().any(|row| row.key == key.as_str());
    let row = match rows.into_iter().find(|row| row.key == key.as_str()) {
        Some(row) => row,
        // A store made before the key (slice 6): the register is created by
        // this edit, against the key's default as the shown value. A store
        // without first rows still has no register to edit.
        None if key.postdates_first_rows() && preferences(db)?.iter().any(|(k, _)| *k == key) => {
            Row {
                key: key.as_str().into(),
                value: SettingValue {
                    value: key.default_value(),
                    ..SettingValue::default()
                },
                adoption: 0,
                pending: None,
                applicability: 0,
                held: None,
                stand_in: None,
                revision: 0,
            }
        }
        None => return Ok(Err(Rejection::NotFound)),
    };
    let value = match phi_core::settings::plan_edit(key, &row.value, requested.clone()) {
        Ok(Some(value)) => value,
        Ok(None) => return Ok(Ok(None)),
        Err(EditError::OwnerRegister) => return Ok(Err(Rejection::InvalidState)),
        Err(EditError::InvalidValue) => return Ok(Err(Rejection::InvalidSetting)),
    };
    let floor = row.value.updated_at_ms;
    let mut next = row.value;
    next.value = Some(value);
    Ok(Ok(Some(Planned {
        mutation: Mutation::EditSetting(Box::new(Plan {
            key,
            value: next,
            absent,
        })),
        overwritten: Some(floor),
    })))
}

pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    stamp: i64,
    revision: i64,
    after_row: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let mut value = plan.value.clone();
    value.updated_at_ms = stamp;
    let (kind, boolean, integer, text) = match &value.value {
        Some(Scalar::Bool(value)) => (1, Some(*value), None, None),
        Some(Scalar::Int(value)) => (2, None, Some(*value), None),
        Some(Scalar::String(value)) => (3, None, None, Some(value.as_str())),
        None => return Err(Error::InvalidData),
    };
    if plan.absent {
        // The register that a store made before the key lacks (slice 6).
        let inserted = db.execute("INSERT INTO setting_values(key,value_kind,bool_value,integer_value,text_value,stamp,stamped_signature,applicability,adoption_state,pending_intent,held_remote,stand_in,revision) VALUES(?,?,?,?,?,?,?,0,3,NULL,NULL,NULL,?) ON CONFLICT(key) DO NOTHING",params![plan.key.as_str(),kind,boolean,integer,text,stamp,phi_core::merge::value_signature(&value),revision])?;
        if inserted != 1 {
            return Err(Error::InvalidData);
        }
    }
    let changed = db.execute("UPDATE setting_values SET value_kind=?,bool_value=?,integer_value=?,text_value=?,real_value=NULL,raw_value=NULL,stamp=?,stamped_signature=?,applicability=0,adoption_state=3,held_remote=NULL,revision=? WHERE key=?",params![kind,boolean,integer,text,stamp,phi_core::merge::value_signature(&value),revision,plan.key.as_str()])?;
    if changed != 1 {
        return Err(Error::InvalidData);
    }
    after_row()?;
    db.execute(
        "UPDATE setting_values SET pending_intent=? WHERE key=?",
        params![encode_value(&value), plan.key.as_str()],
    )?;
    Ok(())
}
