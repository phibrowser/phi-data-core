//! Desired scope is an account register, not an ordinary display preference.
use super::*;
use phi_core::pins::Scope;
const KEY: &str = "PhiPinnedTabScope";
pub(in crate::data) fn name(scope: Scope) -> &'static str {
    phi_core::settings::pin_scope::name(scope)
}
fn row(db: &Connection) -> Result<Option<Row>, Error> {
    Ok(rows(db)?.into_iter().find(|r| r.key == KEY))
}

pub(super) fn account_seed(row: &Row) -> bool {
    row.key == KEY && row.adoption == 0
}

pub(in crate::data) struct Initialization(Row);
pub(in crate::data) fn initialization(db: &Connection) -> Result<Option<Initialization>, Error> {
    if row(db)?.is_some() {
        return Ok(None);
    }
    let state = crate::data::pin_scope::state(db)?;
    if state.as_ref().is_some_and(|s| s.pending.is_some()) {
        return Err(Error::InvalidData);
    }
    // An absent singleton on a readable account is the native empty Profile
    // model. Failure to read the account is never converted into that default.
    let actual = state.map_or(Scope::Profile, |s| s.actual);
    let phi_core::settings::pin_scope::Reseed::Seed(scope) =
        phi_core::settings::pin_scope::reseed(Some(actual), None)
    else {
        return Err(Error::InvalidData);
    };
    Ok(Some(Initialization(Row {
        key: KEY.into(),
        value: SettingValue::string(name(scope), 0),
        adoption: 0,
        pending: None,
        applicability: 0,
        held: None,
        stand_in: None,
        revision: 0,
    })))
}

pub(in crate::data) fn initialize(
    db: &Connection,
    initial: &Initialization,
    revision: i64,
) -> Result<(), Error> {
    if row(db)?.is_some() {
        return Err(Error::RecoveryRequired);
    }
    let mut row = initial.0.clone();
    row.revision = revision;
    land(db, row)
}
pub(in crate::data) fn value(db: &Connection, target: Scope) -> Result<SettingValue, Error> {
    let mut value = row(db)?.map_or_else(SettingValue::default, |r| r.value);
    value.value = Some(Scalar::String(name(target).into()));
    Ok(value)
}
/// M5 slice S6c: the register as a derived seed of `scope` (stamp zero, no
/// intent), as a local replace leaves every setting, so that the account's
/// register replaces it and nothing of it is published.
pub(in crate::data) fn reseed(db: &Connection, scope: Scope, revision: i64) -> Result<(), Error> {
    write_row(
        db,
        &Row {
            key: KEY.into(),
            value: SettingValue::string(name(scope), 0),
            adoption: 0,
            pending: None,
            applicability: 0,
            held: None,
            stand_in: None,
            revision,
        },
    )
}
pub(in crate::data) fn write(
    db: &Connection,
    value: &SettingValue,
    revision: i64,
) -> Result<(), Error> {
    write_row(
        db,
        &Row {
            key: KEY.into(),
            value: value.clone(),
            adoption: 3,
            pending: Some(value.clone()),
            applicability: 0,
            held: None,
            stand_in: None,
            revision,
        },
    )
}
pub(super) fn validate_row(row: &Row) -> Result<(), Error> {
    if !row
        .value
        .value
        .as_ref()
        .is_some_and(|v| Key::PinScope.accepts(v))
        || row.value.updated_at_ms < 0
        || !match row.adoption {
            0 => {
                row.value.updated_at_ms == 0
                    && row.value.unknown.is_empty()
                    && row.pending.is_none()
            }
            2 => row.pending.is_none(),
            3 => row.value.updated_at_ms > 0 && row.pending.as_ref() == Some(&row.value),
            _ => false,
        }
        || row.applicability != 0
        || row.held.is_some()
        || row.stand_in.is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn validate_mirror(db: &Connection, revision: i64) -> Result<(), Error> {
    let state = crate::data::pin_scope::state_in_view(
        db,
        crate::data::pin_scope::View::landing(db, revision)?,
    )?;
    match (state, row(db)?) {
        (Some(state), Some(row)) => {
            validate_row(&row)?;
            // The desired revision identifies the physical decision record.
            // Ordinary merge/ACK can settle that register at a later row revision
            // without replacing the decision or granting a stale cancellation.
            if row.value.str() != name(state.desired) || row.revision < state.desired_revision.get()
            {
                return Err(Error::InvalidData);
            }
        }
        (Some(state), None) if state.pending.is_none() => {}
        (None, None) => {}
        _ => return Err(Error::InvalidData),
    }
    Ok(())
}

/// A register may settle independently of physical application. A newly landed
/// remote decision must already own its replacement of the pending intent.
pub(super) fn admits(
    db: &Connection,
    value: Option<&SettingValue>,
    revision: i64,
) -> Result<bool, Error> {
    let Some(value) = value else { return Ok(true) };
    let state = crate::data::pin_scope::state_in_view(
        db,
        crate::data::pin_scope::View::landing(db, revision)?,
    )?;
    let desired = state.as_ref().map_or(Scope::Profile, |s| s.desired);
    if state.as_ref().is_some_and(|s| s.pending.is_some())
        && row(db)?.is_none_or(|old| old.value.updated_at_ms != value.updated_at_ms)
        && !crate::data::pin_scope::remote::owns_current_value(db, value, revision)?
    {
        // A newer peer choice, even for the same target, must supersede the
        // local conditional-cancel receipt through the remote transition owner.
        return Ok(false);
    }
    Ok(value
        .value
        .as_ref()
        .is_some_and(|v| Key::PinScope.accepts(v))
        && value.str() == name(desired))
}

pub(super) fn land(db: &Connection, row: Row) -> Result<(), Error> {
    validate_row(&row)?;
    if !admits(db, Some(&row.value), row.revision)? {
        return Err(Error::UnsupportedState);
    }
    // No stored data-settings row means native Profile scope. Initial same-scope
    // adoption must not invent a conversion, a user choice or a generation bump.
    db.execute("INSERT INTO data_settings(singleton,actual_pin_scope,desired_pin_scope,scope_generation,desired_revision) VALUES(1,1,1,0,0) ON CONFLICT(singleton) DO NOTHING",[])?;
    write_row(db, &row)
}
