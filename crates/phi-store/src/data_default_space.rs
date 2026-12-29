//! Account default-role register and its independent persisted local holder.
use super::*;
use phi_core::settings::default_space as policy;

const KEY: &str = "PhiDefaultSpaceUuid";
struct Candidate {
    local: String,
    order: i64,
    created: LocalTimestamp,
}
fn candidates(db: &Connection) -> Result<Vec<Candidate>, Error> {
    let mut q=db.prepare("SELECT local_id,name,color_hex,icon_name,sort_order,created_at FROM spaces WHERE visibility=0")?;
    let mut rows = q.query([])?;
    let mut result = vec![];
    while let Some(r) = rows.next()? {
        let local: String = r.get(0)?;
        if local == "incognito-space" || local.starts_with("space.incognito") {
            continue;
        }
        let s = wire::SpaceEntity {
            name: Some(SettingValue::string(&r.get::<_, String>(1)?, 0)),
            color_hex: Some(SettingValue::string(&r.get::<_, String>(2)?, 0)),
            icon_name: Some(SettingValue::string(&r.get::<_, String>(3)?, 0)),
            ..Default::default()
        };
        if phi_core::merge::space_refuses(&s) {
            continue;
        }
        result.push(Candidate {
            local,
            order: r.get(4)?,
            created: r.get::<_, TimestampValue>(5)?.0,
        });
    }
    Ok(result)
}
fn row(db: &Connection) -> Result<Option<Row>, Error> {
    Ok(rows(db)?.into_iter().find(|r| r.key == KEY))
}
fn saved(row: &Row) -> Option<&str> {
    row.stand_in.as_ref().and_then(|v| match &v.value {
        Some(Scalar::String(s)) => Some(s.as_str()),
        _ => None,
    })
}
fn desired(row: &Row) -> Option<&str> {
    match &row.value.value {
        Some(Scalar::String(s)) if !s.is_empty() => Some(s),
        _ => None,
    }
}
fn resolved(db: &Connection, id: &str) -> Result<Option<String>, Error> {
    if id == "default-space" {
        return Ok(Some(id.into()));
    }
    db.query_row(
        "SELECT local_ref_id FROM space_mappings WHERE local_ref_kind=1 AND global_uuid=?",
        [id.as_bytes()],
        |r| r.get(0),
    )
    .optional()
    .map_err(Into::into)
}
fn mapping(db: &Connection, local: &str) -> Result<Option<String>, Error> {
    if local == "default-space" {
        return Ok(Some(local.into()));
    }
    let bytes: Option<Vec<u8>> = db
        .query_row(
            "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
            [local],
            |r| r.get(0),
        )
        .optional()?;
    bytes
        .map(|b| String::from_utf8(b).map_err(|_| Error::InvalidData))
        .transpose()
}
fn mirror(db: &Connection, row: &Row) -> Result<(), Error> {
    let id = desired(row).map(str::as_bytes);
    // An absent data-settings row implies no persisted pins. Its native default
    // is Profile; an existing scope and generation must never change here.
    db.execute("INSERT INTO data_settings(singleton,actual_pin_scope,desired_pin_scope,scope_generation,desired_revision,default_space_uuid) VALUES(1,1,1,0,0,?) ON CONFLICT(singleton) DO UPDATE SET default_space_uuid=excluded.default_space_uuid",[id])?;
    Ok(())
}
pub(super) fn validate_mirror(db: &Connection) -> Result<(), Error> {
    let actual: Option<Vec<u8>> = db
        .query_row(
            "SELECT default_space_uuid FROM data_settings WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let r = row(db)?;
    if actual.as_deref() != r.as_ref().and_then(desired).map(str::as_bytes) {
        return Err(Error::InvalidData);
    }
    Ok(())
}
/// Unlike ordinary display defaults, the native role seed is an account LWW
/// value at stamp zero. Tag zero still distinguishes it from accepted history.
pub(super) fn account_seed(row: &Row) -> bool {
    row.key == KEY && row.adoption == 0 && desired(row).is_some()
}
pub(in crate::data) struct Initialization(Row);
pub(in crate::data) fn initialization(
    db: &Connection,
    project_existing: bool,
) -> Result<Option<Initialization>, Error> {
    let mut row = row(db)?.unwrap_or(Row {
        key: KEY.into(),
        value: SettingValue::default(),
        adoption: 0,
        pending: None,
        applicability: 0,
        held: None,
        stand_in: None,
        revision: 0,
    });
    let absent = row.adoption == 0 && row.value == SettingValue::default();
    if !absent && (!project_existing || desired(&row).is_none()) {
        return Ok(None);
    }
    let eligible = candidates(db)?;
    let view = eligible
        .iter()
        .map(|s| policy::Candidate {
            local: &s.local,
            order: s.order,
            created: s.created,
        })
        .collect::<Vec<_>>();
    let local = policy::current(saved(&row), &view);
    let global = mapping(db, &local)?;
    match policy::reseed(global.as_deref(), desired(&row)) {
        policy::Reseed::Seed(id) if absent => {
            row.value = SettingValue::string(id, 0);
            // A seed is neither a local pointer projection nor a user edit.
            row.pending = None;
            row.applicability = 0;
            row.held = None;
        }
        policy::Reseed::ApplyRegister(_) => {
            let before = (row.stand_in.clone(), row.applicability, row.held.clone());
            project(db, &mut row)?;
            if before == (row.stand_in.clone(), row.applicability, row.held.clone()) {
                return Ok(None);
            }
        }
        policy::Reseed::Noop => return Ok(None),
        _ => return Err(Error::InvalidData),
    }
    Ok(Some(Initialization(row)))
}
pub(in crate::data) fn initialize(
    db: &Connection,
    initial: &Initialization,
    revision: i64,
) -> Result<(), Error> {
    let mut row = initial.0.clone();
    row.revision = revision;
    write_row(db, &row)?;
    mirror(db, &row)
}
pub(super) fn validate_row(row: &Row) -> Result<(), Error> {
    let valid = desired(row).is_some();
    match row.adoption {
        0 if (row.value == SettingValue::default() || valid)
            && row.value.updated_at_ms == 0
            && row.value.unknown.is_empty()
            && row.pending.is_none() => {}
        2 if row.pending.is_none() => {}
        3 if valid && row.value.updated_at_ms > 0 && row.pending.as_ref() == Some(&row.value) => {}
        _ => return Err(Error::InvalidData),
    }
    if let Some(v) = &row.stand_in {
        let Some(local) = saved(row) else {
            return Err(Error::InvalidData);
        };
        if v.updated_at_ms != 0 || !v.unknown.is_empty() || LocalSpaceId::new(local.into()).is_err()
        {
            return Err(Error::InvalidData);
        }
    }
    match row.applicability {
        0 if row.held.is_none() => {}
        1 if valid && row.held.is_none() && row.stand_in.is_some() => {}
        2 if row.held.as_ref() == Some(&row.value) && row.stand_in.is_some() => {}
        _ => return Err(Error::InvalidData),
    }
    Ok(())
}
fn project(db: &Connection, row: &mut Row) -> Result<(), Error> {
    let eligible = candidates(db)?;
    let view = eligible
        .iter()
        .map(|s| policy::Candidate {
            local: &s.local,
            order: s.order,
            created: s.created,
        })
        .collect::<Vec<_>>();
    let resolved = desired(row)
        .map(|id| resolved(db, id))
        .transpose()?
        .flatten();
    if let Some(local) = policy::apply(saved(row), &view, resolved.as_deref()) {
        row.stand_in = Some(SettingValue::string(&local, 0));
    }
    let direct = resolved.as_deref().is_some_and(|local| {
        saved(row) == Some(local) && eligible.iter().any(|s| s.local == local)
    });
    row.applicability = if direct {
        1
    } else if row.stand_in.is_some() {
        2
    } else {
        0
    };
    row.held = (row.applicability == 2).then(|| row.value.clone());
    Ok(())
}
pub(super) fn land(db: &Connection, mut row: Row, apply_register: bool) -> Result<(), Error> {
    // A sent-snapshot ACK updates account history, not the local role pointer.
    // Only a real incoming register may project over an unmapped local choice.
    if apply_register {
        project(db, &mut row)?;
    }
    write_row(db, &row)?;
    mirror(db, &row)
}
pub(in crate::data) fn refresh(db: &Connection, revision: i64) -> Result<(), Error> {
    let Some(mut row) = row(db)? else {
        return Ok(());
    };
    if row.adoption == 0 {
        return Ok(());
    }
    let before = (row.stand_in.clone(), row.applicability, row.held.clone());
    project(db, &mut row)?;
    if before != (row.stand_in.clone(), row.applicability, row.held.clone()) {
        row.revision = revision;
        write_row(db, &row)?;
    }
    mirror(db, &row)
}
pub(in crate::data) fn retire(db: &Connection, revision: i64) -> Result<(), Error> {
    let Some(mut row) = row(db)? else {
        return Ok(());
    };
    row.value = SettingValue::default();
    row.adoption = 0;
    row.pending = None;
    row.applicability = 0;
    row.held = None;
    row.revision = revision;
    write_row(db, &row)?;
    mirror(db, &row)
}
pub(in crate::data) fn available_users(db: &Connection) -> Result<Vec<String>, Error> {
    candidates(db)?
        .into_iter()
        .filter_map(|s| match space_deletion::writable(db, &s.local) {
            Ok(true) => Some(Ok(s.local)),
            Ok(false) => None,
            Err(e) => Some(Err(e)),
        })
        .collect()
}
/// The Space that holds the default role on this device.
pub(in crate::data) fn holder(db: &Connection) -> Result<String, Error> {
    let all = candidates(db)?;
    let view = all
        .iter()
        .map(|s| policy::Candidate {
            local: &s.local,
            order: s.order,
            created: s.created,
        })
        .collect::<Vec<_>>();
    Ok(policy::current(row(db)?.as_ref().and_then(saved), &view))
}
pub(in crate::data) fn deletion_handoff(
    db: &Connection,
    removed: &str,
) -> Result<Option<Planned>, Error> {
    let stored = row(db)?;
    let all = candidates(db)?;
    let view = all
        .iter()
        .map(|s| policy::Candidate {
            local: &s.local,
            order: s.order,
            created: s.created,
        })
        .collect::<Vec<_>>();
    if policy::current(stored.as_ref().and_then(saved), &view) != removed {
        return Ok(None);
    }
    let available = available_users(db)?;
    let successors = view
        .into_iter()
        .filter(|s| s.local != removed && available.iter().any(|id| id == s.local))
        .collect::<Vec<_>>();
    let Some(next) = policy::first(&successors) else {
        return Ok(None);
    };
    plan(
        db,
        &LocalSpaceId::new(next.into()).map_err(|_| Error::InvalidData)?,
    )?
    .map_err(|_| Error::RecoveryRequired)
}
pub(in crate::data) struct Plan {
    row: Row,
    publish: bool,
}
pub(in crate::data) fn plan(
    db: &Connection,
    local: &LocalSpaceId,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if !candidates(db)?.iter().any(|s| s.local == local.as_str()) {
        return Ok(Err(Rejection::NotFound));
    }
    if !space_deletion::writable(db, local.as_str())? {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    let mut row = row(db)?.unwrap_or(Row {
        key: KEY.into(),
        value: SettingValue::default(),
        adoption: 0,
        pending: None,
        applicability: 0,
        held: None,
        stand_in: None,
        revision: 0,
    });
    let mapped = mapping(db, local.as_str())?;
    let publish = mapped
        .as_deref()
        .is_some_and(|id| desired(&row) != Some(id) || row.adoption == 0);
    if !publish && saved(&row) == Some(local.as_str()) {
        return Ok(Ok(None));
    }
    let floor = publish.then_some(row.value.updated_at_ms);
    if publish {
        row.value.value = mapped.map(Scalar::String);
    }
    row.stand_in = Some(SettingValue::string(local.as_str(), 0));
    row.applicability = 0;
    row.held = None;
    Ok(Ok(Some(Planned {
        mutation: Mutation::SetDefaultSpace(Box::new(Plan { row, publish })),
        overwritten: floor,
    })))
}
pub(in crate::data) fn apply_plan(
    db: &Connection,
    plan: &Plan,
    stamp: Option<i64>,
    revision: i64,
) -> Result<(), Error> {
    let mut row = plan.row.clone();
    row.revision = revision;
    if plan.publish {
        row.value.updated_at_ms = stamp.ok_or(Error::InvalidData)?;
        row.pending = Some(row.value.clone());
        row.adoption = 3;
    }
    write_row(db, &row)?;
    mirror(db, &row)?;
    validate_row(&row)
}
impl Store<'_, '_> {
    pub fn current_default_space(&self, token: MountToken) -> Result<LocalSpaceId, Error> {
        self.ready(token)?;
        let row = row(&self.db)?;
        let candidates = candidates(&self.db)?;
        let view = candidates
            .iter()
            .map(|s| policy::Candidate {
                local: &s.local,
                order: s.order,
                created: s.created,
            })
            .collect::<Vec<_>>();
        LocalSpaceId::new(policy::current(row.as_ref().and_then(saved), &view))
            .map_err(|_| Error::InvalidData)
    }
}
