//! Exact native-effect to materialized-model provenance, including adoption by
//! a later pairing after cancellation. Reads are structural, never full validators.
use super::*;
use phi_core::ids::generate_local_profile_guid;

pub(super) struct Materialization {
    parent: OperationId,
    ordinal: usize,
    revision: i64,
}
pub(super) fn encode(out: &mut Vec<u8>, value: Option<&Materialization>) {
    out.push(u8::from(value.is_some()));
    if let Some(v) = value {
        out.extend(v.parent.as_bytes());
        out.extend((v.ordinal as u64).to_be_bytes());
        out.extend(v.revision.to_be_bytes());
    }
}
pub(super) fn decode(input: &mut &[u8]) -> Result<Option<Materialization>, Error> {
    match take::<1>(input)?[0] {
        0 => Ok(None),
        1 => Ok(Some(Materialization {
            parent: OperationId::from_bytes(take(input)?),
            ordinal: usize::try_from(u64::from_be_bytes(take(input)?))
                .map_err(|_| Error::InvalidData)?,
            revision: i64::from_be_bytes(take(input)?),
        })),
        _ => Err(Error::InvalidData),
    }
}
fn guid(r: &Record, m: &Materialization) -> String {
    generate_local_profile_guid(r.effect.store, m.parent, m.ordinal as u64)
}
fn completed_target(
    db: &Connection,
    r: &Record,
    m: &Materialization,
) -> Result<ProfileUuid, Error> {
    let parent = read(db, m.parent)?.ok_or(Error::InvalidData)?;
    if r.effect.stage != Stage::Created
        || parent.public.phase != Phase::Completed
        || m.revision < 1
        || m.revision > header(db)?.0
        || r.reservation.is_some_and(|v| m.revision <= v)
        || read_receipt(db, m.parent)?
            .ok_or(Error::InvalidData)?
            .1
            .revision()
            .get()
            != m.revision
    {
        return Err(Error::InvalidData);
    }
    if m.parent != r.effect.parent
        && read(db, r.effect.parent)?
            .ok_or(Error::InvalidData)?
            .public
            .phase
            != Phase::KeysCancelled
    {
        return Err(Error::InvalidData);
    }
    let local = r.effect.local.as_ref().ok_or(Error::InvalidData)?;
    let step = parent
        .public
        .profile_step(m.ordinal)
        .ok_or(Error::InvalidData)?;
    match parent
        .public
        .profiles
        .get(m.ordinal)
        .ok_or(Error::InvalidData)?
    {
        profiles::Decision::Adopt { local: id, .. }
        | profiles::Decision::RegisterNew { local: id, .. }
            if id == local => {}
        profiles::Decision::CreateLocal { .. } if step.native_effect == Some(r.effect.effect) => {}
        _ => return Err(Error::InvalidData),
    }
    Ok(step.remote)
}
fn model_or_history(
    db: &Connection,
    local: &str,
    guid: &str,
    revision: i64,
) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND guid=? AND revision>=?)",
        params![local, guid, revision],
        |r| r.get::<_, bool>(0),
    )? || profile_deletion::historical_local_after(db, local, guid, revision)?)
}
pub(super) fn validate_materialization(db: &Connection, r: &Record) -> Result<(), Error> {
    if let Some(m) = &r.materialized {
        completed_target(db, r, m)?;
        if !model_or_history(
            db,
            r.effect.local.as_ref().ok_or(Error::InvalidData)?.as_str(),
            &guid(r, m),
            m.revision,
        )? {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
/// Old v1 receipts have no physical identity or explicit materialization link.
/// Exact completed-parent GUID/history can retire their inventory role, but
/// never supplies a physical replacement proof.
pub(super) fn was_materialized(db: &Connection, r: &Record) -> Result<bool, Error> {
    if r.materialized.is_some() {
        return Ok(true);
    }
    if r.enriched() {
        return Ok(false);
    }
    let Some(local) = &r.effect.local else {
        return Ok(false);
    };
    let source = read(db, r.effect.parent)?.ok_or(Error::InvalidData)?;
    let mut q =
        db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=7 AND stage=5")?;
    for id in q.query_map([], |row| row.get::<_, Vec<u8>>(0))? {
        let op = OperationId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?);
        let parent = read(db, op)?.ok_or(Error::InvalidData)?;
        let revision = read_receipt(db, op)?
            .ok_or(Error::InvalidData)?
            .1
            .revision()
            .get();
        if op != r.effect.parent && source.public.phase != Phase::KeysCancelled {
            continue;
        }
        for (ordinal, decision) in parent.public.profiles.iter().enumerate() {
            let matches = match decision {
                profiles::Decision::Adopt { local: id, .. }
                | profiles::Decision::RegisterNew { local: id, .. } => id == local,
                profiles::Decision::CreateLocal { .. } => {
                    parent
                        .public
                        .profile_step(ordinal)
                        .ok_or(Error::InvalidData)?
                        .native_effect
                        == Some(r.effect.effect)
                }
            };
            if matches
                && model_or_history(
                    db,
                    local.as_str(),
                    &generate_local_profile_guid(r.effect.store, op, ordinal as u64),
                    revision,
                )?
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub(in crate::data) fn bind_materialization(
    db: &Connection,
    effect: EffectId,
    parent: OperationId,
    ordinal: usize,
    revision: i64,
    expected_guid: &str,
) -> Result<(), Error> {
    let mut r = read_record(db, effect)?.ok_or(Error::InvalidData)?;
    let m = Materialization {
        parent,
        ordinal,
        revision,
    };
    if r.effect.stage != Stage::Created || r.materialized.is_some() || guid(&r, &m) != expected_guid
    {
        return Err(Error::InvalidData);
    }
    r.materialized = Some(m);
    r.write(db)
}
pub(in crate::data) fn materialized_incarnation(
    db: &Connection,
    local: &str,
    expected_guid: &str,
) -> Result<Option<sync::profiles::claims::native::IncarnationProof>, Error> {
    let mut found = None;
    for r in all_records(db)? {
        let Some(m) = &r.materialized else {
            continue;
        };
        if r.effect
            .local
            .as_ref()
            .is_none_or(|id| id.as_str() != local)
            || guid(&r, m) != expected_guid
        {
            continue;
        }
        let Some(incarnation) = r.effect.incarnation else {
            continue;
        };
        if found
            .replace(sync::profiles::claims::native::IncarnationProof {
                profile: completed_target(db, &r, m)?,
                reservation_revision: r.reservation.unwrap_or(0),
                incarnation,
            })
            .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(found)
}
