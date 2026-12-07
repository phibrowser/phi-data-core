//! Account-name provenance and completed local name intent. Native counterparts
//! are local evidence; neither a suffix nor an old seed grants account identity.
use super::*;
use crate::values::{MetadataIntentValue, MetadataSeedValue};
use phi_core::{
    metadata_intent::{Field, Intents, Kind, Seed},
    wire::{EntityKind, PhiEntity, Scalar, SettingValue},
};

struct State {
    intent: Intents,
    seed: Option<Seed>,
    revision: i64,
}
fn read(db: &Connection, local: &str) -> Result<Option<State>, Error> {
    let state = db
        .query_row(
            "SELECT intent,projection_seed,revision FROM profile_local_state WHERE local_id=?",
            [local],
            |r| {
                Ok(State {
                    intent: r
                        .get::<_, Option<MetadataIntentValue>>(0)?
                        .map(|v| v.0)
                        .unwrap_or_else(|| Intents::new(Kind::Profile)),
                    seed: r.get::<_, Option<MetadataSeedValue>>(1)?.map(|v| v.0),
                    revision: r.get(2)?,
                })
            },
        )
        .optional()?;
    if state.as_ref().is_some_and(|s| {
        s.intent.kind() != Kind::Profile
            || s.seed.as_ref().is_some_and(|s| s.kind() != Kind::Profile)
            || (s.intent.is_empty() && s.seed.is_none())
    }) {
        return Err(Error::InvalidData);
    }
    // Older intent framing has no native completion counterpart. A valid value
    // codec alone cannot authorize this command owner's materialized state.
    if state
        .as_ref()
        .is_some_and(|s| !s.intent.is_empty() && s.intent.native_name().is_none())
    {
        return Err(Error::UnsupportedState);
    }
    Ok(state)
}
fn write(db: &Connection, local: &str, s: &State) -> Result<(), Error> {
    if s.intent.is_empty() && s.seed.is_none() {
        db.execute("DELETE FROM profile_local_state WHERE local_id=?", [local])?;
    } else {
        let intent = (!s.intent.is_empty()).then(|| MetadataIntentValue(s.intent.clone()));
        db.execute("INSERT INTO profile_local_state VALUES(?,?,?,?) ON CONFLICT(local_id) DO UPDATE SET intent=excluded.intent,projection_seed=excluded.projection_seed,revision=excluded.revision",params![local,intent,s.seed.clone().map(MetadataSeedValue),s.revision])?;
    }
    Ok(())
}
fn name(entity: &PhiEntity) -> Result<&Option<SettingValue>, Error> {
    match &entity.kind {
        Some(EntityKind::Profile(p)) => Ok(&p.name),
        _ => Err(Error::InvalidData),
    }
}
pub(super) fn matches_intent(
    db: &Connection,
    local: &str,
    value: &SettingValue,
) -> Result<bool, Error> {
    Ok(read(db, local)?
        .and_then(|s| s.intent.get(Field::Name).cloned())
        .is_some_and(|v| v.value == value.value && v.updated_at_ms == value.updated_at_ms))
}
pub(super) fn has_intent(db: &Connection, local: &str) -> Result<bool, Error> {
    Ok(read(db, local)?.is_some_and(|s| !s.intent.is_empty()))
}
pub(super) fn validate(db: &Connection, revision: i64) -> Result<i64, Error> {
    let mut q=db.prepare("SELECT s.local_id,p.revision,p.display_name FROM profile_local_state s JOIN profiles p ON p.local_id=s.local_id")?;
    let mut rows = q.query([])?;
    let mut high = 0;
    while let Some(row) = rows.next()? {
        let local: String = row.get(0)?;
        let model: i64 = row.get(1)?;
        let native: Option<String> = row.get(2)?;
        let s = read(db, &local)?.ok_or(Error::InvalidData)?;
        if local.is_empty()
            || s.revision < 0
            || s.revision > model
            || model > revision
            || s.intent
                .native_name()
                .is_some_and(|n| native.as_deref() != Some(n))
        {
            return Err(Error::InvalidData);
        }
        high = high
            .max(s.seed.as_ref().map(Seed::max_stamp).unwrap_or(0))
            .max(s.intent.max_stamp().unwrap_or(0));
    }
    Ok(high)
}
pub(super) fn project(
    db: &Connection,
    local: &str,
    entity: &PhiEntity,
) -> Result<PhiEntity, Error> {
    let mut result = entity.clone();
    let Some(EntityKind::Profile(p)) = &mut result.kind else {
        return Err(Error::InvalidData);
    };
    if let Some(value) = read(db, local)?.and_then(|s| s.intent.get(Field::Name).cloned()) {
        p.name = Some(phi_core::merge::lww(&value, wire::value(&p.name)).clone());
    }
    Ok(result)
}
fn carrier(db: &Connection, local: &str) -> Result<Option<SettingValue>, Error> {
    let mut carrier = None;
    let state = read(db, local)?;
    if let Some(s) = &state {
        if let Some(seed) = &s.seed {
            carrier = name(seed.entity())?.clone();
        }
        if let Some(v) = s.intent.get(Field::Name) {
            carrier = Some(v.clone());
        }
    }
    let mut q=db.prepare("SELECT server_payload,reconciled_payload,pending_inbound,pending_outbound FROM entity_cursors WHERE kind=6 AND local_claim=?")?;
    let mut rows = q.query([local])?;
    while let Some(row) = rows.next()? {
        for column in 0..4 {
            if let Some(bytes) = row.get::<_, Option<Vec<u8>>>(column)? {
                let entity = PhiEntity::decode(&bytes).map_err(|_| Error::InvalidData)?;
                let candidate = wire::value(name(&entity)?);
                carrier = Some(
                    carrier
                        .map(|v| phi_core::merge::lww(&v, candidate).clone())
                        .unwrap_or_else(|| candidate.clone()),
                );
            }
        }
    }
    Ok(carrier)
}
pub(super) fn name_floor(db: &Connection, local: &str) -> Result<i64, Error> {
    Ok(carrier(db, local)?.map(|v| v.updated_at_ms).unwrap_or(0))
}
pub(super) fn prepare_name(
    db: &Connection,
    local: &str,
    desired: &str,
    stamp: i64,
) -> Result<Intents, Error> {
    let carrier = carrier(db, local)?;
    let mut result = Intents::new(Kind::Profile);
    result
        .edit(
            Field::Name,
            Scalar::String(desired.into()),
            stamp,
            carrier.as_ref(),
        )
        .map_err(|_| Error::InvalidData)?;
    let value = result.get(Field::Name).ok_or(Error::InvalidData)?;
    if carrier
        .as_ref()
        .is_some_and(|old| phi_core::merge::lww(value, old) != value)
    {
        return Err(Error::Exhausted);
    }
    result
        .set_native_name(desired)
        .map_err(|_| Error::InvalidData)?;
    Ok(result)
}
pub(super) fn complete_name(
    db: &Connection,
    local: &str,
    mut intent: Intents,
    actual: &str,
    revision: i64,
) -> Result<(), Error> {
    intent
        .set_native_name(actual)
        .map_err(|_| Error::InvalidData)?;
    let mut state = read(db, local)?.unwrap_or(State {
        intent: Intents::new(Kind::Profile),
        seed: None,
        revision,
    });
    state.intent = intent;
    state.revision = revision;
    write(db, local, &state)?;
    sync::metadata::local_names::completed(db, local, actual)
}
pub(super) fn observe_native(
    db: &Connection,
    local: &str,
    actual: &str,
    revision: i64,
) -> Result<(), Error> {
    if let Some(mut s) = read(db, local)?
        && !s.intent.is_empty()
    {
        s.intent
            .set_native_name(actual)
            .map_err(|_| Error::InvalidData)?;
        s.revision = revision;
        write(db, local, &s)?;
    }
    Ok(())
}
pub(super) fn initial_projection(
    db: &Connection,
    local: &str,
    global: &str,
    native_name: &str,
    created: i64,
) -> Result<PhiEntity, Error> {
    let state = read(db, local)?;
    let mut entity = state
        .as_ref()
        .and_then(|s| s.seed.as_ref())
        .map(|s| s.entity().clone())
        .unwrap_or(PhiEntity {
            kind: Some(EntityKind::Profile(wire::ProfileEntity {
                name: Some(SettingValue::string(native_name, 0)),
                ..Default::default()
            })),
            ..Default::default()
        });
    let Some(EntityKind::Profile(p)) = &mut entity.kind else {
        return Err(Error::InvalidData);
    };
    p.profile_uuid = global.into();
    p.created_at_ms = created;
    if let Some(value) = state.and_then(|s| s.intent.get(Field::Name).cloned()) {
        p.name = Some(value);
    }
    Ok(entity)
}
pub(super) fn save_initial_seed(db: &Connection, local: &str, bytes: &[u8]) -> Result<(), Error> {
    let revision = db.query_row(
        "SELECT revision FROM profiles WHERE local_id=?",
        [local],
        |r| r.get(0),
    )?;
    let mut s = read(db, local)?.unwrap_or(State {
        intent: Intents::new(Kind::Profile),
        seed: None,
        revision,
    });
    s.seed = Some(Seed::from_payload(bytes).map_err(|_| Error::InvalidData)?);
    write(db, local, &s)
}
pub(super) fn matches_initial_seed(
    db: &Connection,
    local: &str,
    bytes: &[u8],
) -> Result<bool, Error> {
    Ok(read(db, local)?
        .and_then(|s| s.seed)
        .is_some_and(|s| s.payload() == bytes))
}
pub(super) fn capture_initial_origin(db: &Connection, local: &str) -> Result<(), Error> {
    let bytes:Option<Vec<u8>>=db.query_row("SELECT pending_outbound FROM entity_cursors WHERE kind=6 AND local_claim=? AND server_id IS NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_inbound IS NULL",[local],|r|r.get(0)).optional()?.flatten();
    if let Some(bytes) = bytes {
        save_initial_seed(db, local, &bytes)?;
    }
    Ok(())
}
/// A completed native result may retire a losing local edit, never before the
/// physical effect finishes. Matching account intent retains its actual suffix.
pub(super) fn landed(
    db: &Connection,
    local: &str,
    entity: &PhiEntity,
    actual: &str,
    revision: i64,
) -> Result<(), Error> {
    let Some(mut s) = read(db, local)? else {
        return Ok(());
    };
    if let Some(authored) = s.intent.get(Field::Name).cloned() {
        let winner = wire::value(name(entity)?);
        if authored.value != winner.value || authored.updated_at_ms != winner.updated_at_ms {
            let v = StoreRevision::new(s.revision).map_err(|_| Error::InvalidData)?;
            s.intent.acknowledge(Field::Name, &authored, v, v);
        } else {
            s.intent
                .set_native_name(actual)
                .map_err(|_| Error::InvalidData)?;
        }
    }
    s.seed = Some(Seed::from_payload(&entity.encode()).map_err(|_| Error::InvalidData)?);
    s.revision = revision;
    write(db, local, &s)
}
pub(super) fn accepted(
    db: &Connection,
    snapshot: &phi_core::sync::prepared::Snapshot,
) -> Result<bool, Error> {
    let Some(local) = snapshot.local_claim.as_deref() else {
        return Ok(false);
    };
    let Some(mut s) = read(db, local)? else {
        return Ok(false);
    };
    if s.intent.is_empty() {
        return Ok(false);
    }
    let revision: i64 = db.query_row(
        "SELECT revision FROM profiles WHERE local_id=?",
        [local],
        |r| r.get(0),
    )?;
    if revision != snapshot.local_revision || s.revision > revision {
        return Ok(false);
    }
    let bytes = snapshot.projection.as_deref().ok_or(Error::InvalidData)?;
    let entity = PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
    if let Some(authored) = s.intent.get(Field::Name).cloned() {
        let sent = wire::value(name(&entity)?);
        if authored.value == sent.value && authored.updated_at_ms == sent.updated_at_ms {
            let v = StoreRevision::new(revision).map_err(|_| Error::InvalidData)?;
            s.intent.acknowledge(Field::Name, &authored, v, v);
        }
    }
    s.seed = Some(Seed::from_payload(bytes).map_err(|_| Error::InvalidData)?);
    write(db, local, &s)?;
    Ok(s.intent.is_empty())
}
pub(super) fn retain_cleanup_seeds(db: &Connection) -> Result<(), Error> {
    let mut q=db.prepare("SELECT p.local_id,coalesce(c.pending_outbound,c.reconciled_payload),p.revision FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id JOIN entity_cursors c ON c.kind=6 AND c.identity=m.global_uuid AND c.local_claim=p.local_id WHERE p.availability=0 AND c.pending_delete=0 AND c.deleted_at_ms IS NULL AND coalesce(c.pending_outbound,c.reconciled_payload) IS NOT NULL")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let local: String = row.get(0)?;
        let mut s = read(db, &local)?.unwrap_or(State {
            intent: Intents::new(Kind::Profile),
            seed: None,
            revision: row.get(2)?,
        });
        s.seed =
            Some(Seed::from_payload(&row.get::<_, Vec<u8>>(1)?).map_err(|_| Error::InvalidData)?);
        s.revision = row.get(2)?;
        write(db, &local, &s)?;
    }
    Ok(())
}
pub(super) fn bind_cascade(
    db: &Connection,
    local: &str,
    prior: Option<[u8; 32]>,
) -> Result<Option<[u8; 32]>, Error> {
    let Some(s) = read(db, local)? else {
        return Ok(prior);
    };
    let mut hash = Sha256::new();
    // Preserve existing seed-only v1 evidence exactly.
    hash.update(if s.intent.is_empty() {
        b"phi-profile-content-cascade-v1\0"
    } else {
        b"phi-profile-content-cascade-v2\0"
    });
    hash.update((local.len() as u64).to_be_bytes());
    hash.update(local.as_bytes());
    match prior {
        Some(v) => {
            hash.update([1]);
            hash.update(v)
        }
        None => hash.update([0]),
    }
    hash.update(s.revision.to_be_bytes());
    let seed = s.seed.map(|s| s.encode()).unwrap_or_default();
    hash.update((seed.len() as u64).to_be_bytes());
    hash.update(seed);
    if !s.intent.is_empty() {
        let intent = s.intent.encode().map_err(|_| Error::InvalidData)?;
        hash.update((intent.len() as u64).to_be_bytes());
        hash.update(intent);
    }
    Ok(Some(hash.finalize().into()))
}
