//! Settings landing over current account registers. Default-role projection and
//! remote scope decisions have distinct owners within the same page transaction;
//! scope decisions do not apply physical rows here.
use super::*;
use crate::data::sync::legacy_baseline;
use phi_core::sync::prepared::{EntityKey, Snapshot};
use phi_core::{
    merge, projection,
    wire::{EntityKind, PhiEntity, SettingEntity, updates},
};
use std::collections::BTreeMap;

const IDENTITY: &[u8] = b"phi-settings";
pub(in crate::data) fn coupled_scope_pending(db: &Connection) -> Result<bool, Error> {
    match crate::data::pin_scope::state(db) {
        Ok(state) => Ok(state.is_some_and(|s| s.pending.is_some())),
        Err(Error::UnsupportedState) => Ok(true),
        Err(error) => Err(error),
    }
}

pub(in crate::data) fn healed_without_intent(db: &Connection) -> Result<bool, Error> {
    let tag = merge::client_tag_hash("phi-settings");
    db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals a WHERE tag_hash=? AND disposition=5 AND NOT EXISTS(SELECT 1 FROM unreadable_arrivals n WHERE n.birthday=a.birthday AND n.tag_hash=a.tag_hash AND n.server_version>a.server_version)) AND NOT EXISTS(SELECT 1 FROM setting_values WHERE adoption_state=3)",[tag],|r|r.get(0)).map_err(Into::into)
}

/// Whether owner-register seeds (adoption tag 0) yield to the account: only
/// while a local replace governs the enrollment (`local_replace::seeds_yield`).
fn seeds_yield<'a>(
    db: &Connection,
    rows: impl IntoIterator<Item = &'a Row>,
) -> Result<bool, Error> {
    Ok(rows.into_iter().any(account_seed) && crate::data::local_replace::seeds_yield(db)?)
}
/// Which local registers enter the account merge and publication: established
/// values and core edits always; owner-register seeds unless they yield. After
/// "Use your account's data" a derived seed never competes with the account's
/// register, at any stamp, and is never published.
fn competes(row: &Row, seeds_yield: bool) -> bool {
    row.adoption != 0 || (!seeds_yield && account_seed(row))
}

pub(in crate::data) fn publication(db: &Connection) -> Result<Option<Snapshot>, Error> {
    // Publish desired scope only after its physical conversion has completed.
    // Exact uncertain old requests still settle through their retained snapshot.
    if coupled_scope_pending(db)? {
        return Ok(None);
    }
    if healed_without_intent(db)? {
        return Ok(None);
    }
    type Baselines = (
        Option<String>,
        i64,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<i64>,
    );
    let baseline:Option<Baselines>=db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,server_provenance FROM entity_cursors WHERE kind=1 AND identity=?",[IDENTITY],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    let (server_id, version, server, reconciled, server_provenance) =
        baseline.unwrap_or((None, 0, None, None, None));
    let server = server
        .as_deref()
        .map(PhiEntity::decode)
        .transpose()
        .map_err(|_| Error::InvalidData)?;
    let reconciled = reconciled
        .as_deref()
        .map(PhiEntity::decode)
        .transpose()
        .map_err(|_| Error::InvalidData)?;
    let rows = rows(db)?;
    let local_revision = rows.iter().map(|r| r.revision).max().unwrap_or(0);
    let yields = seeds_yield(db, &rows)?;
    let local = PhiEntity {
        kind: Some(EntityKind::Setting(SettingEntity {
            values: rows
                .into_iter()
                .filter(|r| competes(r, yields))
                .map(|r| (r.key, r.value))
                .collect(),
            unknown: vec![],
        })),
        unknown: vec![],
    };
    let projected = projection::carry_unknown(&local, server.as_ref(), reconciled.as_ref())
        .map_err(|_| Error::InvalidData)?;
    let bytes = projected.encode();
    if !supported_payload(&bytes)? {
        return Err(Error::UnsupportedState);
    }
    let Some(EntityKind::Setting(values)) = &projected.kind else {
        return Err(Error::InvalidData);
    };
    if values.values.is_empty() {
        return Ok(None);
    }
    let encoding = projection::Encoding {
        source: projection::Source::Core,
        version: 1,
    };
    if let Some(server) = server
        && projection::comparison(
            &server.encode(),
            projection::Kind::Settings,
            legacy_baseline::encoding(server_provenance)?,
        )
        .map_err(|_| Error::InvalidData)?
            == projection::comparison(&bytes, projection::Kind::Settings, encoding)
                .map_err(|_| Error::InvalidData)?
    {
        return Ok(None);
    }
    Ok(Some(Snapshot {
        key: EntityKey {
            kind: projection::Kind::Settings,
            identity: IDENTITY.to_vec(),
        },
        local_claim: None,
        projection: Some(bytes),
        local_revision,
        base_server_id: server_id,
        base_server_version: version,
        scope_generation: None,
        deleted: false,
        dependencies: vec![],
    }))
}

pub(in crate::data) fn accepted(
    db: &Connection,
    snapshot: &Snapshot,
    server: &wire::commits::ServerIdentity,
    revision: i64,
    after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if snapshot.key.kind != projection::Kind::Settings
        || snapshot.key.identity != IDENTITY
        || snapshot.deleted
    {
        return Err(Error::InvalidData);
    }
    let arrival = updates::Entity {
        id: server.id.clone(),
        version: server.version,
        tag: merge::client_tag_hash("phi-settings"),
        ..Default::default()
    };
    if !land_inner(
        db,
        &arrival,
        snapshot.projection.as_deref().ok_or(Error::InvalidData)?,
        revision,
        None,
        after,
    )? {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}

pub(in crate::data) fn supported_payload(bytes: &[u8]) -> Result<bool, Error> {
    let entity = PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
    let Some(EntityKind::Setting(settings)) = entity.kind else {
        return Err(Error::InvalidData);
    };
    if projection::validate_settings_keys(settings.values.keys().map(String::as_str)).is_err() {
        return Ok(false);
    }
    Ok(settings.values.get(Key::PinScope.as_str()).is_none_or(|v| {
        v.updated_at_ms >= 0 && v.value.as_ref().is_some_and(|v| Key::PinScope.accepts(v))
    }))
}

pub(in crate::data) fn validate(db: &Connection) -> Result<i64, Error> {
    let mut q = db.prepare("SELECT identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance FROM entity_cursors WHERE kind=1")?;
    let mut rows = q.query([])?;
    let mut high = 0;
    while let Some(row) = rows.next()? {
        if crate::data::sync::read_state(db)?.is_none_or(|s| s.enrollment_token.is_none()) {
            return Err(Error::InvalidData);
        }
        let id: Vec<u8> = row.get(0)?;
        let server_id: Option<String> = row.get(1)?;
        let version: i64 = row.get(2)?;
        let server: Option<Vec<u8>> = row.get(3)?;
        let reconciled: Option<Vec<u8>> = row.get(4)?;
        if id != IDENTITY
            || server_id.as_deref().is_some_and(str::is_empty)
            || (server.is_some() && (version <= 0 || server_id.is_none()))
            || !legacy_baseline::admitted(server.is_some(), row.get(5)?)
            || !legacy_baseline::admitted(reconciled.is_some(), row.get(6)?)
            || reconciled.is_none()
        {
            return Err(Error::InvalidData);
        }
        if server.is_none()
            && let Some(id) = server_id.as_deref()
            && !crate::data::sync::journal::has_conflict_evidence(
                db,
                &EntityKey {
                    kind: projection::Kind::Settings,
                    identity: IDENTITY.to_vec(),
                },
                id,
                version,
            )?
        {
            return Err(Error::InvalidData);
        }
        let baseline = PhiEntity::decode(reconciled.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        let Some(EntityKind::Setting(baseline)) = baseline.kind else {
            return Err(Error::InvalidData);
        };
        let account = super::rows(db)?;
        let account: BTreeMap<_, _> = account.iter().map(|row| (row.key.as_str(), row)).collect();
        if baseline.values.iter().any(|(key, value)| {
            account.get(key.as_str()).is_none_or(|row| {
                (row.adoption == 0 && !account_seed(row))
                    || ((row.adoption == 2 || account_seed(row)) && &row.value != value)
            })
        }) || account
            .values()
            .any(|row| row.adoption == 2 && !baseline.values.contains_key(&row.key))
        {
            return Err(Error::InvalidData);
        }
        for bytes in [server, reconciled].into_iter().flatten() {
            if !supported_payload(&bytes)? {
                return Err(Error::UnsupportedState);
            }
            let entity = PhiEntity::decode(&bytes).map_err(|_| Error::InvalidData)?;
            high = high.max(projection::logical_max(&entity).unwrap_or(0));
        }
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=1 AND (local_claim IS NOT NULL OR pending_inbound IS NOT NULL OR pending_outbound IS NOT NULL OR owner_uuid IS NOT NULL OR pending_owner_uuid IS NOT NULL OR pending_partner_lineage IS NOT NULL OR pending_tombstone<>0 OR pending_delete<>0 OR delete_decided_at IS NOT NULL OR delete_rejections<>0 OR rekey_rejections<>0 OR deleted_at_ms IS NOT NULL OR held_global_profile IS NOT NULL OR held_local_profile IS NOT NULL OR hidden<>0 OR refused<>0 OR purged<>0 OR baseline_local_name IS NOT NULL OR converged_local_name IS NOT NULL OR defer_count<>0 OR first_deferred_at_ms IS NOT NULL OR purged_at_ms IS NOT NULL OR deleted_before_publish<>0))",[],|r|r.get::<_,bool>(0))? { return Err(Error::UnsupportedState); }
    Ok(high)
}

pub(in crate::data) fn harvest(
    db: &Connection,
    snapshot: &Snapshot,
    outcome: &wire::commits::Outcome,
) -> Result<(), Error> {
    let Some((id, version)) = crate::data::sync::journal::conflict_pair(snapshot, outcome) else {
        return Ok(());
    };
    type Old = (Option<String>, i64, Option<Vec<u8>>, Option<Vec<u8>>);
    let old:Option<Old>=db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload FROM entity_cursors WHERE kind=1 AND identity=?",[IDENTITY],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    if let Some((old_id, old_version, server, _)) = &old
        && (*old_version > version
            || (*old_version == version && old_id.as_ref().is_some_and(|old| old != &id))
            || (*old_version == version
                && old_id.as_deref() == Some(id.as_str())
                && server.is_some()))
    {
        return Ok(());
    }
    let reconciled = publication(db)?
        .and_then(|s| s.projection)
        .or_else(|| old.and_then(|(_, _, _, bytes)| bytes))
        .or_else(|| snapshot.projection.clone())
        .ok_or(Error::InvalidData)?;
    // ID/version are response evidence, not a received payload. Keeping this
    // baseline absent prevents acknowledgement of unsent local edits.
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,reconciled_payload,reconciled_provenance,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(1,?,?,?,?,3,1,0,0,0,0,0,0,0,0,0) ON CONFLICT(kind,identity) DO UPDATE SET server_id=excluded.server_id,server_version=excluded.server_version,server_payload=NULL,server_provenance=NULL,reconciled_provenance=CASE WHEN reconciled_payload IS excluded.reconciled_payload THEN coalesce(reconciled_provenance,3) ELSE 3 END,reconciled_payload=excluded.reconciled_payload",params![IDENTITY,id,version,reconciled])?;
    Ok(())
}

pub(in crate::data) fn land(
    db: &Connection,
    incoming: &updates::Entity,
    plain: &[u8],
    revision: i64,
    context: crate::data::pin_scope::remote::Context<'_>,
    after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<bool, Error> {
    land_inner(db, incoming, plain, revision, Some(context), after_row)
}
fn land_inner(
    db: &Connection,
    incoming: &updates::Entity,
    plain: &[u8],
    revision: i64,
    context: Option<crate::data::pin_scope::remote::Context<'_>>,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<bool, Error> {
    let project_role = context.is_some();
    if incoming.deleted
        || incoming.tag != merge::client_tag_hash("phi-settings")
        || !supported_payload(plain)?
    {
        return Ok(false);
    }
    type Previous = (Option<String>, i64, Option<Vec<u8>>, Option<i64>);
    let previous:Option<Previous>=db.query_row("SELECT server_id,server_version,server_payload,server_provenance FROM entity_cursors WHERE kind=1 AND identity=?",[IDENTITY],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    if let Some((id, version, bytes, provenance)) = previous {
        if version > incoming.version {
            // A lower replay cannot replace a conflict's learned association,
            // nor count as a restored baseline and prove this entity absent.
            return Ok(bytes.is_some());
        }
        if version == incoming.version {
            if id.as_deref() != Some(incoming.id.as_str()) {
                return Ok(false);
            }
            if let Some(bytes) = bytes {
                if !matches!(provenance, Some(1 | 2)) {
                    return Ok(bytes == plain);
                }
                // An imported Mac server carrier met again at its own
                // version: equivalent content takes the server's own envelope
                // and changes nothing else (the reconciled baseline and the
                // registers, adoption-3 edits included, stay); other content
                // lands below as a changed version would.
                if legacy_baseline::replay_equivalent(
                    provenance,
                    projection::Kind::Settings,
                    &bytes,
                    plain,
                )? {
                    db.execute("UPDATE entity_cursors SET server_payload=?,server_provenance=3 WHERE kind=1 AND identity=?",params![plain,IDENTITY])?;
                    return Ok(true);
                }
            }
        }
    }
    let remote = PhiEntity::decode(plain).map_err(|_| Error::InvalidData)?;
    let Some(EntityKind::Setting(remote_values)) = &remote.kind else {
        return Err(Error::InvalidData);
    };
    let current = rows(db)?;
    let current: BTreeMap<_, _> = current
        .into_iter()
        .map(|row| (row.key.clone(), row))
        .collect();
    // Ordinary display seeds cannot win a first remote zero-stamp value.
    // Owner-register seeds follow the native account LWW tie-break at stamp zero,
    // except seeds a governing replace left (`competes`).
    let yields = seeds_yield(db, current.values())?;
    let local = PhiEntity {
        kind: Some(EntityKind::Setting(SettingEntity {
            values: current
                .iter()
                .filter(|(_, row)| competes(row, yields))
                .map(|(key, row)| (key.clone(), row.value.clone()))
                .collect(),
            unknown: vec![],
        })),
        unknown: vec![],
    };
    let carried =
        projection::carry_unknown(&local, Some(&remote), None).map_err(|_| Error::InvalidData)?;
    let Some(EntityKind::Setting(carried)) = carried.kind else {
        return Err(Error::InvalidData);
    };
    let merged = merge::settings(&carried, remote_values);
    let decision = if let (Some(context), Some(winner)) =
        (context, merged.values.get(Key::PinScope.as_str()))
    {
        let Some(previous) = current.get(Key::PinScope.as_str()) else {
            return Ok(false);
        };
        match crate::data::pin_scope::remote::incoming(
            db,
            context,
            incoming,
            plain,
            &previous.value,
            winner,
            revision,
        ) {
            Ok(decision) => decision,
            Err(Error::UnsupportedState | Error::Exhausted) => return Ok(false),
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    if let Some(decision) = decision {
        crate::data::pin_scope::remote::apply(
            db,
            &decision,
            crate::data::pin_scope::View::landing(db, revision)?,
            |index| after_row(merged.values.len() + 1 + index),
        )?;
    } else if !pin_scope::admits(db, merged.values.get(Key::PinScope.as_str()), revision)? {
        return Ok(false);
    }
    for (index, (name, value)) in merged.values.iter().enumerate() {
        let old = current.get(name);
        let pending = old
            .and_then(|old| old.pending.as_ref())
            .filter(|pending| {
                pending.value == value.value
                    && pending.updated_at_ms == value.updated_at_ms
                    && remote_values.values.get(name) != Some(value)
            })
            .map(|_| value);
        let key = Key::from_wire(name);
        if key == Some(Key::PinScope) {
            pin_scope::land(
                db,
                Row {
                    key: name.clone(),
                    value: value.clone(),
                    adoption: if pending.is_some() { 3 } else { 2 },
                    pending: pending.cloned(),
                    applicability: 0,
                    held: None,
                    stand_in: None,
                    revision,
                },
            )?;
            after_row(index)?;
            continue;
        }
        if key == Some(Key::DefaultSpaceRole) {
            default_space::land(
                db,
                Row {
                    key: name.clone(),
                    value: value.clone(),
                    adoption: if pending.is_some() { 3 } else { 2 },
                    pending: pending.cloned(),
                    applicability: 0,
                    held: None,
                    stand_in: old.and_then(|r| r.stand_in.clone()),
                    revision,
                },
                project_role,
            )?;
            after_row(index)?;
            continue;
        }
        let supported = key.is_some_and(|key| {
            value
                .value
                .as_ref()
                .is_some_and(|scalar| key.accepts(scalar))
        });
        let stand_in = if supported {
            Some(SettingValue {
                value: value.value.clone(),
                ..Default::default()
            })
        } else {
            old.and_then(|old| old.stand_in.clone()).or_else(|| {
                key.and_then(Key::default_value).map(|value| SettingValue {
                    value: Some(value),
                    ..Default::default()
                })
            })
        };
        let applicability = if supported {
            1
        } else if stand_in.is_some() {
            2
        } else {
            0
        };
        let held = (applicability == 2).then(|| encode_value(value));
        let (kind, boolean, integer, text) = match &value.value {
            None => (0, None, None, None),
            Some(Scalar::Bool(v)) => (1, Some(*v), None, None),
            Some(Scalar::Int(v)) => (2, None, Some(*v), None),
            Some(Scalar::String(v)) => (3, None, None, Some(v.as_str())),
        };
        db.execute("INSERT INTO setting_values(key,value_kind,bool_value,integer_value,text_value,stamp,stamped_signature,applicability,adoption_state,pending_intent,held_remote,stand_in,revision) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET value_kind=excluded.value_kind,bool_value=excluded.bool_value,integer_value=excluded.integer_value,text_value=excluded.text_value,real_value=NULL,raw_value=NULL,stamp=excluded.stamp,stamped_signature=excluded.stamped_signature,applicability=excluded.applicability,adoption_state=excluded.adoption_state,pending_intent=excluded.pending_intent,held_remote=excluded.held_remote,stand_in=excluded.stand_in,revision=excluded.revision",params![name,kind,boolean,integer,text,value.updated_at_ms,merge::value_signature(value),applicability,if pending.is_some() {3}else{2},pending.map(encode_value),held,stand_in.as_ref().map(encode_value),revision])?;
        after_row(index)?;
    }
    let count = merged.values.len();
    let reconciled = PhiEntity {
        kind: Some(EntityKind::Setting(merged)),
        unknown: remote.unknown,
    }
    .encode();
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(1,?,?,?,?,?,3,3,1,0,0,0,0,0,0,0,0,0) ON CONFLICT(kind,identity) DO UPDATE SET server_id=excluded.server_id,server_version=excluded.server_version,server_payload=excluded.server_payload,reconciled_payload=excluded.reconciled_payload,server_provenance=3,reconciled_provenance=3",params![IDENTITY,incoming.id,incoming.version,plain,reconciled])?;
    after_row(count)?;
    super::validate(db, revision)?;
    Ok(true)
}
