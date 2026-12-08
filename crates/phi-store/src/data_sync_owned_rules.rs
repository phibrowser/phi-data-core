//! Serialized URL-rule live landing. Original envelopes stay with the arrival
//! ledger; mapped local rows, exact projections and M1 evidence share its commit.
use super::*;
use crate::{data::rules as local_rules, values::RankValue};
use phi_core::{
    ids::{BatchId, LocalRuleId, RuleUuid, SpaceUuid},
    projection::{self, Kind},
    rank::StoredRank,
    rules::{self as policy, Content, Target, adoption, landing},
    sync::prepared::EntityKey,
    wire::{EntityKind, UrlRuleEntity, value},
};
use std::collections::BTreeMap;

#[path = "data_sync_rule_deletion.rs"]
mod deletion;
#[path = "data_sync_rule_cursor_expiry.rs"]
pub(in crate::data) mod expiry;
#[path = "data_sync_rule_matches.rs"]
mod matches;
#[path = "data_sync_rule_prepass.rs"]
mod prepass;
#[path = "data_sync_rule_publish.rs"]
pub(super) mod publication;
#[path = "data_sync_rule_retention.rs"]
pub(in crate::data) mod retention;
#[path = "data_sync_rule_tail.rs"]
mod tail;
#[path = "data_sync_rule_transfer.rs"]
mod transfer;

pub(super) struct Incoming {
    pub transport: updates::Entity,
    pub plaintext: Vec<u8>,
}
#[derive(Clone, Copy)]
pub(super) struct Maintenance {
    allowed: bool,
    stamp: Option<i64>,
}
pub(super) fn maintenance(
    db: &Connection,
    control: &mut crate::control::ControlStore<'_>,
    enabled: bool,
    now: i64,
) -> Result<Maintenance, Error> {
    let allowed=enabled && read_state(db)?.is_some_and(|s|s.full_replay_complete && !s.replay_in_progress)
        && db.query_row("SELECT count(*)=2 FROM kind_sync_state WHERE kind IN (2,5) AND enabled=1 AND replay_required=0 AND marker_moved_while_gated=0 AND cursor_loss=0",[],|r|r.get::<_,bool>(0))?;
    let mut stamp = None;
    if allowed
        && db.query_row(
            "SELECT count(*)>=2 FROM url_rules WHERE deleted_at IS NULL AND sync_uuid IS NOT NULL",
            [],
            |r| r.get::<_, bool>(0),
        )?
        && control.state()?.high_water < i64::MAX
    {
        stamp = Some(control.reserve(now, i64::MIN)?);
    }
    Ok(Maintenance { allowed, stamp })
}
#[derive(Clone, Default)]
struct Cursor {
    server_id: Option<String>,
    version: i64,
    server: Option<Vec<u8>>,
    baseline: Option<Vec<u8>>,
    server_source: Option<i64>,
    baseline_source: Option<i64>,
    pending: Option<Vec<u8>>,
    outbound: Option<Vec<u8>>,
    local: Option<String>,
    owner: Option<Vec<u8>>,
    pending_owner: Option<Vec<u8>>,
    pending_delete: bool,
    tombstone: bool,
    delete_stamp: Option<i64>,
}
struct Row {
    id: LocalRuleId,
    identity: Option<RuleUuid>,
    content: Content,
    target: Target,
    deleted: bool,
    content_stamp: Option<i64>,
    target_stamp: Option<i64>,
}
fn decoded(bytes: &[u8], id: &RuleUuid) -> Result<UrlRuleEntity, Error> {
    let Some(EntityKind::UrlRule(rule)) = local_rules::payload(bytes, id.as_bytes())?.kind else {
        return Err(Error::InvalidData);
    };
    Ok(rule)
}
fn identity(bytes: &[u8]) -> Result<RuleUuid, Error> {
    let key = EntityKey::from_payload(bytes).map_err(|_| Error::InvalidData)?;
    if key.kind != Kind::Rule {
        return Err(Error::InvalidData);
    }
    RuleUuid::from_utf8(&key.identity).map_err(|_| Error::InvalidData)
}
fn read_cursor(db: &Connection, id: &RuleUuid) -> Result<Option<Cursor>, Error> {
    db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,pending_inbound,pending_outbound,local_claim,owner_uuid,pending_owner_uuid,pending_delete,pending_tombstone,delete_decided_at,server_provenance,reconciled_provenance FROM entity_cursors WHERE kind=5 AND identity=?",[id.as_bytes()],|r|Ok(Cursor {server_id:r.get(0)?,version:r.get(1)?,server:r.get(2)?,baseline:r.get(3)?,pending:r.get(4)?,outbound:r.get(5)?,local:r.get(6)?,owner:r.get(7)?,pending_owner:r.get(8)?,pending_delete:r.get(9)?,tombstone:r.get(10)?,delete_stamp:r.get(11)?,server_source:r.get(12)?,baseline_source:r.get(13)?})).optional().map_err(Into::into)
}
fn cursors(db: &Connection) -> Result<BTreeMap<RuleUuid, Cursor>, Error> {
    let (count,bytes):(i64,i64)=db.query_row("SELECT count(*),coalesce(sum(length(identity)+coalesce(length(CAST(server_id AS BLOB)),0)+coalesce(length(server_payload),0)+coalesce(length(reconciled_payload),0)+coalesce(length(pending_inbound),0)+coalesce(length(pending_outbound),0)+coalesce(length(CAST(local_claim AS BLOB)),0)+coalesce(length(owner_uuid),0)+coalesce(length(pending_owner_uuid),0)),0) FROM entity_cursors WHERE kind=5",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    if count > 200_000 || bytes > wire::MAX_MESSAGE_BYTES as i64 {
        return Err(Error::RecoveryRequired);
    }
    let mut q=db.prepare("SELECT identity,server_id,server_version,server_payload,reconciled_payload,pending_inbound,pending_outbound,local_claim,owner_uuid,pending_owner_uuid,pending_delete,pending_tombstone,delete_decided_at,server_provenance,reconciled_provenance FROM entity_cursors WHERE kind=5 ORDER BY identity LIMIT 200001")?;
    let values = q
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                Cursor {
                    server_id: r.get(1)?,
                    version: r.get(2)?,
                    server: r.get(3)?,
                    baseline: r.get(4)?,
                    pending: r.get(5)?,
                    outbound: r.get(6)?,
                    local: r.get(7)?,
                    owner: r.get(8)?,
                    pending_owner: r.get(9)?,
                    pending_delete: r.get(10)?,
                    tombstone: r.get(11)?,
                    delete_stamp: r.get(12)?,
                    server_source: r.get(13)?,
                    baseline_source: r.get(14)?,
                },
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if values.len() > 200_000 {
        return Err(Error::InvalidData);
    }
    values
        .into_iter()
        .map(|(id, c)| Ok((RuleUuid::from_utf8(&id).map_err(|_| Error::InvalidData)?, c)))
        .collect()
}
type StoredRow = (
    String,
    Option<Vec<u8>>,
    Content,
    i64,
    Option<String>,
    bool,
    Option<i64>,
    Option<i64>,
);
fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        Content {
            host: r.get(2)?,
            path: r.get(3)?,
            ask: r.get(4)?,
        },
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
    ))
}
fn decode_row(
    (id, identity, content, kind, space, deleted, content_stamp, target_stamp): StoredRow,
) -> Result<Row, Error> {
    Ok(Row {
        id: LocalRuleId::new(id).map_err(|_| Error::InvalidData)?,
        identity: identity
            .map(|v| RuleUuid::from_utf8(&v).map_err(|_| Error::InvalidData))
            .transpose()?,
        content,
        target: local_rules::target(kind, space)?,
        deleted,
        content_stamp,
        target_stamp,
    })
}
/// Use the existing unique account-identity index. Each transfer must reread
/// its two actual rows after earlier writes, without rescanning the whole table.
fn row(db: &Connection, id: &RuleUuid) -> Result<Option<Row>, Error> {
    db.prepare("SELECT local_id,sync_uuid,host,path_prefix,ask,target_kind,space_id,deleted_at IS NOT NULL,content_stamp,target_stamp FROM url_rules WHERE sync_uuid=?")?
        .query_row([id.as_bytes()],read_row).optional()?.map(decode_row).transpose()
}
fn rows(db: &Connection) -> Result<Vec<Row>, Error> {
    let (count,bytes):(i64,i64)=db.query_row("SELECT count(*),coalesce(sum(length(CAST(local_id AS BLOB))+coalesce(length(sync_uuid),0)+length(CAST(host AS BLOB))+coalesce(length(CAST(path_prefix AS BLOB)),0)+coalesce(length(CAST(space_id AS BLOB)),0)),0) FROM url_rules",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    if count > 200_000 || bytes > wire::MAX_MESSAGE_BYTES as i64 {
        return Err(Error::RecoveryRequired);
    }
    let mut q=db.prepare("SELECT local_id,sync_uuid,host,path_prefix,ask,target_kind,space_id,deleted_at IS NOT NULL,content_stamp,target_stamp FROM url_rules ORDER BY local_id LIMIT 200001")?;
    let values = q.query_map([], read_row)?.collect::<Result<Vec<_>, _>>()?;
    if values.len() > 200_000 {
        return Err(Error::InvalidData);
    }
    values.into_iter().map(decode_row).collect()
}
/// The reserved account identity of the default Space. Native default roots
/// of every Profile are aliases of it (`bookmark_projection::resolve_owner`).
const DEFAULT_SPACE_ALIAS: &str = "default-space";

/// A rule of the default Space names the reserved identity `default-space`
/// (`rule_projection`, `Target::Default`). No flow of the core writes a
/// mapping row for that identity, so the rule family takes it as the bookmark
/// family does: as the alias of the device's default Space. `None` when a
/// mapping row names the identity (the mapping decides, as before);
/// otherwise whether the default Space takes sync now: its row is visible,
/// its Profile is available, and the account did not hide or purge it.
fn default_alias(db: &Connection) -> Result<Option<bool>, Error> {
    let mapped: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=CAST(? AS BLOB))",
        [DEFAULT_SPACE_ALIAS],
        |r| r.get(0),
    )?;
    if mapped {
        return Ok(None);
    }
    let eligible: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id \
         WHERE s.local_id='default-space' AND s.visibility=0 AND p.availability=0 AND p.scope=0) \
         AND NOT EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=2 \
         AND c.identity=CAST(? AS BLOB) AND (c.hidden=1 OR c.purged=1))",
        [DEFAULT_SPACE_ALIAS],
        |r| r.get(0),
    )?;
    Ok(Some(eligible))
}
fn owners(db: &Connection) -> Result<BTreeMap<SpaceUuid, landing::Owner>, Error> {
    let (count,bytes):(i64,i64)=db.query_row("SELECT count(*),coalesce(sum(length(global_uuid)+length(CAST(local_ref_id AS BLOB))),0) FROM space_mappings",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    if count > 200_000 || bytes > wire::MAX_MESSAGE_BYTES as i64 {
        return Err(Error::RecoveryRequired);
    }
    let mut result = BTreeMap::new();
    let mut q=db.prepare("SELECT m.global_uuid,m.local_ref_kind,m.local_ref_id,EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE s.local_id=CASE WHEN m.local_ref_kind=0 THEN 'default-space' ELSE m.local_ref_id END AND s.visibility=0 AND p.availability=0 AND p.scope=0) AND NOT EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=2 AND c.identity=m.global_uuid AND (c.hidden=1 OR c.purged=1)) FROM space_mappings m ORDER BY m.global_uuid LIMIT 200001")?;
    let values = q
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if values.len() > 200_000 {
        return Err(Error::InvalidData);
    }
    for (name, kind, local, eligible) in values {
        let name = SpaceUuid::from_utf8(&name).map_err(|_| Error::InvalidData)?;
        let target = match (kind, local) {
            (0, Some(id)) if id.is_empty() => Target::Default,
            (1, Some(id)) => Target::Space(LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?),
            _ => return Err(Error::InvalidData),
        };
        if result
            .insert(name, landing::Owner { target, eligible })
            .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    // The reserved identity of the default Space without a mapping row: the
    // alias that the bookmark family has always used (`resolve_owner`).
    let reserved = SpaceUuid::new(DEFAULT_SPACE_ALIAS.into()).map_err(|_| Error::InvalidData)?;
    if !result.contains_key(&reserved)
        && let Some(eligible) = default_alias(db)?
    {
        result.insert(
            reserved,
            landing::Owner {
                target: Target::Default,
                eligible,
            },
        );
    }
    let incognito = SpaceUuid::new("incognito-space".into()).map_err(|_| Error::InvalidData)?;
    if result
        .insert(
            incognito,
            landing::Owner {
                target: Target::Incognito,
                eligible: true,
            },
        )
        .is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(result)
}
fn owner<'a>(
    owners: &'a BTreeMap<SpaceUuid, landing::Owner>,
    target: &Target,
) -> Option<&'a SpaceUuid> {
    owners
        .iter()
        .find_map(|(id, o)| (o.eligible && &o.target == target).then_some(id))
}
fn content(rule: &UrlRuleEntity) -> Content {
    Content {
        host: value(&rule.host).str().into(),
        path: (!value(&rule.path_prefix).str().is_empty())
            .then(|| value(&rule.path_prefix).str().into()),
        ask: value(&rule.ask).flag(),
    }
}
fn put(db: &Connection, id: &RuleUuid, c: &Cursor) -> Result<(), Error> {
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,local_claim,pending_inbound,pending_outbound,owner_uuid,pending_owner_uuid,pending_tombstone,pending_delete,delete_decided_at,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(5,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?, ?,0,0,0,0,0,0,0) ON CONFLICT(kind,identity) DO UPDATE SET server_id=excluded.server_id,server_version=excluded.server_version,server_payload=excluded.server_payload,reconciled_payload=excluded.reconciled_payload,server_provenance=excluded.server_provenance,reconciled_provenance=excluded.reconciled_provenance,local_claim=excluded.local_claim,pending_inbound=excluded.pending_inbound,pending_outbound=excluded.pending_outbound,owner_uuid=excluded.owner_uuid,pending_owner_uuid=excluded.pending_owner_uuid,pending_tombstone=excluded.pending_tombstone,pending_delete=excluded.pending_delete,delete_decided_at=excluded.delete_decided_at",params![id.as_bytes(),c.server_id,c.version,c.server,c.baseline,c.server.as_ref().and(c.server_source),c.baseline.as_ref().and(c.baseline_source),c.local,c.pending,c.outbound,c.owner,c.pending_owner,c.tombstone,c.pending_delete,c.delete_stamp])?;
    Ok(())
}
fn requests(db: &Connection, id: &RuleUuid) -> Result<(adoption::Requests, Vec<BatchId>), Error> {
    let ids=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE c.kind=5 AND c.identity=? ORDER BY b.batch_uuid LIMIT 200001")?.query_map([id.as_bytes()],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
    if ids.len() > 200_000 {
        return Err(Error::InvalidData);
    }
    let mut unsent = Vec::new();
    for bytes in ids {
        let batch = BatchId::from_bytes(bytes.try_into().map_err(|_| Error::InvalidData)?);
        let j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        rebatch::validate(db, &j)?;
        match j.status {
            journal::Status::Prepared => unsent.push(batch),
            journal::Status::WithdrawnUnsent | journal::Status::AbandonedUnsent => {}
            _ => return Ok((adoption::Requests::Uncertain, Vec::new())),
        }
    }
    Ok((
        if unsent.is_empty() {
            adoption::Requests::None
        } else {
            adoption::Requests::ProvablyUnsent
        },
        unsent,
    ))
}
fn key(id: &RuleUuid) -> EntityKey {
    EntityKey {
        kind: Kind::Rule,
        identity: id.as_bytes().to_vec(),
    }
}
fn comparable(c: &Cursor) -> bool {
    (c.server.is_none() || matches!(c.server_source, Some(1..=3)))
        && (c.baseline.is_none() || matches!(c.baseline_source, Some(1..=3)))
}
fn comparison(
    bytes: Option<&Vec<u8>>,
    source: Option<i64>,
) -> Result<Option<projection::Comparison>, Error> {
    let Some(bytes) = bytes else { return Ok(None) };
    let source = match source {
        Some(1) => projection::Source::Mac,
        Some(2) => projection::Source::Windows,
        Some(3) => projection::Source::Core,
        _ => return Ok(None),
    };
    // Store admission already requires comparison_version=1. Origin remains
    // separate from original bytes and is never inferred from successful decode.
    projection::comparison(
        bytes,
        Kind::Rule,
        projection::Encoding { source, version: 1 },
    )
    .map(Some)
    .map_err(|_| Error::InvalidData)
}
fn owed(c: &Cursor) -> Result<bool, Error> {
    let Some((baseline, server)) = comparison(c.baseline.as_ref(), c.baseline_source)?
        .zip(comparison(c.server.as_ref(), c.server_source)?)
    else {
        return Ok(false);
    };
    Ok(baseline != server)
}

/// Undisputed live arrivals and matched tombstones share the serialized owner.
/// Transfers and M2 convergence retain evidence until their executors land.
/// Publication stays under the separate ordered account dispatcher.
pub(super) fn apply(
    db: &Connection,
    incoming: &[Incoming],
    epoch: i64,
    now: i64,
    maintenance: Maintenance,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut index = 0;
    let mut after = || {
        after_row(index)?;
        index += 1;
        Ok(())
    };
    let owners = owners(db)?;
    let original_cursors = cursors(db)?;
    let selected = prepass::select(db, &rows(db)?, &original_cursors, &owners)?;
    let mut transfers = Vec::new();
    let mut buckets = deletion::apply(
        db,
        incoming,
        &owners,
        &selected.selection,
        &mut transfers,
        now,
        &mut after,
    )?;
    let alpha_captures = transfer::capture(db, &transfers)?;
    let rows = rows(db)?;
    let mut cursors = cursors(db)?;
    // Terminal deletion uses server-version L2 ordering. A retained decision
    // stamp is audit evidence, not an indefinitely pending local deletion.
    let terminal: BTreeMap<RuleUuid,i64> = db.prepare("SELECT identity,server_version FROM entity_cursors WHERE kind=5 AND pending_delete=0 AND deleted_before_publish=0 AND deleted_at_ms IS NOT NULL")?.query_map([],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,i64>(1)?)))?.map(|r| {let (id,v)=r?; Ok((RuleUuid::from_utf8(&id).map_err(|_|Error::InvalidData)?,v))}).collect::<Result<_,Error>>()?;
    let mut input = landing::Input {
        owners: owners.clone(),
        partners: selected.selection.partners,
        busy: selected.selection.busy,
        ..Default::default()
    };
    let mut eligible = BTreeSet::new();
    for (id, c) in &cursors {
        if !comparable(c) {
            continue;
        }
        // Unhandled tombstones are not live landing authority. Pending local
        // deletion enters the pure cancellation policy with its original stamp.
        if c.tombstone
            || db.query_row(
                "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)",
                [key(id).tag().map_err(|_| Error::InvalidData)?],
                |r| r.get::<_, bool>(0),
            )?
        {
            let mut newer = false;
            for item in incoming {
                if identity(&item.plaintext).as_ref() == Ok(id)
                    && deletion::live_version(db, id, item.transport.version)?
                {
                    newer = true;
                    break;
                }
            }
            if !newer {
                continue;
            }
        }
        eligible.insert(id.clone());
    }
    let mut local = Vec::new();
    let mut reservations = BTreeMap::new();
    let mut orphaned = BTreeSet::new();
    for row in &rows {
        let mut request_state = adoption::Requests::None;
        let mut can_adopt = false;
        if let Some(id) = &row.identity {
            if row.deleted && expiry::orphan(db, id.as_bytes())? {
                orphaned.insert(id.clone());
            }
            let (state, batches) = requests(db, id)?;
            request_state = state;
            reservations.insert(id.clone(), batches);
            if !row.deleted {
                if let Some(projection) = local_rules::projection::project(db, row.id.as_str())? {
                    input.local.insert(id.clone(), projection.encode());
                    // A missing accepted cursor is not proof that the old ID
                    // is unpublished when its server tag has held evidence.
                    can_adopt = cursors.get(id).is_none_or(comparable)
                        && row.content_stamp.is_some()
                        && row.target_stamp.is_some()
                        && !metadata::publication::held(db, &key(id))?;
                } else {
                    eligible.remove(id);
                }
            } else if orphaned.contains(id) {
                // Native cursor expiry forgets the old deletion baseline. A
                // later live arrival is a create that reuses this retained row.
            } else if let Some(projection) = local_rules::projection::deleted(db, row.id.as_str())?
            {
                input.local.insert(id.clone(), projection.encode());
            } else {
                eligible.remove(id);
            }
            if let Some(name) = owner(&owners, &row.target) {
                input.signatures.insert(
                    id.clone(),
                    landing::Signature {
                        host: row.content.host.clone(),
                        path: row.content.path.clone(),
                        owner: name.clone(),
                    },
                );
            }
        }
        let history = row
            .identity
            .as_ref()
            .and_then(|id| cursors.get(id))
            .map(|c| adoption::History {
                server_identity: c.server_id.is_some(),
                server: c.server.is_some(),
                reconciled: c.baseline.is_some(),
            });
        local.push(adoption::Local {
            id: row.id.clone(),
            identity: row.identity.clone(),
            content: row.content.clone(),
            owner: can_adopt
                .then(|| owner(&owners, &row.target).cloned())
                .flatten(),
            deleted: row.deleted,
            history,
            requests: request_state,
        });
    }
    for (id, c) in &cursors {
        if !eligible.contains(id) {
            continue;
        }
        input.cursors.insert(
            id.clone(),
            landing::Cursor {
                baseline: c.baseline.clone(),
                pending_delete: c.pending_delete
                    || (c.delete_stamp.is_some() && !terminal.contains_key(id)),
                delete_decided_at: c.delete_stamp.unwrap_or(0),
            },
        );
        if let Some(p) = &c.pending {
            decoded(p, id)?;
            input.parked.insert(
                id.clone(),
                landing::Parked {
                    payload: p.clone(),
                    owner: c
                        .pending_owner
                        .as_ref()
                        .map(|b| String::from_utf8(b.clone()).map_err(|_| Error::InvalidData))
                        .transpose()?,
                },
            );
        }
    }
    let mut admitted = BTreeMap::<RuleUuid, Vec<&updates::Entity>>::new();
    let mut positions = BTreeMap::new();
    for next in incoming {
        let Ok(id) = identity(&next.plaintext) else {
            continue;
        };
        if decoded(&next.plaintext, &id).is_err() {
            continue;
        }
        if cursors.contains_key(&id) && !eligible.contains(&id) {
            continue;
        }
        if !deletion::live_version(db, &id, next.transport.version)? {
            continue;
        }
        if terminal
            .get(&id)
            .is_some_and(|version| next.transport.version <= *version)
        {
            continue;
        }
        let c = cursors.entry(id.clone()).or_default();
        if c.server_id
            .as_ref()
            .is_some_and(|v| v != &next.transport.id)
            || next.transport.version < c.version
        {
            continue;
        }
        // Only the greatest admitted version supplies current bytes. Original
        // arrival order determines each new identity's slot, not a tag sort.
        let arrival = landing::Arrival {
            payload: next.plaintext.clone(),
            server_id: next.transport.id.clone(),
            version: next.transport.version,
        };
        if let Some(index) = positions.get(&id) {
            input.arrivals[*index] = arrival;
        } else {
            positions.insert(id.clone(), input.arrivals.len());
            input.arrivals.push(arrival);
        }
        c.server_id = Some(next.transport.id.clone());
        c.version = next.transport.version;
        c.server = Some(next.plaintext.clone());
        c.server_source = Some(3);
        admitted.entry(id).or_default().push(&next.transport);
    }
    let normalized =
        policy::normalization::arrivals(&input.arrivals).map_err(|_| Error::RecoveryRequired)?;
    input.arrivals = normalized.arrivals;
    let remote = |bytes: &[u8]| -> Result<adoption::Remote, Error> {
        let id = identity(bytes)?;
        let r = decoded(bytes, &id)?;
        let name = SpaceUuid::new(value(&r.target_space_uuid).str().into())
            .ok()
            .filter(|id| owners.get(id).is_some_and(|o| o.eligible));
        Ok(adoption::Remote {
            identity: id,
            content: content(&r),
            owner: name,
        })
    };
    let parked = input
        .parked
        .values()
        .map(|p| remote(&p.payload))
        .collect::<Result<Vec<_>, _>>()?;
    let arrivals = input
        .arrivals
        .iter()
        .map(|a| remote(&a.payload))
        .collect::<Result<Vec<_>, _>>()?;
    let pairs = adoption::pair(&local, &parked, &arrivals).map_err(|_| Error::RecoveryRequired)?;
    let mut inbound_by_id: BTreeMap<_, _> = input
        .parked
        .iter()
        .map(|(id, p)| (id.clone(), &p.payload))
        .collect();
    for arrival in &input.arrivals {
        inbound_by_id.insert(identity(&arrival.payload)?, &arrival.payload);
    }
    let mut matches = Vec::new();
    for pair in pairs {
        let original = input.local.get(&pair.previous).ok_or(Error::InvalidData)?;
        let inbound = *inbound_by_id
            .get(&pair.identity)
            .ok_or(Error::InvalidData)?;
        let merged =
            adoption::merge_claim(&pair, original, inbound).map_err(|_| Error::RecoveryRequired)?;
        input
            .pairs
            .insert(pair.identity.clone(), pair.local.clone());
        input
            .adopted
            .insert(pair.identity.clone(), merged.bytes.clone());
        if merged.field_writes {
            input.adopted_field_writes.insert(pair.identity.clone());
        }
        matches.push((pair, original.clone(), inbound.clone(), merged));
    }
    let plan = landing::plan(&input).map_err(|_| Error::RecoveryRequired)?;
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    for id in &plan.cancelled_deletes {
        let c = cursors.get_mut(id).ok_or(Error::InvalidData)?;
        if let Some(row) = rows.iter().find(|r| r.identity.as_ref() == Some(id)) {
            db.execute("UPDATE url_rules SET deleted_at=NULL,delete_decided_at=NULL,revision=? WHERE local_id=? AND sync_uuid=?",params![revision,row.id.as_str(),id.as_bytes()])?;
            after()?;
            c.local = Some(row.id.as_str().into());
        }
        c.pending_delete = false;
        c.delete_stamp = None;
        db.execute("UPDATE entity_cursors SET pending_delete=0,delete_decided_at=NULL,deleted_before_publish=0,deleted_at_ms=NULL,delete_rejections=0 WHERE kind=5 AND identity=?",[id.as_bytes()])?;
        after()?;
    }
    let local_targets: BTreeMap<_, _> = rows.iter().map(|r| (r.id.as_str(), &r.target)).collect();
    for step in &plan.steps {
        if matches!(step.action, landing::Action::Transfer { .. }) {
            transfers.push(step.clone());
            continue;
        }
        let local = input
            .pairs
            .get(&step.identity)
            .map(LocalRuleId::as_str)
            .or_else(|| cursors.get(&step.identity).and_then(|c| c.local.as_deref()));
        if let Some(target) = local.and_then(|id| local_targets.get(id)) {
            buckets.insert((*target).clone());
        }
    }
    let mut withdrawn = BTreeSet::new();
    let claimed: BTreeSet<_> = plan
        .steps
        .iter()
        .filter_map(|s| matches!(s.action, landing::Action::Claim { .. }).then_some(&s.identity))
        .collect();
    for (pair, original, inbound, merged) in &matches {
        // A refused or parked arrival cannot retire its selected local identity.
        if !claimed.contains(&pair.identity) {
            continue;
        }
        let batches = reservations.get(&pair.previous).ok_or(Error::InvalidData)?;
        for batch in batches {
            if withdrawn.insert(*batch.as_bytes()) {
                journal::withdraw_unsent(db, *batch, |_| after())?;
            }
        }
        matches::record(
            db, epoch, revision, pair, original, inbound, merged, batches,
        )?;
        after()?;
        db.execute(
            "DELETE FROM entity_cursors WHERE kind=5 AND identity=?",
            [pair.previous.as_bytes()],
        )?;
        after()?;
        if db.execute("UPDATE url_rules SET sync_uuid=?,revision=? WHERE local_id=? AND sync_uuid=? AND deleted_at IS NULL",params![pair.identity.as_bytes(),revision,pair.local.as_str(),pair.previous.as_bytes()])?!=1 {return Err(Error::StaleSession)}
        after()?;
        cursors.remove(&pair.previous);
        cursors.entry(pair.identity.clone()).or_default().local = Some(pair.local.as_str().into());
    }
    let mut restored = BTreeSet::new();
    for step in &plan.steps {
        if matches!(step.action, landing::Action::Transfer { .. }) {
            continue;
        }
        let (payload, new_local) = match &step.action {
            landing::Action::Claim { payload, local, .. } => {
                (payload, Some(local.as_str().to_owned()))
            }
            landing::Action::Create { payload, .. } => (payload, None),
            landing::Action::Move { payload, .. } | landing::Action::Update { payload } => (
                payload,
                cursors.get(&step.identity).and_then(|c| c.local.clone()),
            ),
            _ => return Err(Error::UnsupportedState),
        };
        let c = cursors.entry(step.identity.clone()).or_default();
        if (terminal.contains_key(&step.identity) || orphaned.contains(&step.identity))
            && restored.insert(step.identity.clone())
        {
            if let Some(row) = rows
                .iter()
                .find(|r| r.identity.as_ref() == Some(&step.identity) && r.deleted)
            {
                db.execute("UPDATE url_rules SET deleted_at=NULL,delete_decided_at=NULL,revision=? WHERE local_id=?",params![revision,row.id.as_str()])?;
                after()?;
                c.local = Some(row.id.as_str().into());
            }
            c.pending_delete = false;
            c.delete_stamp = None;
            db.execute("UPDATE entity_cursors SET deleted_at_ms=NULL,delete_rejections=0,delete_decided_at=NULL WHERE kind=5 AND identity=?",[step.identity.as_bytes()])?;
            after()?;
        }
        let local = new_local.or_else(|| c.local.clone());
        c.local = Some(materialize(
            db,
            &step.identity,
            local.as_deref(),
            payload,
            revision,
            &owners,
            &mut after,
        )?);
        c.baseline = Some(payload.clone());
        c.baseline_source = Some(3);
        c.pending = None;
        c.pending_owner = None;
        c.owner = Some(
            value(&decoded(payload, &step.identity)?.target_space_uuid)
                .str()
                .as_bytes()
                .to_vec(),
        );
        let name = SpaceUuid::from_utf8(c.owner.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        buckets.insert(owners.get(&name).ok_or(Error::InvalidData)?.target.clone());
    }
    for (id, payload) in &plan.rebaselined {
        let c = cursors.entry(id.clone()).or_default();
        if let Some(local) = c.local.as_deref() {
            materialize(db, id, Some(local), payload, revision, &owners, &mut after)?;
        } else if plan.cancelled_deletes.contains(id) {
            // Retention may already have removed the soft row. A timestamp-only
            // winning update still cancels deletion and must recreate it.
            c.local = Some(materialize(
                db, id, None, payload, revision, &owners, &mut after,
            )?);
            let owner =
                SpaceUuid::new(value(&decoded(payload, id)?.target_space_uuid).str().into())
                    .map_err(|_| Error::InvalidData)?;
            buckets.insert(owners.get(&owner).ok_or(Error::InvalidData)?.target.clone());
        }
        c.baseline = Some(payload.clone());
        c.baseline_source = Some(3);
    }
    for (id, item) in &plan.parked {
        let c = cursors.entry(id.clone()).or_default();
        c.pending = Some(item.payload.clone());
        c.pending_owner = item
            .owner
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec());
    }
    let touched: BTreeSet<_> = admitted
        .keys()
        .cloned()
        .chain(input.parked.keys().cloned())
        .collect();
    let refused: BTreeSet<_> = plan.refused.iter().map(|r| r.identity.as_str()).collect();
    let adopted_republish: BTreeSet<_> = matches
        .iter()
        .filter_map(|(p, _, _, m)| m.must_republish.then_some(&p.identity))
        .collect();
    let beta_sources: BTreeSet<_> = transfers
        .iter()
        .filter_map(|s| {
            matches!(
                s.action,
                landing::Action::Transfer {
                    reason: landing::TransferReason::PendingLocalDeletion,
                    ..
                }
            )
            .then_some(&s.identity)
        })
        // A busy partner parks beta before a Transfer step can be selected.
        // It still has not landed the incoming payload on the deleted source.
        .chain(plan.parked.keys().filter(|id| {
            input.busy.contains(*id) && input.cursors.get(*id).is_some_and(|c| c.pending_delete)
        }))
        .collect();
    for id in touched {
        let c = cursors.get_mut(&id).ok_or(Error::InvalidData)?;
        if refused.contains(id.as_str()) {
            continue;
        }
        if plan.superseded_by_delete.contains(&id) {
            c.pending = None;
            c.pending_owner = None;
            c.outbound = None;
        }
        if admitted.contains_key(&id)
            && (!terminal.contains_key(&id) || restored.contains(&id) || c.delete_stamp.is_none())
        {
            c.tombstone = false;
            // A readable newer live association supersedes the old remote
            // deletion even when its owner must remain parked. Local deletion
            // intent keeps its separate decision stamp and soft-deleted row.
            // Discovery of a first server copy also makes an unpublished local
            // deletion a real pending tombstone, not a completed offline delete.
            c.pending_delete |= c.delete_stamp.is_some();
            db.execute("UPDATE entity_cursors SET deleted_at_ms=NULL,deleted_before_publish=0 WHERE kind=5 AND identity=?",[id.as_bytes()])?;
            after()?;
        }
        if !plan.parked.contains_key(&id)
            && c.baseline.is_some()
            && !c.pending_delete
            && c.delete_stamp.is_none()
        {
            c.pending = None;
            c.pending_owner = None;
            let owed = normalized.must_republish.contains(&id)
                || plan.must_republish.contains(&id)
                || owed(c)?
                || adopted_republish.contains(&id);
            c.outbound = if owed { c.baseline.clone() } else { None };
            if !owed && let Some(local) = &c.local {
                db.execute("UPDATE url_rules SET pending_local_edit=0,revision=? WHERE local_id=? AND pending_local_edit<>0",params![revision,local])?;
                after()?;
            }
        }
        // Harvest the admitted transport tuple, but a beta transfer is not an
        // account landing on the deleted source. Even a deferred transfer keeps
        // both old baselines and retains its new bytes solely as parked input.
        if beta_sources.contains(&id) {
            c.server = original_cursors.get(&id).and_then(|old| old.server.clone());
            c.server_source = original_cursors.get(&id).and_then(|old| old.server_source);
        }
        put(db, &id, c)?;
        after()?;
        if let Some(arrivals) = admitted.get(&id) {
            for transport in arrivals {
                db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE tag_hash=? AND server_version=? AND reason=3 AND disposition=0",params![transport.tag,transport.version])?;
                after()?;
            }
        }
    }
    transfers
        .sort_by(|a, b| phi_core::text::source_order(a.identity.as_str(), b.identity.as_str()));
    let accounts = transfer::Accounts::new(&plan, &original_cursors);
    for step in &transfers {
        let landing::Action::Transfer { to, reason, .. } = &step.action else {
            return Err(Error::InvalidData);
        };
        let account = accounts.get(to)?;
        if transfer::apply(
            db,
            step,
            transfer::Check {
                account,
                source: alpha_captures.get(&step.identity),
            },
            &owners,
            &mut buckets,
            revision,
            &mut after,
        )? {
            if *reason == landing::TransferReason::RemoteDeletion {
                deletion::finish_transfer(db, &step.identity, now, &mut after)?;
            } else {
                let mut c = read_cursor(db, &step.identity)?.ok_or(Error::InvalidData)?;
                c.server = original_cursors
                    .get(&step.identity)
                    .and_then(|old| old.server.clone());
                c.server_source = original_cursors
                    .get(&step.identity)
                    .and_then(|old| old.server_source);
                c.pending = None;
                c.pending_owner = None;
                put(db, &step.identity, &c)?;
                after()?;
            }
        } else if *reason == landing::TransferReason::PendingLocalDeletion {
            let mut c = read_cursor(db, &step.identity)?.ok_or(Error::InvalidData)?;
            let original = input
                .arrivals
                .iter()
                .find(|a| identity(&a.payload).as_ref() == Ok(&step.identity))
                .map(|a| a.payload.clone())
                .or_else(|| input.parked.get(&step.identity).map(|p| p.payload.clone()))
                .ok_or(Error::InvalidData)?;
            let owner = value(&decoded(&original, &step.identity)?.target_space_uuid)
                .str()
                .as_bytes()
                .to_vec();
            c.pending = Some(original);
            c.pending_owner = (!owner.is_empty()).then_some(owner);
            put(db, &step.identity, &c)?;
            after()?;
        }
    }
    tail::apply(
        db,
        tail::Context {
            original: &original_cursors,
            captured: &selected.at_rest,
            landing: &plan,
            accounts: &accounts,
            transfers: &transfers,
            owners: &owners,
            converge_allowed: maintenance.allowed,
            deletion_stamp: maintenance.stamp,
            now,
            revision,
        },
        &mut buckets,
        &mut after,
    )?;
    reorder(db, &buckets, revision, &mut after)?;
    Ok(())
}

fn reorder(
    db: &Connection,
    buckets: &BTreeSet<Target>,
    revision: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    if buckets.is_empty() {
        return Ok(());
    }
    let rows = rows(db)?;
    let mut groups = BTreeMap::<Target, Vec<_>>::new();
    for row in rows
        .iter()
        .filter(|r| !r.deleted && buckets.contains(&r.target))
    {
        let rank = local_rules::effective_rank(db, row.id.as_str())?.map(|r| r.as_wire().clone());
        groups.entry(row.target.clone()).or_default().push((
            value(&rank).str().to_owned(),
            row.identity
                .as_ref()
                .map(RuleUuid::as_str)
                .unwrap_or(row.id.as_str()),
            row.id.as_str(),
        ));
    }
    for mut siblings in groups.into_values() {
        siblings.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| phi_core::text::source_order(a.1, b.1))
        });
        for pair in siblings.windows(2) {
            if pair[0].0 == pair[1].0
                && pair[0].1 != pair[1].1
                && phi_core::text::content_equal(pair[0].1, pair[1].1)
            {
                return Err(Error::RecoveryRequired);
            }
        }
        for (index, (_, _, id)) in siblings.into_iter().enumerate() {
            let index = i64::try_from(index).map_err(|_| Error::Exhausted)?;
            db.execute(
                "UPDATE url_rules SET sort_order=?,revision=? WHERE local_id=? AND sort_order<>?",
                params![index, revision, id, index],
            )?;
            after()?;
        }
    }
    Ok(())
}

fn materialize(
    db: &Connection,
    id: &RuleUuid,
    local: Option<&str>,
    bytes: &[u8],
    revision: i64,
    owners: &BTreeMap<SpaceUuid, landing::Owner>,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<String, Error> {
    let rule = decoded(bytes, id)?;
    let owner = SpaceUuid::new(value(&rule.target_space_uuid).str().into())
        .map_err(|_| Error::InvalidData)?;
    let target = &owners
        .get(&owner)
        .filter(|v| v.eligible)
        .ok_or(Error::RecoveryRequired)?
        .target;
    let (kind, space) = local_rules::target_columns(target);
    let content = content(&rule);
    // The host is the native content carrier, even for malformed peer stamp
    // combinations. A path/ask stamp must not manufacture fresher whole content.
    let stamp = value(&rule.host).updated_at_ms;
    let target_stamp = value(&rule.target_space_uuid).updated_at_ms;
    let rank = RankValue(StoredRank::from_wire(
        rule.rank.clone().ok_or(Error::InvalidData)?,
    ));
    let local = if let Some(local) = local {
        local.to_owned()
    } else {
        let store: Vec<u8> = db.query_row(
            "SELECT store_uuid FROM store_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let mut hash = Sha256::new();
        hash.update(b"phi-local-sync-rule-v1\0");
        hash.update(store);
        hash.update((id.as_bytes().len() as u64).to_be_bytes());
        hash.update(id.as_bytes());
        let bytes = hash.finalize();
        let local = format!(
            "phi-rule-{}",
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM url_rules WHERE local_id=?)",
            [&local],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::RecoveryRequired);
        }
        db.execute("INSERT INTO url_rules(local_id,host,target_kind,space_id,ask,sort_order,created_at,sync_uuid,pending_local_edit,revision) VALUES(?,?,?,?,?,0,?,?,0,?)",params![local,content.host,kind,space,content.ask,TimestampValue(LocalTimestamp::from_unix_milliseconds(rule.created_at_ms)),id.as_bytes(),revision])?;
        after()?;
        local
    };
    if db.execute("UPDATE url_rules SET host=?,path_prefix=?,ask=?,target_kind=?,space_id=?,rank=?,content_stamp=?,target_stamp=?,content_edited_at=?,target_edited_at=?,revision=? WHERE local_id=? AND sync_uuid=? AND deleted_at IS NULL",params![content.host,content.path,content.ask,kind,space,rank,stamp,target_stamp,(stamp!=0).then(||TimestampValue(LocalTimestamp::from_unix_milliseconds(stamp))),(target_stamp!=0).then(||TimestampValue(LocalTimestamp::from_unix_milliseconds(target_stamp))),revision,local,id.as_bytes()])?!=1 {return Err(Error::InvalidData)}
    after()?;
    Ok(local)
}

pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    matches::validate(db)?;
    retention::validate(db)?;
    expiry::validate(db)?;
    publication::validate(db)?;
    deletion::validate(db)?;
    for (id, c) in cursors(db)? {
        if let Some(bytes) = &c.pending {
            let rule = decoded(bytes, &id)?;
            let owner = value(&rule.target_space_uuid).str();
            let expected = (!owner.is_empty()).then(|| owner.as_bytes().to_vec());
            if c.pending_owner != expected
                || (c.server.is_none() && !transfer::parked_without_server(db, &id, &c)?)
                || c.server_id.is_none()
                || c.version <= 0
            {
                return Err(Error::InvalidData);
            }
        } else if c.pending_owner.is_some() {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "data_sync_rule_default_alias_tests.rs"]
mod default_alias_tests;
