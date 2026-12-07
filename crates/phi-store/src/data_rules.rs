//! Local rule transactions. Remote collapse/transfer/claim operations are separate.
use super::*;
use crate::values::RankValue;
use phi_core::{
    ids::{LocalRuleId, RuleUuid},
    rank::StoredRank,
    rules::{self, Content, Row, State, Target},
};
use std::collections::BTreeMap;

#[path = "data_rule_projection.rs"]
pub(super) mod projection;

pub(super) struct Plan {
    changes: Vec<rules::Change>,
    pub created: Vec<LocalRuleId>,
    identities: BTreeMap<LocalRuleId, RuleUuid>,
}
struct Stored {
    row: Row,
    identity: Option<RuleUuid>,
    content_stamp: Option<i64>,
    target_stamp: Option<i64>,
    delete_stamp: Option<i64>,
}
pub(super) fn target(kind: i64, id: Option<String>) -> Result<Target, Error> {
    match (kind, id) {
        (0, None) => Ok(Target::Default),
        (1, Some(id)) => Ok(Target::Space(
            LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?,
        )),
        (2, None) => Ok(Target::Kiosk),
        (3, None) => Ok(Target::Incognito),
        _ => Err(Error::InvalidData),
    }
}
pub(super) fn target_columns(value: &Target) -> (i64, Option<&str>) {
    match value {
        Target::Default => (0, None),
        Target::Space(id) => (1, Some(id.as_str())),
        Target::Kiosk => (2, None),
        Target::Incognito => (3, None),
    }
}
pub(super) fn effective_rank(db: &Connection, local: &str) -> Result<Option<StoredRank>, Error> {
    let (rank, identity): (Option<RankValue>, Option<Vec<u8>>) = db.query_row(
        "SELECT rank,sync_uuid FROM url_rules WHERE local_id=?",
        [local],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if let Some(rank) = rank {
        return Ok(Some(rank.0));
    }
    let Some(identity) = identity else {
        return Ok(None);
    };
    let bytes: Option<Option<Vec<u8>>> = db.query_row("SELECT coalesce(pending_outbound,reconciled_payload,server_payload) FROM entity_cursors WHERE kind=5 AND identity=?", [&identity], |r| r.get(0)).optional()?;
    let bytes = match bytes {
        Some(bytes) => bytes,
        None if sync::owned_rules::expiry::orphan(db, &identity)? => None,
        None => return Err(Error::InvalidData),
    };
    match bytes
        .map(|b| payload(&b, &identity))
        .transpose()?
        .and_then(|e| e.kind)
    {
        Some(wire::EntityKind::UrlRule(rule)) => Ok(rule.rank.map(StoredRank::from_wire)),
        None => Ok(None),
        _ => Err(Error::InvalidData),
    }
}
fn snapshot(db: &Connection) -> Result<Vec<Stored>, Error> {
    let mut query=db.prepare("SELECT local_id,host,path_prefix,target_kind,space_id,ask,sort_order,deleted_at,pending_local_edit,rank,sync_uuid,content_stamp,target_stamp,delete_decided_at FROM url_rules")?;
    let mut cursor = query.query([])?;
    let mut rows = Vec::new();
    while let Some(row) = cursor.next()? {
        let identity = row
            .get::<_, Option<Vec<u8>>>(10)?
            .map(|bytes| RuleUuid::from_utf8(&bytes).map_err(|_| Error::InvalidData))
            .transpose()?;
        let rank = effective_rank(db, &row.get::<_, String>(0)?)?;
        rows.push(Stored {
            row: Row {
                id: LocalRuleId::new(row.get(0)?).map_err(|_| Error::InvalidData)?,
                state: State {
                    content: Content {
                        host: row.get(1)?,
                        path: row.get(2)?,
                        ask: row.get(5)?,
                    },
                    target: target(row.get(3)?, row.get(4)?)?,
                    order: row.get(6)?,
                    deleted: row.get::<_, Option<TimestampValue>>(7)?.is_some(),
                    pending: row.get(8)?,
                },
                rank,
            },
            identity,
            content_stamp: row.get(11)?,
            target_stamp: row.get(12)?,
            delete_stamp: row.get(13)?,
        });
    }
    Ok(rows)
}
fn writable(db: &Connection, target: &Target) -> Result<bool, Error> {
    match target {
        Target::Default=>space_deletion::writable(db,"default-space"),
        Target::Kiosk | Target::Incognito=>Ok(true),
        Target::Space(id)=>Ok(space_deletion::writable(db,id.as_str())? && db.query_row("SELECT EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE s.local_id=? AND s.visibility=0 AND p.availability=0)",[id.as_str()],|r|r.get(0))?),
    }
}
pub(super) fn plan(
    db: &Connection,
    request: &Request,
    command: &rules::Request,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let stored = snapshot(db)?;
    let mut identities = BTreeMap::new();
    let mut created = Vec::new();
    for ordinal in 0..command.creates.len() {
        let (id, identity) =
            phi_core::ids::generate_rule_ids(request.store, request.operation, ordinal as u64);
        if db.query_row("SELECT EXISTS(SELECT 1 FROM url_rules WHERE local_id=? OR sync_uuid=?) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=5 AND identity=?)",params![id.as_str(),identity.as_bytes(),identity.as_bytes()],|r|r.get::<_,bool>(0))? {
            return Ok(Err(Rejection::InvalidState));
        }
        identities.insert(id.clone(), identity);
        created.push(id);
    }
    let rows: Vec<_> = stored.iter().map(|r| r.row.clone()).collect();
    let changes = match rules::plan(&rows, command, &created) {
        Ok(changes) => changes,
        Err(error) => return Ok(Err(error)),
    };
    for id in command
        .edits
        .iter()
        .map(|e| &e.id)
        .chain(command.deletes.iter())
    {
        if let Some(row) = rows.iter().find(|r| &r.id == id)
            && !writable(db, &row.state.target)?
        {
            return Ok(Err(Rejection::UnavailableOwner));
        }
    }
    for destination in command
        .edits
        .iter()
        .filter_map(|e| e.target.as_ref())
        .chain(command.creates.iter().map(|c| &c.target))
    {
        if !writable(db, destination)? {
            return Ok(Err(Rejection::UnavailableOwner));
        }
    }
    if changes.is_empty() {
        return Ok(Ok(None));
    }
    let needs_stamp = changes.iter().any(|c| {
        c.inserted
            || c.content_changed
            || c.target_changed
            || c.newly_deleted
            || c.rank.as_ref().is_some_and(|r| !r.derived)
    });
    let high = stored
        .iter()
        .flat_map(|r| {
            [
                r.content_stamp,
                r.target_stamp,
                r.delete_stamp,
                r.row.rank.as_ref().map(StoredRank::stamp),
            ]
        })
        .flatten()
        .max()
        .unwrap_or(i64::MIN);
    Ok(Ok(Some(Planned {
        mutation: Mutation::EditRules(Box::new(Plan {
            changes,
            created,
            identities,
        })),
        overwritten: needs_stamp.then_some(high),
    })))
}

pub(super) fn payload(bytes: &[u8], identity: &[u8]) -> Result<wire::PhiEntity, Error> {
    let entity = wire::PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
    let Some(wire::EntityKind::UrlRule(rule)) = &entity.kind else {
        return Err(Error::InvalidData);
    };
    if rule.rule_uuid.as_bytes() != identity {
        return Err(Error::InvalidData);
    }
    if !phi_core::pin_identity::accepts_owned_id(&rule.rule_uuid) {
        return Err(Error::UnsupportedState);
    }
    phi_core::projection::validate_known_scalars(&entity).map_err(|_| Error::UnsupportedState)?;
    Ok(entity)
}

pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    stamp: Option<i64>,
    date: LocalTimestamp,
    revision: i64,
    mut after: impl FnMut(usize, bool) -> Result<(), Error>,
) -> Result<(), Error> {
    let wall = date
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| Error::Clock)?;
    for (index, change) in plan.changes.iter().enumerate() {
        let id = change.id.as_str();
        let next = &change.next;
        let (target, space) = target_columns(&next.target);
        if change.inserted {
            let identity = plan.identities.get(&change.id).ok_or(Error::InvalidData)?;
            let stamp = stamp.ok_or(Error::InvalidData)?;
            db.execute("INSERT INTO url_rules(local_id,host,path_prefix,target_kind,space_id,ask,sort_order,created_at,sync_uuid,content_edited_at,target_edited_at,content_stamp,target_stamp,pending_local_edit,revision) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",params![id,next.content.host,next.content.path,target,space,next.content.ask,next.order,TimestampValue(date),identity.as_bytes(),TimestampValue(date),TimestampValue(date),stamp,stamp,next.pending,revision])?;
            db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(5,?,0,1,?,0,0,0,0,0,0,0,0,0)",params![identity.as_bytes(),id])?;
        } else {
            if (change.content_changed || change.target_changed || change.newly_deleted)
                && stamp.is_none()
            {
                return Err(Error::InvalidData);
            }
            db.execute("UPDATE url_rules SET host=?,path_prefix=?,ask=?,target_kind=?,space_id=?,sort_order=?,pending_local_edit=?,revision=?,content_stamp=CASE WHEN ? THEN ? ELSE content_stamp END,content_edited_at=CASE WHEN ? THEN ? ELSE content_edited_at END,target_stamp=CASE WHEN ? THEN ? ELSE target_stamp END,target_edited_at=CASE WHEN ? THEN ? ELSE target_edited_at END WHERE local_id=?",params![next.content.host,next.content.path,next.content.ask,target,space,next.order,next.pending,revision,change.content_changed,stamp,change.content_changed,TimestampValue(date),change.target_changed,stamp,change.target_changed,TimestampValue(date),id])?;
        }
        if let Some(rank) = &change.rank {
            let mut value = effective_rank(db, id)?
                .map(|v| v.as_wire().clone())
                .unwrap_or_default();
            value.value = Some(wire::Scalar::String(rank.value.clone()));
            value.updated_at_ms = if rank.derived {
                0
            } else {
                stamp.ok_or(Error::InvalidData)?
            };
            db.execute(
                "UPDATE url_rules SET rank=? WHERE local_id=?",
                params![RankValue(StoredRank::from_wire(value)), id],
            )?;
        }
        if change.newly_deleted {
            db.execute(
                "UPDATE url_rules SET deleted_at=?,delete_decided_at=? WHERE local_id=?",
                params![TimestampValue(date), stamp.ok_or(Error::InvalidData)?, id],
            )?;
        }
        after(index, false)?;
        let identity: Option<Vec<u8>> = db.query_row(
            "SELECT sync_uuid FROM url_rules WHERE local_id=?",
            [id],
            |r| r.get(0),
        )?;
        if let Some(identity) = identity {
            if change.newly_deleted {
                let published:bool=db.query_row("SELECT server_id IS NOT NULL OR server_version<>0 OR server_payload IS NOT NULL OR reconciled_payload IS NOT NULL FROM entity_cursors WHERE kind=5 AND identity=? AND local_claim=?",params![identity,id],|r|r.get(0))?;
                db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL,pending_delete=?,delete_decided_at=?,delete_rejections=0,deleted_before_publish=?,deleted_at_ms=? WHERE kind=5 AND identity=?",params![published,stamp,!published,if published{None}else{Some(wall)},identity])?;
            } else if change.content_changed {
                update_content(
                    db,
                    &identity,
                    id,
                    &next.content,
                    stamp.ok_or(Error::InvalidData)?,
                )?;
            }
            if !next.deleted
                && (change.inserted
                    || change.content_changed
                    || change.target_changed
                    || change.rank.is_some())
            {
                projection::refresh(db, id)?;
            }
        }
        after(index, true)?;
    }
    Ok(())
}

fn update_content(
    db: &Connection,
    identity: &[u8],
    claim: &str,
    content: &Content,
    stamp: i64,
) -> Result<(), Error> {
    type Baselines = (
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<String>,
    );
    let (pending,reconciled,server,local):Baselines=db.query_row("SELECT pending_outbound,reconciled_payload,server_payload,local_claim FROM entity_cursors WHERE kind=5 AND identity=?",[identity],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    if local.as_deref() != Some(claim) {
        return Err(Error::InvalidData);
    }
    let Some(bytes) = pending
        .as_deref()
        .or(reconciled.as_deref())
        .or(server.as_deref())
    else {
        return Ok(());
    };
    let mut intent = payload(bytes, identity)?;
    if let Some(bytes) = server.as_deref().or(reconciled.as_deref()) {
        intent =
            phi_core::projection::carry_unknown(&intent, Some(&payload(bytes, identity)?), None)
                .map_err(|_| Error::InvalidData)?;
    }
    let Some(wire::EntityKind::UrlRule(rule)) = &mut intent.kind else {
        return Err(Error::InvalidData);
    };
    for (field, value) in [
        (&mut rule.host, wire::Scalar::String(content.host.clone())),
        (
            &mut rule.path_prefix,
            wire::Scalar::String(content.path.clone().unwrap_or_default()),
        ),
        (&mut rule.ask, wire::Scalar::Bool(content.ask)),
    ] {
        let field = field.get_or_insert_default();
        field.value = Some(value);
        field.updated_at_ms = stamp;
    }
    db.execute(
        "UPDATE entity_cursors SET pending_outbound=? WHERE kind=5 AND identity=?",
        params![intent.encode(), identity],
    )?;
    Ok(())
}

pub(super) fn validate(db: &Connection, revision: i64) -> Result<i64, Error> {
    // The sync owner validates the exact three processed rejection receipts.
    // A terminal rejection keeps its soft row until strict retention runs.
    let unproven=db.prepare("SELECT r.sync_uuid FROM url_rules r JOIN entity_cursors c ON c.kind=5 AND c.identity=r.sync_uuid WHERE r.deleted_at IS NOT NULL AND c.pending_delete=0 AND c.deleted_before_publish=0 AND (c.delete_rejections<>3 OR c.deleted_at_ms IS NULL OR c.delete_decided_at IS NOT r.delete_decided_at)")?.query_map([],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
    for id in unproven {
        if !sync::owned_rules::expiry::orphan(db, &id)? {
            return Err(Error::UnsupportedState);
        }
    }
    validate_partners(db)?;
    if db.query_row("SELECT EXISTS(SELECT 1 FROM url_rules WHERE revision>? OR (deleted_at IS NULL)<>(delete_decided_at IS NULL))",[revision],|r|r.get::<_,bool>(0))? { return Err(Error::InvalidData); }
    let stored = snapshot(db)?;
    let mut high = stored
        .iter()
        .flat_map(|r| {
            [
                r.content_stamp,
                r.target_stamp,
                r.delete_stamp,
                r.row.rank.as_ref().map(StoredRank::stamp),
            ]
        })
        .flatten()
        .max()
        .unwrap_or(i64::MIN);
    for row in &stored {
        if let Some(identity) = &row.identity {
            if !phi_core::pin_identity::accepts_owned_id(identity.as_str()) {
                return Err(Error::UnsupportedState);
            }
            let claim: Option<Option<String>> = db
                .query_row(
                    "SELECT local_claim FROM entity_cursors WHERE kind=5 AND identity=?",
                    [identity.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?;
            if claim
                != Some(if row.row.state.deleted {
                    None
                } else {
                    Some(row.row.id.as_str().into())
                })
            {
                if claim.is_none()
                    && row.row.state.deleted
                    && sync::owned_rules::expiry::orphan(db, identity.as_bytes())?
                {
                    continue;
                }
                return Err(Error::InvalidData);
            }
        }
    }
    let mut query=db.prepare("SELECT identity,server_payload,reconciled_payload,pending_outbound,local_claim,server_id,server_version,pending_delete,deleted_before_publish,delete_decided_at FROM entity_cursors WHERE kind=5")?;
    let mut cursors = query.query([])?;
    while let Some(cursor) = cursors.next()? {
        let identity: Vec<u8> = cursor.get(0)?;
        let uuid = RuleUuid::from_utf8(&identity).map_err(|_| Error::InvalidData)?;
        if !phi_core::pin_identity::accepts_owned_id(uuid.as_str()) {
            return Err(Error::UnsupportedState);
        }
        let mut effective = None;
        for index in 1..=3 {
            if let Some(bytes) = cursor.get::<_, Option<Vec<u8>>>(index)? {
                let entity = payload(&bytes, &identity)?;
                if let Some(stamp) = phi_core::projection::logical_max(&entity) {
                    high = high.max(stamp);
                }
                effective = Some(entity);
            }
        }
        if let Some(stamp) = cursor.get::<_, Option<i64>>(9)? {
            high = high.max(stamp);
        }
        if let Some(claim) = cursor.get::<_, Option<String>>(4)? {
            let row = stored
                .iter()
                .find(|r| {
                    r.row.id.as_str() == claim
                        && r.identity.as_ref() == Some(&uuid)
                        && !r.row.state.deleted
                })
                .ok_or(Error::InvalidData)?;
            if let Some(entity) = effective {
                let Some(wire::EntityKind::UrlRule(rule)) = entity.kind else {
                    return Err(Error::InvalidData);
                };
                let content = &row.row.state.content;
                if content.host != wire::value(&rule.host).str()
                    || content.path.as_deref().unwrap_or("") != wire::value(&rule.path_prefix).str()
                    || content.ask != wire::value(&rule.ask).flag()
                {
                    return Err(Error::UnsupportedState);
                }
            } else if cursor.get::<_, Option<String>>(5)?.is_some()
                || cursor.get::<_, i64>(6)? != 0
                || !row.row.state.pending
            {
                return Err(Error::UnsupportedState);
            }
        }
        if cursor.get::<_, bool>(7)? || cursor.get::<_, bool>(8)? {
            let row = stored
                .iter()
                .find(|r| r.identity.as_ref() == Some(&uuid) && r.row.state.deleted);
            let Some(row) = row else {
                if sync::owned_rules::retention::removed_rule(db, &identity, cursor.get(9)?)? {
                    continue;
                }
                return Err(Error::InvalidData);
            };
            if row.delete_stamp != cursor.get::<_, Option<i64>>(9)? {
                return Err(Error::InvalidData);
            }
        }
    }
    Ok(high)
}

fn validate_partners(db: &Connection) -> Result<(), Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM url_rules WHERE merge_partner_uuid IS NOT NULL)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    let mut q=db.prepare("SELECT sync_uuid,merge_partner_uuid FROM url_rules WHERE sync_uuid IS NOT NULL OR merge_partner_uuid IS NOT NULL LIMIT 200001")?;
    let mut identities = Vec::new();
    let mut bytes = 0usize;
    for (index, row) in q
        .query_map([], |r| {
            Ok((
                r.get::<_, Option<Vec<u8>>>(0)?,
                r.get::<_, Option<Vec<u8>>>(1)?,
            ))
        })?
        .enumerate()
    {
        if index >= 200_000 {
            return Err(Error::UnsupportedState);
        }
        let (id, partner) = row?;
        let id = RuleUuid::from_utf8(id.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        bytes = bytes
            .checked_add(id.as_bytes().len())
            .ok_or(Error::UnsupportedState)?;
        if let Some(partner) = partner {
            let partner = RuleUuid::from_utf8(&partner).map_err(|_| Error::InvalidData)?;
            if !phi_core::pin_identity::accepts_owned_id(partner.as_str())
                || phi_core::text::content_equal(id.as_str(), partner.as_str())
            {
                return Err(Error::UnsupportedState);
            }
            bytes = bytes
                .checked_add(partner.as_bytes().len())
                .ok_or(Error::UnsupportedState)?;
            identities.push(partner);
        }
        if bytes > wire::MAX_MESSAGE_BYTES {
            return Err(Error::UnsupportedState);
        }
        identities.push(id);
    }
    identities.sort_by(|a, b| phi_core::text::source_order(a.as_str(), b.as_str()));
    if identities
        .windows(2)
        .any(|v| v[0] != v[1] && phi_core::text::content_equal(v[0].as_str(), v[1].as_str()))
    {
        return Err(Error::UnsupportedState);
    }
    Ok(())
}
pub(super) fn reset_cleanup_claims(db: &Connection) -> Result<(), Error> {
    type Row = (
        String,
        Vec<u8>,
        Option<Vec<u8>>,
        Option<i64>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    );
    let mut stmt=db.prepare("SELECT r.local_id,r.sync_uuid,r.deleted_at,r.delete_decided_at,c.pending_outbound,c.reconciled_payload,c.server_payload FROM url_rules r LEFT JOIN entity_cursors c ON c.kind=5 AND c.identity=r.sync_uuid WHERE r.sync_uuid IS NOT NULL")?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })?
        .collect::<Result<Vec<Row>, _>>()?;
    db.execute("DELETE FROM entity_cursors WHERE kind=5", [])?;
    for (local, id, deleted, stamp, pending, reconciled, server) in rows {
        let (claim, outbound, wall) = if let Some(date) = deleted {
            let wall = LocalTimestamp::decode(&date)
                .map_err(|_| Error::InvalidData)?
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .map_err(|_| Error::InvalidData)?;
            (None, None, Some(wall))
        } else {
            let effective = pending
                .as_ref()
                .or(reconciled.as_ref())
                .or(server.as_ref())
                .map(|b| payload(b, &id))
                .transpose()?;
            let carrier = server
                .as_ref()
                .or(reconciled.as_ref())
                .or(pending.as_ref())
                .map(|b| payload(b, &id))
                .transpose()?;
            let outbound = effective
                .map(|e| {
                    phi_core::projection::carry_unknown(&e, carrier.as_ref(), None)
                        .map(|e| e.encode())
                        .map_err(|_| Error::InvalidData)
                })
                .transpose()?;
            db.execute(
                "UPDATE url_rules SET pending_local_edit=1 WHERE local_id=?",
                [&local],
            )?;
            (Some(local), outbound, None)
        };
        db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,local_claim,pending_outbound,pending_tombstone,pending_delete,delete_decided_at,deleted_at_ms,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(5,?,0,1,?,?,0,0,?,?,0,0,0,0,0,0,?)",params![id,claim,outbound,stamp,wall,wall.is_some()])?;
    }
    Ok(())
}
