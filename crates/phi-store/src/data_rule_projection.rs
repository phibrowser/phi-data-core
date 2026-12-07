//! Read-only projections of accepted rule intents. Mapping resolution is not
//! publication eligibility: the sync owner still checks current membership,
//! hidden/purged cursors, enrollment, held arrivals and request uncertainty.
use super::*;
use phi_core::{
    merge, projection,
    wire::{EntityKind, PhiEntity, Scalar, SettingValue, UrlRuleEntity, value},
};

struct Row {
    content: Content,
    target: Target,
    identity: Option<Vec<u8>>,
    created: TimestampValue,
    content_stamp: Option<i64>,
    target_stamp: Option<i64>,
}
fn owner(db: &Connection, target: &Target) -> Result<Option<String>, Error> {
    match target {
        Target::Default => Ok(Some("default-space".into())),
        Target::Incognito => Ok(Some("incognito-space".into())),
        // Kiosk has no account Space mapping. Its local routing support does
        // not authorize inventing an account owner or using default-space.
        Target::Kiosk => Ok(None),
        Target::Space(id) => {
            let bytes:Option<Vec<u8>>=db.query_row("SELECT m.global_uuid FROM space_mappings m JOIN spaces s ON s.local_id=m.local_ref_id WHERE m.local_ref_kind=1 AND m.local_ref_id=?",[id.as_str()],|r|r.get(0)).optional()?;
            bytes
                .map(|v| String::from_utf8(v).map_err(|_| Error::InvalidData))
                .transpose()
        }
    }
}
fn set(field: &mut Option<SettingValue>, scalar: Scalar, stamp: i64) {
    let field = field.get_or_insert_default();
    field.value = Some(scalar);
    field.updated_at_ms = stamp;
}

/// Uses accepted logical unit stamps or unchanged retained units. It never
/// reads wall time, reserves a clock, stamps a legacy edit, writes an identity,
/// or treats a local Space ID as an account name. None holds incomplete intent.
/// Original cursor carriers remain untouched; server unknowns take precedence.
pub(in crate::data) fn project(db: &Connection, local: &str) -> Result<Option<PhiEntity>, Error> {
    project_row(db, local, false)
}
/// A retained soft-deleted row is merge evidence, never a live publication claim.
pub(in crate::data) fn deleted(db: &Connection, local: &str) -> Result<Option<PhiEntity>, Error> {
    project_row(db, local, true)
}
fn project_row(db: &Connection, local: &str, deleted: bool) -> Result<Option<PhiEntity>, Error> {
    let row=db.query_row("SELECT host,path_prefix,ask,target_kind,space_id,sync_uuid,created_at,content_stamp,target_stamp FROM url_rules WHERE local_id=? AND (deleted_at IS NOT NULL)=?",params![local,deleted],|r| {
        Ok((Content {host:r.get(0)?,path:r.get(1)?,ask:r.get(2)?},r.get::<_,i64>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<Vec<u8>>>(5)?,r.get::<_,TimestampValue>(6)?,r.get::<_,Option<i64>>(7)?,r.get::<_,Option<i64>>(8)?))
    }).optional()?;
    let Some((content, kind, space, identity, created, content_stamp, target_stamp)) = row else {
        return Ok(None);
    };
    let row = Row {
        content,
        target: target(kind, space)?,
        identity,
        created,
        content_stamp,
        target_stamp,
    };
    let Some(identity) = &row.identity else {
        return Ok(None);
    };
    let identity = RuleUuid::from_utf8(identity).map_err(|_| Error::InvalidData)?;
    if !phi_core::pin_identity::accepts_owned_id(identity.as_str()) {
        return Err(Error::UnsupportedState);
    }
    let Some(owner) = owner(db, &row.target)? else {
        return Ok(None);
    };
    let Some(rank) = effective_rank(db, local)? else {
        return Ok(None);
    };
    type Carriers = (
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<String>,
    );
    let (pending,reconciled,server,claim):Carriers=db.query_row("SELECT pending_outbound,reconciled_payload,server_payload,local_claim FROM entity_cursors WHERE kind=5 AND identity=?",[identity.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    if claim.as_deref() != if deleted { None } else { Some(local) } {
        return Err(Error::InvalidData);
    }
    let decode = |raw: &Vec<u8>| payload(raw, identity.as_bytes());
    let pending = pending.as_ref().map(decode).transpose()?;
    let reconciled = reconciled.as_ref().map(decode).transpose()?;
    let server = server.as_ref().map(decode).transpose()?;
    let previous = pending.as_ref().or(reconciled.as_ref()).or(server.as_ref());
    let mut out = previous.cloned().unwrap_or(PhiEntity {
        kind: Some(EntityKind::UrlRule(UrlRuleEntity {
            rule_uuid: identity.as_str().into(),
            ..Default::default()
        })),
        ..Default::default()
    });
    let Some(EntityKind::UrlRule(rule)) = &mut out.kind else {
        return Err(Error::InvalidData);
    };
    if let Some(stamp) = row.content_stamp {
        set(&mut rule.host, Scalar::String(row.content.host), stamp);
        set(
            &mut rule.path_prefix,
            Scalar::String(row.content.path.unwrap_or_default()),
            stamp,
        );
        set(&mut rule.ask, Scalar::Bool(row.content.ask), stamp);
    } else if previous.is_none()
        || value(&rule.host).str() != row.content.host
        || value(&rule.path_prefix).str() != row.content.path.as_deref().unwrap_or("")
        || value(&rule.ask).flag() != row.content.ask
    {
        return Ok(None);
    }
    if let Some(stamp) = row.target_stamp {
        set(&mut rule.target_space_uuid, Scalar::String(owner), stamp);
    } else if previous.is_none() || value(&rule.target_space_uuid).str() != owner {
        return Ok(None);
    }
    rule.rank = Some(rank.as_wire().clone());
    let created = row
        .created
        .0
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| Error::Clock)?;
    rule.created_at_ms = merge::created_at(created, rule.created_at_ms);
    let out = projection::carry_unknown(&out, server.as_ref(), reconciled.as_ref())
        .map_err(|_| Error::InvalidData)?;
    if out.encode().len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    Ok(Some(out))
}

/// Called inside the existing local command/receipt transaction, after all row
/// units have changed. Unresolved targets retain their old carrier and durable
/// row intent; this function never converts them to a publishable fallback.
pub(super) fn refresh(db: &Connection, local: &str) -> Result<(), Error> {
    if let Some(out) = project(db, local)? {
        db.execute(
            "UPDATE entity_cursors SET pending_outbound=? WHERE kind=5 AND local_claim=?",
            params![out.encode(), local],
        )?;
    }
    Ok(())
}
