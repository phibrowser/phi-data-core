//! Ordered edit transfer after live landing and before linked source deletion.
use super::*;
use policy::{guards, stamps, transfer};

fn date(stamp: i64) -> Option<LocalTimestamp> {
    (stamp != 0).then(|| LocalTimestamp::from_unix_milliseconds(stamp))
}
fn row_dates(
    db: &Connection,
    id: &LocalRuleId,
) -> Result<(Option<LocalTimestamp>, Option<LocalTimestamp>, i64), Error> {
    let (content, target, order): (Option<TimestampValue>, Option<TimestampValue>, i64) = db
        .query_row(
            "SELECT content_edited_at,target_edited_at,sort_order FROM url_rules WHERE local_id=?",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
    Ok((content.map(|v| v.0), target.map(|v| v.0), order))
}

pub(super) struct Check<'a> {
    pub account: stamps::Effective,
    pub source: Option<&'a guards::Projection>,
}

/// Local Date and accepted logical time are independent representations. Freeze
/// the actual row dates before live landing; wire stamps remain transfer values.
pub(super) fn capture(
    db: &Connection,
    steps: &[landing::Step],
) -> Result<BTreeMap<RuleUuid, guards::Projection>, Error> {
    let mut captures = BTreeMap::new();
    for step in steps {
        let landing::Action::Transfer {
            source,
            reason: landing::TransferReason::RemoteDeletion,
            ..
        } = &step.action
        else {
            continue;
        };
        let dates:Option<(Option<TimestampValue>,Option<TimestampValue>)>=db.query_row(
            "SELECT content_edited_at,target_edited_at FROM url_rules WHERE sync_uuid=? AND deleted_at IS NULL",
            [step.identity.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((content, target)) = dates {
            captures.insert(
                step.identity.clone(),
                guards::Projection {
                    content: source.content.clone(),
                    target: source.target.as_ref().map(prepass::bucket).transpose()?,
                    content_date: content.map(|v| v.0),
                    target_date: target.map(|v| v.0),
                    order: None,
                },
            );
        }
    }
    Ok(captures)
}

/// An INVALID live receipt can detach the old server carrier before a local
/// delete. Beta still preserves that absence: new input is parked, not promoted
/// to a baseline. Require the retained deletion and exact live transport tuple.
pub(super) fn parked_without_server(
    db: &Connection,
    id: &RuleUuid,
    c: &Cursor,
) -> Result<bool, Error> {
    if c.server.is_some()
        || c.pending.is_none()
        || c.baseline.is_none()
        || c.local.is_some()
        || !c.pending_delete
        || c.tombstone
        || c.server_id.is_none()
        || c.version <= 0
        || retention::deleted(db, id.as_bytes())?.is_none_or(|r| Some(r.decision) != c.delete_stamp)
    {
        return Ok(false);
    }
    db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_id=? AND server_version=? AND reason=3 AND inferred_kind=5 AND disposition=10)",params![key(id).tag().map_err(|_|Error::InvalidData)?,c.server_id,c.version],|r|r.get(0)).map_err(Into::into)
}
/// One immutable page index, shared by transfer and tail execution. It keeps
/// the last actual landing per identity; beta transfer markers are not landings.
pub(super) struct Accounts<'a> {
    landed: BTreeMap<&'a RuleUuid, &'a Vec<u8>>,
    plan: &'a landing::Plan,
    old: &'a BTreeMap<RuleUuid, Cursor>,
}
impl<'a> Accounts<'a> {
    pub(super) fn new(plan: &'a landing::Plan, old: &'a BTreeMap<RuleUuid, Cursor>) -> Self {
        let mut landed = BTreeMap::new();
        for step in &plan.steps {
            let payload = match &step.action {
                landing::Action::Claim { payload, .. }
                | landing::Action::Create { payload, .. }
                | landing::Action::Move { payload, .. }
                | landing::Action::Update { payload } => Some(payload),
                _ => None,
            };
            if let Some(payload) = payload {
                landed.insert(&step.identity, payload);
            }
        }
        Self { landed, plan, old }
    }
    pub(super) fn get(&self, id: &RuleUuid) -> Result<stamps::Effective, Error> {
        let landed = self
            .landed
            .get(id)
            .map(|p| decoded(p, id))
            .transpose()?
            .map(|r| stamps::Landed {
                content: LocalTimestamp::from_unix_milliseconds(value(&r.host).updated_at_ms),
                target: LocalTimestamp::from_unix_milliseconds(
                    value(&r.target_space_uuid).updated_at_ms,
                ),
            });
        Ok(stamps::effective(
            landed.as_ref(),
            self.plan.rebaselined.get(id).map(Vec::as_slice),
            self.old.get(id).and_then(|c| c.baseline.as_deref()),
        ))
    }
    pub(super) fn content_stamp(
        &self,
        id: &RuleUuid,
        effective: stamps::Stamp,
    ) -> Result<i64, Error> {
        match effective.origin {
            stamps::Origin::Rebaselined { wire_stamp }
            | stamps::Origin::Reconciled { wire_stamp } => Ok(wire_stamp),
            stamps::Origin::Landed => Ok(value(
                &decoded(self.landed.get(id).ok_or(Error::InvalidData)?, id)?.host,
            )
            .updated_at_ms),
        }
    }
}

/// False preserves the source and its parked evidence. Success may write zero
/// units when both target units are already newer, but never copies rank or
/// another identity's unknown carrier and never authors a clock stamp.
pub(super) fn apply(
    db: &Connection,
    step: &landing::Step,
    check: Check<'_>,
    owners: &BTreeMap<SpaceUuid, landing::Owner>,
    buckets: &mut BTreeSet<Target>,
    revision: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<bool, Error> {
    let landing::Action::Transfer { to, source, reason } = &step.action else {
        return Err(Error::InvalidData);
    };
    if metadata::publication::unknown(db, &key(&step.identity))? {
        return Ok(false);
    }
    let source_row = row(db, &step.identity)?;
    if *reason == landing::TransferReason::RemoteDeletion {
        let Some(row) = source_row.as_ref().filter(|r| !r.deleted) else {
            return Ok(false);
        };
        if owner(owners, &row.target).is_none() || !prepass::writable(db, &row.target)? {
            return Ok(false);
        }
        if source.target.as_ref() != Some(&row.target) {
            return Ok(false);
        }
        // Date precision or clock correction cannot hide a newer accepted
        // logical intent, even when its visible content is unchanged.
        if row.content_stamp.is_some_and(|s| s > source.content_stamp)
            || row.target_stamp.is_some_and(|s| s > source.target_stamp)
        {
            return Ok(false);
        }
        let (content_date, target_date, order) = row_dates(db, &row.id)?;
        let row = guards::Row {
            content: row.content.clone(),
            target: prepass::bucket(&row.target)?,
            content_date,
            target_date,
            order,
            deleted: false,
        };
        let Some(projection) = check.source else {
            return Ok(false);
        };
        if !guards::source_unchanged(Some(&row), projection).unwrap_or(false) {
            return Ok(false);
        }
    } else if source_row.as_ref().is_none_or(|r| !r.deleted) {
        return Ok(false);
    }
    let Some(target) = row(db, to)?.filter(|r| !r.deleted) else {
        return Ok(false);
    };
    if owner(owners, &target.target).is_none()
        || !prepass::writable(db, &target.target)?
        || metadata::publication::unknown(db, &key(to))?
        || metadata::publication::held(db, &key(to))?
    {
        return Ok(false);
    }
    let mut cursor = read_cursor(db, to)?.ok_or(Error::InvalidData)?;
    if cursor.local.as_deref() != Some(target.id.as_str())
        || cursor.pending_delete
        || cursor.tombstone
        || cursor.pending.is_some()
    {
        return Ok(false);
    }
    let (content_date, target_date, _) = row_dates(db, &target.id)?;
    let decision = transfer::decide(
        transfer::Unit {
            source: date(source.content_stamp),
            row: content_date,
            account: check.account.content.map(|s| s.date),
        },
        source.target.as_ref().map(|_| transfer::Unit {
            source: date(source.target_stamp),
            row: target_date,
            account: check.account.target.map(|s| s.date),
        }),
    );
    let Ok(decision) = decision else {
        return Ok(false);
    };
    // Beta's old soft-deleted owner is not the transfer destination. Check the
    // resolved incoming target only when that unit wins, before either write.
    if decision.target {
        let destination = source.target.as_ref().ok_or(Error::InvalidData)?;
        if owner(owners, destination).is_none() || !prepass::writable(db, destination)? {
            return Ok(false);
        }
    }
    if decision.content {
        db.execute("UPDATE url_rules SET host=?,path_prefix=?,ask=?,content_stamp=?,content_edited_at=? WHERE local_id=?",params![phi_core::normalize::host(&source.content.host),phi_core::normalize::path_prefix(source.content.path.as_deref()),source.content.ask,source.content_stamp,date(source.content_stamp).map(TimestampValue),target.id.as_str()])?;
        after()?;
    }
    if decision.target {
        let destination = source.target.as_ref().ok_or(Error::InvalidData)?;
        let Some(owner) = owner(owners, destination) else {
            return Err(Error::InvalidData);
        };
        let (kind, space) = local_rules::target_columns(destination);
        db.execute("UPDATE url_rules SET target_kind=?,space_id=?,target_stamp=?,target_edited_at=? WHERE local_id=?",params![kind,space,source.target_stamp,date(source.target_stamp).map(TimestampValue),target.id.as_str()])?;
        after()?;
        cursor.owner = Some(owner.as_bytes().to_vec());
        buckets.insert(target.target.clone());
        buckets.insert(destination.clone());
    }
    if decision.written() > 0 {
        db.execute(
            "UPDATE url_rules SET pending_local_edit=1,revision=? WHERE local_id=?",
            params![revision, target.id.as_str()],
        )?;
        after()?;
        cursor.outbound = Some(
            local_rules::projection::project(db, target.id.as_str())?
                .ok_or(Error::InvalidData)?
                .encode(),
        );
        put(db, to, &cursor)?;
        after()?;
    }
    if *reason == landing::TransferReason::RemoteDeletion {
        buckets.insert(source_row.ok_or(Error::InvalidData)?.target.clone());
    }
    Ok(true)
}
