//! Post-landing reduction and merge-pointer writes in the same page transaction.
use super::*;
use policy::{partners::Signature, tail};

pub(super) struct Context<'a> {
    pub original: &'a BTreeMap<RuleUuid, Cursor>,
    pub captured: &'a BTreeSet<RuleUuid>,
    pub landing: &'a landing::Plan,
    pub accounts: &'a transfer::Accounts<'a>,
    pub transfers: &'a [landing::Step],
    pub owners: &'a BTreeMap<SpaceUuid, landing::Owner>,
    pub converge_allowed: bool,
    /// Reserved in Control.sqlite before opening the data transaction.
    pub deletion_stamp: Option<i64>,
    pub now: i64,
    pub revision: i64,
}

pub(super) fn apply(
    db: &Connection,
    context: Context<'_>,
    buckets: &mut BTreeSet<Target>,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    let rows = rows(db)?;
    let mut states = Vec::new();
    let mut at_rest = context.captured.clone();
    // Every planned target is excluded, even a deferred or zero-write transfer.
    for step in context.transfers {
        if let landing::Action::Transfer { to, .. } = &step.action {
            at_rest.remove(to);
        }
    }
    let mut accounts = BTreeMap::new();
    let mut local_ids = BTreeMap::new();
    for row in &rows {
        let (pending, partner): (bool, Option<Vec<u8>>) = db.query_row(
            "SELECT pending_local_edit,merge_partner_uuid FROM url_rules WHERE local_id=?",
            [row.id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let eligible_owner = owner(context.owners, &row.target);
        let writable = prepass::writable(db, &row.target)?;
        if let Some(id) = &row.identity {
            local_ids.insert(id.clone(), row);
            accounts.insert(id.clone(), context.accounts.get(id)?);
            // A newly held or unresolved arrival may not authorize destruction
            // just because the old live row still happens to match its peer.
            if !writable
                || eligible_owner.is_none()
                || metadata::publication::held(db, &key(id))?
                || metadata::publication::unknown(db, &key(id))?
                || read_cursor(db, id)?
                    .is_none_or(|c| c.pending.is_some() || c.tombstone || c.pending_delete)
            {
                at_rest.remove(id);
            }
        }
        states.push(tail::State {
            row: policy::convergence::Row {
                identity: row.identity.clone(),
                bucket: prepass::bucket(&row.target)?,
                owner: eligible_owner.cloned(),
                content: row.content.clone(),
                merge_partner: partner
                    .map(|p| RuleUuid::from_utf8(&p).map_err(|_| Error::InvalidData))
                    .transpose()?,
            },
            pending_local_edit: pending,
            deleted: row.deleted,
        });
    }
    let landed = context
        .landing
        .steps
        .iter()
        .filter_map(|s| {
            matches!(
                s.action,
                landing::Action::Claim { .. }
                    | landing::Action::Create { .. }
                    | landing::Action::Move { .. }
                    | landing::Action::Update { .. }
            )
            .then_some(s.identity.clone())
        })
        .collect();
    let published = context
        .original
        .iter()
        .filter_map(|(id, c)| c.server.is_some().then_some(id.clone()))
        .collect();
    let before = context
        .landing
        .before
        .iter()
        .map(|(id, s)| {
            Ok((
                id.clone(),
                Signature::new(
                    &Content {
                        host: s.host.clone(),
                        path: s.path.clone(),
                        ask: false,
                    },
                    &s.owner,
                )
                .map_err(|_| Error::RecoveryRequired)?,
            ))
        })
        .collect::<Result<_, Error>>()?;
    let input = |allowed| tail::Input {
        rows: &states,
        captured_at_rest: &at_rest,
        landed: &landed,
        published: &published,
        before: &before,
        account_stamps: &accounts,
        converge_allowed: allowed,
    };
    let mut plan =
        tail::plan(input(context.converge_allowed)).map_err(|_| Error::RecoveryRequired)?;
    if context.deletion_stamp.is_none() && plan.collapsed > 0 {
        // Exhausted clocks cannot invent a deletion decision. Pointer lookup
        // and valid live landing still proceed without automatic reduction.
        plan = tail::plan(input(false)).map_err(|_| Error::RecoveryRequired)?;
    }
    for op in plan.ops {
        match op {
            tail::Op::Content(write) => {
                let row = local_ids.get(&write.identity).ok_or(Error::InvalidData)?;
                let effective = accounts
                    .get(&write.source)
                    .and_then(|s| s.content)
                    .ok_or(Error::InvalidData)?;
                let stamp = context.accounts.content_stamp(&write.source, effective)?;
                if stamp == 0 || effective.date != write.date {
                    return Err(Error::InvalidData);
                }
                db.execute("UPDATE url_rules SET host=?,path_prefix=?,ask=?,content_stamp=?,content_edited_at=?,revision=? WHERE local_id=? AND deleted_at IS NULL",params![
                    phi_core::normalize::host(&write.content.host),phi_core::normalize::path_prefix(write.content.path.as_deref()),write.content.ask,
                    stamp,TimestampValue(write.date),context.revision,row.id.as_str()
                ])?;
                after()?;
                // Automatic content convergence preserves pendingLocalEdit.
                // Refresh from this identity's own carrier, never the source's.
                let projection = local_rules::projection::project(db, row.id.as_str())?
                    .ok_or(Error::InvalidData)?;
                db.execute(
                    "UPDATE entity_cursors SET pending_outbound=? WHERE kind=5 AND identity=?",
                    params![projection.encode(), write.identity.as_bytes()],
                )?;
                after()?;
            }
            tail::Op::Delete(delete) => {
                let row = local_ids.get(&delete.identity).ok_or(Error::InvalidData)?;
                let stamp = context.deletion_stamp.ok_or(Error::InvalidData)?;
                let mut c = read_cursor(db, &delete.identity)?.ok_or(Error::InvalidData)?;
                if c.local.as_deref() != Some(row.id.as_str())
                    || c.server_id.is_none()
                    || c.version <= 0
                    || row.deleted
                {
                    return Err(Error::InvalidData);
                }
                db.execute("UPDATE url_rules SET deleted_at=?,delete_decided_at=?,merge_partner_uuid=?,revision=? WHERE local_id=?",params![
                    TimestampValue(LocalTimestamp::from_unix_milliseconds(context.now)),stamp,delete.partner.as_bytes(),context.revision,row.id.as_str()
                ])?;
                after()?;
                c.local = None;
                c.outbound = None;
                c.pending_delete = true;
                c.delete_stamp = Some(stamp);
                put(db, &delete.identity, &c)?;
                db.execute("UPDATE entity_cursors SET delete_rejections=0,deleted_before_publish=0,deleted_at_ms=NULL WHERE kind=5 AND identity=?",[delete.identity.as_bytes()])?;
                after()?;
                buckets.insert(row.target.clone());
            }
            tail::Op::Partner { identity, partner } => {
                db.execute("UPDATE url_rules SET merge_partner_uuid=?,revision=? WHERE sync_uuid=? AND deleted_at IS NULL AND merge_partner_uuid IS NOT ?",params![
                    partner.as_ref().map(RuleUuid::as_bytes),context.revision,identity.as_bytes(),partner.as_ref().map(RuleUuid::as_bytes)
                ])?;
                after()?;
            }
        }
    }
    Ok(())
}
