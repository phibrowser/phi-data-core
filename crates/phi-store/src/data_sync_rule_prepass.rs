//! Pre-landing quiescence and partner search. Captures never survive an await.
use super::*;
use policy::{convergence, partners::Signature, quiescence, selection};

/// Planning key only. Keep virtual targets distinct from arbitrary physical
/// Space names; these strings are never mappings, stored IDs or wire values.
pub(super) fn bucket(target: &Target) -> Result<LocalSpaceId, Error> {
    let value = match target {
        Target::Default => "virtual:default".into(),
        Target::Incognito => "virtual:incognito".into(),
        Target::Kiosk => "virtual:kiosk".into(),
        Target::Space(id) => format!("space:{}", id.as_str()),
    };
    LocalSpaceId::new(value).map_err(|_| Error::InvalidData)
}

pub(super) fn writable(db: &Connection, target: &Target) -> Result<bool, Error> {
    match target {
        Target::Default => space_deletion::writable(db, "default-space"),
        Target::Space(id) => space_deletion::writable(db, id.as_str()),
        Target::Incognito => Ok(true),
        Target::Kiosk => Ok(false),
    }
}

pub(super) struct Snapshot {
    pub selection: selection::Selection,
    pub at_rest: BTreeSet<RuleUuid>,
}
pub(super) fn select(
    db: &Connection,
    rows: &[Row],
    cursors: &BTreeMap<RuleUuid, Cursor>,
    owners: &BTreeMap<SpaceUuid, landing::Owner>,
) -> Result<Snapshot, Error> {
    let mut states = Vec::new();
    let mut rest = BTreeSet::new();
    let mut baselines = BTreeMap::new();
    for row in rows {
        let (pending, partner): (bool, Option<Vec<u8>>) = db.query_row(
            "SELECT pending_local_edit,merge_partner_uuid FROM url_rules WHERE local_id=?",
            [row.id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let name = owner(owners, &row.target);
        states.push(selection::Row {
            values: convergence::Row {
                identity: row.identity.clone(),
                bucket: bucket(&row.target)?,
                owner: name.cloned(),
                content: row.content.clone(),
                merge_partner: partner
                    .map(|p| RuleUuid::from_utf8(&p).map_err(|_| Error::InvalidData))
                    .transpose()?,
            },
            deleted: row.deleted,
        });
        let Some(id) = row.identity.as_ref() else {
            continue;
        };
        let Some(c) = cursors.get(id) else { continue };
        if let Some(raw) = c.baseline.as_ref() {
            let rule = decoded(raw, id)?;
            if let Ok(owner) = SpaceUuid::new(value(&rule.target_space_uuid).str().into())
                && owners.get(&owner).is_some_and(|o| o.eligible)
            {
                baselines.insert(
                    id.clone(),
                    Signature::new(&content(&rule), &owner).map_err(|_| Error::RecoveryRequired)?,
                );
            }
        }
        let server = comparison(c.server.as_ref(), c.server_source)?;
        let baseline = comparison(c.baseline.as_ref(), c.baseline_source)?;
        let cursor = quiescence::Cursor {
            server: server.as_ref().map(projection::Comparison::bytes),
            reconciled: baseline.as_ref().map(projection::Comparison::bytes),
            pending_apply: c.pending.is_some(),
            pending_delete: c.pending_delete,
            pending_tombstone: c.tombstone,
            entity_id: c.server_id.as_deref().unwrap_or_default(),
        };
        // Readable live arrivals are about to land on this same transaction.
        // Their new account stamps must not suppress the pre-landing capture;
        // the transfer executor rechecks that none remained held afterwards.
        let tag = key(id).tag().map_err(|_| Error::InvalidData)?;
        let held:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=?1 AND disposition IN(0,8) AND NOT(reason=3 AND inferred_kind=5 AND disposition=0)) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?1)",[tag],|r|r.get(0))?;
        if comparable(c)
            && c.local.as_deref() == Some(row.id.as_str())
            && !metadata::publication::unknown(db, &key(id))?
            && !held
            && writable(db, &row.target)?
            && quiescence::is_at_rest(&quiescence::State {
                identity: Some(id),
                cursor: Some(&cursor),
                pending_local_edit: pending,
                deleted: row.deleted,
                valid_signature: name.is_some(),
                tombstone_this_page: deletion::has_tombstone(db, id, c.version)?,
            })
        {
            rest.insert(id.clone());
        }
    }
    Ok(Snapshot {
        selection: selection::select(&states, &rest, &baselines)
            .map_err(|_| Error::RecoveryRequired)?,
        at_rest: rest,
    })
}
