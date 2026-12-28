//! Explicit, ordered evidence for replacing an established Profile mapping.
use super::*;

struct Link {
    revision: i64,
    guid: String,
    remote: ProfileUuid,
    provenance: i64,
    from: Option<(ProfileUuid, i64, i64)>,
}
pub(in crate::data) struct Dispositions {
    links: BTreeMap<(i64, LocalProfileId, String), Vec<Link>>,
}
type Current = (Vec<u8>, i64, i64, String);
fn current(db: &Connection, local: &LocalProfileId, guid: &str) -> Result<Option<Current>, Error> {
    let live=db.query_row("SELECT m.global_uuid,m.mapping_revision,m.provenance,p.guid FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=? AND p.guid=? AND p.availability=0",params![local.as_str(),guid],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    match live {
        Some(value) => Ok(Some(value)),
        None => profile_deletion::historical_mapping(db, local.as_str(), guid),
    }
}
fn validate_chain(links: &[Link]) -> Result<(), Error> {
    for pair in links.windows(2) {
        if pair[1].revision <= pair[0].revision
            || pair[1].guid != pair[0].guid
            || pair[1].from.as_ref()
                != Some(&(pair[0].remote.clone(), pair[0].revision, pair[0].provenance))
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
fn current_matches(db: &Connection, local: &LocalProfileId, last: &Link) -> Result<bool, Error> {
    Ok(
        current(db, local, &last.guid)?.is_some_and(|(remote, rev, provenance, guid)| {
            remote == last.remote.as_bytes()
                && rev == last.revision
                && provenance == last.provenance
                && guid == last.guid
        }),
    )
}
impl Dispositions {
    pub(in crate::data) fn load(db: &Connection) -> Result<Self, Error> {
        let mut q=db.prepare("SELECT operation_uuid FROM lifecycle_journals p WHERE kind=11 AND stage=3 AND NOT EXISTS(SELECT 1 FROM lifecycle_journals c WHERE c.kind=10 AND c.stage IN (7,8,9,10,11) AND c.enrollment_epoch>=p.enrollment_epoch) ORDER BY operation_uuid")?;
        let mut rows = q.query([])?;
        let mut links: BTreeMap<(i64, LocalProfileId, String), Vec<Link>> = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let id = OperationId::from_bytes(
                row.get::<_, Vec<u8>>(0)?
                    .try_into()
                    .map_err(|_| Error::InvalidData)?,
            );
            let r = read(db, id)?.ok_or(Error::InvalidData)?;
            let e = r.completed.as_ref().ok_or(Error::InvalidData)?;
            links
                .entry((r.epoch, e.local.clone(), e.guid.clone()))
                .or_default()
                .push(Link {
                    revision: e.revision,
                    guid: e.guid.clone(),
                    remote: r.public.profile,
                    provenance: 1,
                    from: r.binding.and_then(|b| b.mapping),
                });
        }
        for r in super::super::super::register::completed_mappings(db)? {
            links
                .entry((r.epoch, r.local, r.guid.clone()))
                .or_default()
                .push(Link {
                    revision: r.revision,
                    guid: r.guid,
                    remote: r.remote,
                    provenance: 2,
                    from: r.previous,
                });
        }
        let removed = profile_deletion::removal::removed(db)?;
        for ((epoch, local, guid), group) in links.iter_mut() {
            group.sort_by_key(|link| link.revision);
            // The user's removal of the Profile from the account (ABI 1.71)
            // ends the chain: the links before it led to the mapping that it
            // removed, and a later registration starts from no mapping.
            for r in removed
                .iter()
                .filter(|r| r.epoch == *epoch && r.local == local.as_str() && r.guid == *guid)
            {
                let cut = group
                    .iter()
                    .position(|link| link.revision > r.at)
                    .unwrap_or(group.len());
                if let Some(last) = cut.checked_sub(1).map(|i| &group[i])
                    && (last.remote != r.remote
                        || last.revision != r.revision
                        || last.provenance != r.provenance)
                {
                    return Err(Error::InvalidData);
                }
                group.drain(..cut);
            }
            validate_chain(group)?;
        }
        links.retain(|_, group| !group.is_empty());
        Ok(Self { links })
    }
    pub(in crate::data) fn validate(&self, db: &Connection) -> Result<(), Error> {
        for ((_, local, _), links) in &self.links {
            if !current_matches(db, local, links.last().ok_or(Error::InvalidData)?)? {
                return Err(Error::InvalidData);
            }
        }
        Ok(())
    }
    pub(in crate::data) fn matches_pairing(
        &self,
        db: &Connection,
        epoch: i64,
        local: &LocalProfileId,
        remote: &ProfileUuid,
        revision: i64,
        minted: bool,
    ) -> Result<bool, Error> {
        let mut has_links = false;
        for ((e, l, _), links) in &self.links {
            if *e != epoch || l != local {
                continue;
            }
            has_links = true;
            let first = links.first().ok_or(Error::InvalidData)?;
            let Some((source, source_revision, source_provenance)) = &first.from else {
                continue;
            };
            if first.revision <= revision
                || source != remote
                || (minted && (*source_revision != revision || *source_provenance != 2))
                || (!minted && *source_revision > revision)
            {
                continue;
            }
            validate_chain(links)?;
            if current_matches(db, local, links.last().ok_or(Error::InvalidData)?)? {
                return Ok(true);
            }
        }
        if profile_deletion::historical_pairing(db, local, remote, revision, minted)? {
            return Ok(true);
        }
        // A new physical incarnation's live mapping cannot satisfy an older
        // pairing receipt merely because the directory basename is the same.
        if has_links {
            return Ok(false);
        }
        let live:Option<(Vec<u8>,i64,i64)>=db.query_row("SELECT m.global_uuid,m.mapping_revision,m.provenance FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=? AND p.availability=0",[local.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        Ok(live.is_some_and(|(id, rev, provenance)| {
            id == remote.as_bytes() && (!minted || (rev == revision && provenance == 2))
        }))
    }
}
