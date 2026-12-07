//! Dispatch barriers include held descendants and exhausted intermediate nodes.
//! Exhausted nodes are proof-only: they never consume queue or request budget.
use super::*;

pub(super) fn rejected(
    db: &Connection,
    id: &BookmarkUuid,
    c: &state::Cursor,
) -> Result<Rejected, Error> {
    let decision = local_evidence::latest(db, id)?.ok_or(Error::InvalidData)?;
    rejected_at(db, id, c, &decision)
}
pub(super) fn rejected_at(
    db: &Connection,
    id: &BookmarkUuid,
    c: &state::Cursor,
    decision: &local_evidence::Decision,
) -> Result<Rejected, Error> {
    let mut requests = BTreeMap::new();
    let mut parent = None;
    let mut association = false;
    for j in processed(db, id)? {
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
            if entry.snapshot.key != key(id)
                || !entry.snapshot.deleted
                || outcome != commits::Outcome::InvalidMessage
            {
                continue;
            }
            let proof = captured(db, &j, &entry.snapshot)?;
            if proof.revision != decision.revision || proof.decision != decision.stamp {
                continue;
            }
            association |= entry.snapshot.base_server_id == c.server_id
                && entry.snapshot.base_server_version == c.version;
            let p = proof.parent()?;
            if parent.as_ref().is_some_and(|old| old != &p) {
                return Err(Error::RecoveryRequired);
            }
            parent = Some(p);
            requests.insert(j.artifact.record().context.batch, ());
        }
    }
    if requests.len() != 3
        || c.delete_stamp != Some(decision.stamp)
        || (c.pending.is_none() && !association)
    {
        return Err(Error::InvalidData);
    }
    Ok(Rejected {
        id: id.clone(),
        revision: decision.revision,
        decision: decision.stamp,
        parent: parent.ok_or(Error::InvalidData)?,
        batches: requests
            .into_keys()
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| Error::InvalidData)?,
    })
}

/// One transaction-local dependency view, shared by all queue candidates.
/// Leaf-to-root propagation visits each node once, including held candidates.
pub(super) struct Forest {
    children: BTreeMap<BookmarkUuid, Vec<BookmarkUuid>>,
    terminal: BTreeMap<BookmarkUuid, Rejected>,
    blocked: BTreeSet<BookmarkUuid>,
}
impl Forest {
    pub(super) fn load(
        db: &Connection,
        cursors: &BTreeMap<BookmarkUuid, state::Cursor>,
    ) -> Result<Self, Error> {
        let mut children = BTreeMap::<BookmarkUuid, Vec<BookmarkUuid>>::new();
        let mut terminal = BTreeMap::new();
        let mut pending = BTreeSet::new();
        let mut parents = BTreeMap::new();
        let mut unlocated = false;
        let mut q =
            db.prepare("SELECT identity FROM entity_cursors WHERE kind=3 AND delete_rejections=3")?;
        let mut rejected_ids: BTreeSet<Vec<u8>> =
            q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let history = expiry::deletion_history(db, cursors)?;
        rejected_ids.extend(
            history
                .iter()
                .filter(|(_, c)| !c.pending_delete)
                .map(|(id, _)| id.as_bytes().to_vec()),
        );
        for (id, c) in cursors.iter().chain(&history) {
            let parent = if c.pending_delete {
                unlocated |= c.baseline.is_none() && !confirmed_remote_death(db, id, c)?;
                pending.insert(id.clone());
                c.baseline
                    .as_ref()
                    .map(|raw| {
                        let b = decoded(raw, id)?;
                        let parent = value(&b.parent_uuid).str();
                        if parent.is_empty() {
                            Ok(None)
                        } else {
                            BookmarkUuid::new(parent.into())
                                .map(Some)
                                .map_err(|_| Error::InvalidData)
                        }
                    })
                    .transpose()?
                    .flatten()
            } else if rejected_ids.contains(id.as_bytes()) {
                let proof = rejected(db, id, c)?;
                if c.pending.is_some()
                    || c.blocked
                    || metadata::publication::held(db, &key(id))?
                    || metadata::publication::unknown(db, &key(id))?
                {
                    pending.insert(id.clone());
                }
                let parent = proof.parent.clone();
                terminal.insert(id.clone(), proof);
                parent
            } else {
                continue;
            };
            parents.insert(id.clone(), parent.clone());
            if let Some(parent) = parent {
                children.entry(parent).or_default().push(id.clone());
            }
        }
        let mut remaining: BTreeMap<_, _> = parents
            .keys()
            .map(|id| (id.clone(), children.get(id).map_or(0, Vec::len)))
            .collect();
        let mut leaves: Vec<_> = remaining
            .iter()
            .filter_map(|(id, n)| (*n == 0).then_some(id.clone()))
            .collect();
        let mut blocked = BTreeSet::new();
        let mut visited = 0;
        while let Some(id) = leaves.pop() {
            visited += 1;
            if let Some(parent) = parents[&id].as_ref() {
                if pending.contains(&id) || blocked.contains(&id) {
                    blocked.insert(parent.clone());
                }
                if let Some(left) = remaining.get_mut(parent) {
                    *left = left.checked_sub(1).ok_or(Error::InvalidData)?;
                    if *left == 0 {
                        leaves.push(parent.clone());
                    }
                }
            }
        }
        if visited != parents.len() {
            return Err(Error::RecoveryRequired);
        }
        // Imported unidentified ancestry is not evidence of independence.
        // Keep folders behind it while unrelated known leaves can still settle.
        if unlocated {
            for (id, c) in cursors {
                if c.pending_delete
                    && let Some(raw) = &c.baseline
                    && decoded(raw, id)?.is_folder
                {
                    blocked.insert(id.clone());
                }
            }
        }
        Ok(Self {
            children,
            terminal,
            blocked,
        })
    }
    pub(super) fn ready(&self, id: &BookmarkUuid) -> bool {
        !self.blocked.contains(id)
    }
    pub(super) fn exceptions(
        &self,
        ancestor: &BookmarkUuid,
    ) -> Result<Option<Vec<Rejected>>, Error> {
        if !self.ready(ancestor) {
            return Ok(None);
        }
        let mut stack: Vec<_> = self.children.get(ancestor).into_iter().flatten().collect();
        let mut seen = BTreeSet::from([ancestor]);
        let mut out = Vec::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) || seen.len() > landing::MAX_ROWS {
                return Err(Error::RecoveryRequired);
            }
            if let Some(proof) = self.terminal.get(id) {
                out.push(proof.clone());
            }
            stack.extend(self.children.get(id).into_iter().flatten());
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Some(out))
    }
}
pub(super) fn exceptions(
    db: &Connection,
    ancestor: &BookmarkUuid,
) -> Result<Option<Vec<Rejected>>, Error> {
    Forest::load(db, &state::cursors(db)?)?.exceptions(ancestor)
}

/// Validate the frozen B8 witness against three distinct processed requests.
/// Reading their captures does not recursively traverse their own witnesses.
pub(super) fn validate(
    db: &Connection,
    ancestor: &capture::Capture,
    epoch: i64,
) -> Result<(), Error> {
    let nodes: BTreeMap<_, _> = ancestor.exceptions.iter().map(|p| (&p.id, p)).collect();
    if nodes.len() != ancestor.exceptions.len() {
        return Err(Error::InvalidData);
    }
    for proof in &ancestor.exceptions {
        let mut at = proof;
        let mut seen = BTreeSet::new();
        loop {
            if !seen.insert(&at.id) {
                return Err(Error::InvalidData);
            }
            let parent = at.parent.as_ref().ok_or(Error::InvalidData)?;
            if parent == &ancestor.id {
                break;
            }
            at = nodes.get(parent).ok_or(Error::InvalidData)?;
        }
        let mut seen = BTreeSet::new();
        for batch in proof.batches {
            if !seen.insert(batch) {
                return Err(Error::InvalidData);
            }
            let j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
            if j.status != journal::Status::Processed
                || j.artifact.record().context.enrollment_epoch != epoch
            {
                return Err(Error::InvalidData);
            }
            let outcomes = j
                .artifact
                .request()
                .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
                .map_err(|_| Error::InvalidData)?;
            let mut found = false;
            for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
                if entry.snapshot.key != key(&proof.id)
                    || !entry.snapshot.deleted
                    || outcome != commits::Outcome::InvalidMessage
                {
                    continue;
                }
                let captured = captured(db, &j, &entry.snapshot)?;
                found = captured.revision == proof.revision
                    && captured.decision == proof.decision
                    && captured.parent()? == proof.parent;
            }
            if !found {
                return Err(Error::InvalidData);
            }
        }
    }
    Ok(())
}
