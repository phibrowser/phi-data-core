//! Current-controller negative evidence. A failed lookup cannot erase a prior
//! 404 for the same local incarnation and persisted mapping.
use super::*;
use phi_core::{
    ids::ProfileUuid,
    sync::{
        profile_evidence::{Enumerated, Evidence, Failure, Failures},
        profile_pause::{PassResult, Pause},
    },
};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Binding {
    guid: String,
    mapping: Option<(ProfileUuid, i64, i64)>,
}
fn bindings(db: &Connection) -> Result<BTreeMap<LocalProfileId, Binding>, Error> {
    let mut q=db.prepare("SELECT p.local_id,p.guid,m.global_uuid,m.mapping_revision,m.provenance FROM profiles p LEFT JOIN profile_mappings m ON m.local_id=p.local_id WHERE p.availability=0 AND p.scope=0 ORDER BY p.local_id")?;
    let mut rows = q.query([])?;
    let mut out = BTreeMap::new();
    while let Some(r) = rows.next()? {
        if out.len() >= 200_000 {
            return Err(Error::InvalidData);
        }
        let id = LocalProfileId::new(r.get(0)?).map_err(|_| Error::InvalidData)?;
        let raw: Option<Vec<u8>> = r.get(2)?;
        let mapping = raw
            .map(|b| {
                Ok::<_, Error>((
                    ProfileUuid::from_utf8(&b).map_err(|_| Error::InvalidData)?,
                    r.get(3)?,
                    r.get(4)?,
                ))
            })
            .transpose()?;
        out.insert(
            id,
            Binding {
                guid: r.get(1)?,
                mapping,
            },
        );
    }
    Ok(out)
}
#[derive(Default)]
pub(super) struct Session {
    permit: Option<key_effects::DomainReadPermit>,
    pass: Option<Arc<()>>,
    evidence: Evidence,
    known_bindings: BTreeMap<LocalProfileId, Binding>,
    view: Option<Enumerated>,
    view_bindings: BTreeMap<LocalProfileId, Binding>,
    reverse: BTreeMap<ProfileUuid, LocalProfileId>,
    failures: Failures,
    result: Option<PassResult>,
    change: Arc<()>,
    completed: Option<(Arc<()>, Option<LocalProfileId>)>,
}
impl Session {
    pub(super) fn known_count(&self) -> usize {
        self.known_bindings.len()
    }
    pub(super) fn summary(
        &self,
        nonce: &Arc<()>,
    ) -> Option<(bool, Option<LocalProfileId>, Failures)> {
        if let Some((n, local)) = &self.completed
            && Arc::ptr_eq(n, nonce)
        {
            return Some((true, local.clone(), self.failures.clone()));
        }
        self.pass
            .as_ref()
            .filter(|n| Arc::ptr_eq(n, nonce))
            .map(|_| (false, None, self.failures.clone()))
    }
    pub(super) fn merged_result(&mut self, failures: &Failures) {
        self.failures = failures.clone();
        self.result = Some(failures.result());
        self.change = Arc::new(());
    }
    pub(super) fn mapped(&mut self, nonce: &Arc<()>, local: &LocalProfileId) {
        self.finish(nonce);
        if let Some((n, mapped)) = self.completed.as_mut()
            && Arc::ptr_eq(n, nonce)
        {
            *mapped = Some(local.clone());
        }
    }
    pub(super) fn change(&self) -> Arc<()> {
        self.change.clone()
    }
    pub(super) fn category(&self) -> Option<phi_core::sync::profile_pause::Category> {
        self.failures.category()
    }
    pub(super) fn retire(&mut self) {
        *self = Self::default();
    }
    pub(super) fn owns(&self, operation: OperationId) -> bool {
        self.permit
            .as_ref()
            .is_some_and(|p| p.operation() == operation)
    }
    pub(super) fn begin(&mut self, permit: key_effects::DomainReadPermit, nonce: Arc<()>) {
        self.permit = Some(permit);
        self.pass = Some(nonce);
        self.completed = None;
        self.failures = Failures::default();
        self.view = None;
        self.view_bindings.clear();
        self.reverse.clear();
        self.change = Arc::new(());
    }
    pub(super) fn failure(&mut self, nonce: &Arc<()>, failure: Failure) {
        if self.pass.as_ref().is_some_and(|p| Arc::ptr_eq(p, nonce)) {
            let previous = (self.result, self.failures.category());
            self.failures.note(failure);
            self.result = Some(self.failures.result());
            if previous != (self.result, self.failures.category()) {
                self.change = Arc::new(());
            }
        }
    }
    pub(super) fn finish(&mut self, nonce: &Arc<()>) {
        if self.pass.as_ref().is_some_and(|p| Arc::ptr_eq(p, nonce)) {
            let previous = self.result;
            self.result = Some(self.failures.result());
            if previous != self.result {
                self.change = Arc::new(());
            }
            self.pass = None;
            self.completed = Some((nonce.clone(), None));
            self.view = None;
            self.view_bindings.clear();
            self.reverse.clear();
        }
    }
    pub(super) fn observe(
        &mut self,
        db: &Connection,
        nonce: &Arc<()>,
        remote: Option<(&ProfileUuid, bool)>,
    ) -> Result<(), Error> {
        if !self.pass.as_ref().is_some_and(|p| Arc::ptr_eq(p, nonce)) {
            return Err(Error::StaleSession);
        }
        if let Some((remote, ready)) = remote {
            // The registration owner has already checked its exact row revision
            // at this callback. Reuse that enumerated view instead of rescanning
            // all local rows for every response in a large key registry.
            if let Some(id) = self.reverse.get(remote) {
                self.evidence
                    .lookup(self.view.as_ref().ok_or(Error::StaleSession)?, id, ready)
                    .map_err(Error::SyncProfiles)?;
                if ready {
                    if self.known_bindings.remove(id).is_some() {
                        self.change = Arc::new(());
                    }
                } else {
                    self.known_bindings.insert(
                        id.clone(),
                        self.view_bindings
                            .get(id)
                            .ok_or(Error::InvalidData)?
                            .clone(),
                    );
                    self.change = Arc::new(());
                }
            }
            return Ok(());
        }
        let current = bindings(db)?;
        let cleared: BTreeSet<_> = self
            .known_bindings
            .iter()
            .filter(|(id, b)| current.get(*id) != Some(*b))
            .map(|(id, _)| id.clone())
            .collect();
        // Changed bindings are cleared first. An actual new 404 for that binding
        // is then retained; a rename alone does not change this identity binding.
        let mut evidence = self.evidence.clone();
        let ids: Vec<_> = current.keys().cloned().collect();
        evidence
            .observe(&ids, true, &BTreeSet::new(), &cleared)
            .map_err(Error::SyncProfiles)?;
        let view = evidence.enumerate(&ids).map_err(Error::SyncProfiles)?;
        self.reverse = current
            .iter()
            .filter_map(|(id, b)| b.mapping.as_ref().map(|m| (m.0.clone(), id.clone())))
            .collect();
        self.view_bindings = current.clone();
        self.view = Some(view);
        let known_bindings = current
            .into_iter()
            .filter(|(id, _)| evidence.known().contains(id))
            .collect();
        self.evidence = evidence;
        self.known_bindings = known_bindings;
        self.change = Arc::new(());
        Ok(())
    }
    fn known(&self, current: &BTreeMap<LocalProfileId, Binding>) -> BTreeSet<LocalProfileId> {
        self.known_bindings
            .iter()
            .filter(|(id, b)| current.get(*id) == Some(*b))
            .map(|(id, _)| id.clone())
            .collect()
    }
}
impl Store<'_, '_> {
    pub fn profile_mapping_pause(&self, token: MountToken) -> Result<Pause, Error> {
        self.ready(token)?;
        let current = bindings(&self.db)?;
        let locals = current.keys().cloned().collect::<Vec<_>>();
        let mappings = current
            .iter()
            .filter_map(|(id, b)| b.mapping.as_ref().map(|m| (id.clone(), m.0.clone())))
            .collect();
        let session = &self.sync_session.mapping_evidence;
        Pause::evaluate(
            &locals,
            &mappings,
            &session.known(&current),
            &BTreeSet::new(),
            session.result,
        )
        .map_err(|_| Error::InvalidData)
    }
    pub(super) fn known_missing_mapping(&self) -> Result<bool, Error> {
        for (id, expected) in &self.sync_session.mapping_evidence.known_bindings {
            let actual=self.db.query_row("SELECT p.guid,m.global_uuid,m.mapping_revision,m.provenance FROM profiles p LEFT JOIN profile_mappings m ON m.local_id=p.local_id WHERE p.local_id=? AND p.availability=0 AND p.scope=0",[id.as_str()],|r| Ok((r.get::<_,String>(0)?,r.get::<_,Option<Vec<u8>>>(1)?,r.get::<_,Option<i64>>(2)?,r.get::<_,Option<i64>>(3)?))).optional()?;
            if let Some((guid, remote, revision, provenance)) = actual {
                let mapping = remote
                    .map(|b| {
                        Ok::<_, Error>((
                            ProfileUuid::from_utf8(&b).map_err(|_| Error::InvalidData)?,
                            revision.ok_or(Error::InvalidData)?,
                            provenance.ok_or(Error::InvalidData)?,
                        ))
                    })
                    .transpose()?;
                if *expected == (Binding { guid, mapping }) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}
