//! Pairing-owned key children. Reads may reconcile retained uncertain work with
//! fresh device authority; writes/key opening additionally require live review.
use super::*;
use crate::data::{
    key_effects,
    pairing_review::{Confirmed, Guard},
};
use phi_core::keys::DevicePrivateKey;
use std::collections::BTreeMap;

#[derive(Clone)]
pub(in crate::data) struct Lease {
    pub(in crate::data) parent: OperationId,
    pub(in crate::data) guard: Guard,
    pub(in crate::data) remote: pairing_preview::AccountPreview,
    /// The native Profiles that creations dispatched under this lease made.
    /// They are what the user confirmed, so they do not end the lease for the
    /// next creation. The completion does not read them: it wants a
    /// confirmation whose own evidence holds every Profile.
    pub(in crate::data) made: Vec<native_profiles::Effect>,
}
#[derive(Default)]
pub(in crate::data) struct Session {
    pub(in crate::data) lease: Option<Lease>,
    cancelled: BTreeSet<OperationId>,
    pub(in crate::data) native_handles: BTreeMap<EffectId, std::sync::Arc<()>>,
    pub(in crate::data) native_receipts: BTreeSet<EffectId>,
}
fn intent(decision: &profiles::Decision) -> key_effects::Intent {
    match decision {
        profiles::Decision::Adopt { local, remote } => key_effects::Intent::Adopt {
            profile: remote.clone(),
            local_is_default: local.as_str() == "Default",
        },
        profiles::Decision::RegisterNew { local, name } => key_effects::Intent::Register {
            name: name.clone(),
            is_default: local.as_str() == "Default",
        },
        profiles::Decision::CreateLocal { remote, .. } => key_effects::Intent::Adopt {
            profile: remote.clone(),
            local_is_default: false,
        },
    }
}
fn confirmed_journal(token: MountToken, operation: OperationId, c: &Confirmed) -> Journal {
    Journal {
        public: Operation {
            operation,
            registration: c.registration,
            domain: c.domain,
            enrollment_epoch: c.epoch,
            phase: Phase::Prepared,
            profiles: c.profiles.clone(),
            spaces: c.spaces.clone(),
            review_digest: c.review_digest,
            store: token.store,
        },
        security: token.security,
    }
}
pub(super) fn required_child(
    db: &Connection,
    parent: &Operation,
    ordinal: usize,
) -> Result<key_effects::Journal, Error> {
    let step = parent.profile_step(ordinal).ok_or(Error::InvalidData)?;
    let child = key_effects::read(db, step.key_operation)?.ok_or(Error::InvalidData)?;
    if child.pairing
        != Some(key_effects::PairingLink {
            parent: parent.operation,
            ordinal: ordinal as u64,
        })
        || child.public.registration != parent.registration
        || child.public.enrollment_epoch != parent.enrollment_epoch
        || child.public.intent != intent(&parent.profiles[ordinal])
        || child.public.target != key_effects::Target::Profile(step.remote)
    {
        return Err(Error::InvalidData);
    }
    Ok(child)
}
impl Store<'_, '_> {
    /// Create all key-child journals and their encrypted candidates in the same
    /// transaction as the parent. No request may escape before this commits.
    pub fn begin_pairing_keys(
        &mut self,
        token: MountToken,
        operation: OperationId,
        confirmation: &pairing_review::Confirmation,
        private: &DevicePrivateKey,
        now_ms: u64,
    ) -> Result<Operation, Error> {
        let mut confirmed = self.consume_pairing_confirmation(token, confirmation, now_ms)?;
        self.validate_pairing_native_receipts(token, &confirmed.guard)?;
        super::completion::require_unpaired(&self.db)?;
        if self.pairing_session.cancelled.contains(&operation) {
            return Err(Error::RecoveryRequired);
        }
        if read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        let old = read(&self.db, operation)?;
        // A cancelled parent cannot hide a native create still in flight. A
        // replacement plan waits for its exact durable host result.
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM host_effects WHERE stage=2 AND operation_uuid<>?)",
            [operation.as_bytes().as_slice()],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Busy);
        }
        if let Some(old) = &old {
            if matches!(old.public.phase, Phase::Cancelled | Phase::KeysCancelled) {
                return Err(Error::RecoveryRequired);
            }
            if old.public.phase == Phase::KeysPrepared {
                self.normalize_pairing_key_progress(token, &old.public, &mut confirmed)?;
            }
            let mut expected = confirmed_journal(token, operation, &confirmed);
            expected.public.phase = old.public.phase;
            if old.public != expected.public || old.security != expected.security {
                return Err(Error::OperationIdConflict);
            }
        } else if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=7 AND outcome IS NULL AND NOT EXISTS(SELECT 1 FROM lifecycle_journals c WHERE c.kind=10 AND c.stage IN(7,8,9,10,11) AND c.enrollment_epoch>=lifecycle_journals.enrollment_epoch))",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Busy);
        }
        let mut next = old.unwrap_or_else(|| confirmed_journal(token, operation, &confirmed));
        next.validate_shape()?;
        if next.public.phase == Phase::Prepared {
            let ark = self.open_authorized_ark(token, confirmed.guard.authorization(), private)?;
            let mut children = Vec::new();
            for (ordinal, decision) in next.public.profiles.iter().enumerate() {
                let step = next
                    .public
                    .profile_step(ordinal)
                    .ok_or(Error::InvalidData)?;
                if enrollment::contains(&self.db, step.key_operation)?
                    || read_receipt(&self.db, step.key_operation)?.is_some()
                {
                    return Err(Error::OperationIdConflict);
                }
                if let Some(effect) = step.native_effect
                    && self.db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?)",
                        [effect.as_bytes().as_slice()],
                        |r| r.get::<_, bool>(0),
                    )?
                {
                    return Err(Error::OperationIdConflict);
                }
                if matches!(decision, profiles::Decision::RegisterNew { .. }) {
                    let id = step.remote.as_str();
                    if confirmed.remote.registry().iter().any(|r| r.id == step.remote)
                        || confirmed.remote.spaces().profile_names().contains_key(id)
                        || confirmed.remote.spaces().tombstones().contains(&phi_core::merge::client_tag_hash(&format!("phi-profile:{id}")))
                        || confirmed.remote.spaces().spaces().iter().any(|s| s.profile == step.remote)
                        || self.db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?) OR EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=5 AND target_identity=?)",params![step.remote.as_bytes(),step.remote.as_bytes()],|r|r.get::<_,bool>(0))? {
                        return Err(Error::OperationIdConflict);
                    }
                }
                children.push(key_effects::Journal::pairing_draft(
                    token,
                    &next.public,
                    ordinal,
                    intent(decision),
                    &ark,
                )?);
            }
            next.public.phase = Phase::KeysPrepared;
            let evidence = next.evidence();
            if evidence.len() > MAX_BYTES {
                return Err(Error::PairingReview(pairing_review::Refusal::TooLarge));
            }
            #[cfg(test)]
            let failure = self.failure;
            self.commit_lifecycle(|db| {
                for (ordinal, child) in children.iter().enumerate() {
                    child.write(db)?;
                    #[cfg(test)] tests::fail(failure, tests::Failure::PairingKey(ordinal))?;
                    #[cfg(not(test))] let _ = ordinal;
                }
                db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,evidence,decision_digest,attempt_count) VALUES(?,7,1,3,?,?,?,?,0) ON CONFLICT(operation_uuid) DO UPDATE SET stage=3,decision_digest=excluded.decision_digest",params![operation.as_bytes().as_slice(),next.public.enrollment_epoch,next.security,evidence,next.digest(&evidence).as_slice()])?;
                Ok(())
            })?;
        }
        // A renewed review cannot revive old dispatch callbacks or key permits.
        self.retire_pairing_key_handles()?;
        self.pairing_session.lease = Some(Lease {
            parent: operation,
            guard: confirmed.guard,
            remote: confirmed.remote,
            made: Vec::new(),
        });
        Ok(next.public)
    }
    fn normalize_pairing_key_progress(
        &self,
        token: MountToken,
        parent: &Operation,
        confirmed: &mut Confirmed,
    ) -> Result<(), Error> {
        let mut excluded = BTreeSet::new();
        for (ordinal, decision) in parent.profiles.iter().enumerate() {
            let child = required_child(&self.db, parent, ordinal)?;
            if child.public.cancelled {
                return Err(Error::RecoveryRequired);
            }
            let profiles::Decision::RegisterNew { local, name } = decision else {
                continue;
            };
            let step = parent.profile_step(ordinal).ok_or(Error::InvalidData)?;
            if confirmed
                .remote
                .registry()
                .iter()
                .any(|r| r.id == step.remote)
            {
                if !self.pairing_created_key_matches(
                    token,
                    step.key_operation,
                    confirmed.guard.authorization(),
                )? || confirmed
                    .remote
                    .registry()
                    .iter()
                    .chain(confirmed.remote.profiles())
                    .filter(|r| r.id == step.remote)
                    .any(|r| {
                        r.name.as_deref() != Some(name)
                            || r.is_default != Some(local.as_str() == "Default")
                    })
                    || confirmed
                        .remote
                        .spaces()
                        .profile_names()
                        .get(step.remote.as_str())
                        .is_some_and(|n| n != name)
                    || confirmed.remote.spaces().tombstones().contains(
                        &phi_core::merge::client_tag_hash(&format!(
                            "phi-profile:{}",
                            step.remote.as_str()
                        )),
                    )
                {
                    return Err(Error::RecoveryRequired);
                }
                excluded.insert(step.remote.clone());
            }
        }
        // Native enumeration may interleave newly created locals with the
        // original ones. Match reviewed decisions by exact identity, then
        // restore the retained child ordinals; order is still checked by the
        // original native-evidence commitment after removing only own creates.
        let mut locals = BTreeMap::new();
        let mut creates = BTreeMap::new();
        for decision in &confirmed.profiles {
            let duplicate = match decision {
                profiles::Decision::Adopt { local, .. }
                | profiles::Decision::RegisterNew { local, .. } => {
                    locals.insert(local.clone(), decision.clone()).is_some()
                }
                profiles::Decision::CreateLocal { remote, .. } => {
                    creates.insert(remote.clone(), decision.clone()).is_some()
                }
            };
            if duplicate {
                return Err(Error::InvalidData);
            }
        }
        let mut native_excluded = BTreeSet::new();
        for (ordinal, decision) in parent.profiles.iter().enumerate() {
            let step = parent.profile_step(ordinal).ok_or(Error::InvalidData)?;
            let (actual, expected) = match decision {
                profiles::Decision::Adopt { local, .. } => (locals.remove(local), decision.clone()),
                profiles::Decision::RegisterNew { local, .. } => {
                    let actual = locals.remove(local);
                    let expected = if excluded.contains(&step.remote)
                        && matches!(actual, Some(profiles::Decision::Adopt { .. }))
                    {
                        profiles::Decision::Adopt {
                            local: local.clone(),
                            remote: step.remote.clone(),
                        }
                    } else {
                        decision.clone()
                    };
                    (actual, expected)
                }
                profiles::Decision::CreateLocal { remote, .. } => {
                    if let Some(effect) = confirmed
                        .guard
                        .creations
                        .iter()
                        .find(|e| e.parent == parent.operation && e.ordinal == ordinal)
                    {
                        let local = effect.local.as_ref().ok_or(Error::InvalidData)?;
                        if !confirmed
                            .guard
                            .native()
                            .iter()
                            .any(|n| &n.id == local && n.name == effect.display_name)
                        {
                            return Err(Error::RecoveryRequired);
                        }
                        native_excluded.insert(local.clone());
                        (
                            locals.remove(local),
                            profiles::Decision::Adopt {
                                local: local.clone(),
                                remote: remote.clone(),
                            },
                        )
                    } else {
                        (creates.remove(remote), decision.clone())
                    }
                }
            };
            if actual.as_ref() != Some(&expected) {
                return Err(Error::OperationIdConflict);
            }
        }
        if !locals.is_empty() || !creates.is_empty() {
            return Err(Error::OperationIdConflict);
        }
        confirmed.profiles = parent.profiles.clone();
        confirmed.review_digest = confirmed.guard.fingerprint(
            &confirmed.remote,
            &excluded.iter().map(|id| id.as_str()).collect(),
            &native_excluded,
        );
        Ok(())
    }
    pub(in crate::data) fn pairing_key_readable(
        &self,
        token: MountToken,
        parent: OperationId,
    ) -> Result<(), Error> {
        self.ready(token)?;
        // Cancellation fences publication/use, not exact observation of a
        // request already dispatched. This also admits reconciliation on remount.
        if !self.db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=? AND kind=7 AND format_version=1 AND security_generation=? AND ((stage=3 AND outcome IS NULL AND NOT ?) OR (stage=4 AND outcome=1)))", params![parent.as_bytes().as_slice(),token.security,self.pairing_session.cancelled.contains(&parent)], |r|r.get::<_,bool>(0))? {
            return Err(Error::RecoveryRequired);
        }
        Ok(())
    }
    pub(in crate::data) fn pairing_key_writable(
        &self,
        token: MountToken,
        parent: OperationId,
    ) -> Result<(), Error> {
        self.pairing_key_readable(token, parent)?;
        if self.pairing_session.cancelled.contains(&parent)
            || read(&self.db, parent)?
                .ok_or(Error::RecoveryRequired)?
                .public
                .phase
                != Phase::KeysPrepared
        {
            return Err(Error::RecoveryRequired);
        }
        let lease = self
            .pairing_session
            .lease
            .as_ref()
            .filter(|l| l.parent == parent)
            .ok_or(Error::RecoveryRequired)?;
        self.validate_pairing_guard(token, &lease.guard, &lease.made)
    }
    pub(super) fn cancel_pairing_keys_or_intent(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Operation, Error> {
        self.retire_pairing_confirmation(token)?;
        self.pairing_session.cancelled.insert(operation);
        self.ready(token)?;
        let mut next = read(&self.db, operation)?.ok_or(Error::RecoveryRequired)?;
        if next.public.phase == Phase::Completed {
            return Err(Error::RecoveryRequired);
        }
        if matches!(next.public.phase, Phase::Cancelled | Phase::KeysCancelled) {
            return Ok(next.public);
        }
        let mut children = Vec::new();
        if next.public.phase == Phase::KeysPrepared {
            for ordinal in 0..next.public.profiles.len() {
                let mut child = required_child(&self.db, &next.public, ordinal)?;
                child.cancel();
                children.push(child);
            }
            next.public.phase = Phase::KeysCancelled;
        } else {
            next.public.phase = Phase::Cancelled;
        }
        let evidence = next.evidence();
        self.commit_lifecycle(|db| {
            for child in &children { child.write(db)?; }
            db.execute("UPDATE lifecycle_journals SET stage=?,outcome=1,decision_digest=? WHERE operation_uuid=? AND kind=7", params![next.public.phase as i64,next.digest(&evidence).as_slice(),operation.as_bytes().as_slice()])?;
            Ok(())
        })?;
        Ok(next.public)
    }
}
pub(super) fn validate_links(db: &Connection) -> Result<(), Error> {
    let mut parents = BTreeMap::new();
    let mut stmt = db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=7")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id: Vec<u8> = row.get(0)?;
        let id = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        let parent = read(db, id)?.ok_or(Error::InvalidData)?.public;
        if matches!(
            parent.phase,
            Phase::KeysPrepared | Phase::KeysCancelled | Phase::Completed
        ) {
            parents.insert(id, parent);
        }
    }
    let mut claimed = BTreeSet::new();
    for parent in parents.values() {
        if retirement::covered(db, parent.enrollment_epoch)? {
            for ordinal in 0..parent.profiles.len() {
                let step = parent.profile_step(ordinal).ok_or(Error::InvalidData)?;
                let old = retirement::read(db, step.key_operation)?.ok_or(Error::InvalidData)?;
                if old.kind != 5
                    || old.pairing != Some((parent.operation, ordinal as u64))
                    || old.source != Some(parent.registration)
                    || old.target != step.remote.as_bytes()
                    || (parent.phase == Phase::Completed && old.original_stage != 4)
                {
                    return Err(Error::InvalidData);
                }
            }
            continue;
        }
        for ordinal in 0..parent.profiles.len() {
            let child = required_child(db, parent, ordinal)?;
            if parent.phase == Phase::Completed
                && (child.public.cancelled || child.public.phase != key_effects::Phase::Ready)
            {
                return Err(Error::InvalidData);
            }
            if parent.phase == Phase::KeysCancelled && !child.public.cancelled {
                return Err(Error::InvalidData);
            }
            if !claimed.insert(child.public.operation) {
                return Err(Error::InvalidData);
            }
        }
    }
    let mut stmt = db.prepare(
        "SELECT operation_uuid FROM lifecycle_journals WHERE kind=5 AND format_version=2 AND stage<>100",
    )?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in ids {
        let id = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        if !claimed.remove(&id) {
            return Err(Error::InvalidData);
        }
    }
    if !claimed.is_empty() {
        return Err(Error::InvalidData);
    }
    Ok(())
}
