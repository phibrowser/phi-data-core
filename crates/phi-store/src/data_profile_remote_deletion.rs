//! Remote tombstone decision evidence. Saved evidence is history, not renewed
//! permission to dispatch a native effect after restart or authorization loss.
use super::*;
use phi_core::{ids::ProfileUuid, sync::profile_deletion as policy, wire::updates};

#[derive(Debug)]
pub struct Review {
    owner: Owner,
    handle: sync::Handle,
    local: LocalProfileId,
    guid: String,
    row_revision: i64,
    view_revision: i64,
    mapping: Mapping,
    birthday: String,
    raw: Vec<u8>,
    before: policy::Cursor,
    /// The Profile is absent on this device (`availability=2`, M5 slice K3):
    /// the deletion is completed here without a host effect
    /// ([`Store::finish_sync_profile_deletion_followed`]).
    absent: bool,
}
#[cfg(test)]
impl Review {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            owner: Owner::a23_probe(mount),
            handle: sync::Handle::a23_probe(mount),
            local: LocalProfileId::new("Default".into()).unwrap(),
            guid: "a23".into(),
            row_revision: 0,
            view_revision: 0,
            mapping: Mapping {
                remote: ProfileUuid::new("a23".into()).unwrap(),
                revision: 0,
                provenance: 0,
                model_sync: None,
            },
            birthday: String::new(),
            raw: Vec::new(),
            before: policy::Cursor::default(),
            absent: false,
        }
    }
}
impl Review {
    pub fn local(&self) -> &LocalProfileId {
        &self.local
    }
    pub fn guid(&self) -> &str {
        &self.guid
    }
    /// The Profile is absent on this device: no native Profile is there to
    /// observe or delete, and the review is finished with
    /// [`Store::finish_sync_profile_deletion_followed`] (M5 slice K3,
    /// coordinator's decision Q5 of 2026-11-19).
    pub fn absent(&self) -> bool {
        self.absent
    }
}
/// The deletions of native Profiles that a pull left for the host. Durable
/// state, not permission to delete: `issue_profile_deletion` and
/// `begin_sync_profile_deletion` admit each item.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PendingDeletions {
    /// Deletions of this enrollment whose dispatch has no answer, in the order
    /// of their operations. The host is asked what each of them did.
    pub unanswered: Vec<OperationId>,
    /// Profiles of this device that the account deleted and that wait for a
    /// review, in the order of their identities, without those of
    /// `unanswered`.
    pub profiles: Vec<ProfileUuid>,
}
#[derive(Debug)]
pub enum Work {
    Completed(Operation),
    Deferred(Operation),
    Protected(Operation),
    Delete(NativeAttempt),
}
#[derive(Clone)]
pub(super) struct Evidence {
    pub birthday: String,
    pub raw: Vec<u8>,
    pub observation: remote_policy::PolicyEvidence,
    pub outcome: Option<(policy::Cursor, i64, Vec<u8>)>,
}
fn blob(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let bytes = input.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[n..];
    Ok(bytes)
}
impl Evidence {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        for value in [self.birthday.as_bytes(), self.raw.as_slice()] {
            out.extend((value.len() as u64).to_be_bytes());
            out.extend(value);
        }
        self.observation.encode(out);
        out.push(u8::from(self.outcome.is_some()));
        if let Some((cursor, time, raw)) = &self.outcome {
            remote_policy::write_cursor(out, cursor);
            out.extend(time.to_be_bytes());
            out.extend((raw.len() as u64).to_be_bytes());
            out.extend(raw);
        }
    }
    pub(super) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        let birthday = text_field(input)?;
        let raw = blob(input)?;
        let observation = remote_policy::PolicyEvidence::decode(input)?;
        let outcome = match take::<1>(input)?[0] {
            0 => None,
            1 => Some((
                remote_policy::read_cursor(input)?,
                i64::from_be_bytes(take(input)?),
                blob(input)?,
            )),
            _ => return Err(Error::InvalidData),
        };
        Ok(Self {
            birthday,
            raw,
            observation,
            outcome,
        })
    }
    pub(super) fn incoming(&self, remote: &ProfileUuid) -> Result<updates::Entity, Error> {
        let incoming = updates::decode_entity(&self.raw).map_err(|_| Error::InvalidData)?;
        let key = phi_core::sync::prepared::EntityKey {
            kind: phi_core::projection::Kind::Profile,
            identity: remote.as_bytes().to_vec(),
        };
        if self.birthday.is_empty()
            || !incoming.deleted
            || incoming.id.is_empty()
            || incoming.version <= 0
            || incoming.tag != key.tag().map_err(|_| Error::InvalidData)?
            || self.observation.before.id.as_deref() != Some(incoming.id.as_str())
            || self.observation.before.version != incoming.version
            || !self.observation.before.pending_tombstone
            || self.observation.before.pending_delete
            || self.observation.before.deleted.is_some()
            || self.observation.before.purged.is_some()
        {
            return Err(Error::InvalidData);
        }
        Ok(incoming)
    }
    pub(super) fn initial(
        &self,
        remote: &ProfileUuid,
        absent: bool,
    ) -> Result<policy::Plan, Error> {
        let incoming = self.incoming(remote)?;
        policy::tombstone(
            self.observation.before.clone(),
            &incoming.id,
            incoming.version,
            if absent {
                policy::Local::Absent
            } else {
                policy::Local::Present(self.observation.blockers.clone())
            },
            policy::LocalIntent::None,
            self.observation.observed_at,
        )
        .map_err(|_| Error::InvalidData)
    }
}

impl Store<'_, '_> {
    /// The deletions that wait for the host. It reads durable state only and
    /// grants nothing.
    pub fn pending_sync_profile_deletions(
        &self,
        token: MountToken,
    ) -> Result<PendingDeletions, Error> {
        self.ready(token)?;
        let mut pending = PendingDeletions::default();
        let mut waiting = std::collections::BTreeSet::new();
        for r in mapped::records(&self.db)? {
            if r.stage == Stage::Unknown
                && r.e.remote.is_some()
                && mapped::current_epoch(&self.db, &r)?
            {
                let m = r.e.mapping.as_ref().ok_or(Error::InvalidData)?;
                waiting.insert(m.remote.as_bytes().to_vec());
                pending
                    .unanswered
                    .push(OperationId::from_bytes(r.e.operation));
            }
        }
        let mut q = self.db.prepare(
            "SELECT identity FROM entity_cursors WHERE kind=6 AND pending_tombstone<>0 AND local_claim IS NOT NULL ORDER BY identity",
        )?;
        for identity in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            let identity = identity?;
            if !waiting.contains(&identity) {
                pending
                    .profiles
                    .push(ProfileUuid::from_utf8(&identity).map_err(|_| Error::InvalidData)?);
            }
        }
        Ok(pending)
    }
    pub fn begin_sync_profile_deletion(
        &mut self,
        token: MountToken,
        handle: &sync::Handle,
        operation: OperationId,
        profile: ProfileUuid,
        now: u64,
    ) -> Result<Review, Error> {
        self.round_step(|store| {
            store.begin_sync_profile_deletion_step(token, handle, operation, profile, now)
        })
    }
    fn begin_sync_profile_deletion_step(
        &mut self,
        token: MountToken,
        handle: &sync::Handle,
        operation: OperationId,
        profile: ProfileUuid,
        now: u64,
    ) -> Result<Review, Error> {
        self.ready(token)?;
        self.admit_remote_native_deletion(handle)?;
        unused_operation(&self.db, operation)?;
        require_initial_history(&self.db)?;
        let (birthday, raw, before) =
            sync::metadata::tombstones::decision_source(&self.db, &profile)?;
        // An absent Profile (`availability=2`) is reviewed too: its deletion
        // completes here without a host effect (M5 slice K3).
        let (local,guid,row_revision,absent):(String,String,i64,bool)=self.db.query_row("SELECT p.local_id,p.guid,p.revision,p.availability=2 FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id WHERE m.global_uuid=? AND p.availability IN (0,2)",[profile.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?.ok_or(Error::RecoveryRequired)?;
        let mapping = mapped::binding(&self.db, &local)?.ok_or(Error::InvalidData)?;
        let owner = self.deletion_owner(operation, now)?;
        Ok(Review {
            owner,
            handle: handle.clone(),
            local: LocalProfileId::new(local).map_err(|_| Error::InvalidData)?,
            guid,
            row_revision,
            view_revision: header(&self.db)?.0,
            mapping,
            birthday,
            raw,
            before,
            absent,
        })
    }
}

use phi_core::{projection::Kind, sync::prepared::EntityKey};
fn key(profile: &ProfileUuid) -> EntityKey {
    EntityKey {
        kind: Kind::Profile,
        identity: profile.as_bytes().to_vec(),
    }
}
fn outcome_plan(r: &Record) -> Result<policy::Plan, Error> {
    let e = r.e.remote.as_ref().ok_or(Error::InvalidData)?;
    let m = r.e.mapping.as_ref().ok_or(Error::InvalidData)?;
    let initial = e.initial(&m.remote, absence::immediate(r))?;
    if let Some((base, time, raw)) = &e.outcome {
        let incoming = updates::decode_entity(raw).map_err(|_| Error::InvalidData)?;
        if initial.action != policy::Action::Delete
            || !incoming.deleted
            || incoming.id.is_empty()
            || incoming.tag != key(&m.remote).tag().map_err(|_| Error::InvalidData)?
            || incoming.version != base.version
            || base.id.as_deref() != Some(incoming.id.as_str())
            || base.version < initial.cursor.version
            || !base.pending_tombstone
            || base.pending_delete
            || base.deleted.is_some()
            || base.purged.is_some()
            || base.first_deferred != initial.cursor.first_deferred
            || base.defer_rounds != initial.cursor.defer_rounds
            || base.delete_rejections != initial.cursor.delete_rejections
            || base.pending_apply
            || base.pending_projection != initial.cursor.pending_projection
            || base.server != initial.cursor.server
            || base.deleted_before_publish != initial.cursor.deleted_before_publish
        {
            return Err(Error::InvalidData);
        }
        policy::native_result(
            base.clone(),
            match r.stage {
                Stage::Completed => NativeResult::Deleted,
                Stage::Refused => NativeResult::NotDeleted,
                _ => return Err(Error::InvalidData),
            },
            *time,
        )
        .map_err(|_| Error::InvalidData)
    } else {
        Ok(initial)
    }
}
pub(super) fn validate_record(r: &Record) -> Result<(), Error> {
    let Some(e) = &r.e.remote else {
        return if matches!(r.stage, Stage::Deferred | Stage::Protected) {
            Err(Error::InvalidData)
        } else {
            Ok(())
        };
    };
    let m = r.e.mapping.as_ref().ok_or(Error::InvalidData)?;
    let initial = e.initial(&m.remote, absence::immediate(r))?;
    if e.observation.blockers.is_default != (r.e.local == "Default")
        || match r.stage {
            Stage::Deferred => initial.action != policy::Action::Defer || e.outcome.is_some(),
            Stage::Protected => initial.action != policy::Action::Undelete || e.outcome.is_some(),
            Stage::Unknown => initial.action != policy::Action::Delete || e.outcome.is_some(),
            Stage::Completed if absence::immediate(r) => {
                initial.action
                    != (policy::Action::Finalize {
                        cleanup: true,
                        finish_intent: false,
                    })
                    || e.outcome.is_some()
            }
            Stage::Completed | Stage::Refused => {
                initial.action != policy::Action::Delete || e.outcome.is_none()
            }
            _ => true,
        }
    {
        return Err(Error::InvalidData);
    }
    outcome_plan(r)?;
    Ok(())
}
fn apply(db: &Connection, k: &EntityKey, plan: &policy::Plan) -> Result<(), Error> {
    sync::metadata::deletion::put_policy(db, k, &plan.cursor)?;
    if !plan.cursor.server {
        db.execute("UPDATE entity_cursors SET server_payload=NULL,server_provenance=NULL WHERE kind=6 AND identity=?",[&k.identity])?;
    }
    Ok(())
}
pub(super) fn settle(db: &Connection, r: &mut Record, wall: i64) -> Result<(), Error> {
    let m = r.e.mapping.as_ref().ok_or(Error::InvalidData)?;
    let k = key(&m.remote);
    if !absence::immediate(r) {
        let base = sync::metadata::deletion::policy_cursor(db, &k)?;
        let raw = sync::metadata::tombstones::receipt_source(db, &m.remote, &base)?;
        r.e.remote.as_mut().ok_or(Error::InvalidData)?.outcome = Some((base, wall, raw));
    }
    let plan = outcome_plan(r)?;
    apply(db, &k, &plan)?;
    if r.stage == Stage::Completed {
        if db.execute("DELETE FROM profile_mappings WHERE local_id=? AND global_uuid=? AND mapping_revision=? AND provenance=?",params![r.e.local,m.remote.as_bytes(),m.revision,m.provenance])?!=1 {return Err(Error::StaleSession)}
        db.execute("UPDATE entity_cursors SET local_claim=NULL,baseline_local_name=NULL,pending_inbound=NULL,pending_outbound=NULL WHERE kind=6 AND identity=?",[&k.identity])?;
    }
    Ok(())
}
impl Store<'_, '_> {
    pub fn finish_sync_profile_deletion_review(
        &mut self,
        a: Review,
        observation: Observation,
        now: u64,
        wall_ms: i64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| {
            store.finish_sync_profile_deletion_review_step(a, observation, now, wall_ms)
        })
    }
    fn finish_sync_profile_deletion_review_step(
        &mut self,
        a: Review,
        observation: Observation,
        now: u64,
        wall_ms: i64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        // A Profile that is absent here has no native Profile to observe.
        if a.absent {
            self.consume_deletion_owner(&a.owner, now)?;
            return Err(Error::RecoveryRequired);
        }
        let (local, incarnation, blockers, absent) = match observation {
            Observation::Present {
                local,
                incarnation,
                blockers,
            } => (local, incarnation, blockers, None),
            Observation::Absent {
                local,
                guid,
                incarnation,
            } if guid == a.guid && local.as_str() != "Default" => (
                local,
                incarnation,
                NativeBlockers::default(),
                Some(absence::Origin::Initial),
            ),
            _ => {
                self.consume_deletion_owner(&a.owner, now)?;
                self.admit_remote_native_deletion(&a.handle)?;
                return Err(Error::RecoveryRequired);
            }
        };
        self.decide_sync_profile_deletion(a, local, incarnation, blockers, absent, now, wall_ms)
    }

    /// Finishes the review of an account tombstone for a mapped Profile that
    /// is absent on this device (`availability=2`; M5 slice K3, the
    /// coordinator's decision Q5 of 2026-11-19): the deletion completes here
    /// at once, in one transaction, without a host effect, as for a Profile
    /// that the host proves absent. The record's absence origin is
    /// `Followed` and its incarnation is all zero: the proof of absence is the
    /// store's own following of the device's native list, and no physical
    /// Profile was observed. The Profile, its Spaces, Pins, bookmarks, rules
    /// and mapping go, and the tombstone is settled; nothing is published.
    pub fn finish_sync_profile_deletion_followed(
        &mut self,
        a: Review,
        now: u64,
        wall_ms: i64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.finish_sync_profile_deletion_followed_step(a, now, wall_ms))
    }
    fn finish_sync_profile_deletion_followed_step(
        &mut self,
        a: Review,
        now: u64,
        wall_ms: i64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        if !a.absent || a.local.as_str() == "Default" {
            self.consume_deletion_owner(&a.owner, now)?;
            return Err(Error::RecoveryRequired);
        }
        let local = a.local.clone();
        self.decide_sync_profile_deletion(
            a,
            local,
            absence::NO_INCARNATION,
            NativeBlockers::default(),
            Some(absence::Origin::Followed),
            now,
            wall_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_sync_profile_deletion(
        &mut self,
        a: Review,
        local: LocalProfileId,
        incarnation: [u8; 32],
        blockers: NativeBlockers,
        origin: Option<absence::Origin>,
        now: u64,
        wall_ms: i64,
    ) -> Result<Work, Error> {
        self.consume_deletion_owner(&a.owner, now)?;
        self.admit_remote_native_deletion(&a.handle)?;
        let absent = origin.is_some();
        if local != a.local
            || header(&self.db)?.0 != a.view_revision
            || mapped::binding(&self.db, a.local.as_str())?.as_ref() != Some(&a.mapping)
            || sync::metadata::tombstones::decision_source(&self.db, &a.mapping.remote)?
                != (a.birthday.clone(), a.raw.clone(), a.before.clone())
        {
            return Err(Error::StaleSession);
        }
        if origin != Some(absence::Origin::Followed) {
            replacement::validate_native_identity(
                &self.db,
                a.local.as_str(),
                &a.guid,
                incarnation,
            )?;
        }
        let evidence = Evidence {
            birthday: a.birthday,
            raw: a.raw,
            observation: remote_policy::PolicyEvidence {
                before: a.before,
                blockers: remote_policy::blockers(&self.db, a.local.as_str(), blockers)?,
                observed_at: wall_ms,
            },
            outcome: None,
        };
        let plan = evidence.initial(&a.mapping.remote, absent)?;
        let stage = match plan.action {
            policy::Action::Delete => Stage::Unknown,
            policy::Action::Defer => Stage::Deferred,
            policy::Action::Undelete => Stage::Protected,
            policy::Action::Finalize {
                cleanup: true,
                finish_intent: false,
            } if absent => Stage::Completed,
            _ => return Err(Error::InvalidData),
        };
        let k = key(&a.mapping.remote);
        // A deferral that changes nothing keeps the decision that the last
        // review recorded for the same tombstone: a host whose import runs
        // for hours would otherwise add a journal at every round.
        if stage == Stage::Deferred
            && plan.cursor == evidence.observation.before
            && let Some(r) = latest(&self.db, &k)?
            && r.stage == Stage::Deferred
            && r.e.local == a.local.as_str()
            && r.e.mapping.as_ref() == Some(&a.mapping)
            && r.e
                .remote
                .as_ref()
                .is_some_and(|e| e.birthday == evidence.birthday && e.raw == evidence.raw)
            && outcome_plan(&r)?.cursor == plan.cursor
        {
            return Ok(Work::Deferred(r.public()?));
        }
        let (revision, sequence) = header(&self.db)?;
        let revision = revision.checked_add(1).ok_or(Error::Exhausted)?;
        let terminal = stage != Stage::Unknown;
        let (cascade, spaces) = if terminal && stage != Stage::Completed {
            (None, None)
        } else {
            cascade::capture(&self.db, a.local.as_str())?
        };
        let mut r = Record {
            e: super::Evidence {
                store: *self.token.store.as_bytes(),
                operation: *a.owner.operation.as_bytes(),
                local: a.local.as_str().into(),
                guid: a.guid,
                incarnation,
                reservation_revision: revision,
                completed_revision: terminal.then_some(revision),
                completed_sequence: if terminal {
                    Some(sequence.checked_add(1).ok_or(Error::Exhausted)?)
                } else {
                    None
                },
                mapping: Some(a.mapping),
                successor: None,
                remote: Some(evidence),
                cascade,
                spaces,
                absence: origin,
            },
            stage,
            mount: self.token.generation,
            security: self.token.security,
            epoch: sync::read_state(&self.db)?
                .ok_or(Error::InvalidData)?
                .enrollment_epoch,
        };
        if !terminal || stage == Stage::Completed {
            self.withdraw_deleting_profile(&a.local)?;
        }
        if stage == Stage::Completed {
            self.complete_profile_deletion_record(&mut r, wall_ms, Some(a.row_revision))?;
            return Ok(Work::Completed(r.public()?));
        }
        self.commit_lifecycle(|db|{
            unused_operation(db,a.owner.operation)?;
            require_initial_history(db)?;
            if !db.query_row("SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND guid=? AND revision=? AND availability=0)",params![r.e.local,r.e.guid,a.row_revision],|r|r.get::<_,bool>(0))? {return Err(Error::StaleSession)}
            if !terminal {
                db.execute("UPDATE profiles SET availability=1,revision=? WHERE local_id=?",params![revision,r.e.local])?;
            }
            apply(db,&k,&plan)?;
            r.write(db)
        })?;
        match stage {
            Stage::Deferred => Ok(Work::Deferred(r.public()?)),
            Stage::Protected => Ok(Work::Protected(r.public()?)),
            _ => Ok(Work::Delete(NativeAttempt {
                owner: self.deletion_owner(a.owner.operation, now)?,
                request: r.public()?.request,
                lookup: false,
            })),
        }
    }
}

fn latest(db: &Connection, k: &EntityKey) -> Result<Option<Record>, Error> {
    if k.kind != Kind::Profile {
        return Ok(None);
    }
    let mut q=db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=13 ORDER BY expected_revision DESC,operation_uuid")?;
    for id in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let r = read(
            db,
            OperationId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        if r.e.remote.is_some()
            && r.e
                .mapping
                .as_ref()
                .is_some_and(|m| m.remote.as_bytes() == k.identity)
            && mapped::current_epoch(db, &r)?
            && r.e.successor.is_none()
        {
            return Ok(Some(r));
        }
    }
    Ok(None)
}
/// A decision to retain a Profile clears its payload baseline, never its server
/// association. This receipt is the explicit authority for versioned undelete.
pub(in crate::data) fn protected(db: &Connection, k: &EntityKey) -> Result<bool, Error> {
    let Some(r) = latest(db, k)? else {
        return Ok(false);
    };
    let p = outcome_plan(&r)?;
    if p.action != policy::Action::Undelete {
        return Ok(false);
    }
    let c = sync::metadata::deletion::policy_cursor(db, k)?;
    Ok(c.id == p.cursor.id
        && c.version == p.cursor.version
        && !c.server
        && !c.pending_tombstone
        && !c.pending_delete
        && c.deleted.is_none()
        && c.purged.is_none())
}
/// Counter/time fields are accepted only with a surviving current-epoch decision
/// receipt. Newer live evidence resets refusal rounds but preserves defer time.
pub(in crate::data) fn validate_cursor(db: &Connection, k: &EntityKey) -> Result<(), Error> {
    if k.kind != Kind::Profile {
        return Ok(());
    }
    let c = sync::metadata::deletion::policy_cursor(db, k)?;
    let Some(r) = latest(db, k)? else {
        return if c.first_deferred.is_none() && c.defer_rounds == 0 {
            Ok(())
        } else {
            Err(Error::InvalidData)
        };
    };
    let p = outcome_plan(&r)?.cursor;
    // A newer explicit local deletion has its own terminal lifecycle proof.
    if disposition(db, &k.identity)?.is_some_and(|d| {
        !d.remote
            && d.completed
            && d.revision > r.e.completed_revision.unwrap_or(r.e.reservation_revision)
    }) {
        return if c.first_deferred.is_none() && c.defer_rounds == 0 {
            Ok(())
        } else {
            Err(Error::InvalidData)
        };
    }
    let newer_live = if c.version > p.version {
        let tag = k.tag().map_err(|_| Error::InvalidData)?;
        db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND server_version>? AND server_version<=? AND reason=3 AND disposition IN (1,2,4,6))",params![tag,p.version,c.version],|r|r.get::<_,bool>(0))?
            || sync::journal::has_accepted_version(db,k,c.version)?
    } else {
        false
    };
    if (c.version < p.version
        && !(c.version == 0 && c.id.is_none() && c.first_deferred.is_none() && c.defer_rounds == 0))
        || c.first_deferred != p.first_deferred
        || c.defer_rounds != if newer_live { 0 } else { p.defer_rounds }
        || c.defer_rounds >= policy::NATIVE_REFUSAL_LIMIT
        || (c.deleted.is_some() || c.purged.is_some())
            && (c.first_deferred.is_some() || c.defer_rounds != 0)
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(in crate::data) fn retry_tags(
    db: &Connection,
) -> Result<std::collections::BTreeSet<String>, Error> {
    let mut tags = std::collections::BTreeSet::new();
    let mut q = db.prepare("SELECT identity FROM entity_cursors WHERE kind=6")?;
    for id in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let k = EntityKey {
            kind: Kind::Profile,
            identity: id?,
        };
        if latest(db, &k)?.is_some_and(|r| r.stage == Stage::Refused)
            && disposition(db, &k.identity)?.is_none()
        {
            tags.insert(k.tag().map_err(|_| Error::InvalidData)?);
        }
    }
    Ok(tags)
}

pub(super) fn validate_history(db: &Connection, r: &Record) -> Result<(), Error> {
    let Some(e) = &r.e.remote else { return Ok(()) };
    if !mapped::current_epoch(db, r)? {
        return Ok(());
    }
    let profile = &r.e.mapping.as_ref().ok_or(Error::InvalidData)?.remote;
    for raw in std::iter::once(&e.raw).chain(e.outcome.as_ref().map(|(_, _, raw)| raw)) {
        let incoming = updates::decode_entity(raw).map_err(|_| Error::InvalidData)?;
        let stored:Option<(String,Vec<u8>)>=db.query_row("SELECT birthday,envelope FROM unreadable_arrivals WHERE tag_hash=? AND server_version=?",params![incoming.tag,incoming.version],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let Some((birthday, envelope)) = stored else {
            return Err(Error::InvalidData);
        };
        if birthday != e.birthday
            || !sync::arrivals::decode(&envelope)?
                .iter()
                .any(|entry| entry.raw == *raw)
            || incoming.tag != key(profile).tag().map_err(|_| Error::InvalidData)?
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
