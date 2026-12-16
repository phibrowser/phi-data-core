//! Native creation is dispatched at most once. Only an exact durable host
//! receipt can resolve an uncertain dispatch; name matching is never identity.
use super::*;
use crate::data::{pairing_review::NativeProfile, registration::DeviceAuthorization};
use std::sync::Arc;

const MAGIC: &[u8] = b"phi-pairing-native-profile-v1\0";
const IDENTITY_MAGIC: &[u8] = b"phi-pairing-native-profile-v2\0";
#[path = "data_pairing_native_proof.rs"]
mod proof;
pub(in crate::data) use proof::{bind_materialization, materialized_incarnation};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    Prepared = 1,
    Pending = 2,
    Created = 3,
    NotCreated = 4,
}
/// A durable record, not an execution capability. Created records only native
/// provenance; it does not map a Profile or admit Chromium keys/publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Effect {
    pub store: StoreId,
    pub effect: EffectId,
    pub parent: OperationId,
    pub ordinal: usize,
    pub remote: ProfileUuid,
    pub display_name: String,
    pub stage: Stage,
    pub local: Option<LocalProfileId>,
    /// Stable physical identity from the original durable native receipt.
    pub incarnation: Option<[u8; 32]>,
}
/// Complete native inventory and ordered answers to the captured candidate
/// queries, including nonassignable Profiles and supplied reservations. A
/// failed query is never an all-available result.
pub struct Names {
    pub native: Vec<NativeProfile>,
    pub unavailable: Vec<bool>,
}
#[derive(Debug)]
pub struct NamesAttempt {
    started: std::time::Instant,
    mount: MountToken,
    parent: OperationId,
    ordinal: usize,
    effect: EffectId,
    nonce: Arc<()>,
    candidates: Vec<String>,
    reserved: Vec<String>,
}
impl NamesAttempt {
    #[cfg(test)]
    pub(in crate::data) fn expire_for_test(&mut self) {
        self.started = std::time::Instant::now() - std::time::Duration::from_secs(121);
    }
    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }
    pub fn reserved_names(&self) -> &[String] {
        &self.reserved
    }
}
#[derive(Debug)]
pub struct Attempt {
    mount: MountToken,
    nonce: Arc<()>,
    request: Effect,
    authorization: Option<DeviceAuthorization>,
}
impl Attempt {
    /// Execute only for this request's original account/store and effect ID.
    /// Lookup attempts never authorize a create, rename or mapping write.
    pub fn request(&self) -> &Effect {
        &self.request
    }
    pub fn is_lookup(&self) -> bool {
        self.authorization.is_none()
    }
}
pub enum Outcome {
    /// Current native identity with exact persisted (store, effect) provenance,
    /// never a name/count guess. A historic receipt for a missing/replaced
    /// native object is Unresolved, not a fresh Created observation.
    Created(LocalProfileId),
    CreatedIncarnation {
        local: LocalProfileId,
        incarnation: [u8; 32],
    },
    /// Terminal durable refusal, including a barrier against queued/late work.
    /// An empty inventory or missing receipt alone cannot establish this.
    NotCreated,
    Unresolved,
}
pub(super) struct Record {
    pub(super) effect: Effect,
    mount: i64,
    security: i64,
    epoch: i64,
    reservation: Option<i64>,
    materialized: Option<proof::Materialization>,
}
impl Record {
    fn enriched(&self) -> bool {
        self.reservation.is_some()
            || self.effect.incarnation.is_some()
            || self.materialized.is_some()
    }
    fn body(&self) -> Vec<u8> {
        let mut b = if self.enriched() {
            IDENTITY_MAGIC
        } else {
            MAGIC
        }
        .to_vec();
        b.extend_from_slice(&(self.effect.ordinal as u64).to_be_bytes());
        put(&mut b, &self.effect.display_name);
        if self.enriched() {
            b.extend(self.reservation.unwrap_or(0).to_be_bytes());
            proof::encode(&mut b, self.materialized.as_ref());
        }
        b
    }
    fn response(&self) -> Option<Vec<u8>> {
        match self.effect.stage {
            Stage::Created => {
                let mut b = vec![if self.effect.incarnation.is_some() {
                    2
                } else {
                    1
                }];
                put(&mut b, self.effect.local.as_ref()?.as_str());
                if let Some(identity) = self.effect.incarnation {
                    b.extend(identity);
                }
                Some(b)
            }
            Stage::NotCreated => Some(vec![0]),
            _ => None,
        }
    }
    fn digest(&self, body: &[u8], response: Option<&[u8]>) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(if self.enriched() {
            b"phi-pairing-native-profile-record-v2\0"
        } else {
            b"phi-pairing-native-profile-record-v1\0"
        });
        h.update(self.effect.store.as_bytes());
        h.update(self.effect.effect.as_bytes());
        h.update(self.effect.parent.as_bytes());
        h.update((self.effect.remote.as_bytes().len() as u64).to_be_bytes());
        h.update(self.effect.remote.as_bytes());
        for n in [
            self.mount,
            self.security,
            self.epoch,
            self.effect.stage as i64,
        ] {
            h.update(n.to_be_bytes());
        }
        h.update(body);
        h.update([u8::from(response.is_some())]);
        if let Some(b) = response {
            h.update(b);
        }
        h.finalize().into()
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let mut request = self.body();
        let response = self.response();
        if request.len() > MAX_BYTES - 32 || response.as_ref().is_some_and(|b| b.len() > MAX_BYTES)
        {
            return Err(Error::InvalidData);
        }
        request.extend_from_slice(&self.digest(&request, response.as_deref()));
        db.execute("INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,stage,request,reconciliation_policy,attempt_count,response) VALUES(?,?,1,1,?,?,?,?,?,?,1,?,?) ON CONFLICT(effect_uuid) DO UPDATE SET mount_generation=excluded.mount_generation,stage=excluded.stage,request=excluded.request,attempt_count=excluded.attempt_count,response=excluded.response",params![self.effect.effect.as_bytes().as_slice(),self.effect.parent.as_bytes().as_slice(),self.effect.remote.as_bytes(),self.mount,self.security,self.epoch,self.effect.stage as i64,request,i64::from(self.effect.stage!=Stage::Prepared),response])?;
        Ok(())
    }
}
fn whitespace(c: char) -> bool {
    matches!(c,'\u{9}'..='\u{d}'|'\u{20}'|'\u{85}'|'\u{a0}'|'\u{1680}'|'\u{2000}'..='\u{200b}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}')
}
/// Whether nothing is left of a Profile name once the creation of a native
/// Profile has trimmed it. Such a name needs a fallback name.
pub fn blank_name(raw: &str) -> bool {
    raw.chars().all(whitespace)
}
/// Exact native creation/rename trimming; never rewrite the account name.
pub(in crate::data) fn trimmed_name(raw: &str) -> &str {
    raw.trim_matches(whitespace)
}
pub(in crate::data) fn name_candidates(
    raw: &str,
    fallback: &str,
    effect: EffectId,
) -> Result<Vec<String>, Error> {
    if fallback.chars().all(whitespace) || raw.len().saturating_add(fallback.len()) > MAX_BYTES / 64
    {
        return Err(Error::InvalidData);
    }
    let base = if raw.chars().all(whitespace) {
        fallback
    } else {
        raw
    };
    let mut names = vec![base.to_owned()];
    names.extend((2..=50).map(|n| format!("{base} ({n})")));
    names.push(format!(
        "{base} ({:02X}{:02X})",
        effect.as_bytes()[0],
        effect.as_bytes()[1]
    ));
    Ok(names)
}
pub(in crate::data) fn select_name(
    candidates: &[String],
    unavailable: &[bool],
) -> Result<String, Error> {
    if candidates.len() != unavailable.len() {
        return Err(Error::InvalidData);
    }
    candidates
        .iter()
        .zip(unavailable)
        .find(|(_, busy)| !**busy)
        .map(|(name, _)| trimmed_name(name).to_owned())
        .ok_or(Error::Busy)
}
fn reserved_names(db: &Connection, parent: OperationId) -> Result<Vec<String>, Error> {
    Ok(all_records(db)?
        .into_iter()
        .filter(|r| r.effect.parent == parent && r.effect.stage != Stage::NotCreated)
        .map(|r| r.effect.display_name)
        .collect())
}
fn check_reserved_identity(
    db: &Connection,
    record: &Record,
    local: &LocalProfileId,
    identity: Option<[u8; 32]>,
) -> Result<(), Error> {
    if crate::data::profile_creation::unmaterialized(db)?
        .iter()
        .any(|id| phi_core::text::content_equal(id.as_str(), local.as_str()))
    {
        return Err(Error::InvalidData);
    }
    if profile_deletion::reserved_local_ids(db)?
        .iter()
        .any(|id| phi_core::text::content_equal(id, local.as_str()))
    {
        let (Some(identity), Some(revision)) = (identity, record.reservation) else {
            return Err(Error::InvalidData);
        };
        if !profile_deletion::allows_native_creation(
            db,
            local,
            &record.effect.remote,
            revision,
            identity,
        )? {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
impl Store<'_, '_> {
    fn native_parent(
        &self,
        token: MountToken,
        parent: OperationId,
        ordinal: usize,
    ) -> Result<Operation, Error> {
        self.pairing_key_writable(token, parent)?;
        let op = read(&self.db, parent)?
            .ok_or(Error::RecoveryRequired)?
            .public;
        let step = op
            .profile_step(ordinal)
            .filter(|s| s.native_effect.is_some())
            .ok_or(Error::InvalidData)?;
        let lease = self
            .pairing_session
            .lease
            .as_ref()
            .ok_or(Error::RecoveryRequired)?;
        self.key_open_journal(token, step.key_operation, lease.guard.authorization())?;
        Ok(op)
    }
    fn take_native_handle(
        &mut self,
        token: MountToken,
        effect: EffectId,
        nonce: &Arc<()>,
    ) -> Result<(), Error> {
        self.review_owner(token)?;
        if !self
            .pairing_session
            .native_handles
            .get(&effect)
            .is_some_and(|n| Arc::ptr_eq(n, nonce))
        {
            return Err(Error::StaleSession);
        }
        // Retire before fallible control reads or any save. Retry uses a fresh
        // read-only lookup, never a replay of this completion.
        self.pairing_session.native_handles.remove(&effect);
        self.ready(token)
    }
    pub fn issue_pairing_profile_names(
        &mut self,
        token: MountToken,
        parent: OperationId,
        ordinal: usize,
        localized_fallback: &str,
    ) -> Result<NamesAttempt, Error> {
        self.a23_dispatch_guard()?;
        let op = self.native_parent(token, parent, ordinal)?;
        let effect = op
            .profile_step(ordinal)
            .and_then(|s| s.native_effect)
            .ok_or(Error::InvalidData)?;
        if read_record(&self.db, effect)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        let profiles::Decision::CreateLocal { name, .. } = &op.profiles[ordinal] else {
            return Err(Error::InvalidData);
        };
        let candidates = name_candidates(name, localized_fallback, effect)?;
        let reserved = reserved_names(&self.db, parent)?;
        let nonce = Arc::new(());
        self.pairing_session
            .native_handles
            .insert(effect, nonce.clone());
        Ok(NamesAttempt {
            started: std::time::Instant::now(),
            mount: token,
            parent,
            ordinal,
            effect,
            nonce,
            candidates,
            reserved,
        })
    }
    pub fn finish_pairing_profile_names(
        &mut self,
        attempt: NamesAttempt,
        names: Names,
    ) -> Result<Effect, Error> {
        self.take_native_handle(attempt.mount, attempt.effect, &attempt.nonce)?;
        if attempt.started.elapsed() >= std::time::Duration::from_secs(120) {
            return Err(Error::PairingReview(
                pairing_review::Refusal::FreshPreviewRequired,
            ));
        }
        let op = self.native_parent(attempt.mount, attempt.parent, attempt.ordinal)?;
        let lease = self
            .pairing_session
            .lease
            .as_ref()
            .ok_or(Error::RecoveryRequired)?;
        if crate::data::profile_reconcile::account_view(&self.db, &names.native)?.as_deref()
            != Some(lease.guard.native())
            || attempt.reserved != reserved_names(&self.db, attempt.parent)?
        {
            return Err(Error::PairingReview(
                pairing_review::Refusal::InventoryMismatch,
            ));
        }
        let profiles::Decision::CreateLocal { remote, .. } = &op.profiles[attempt.ordinal] else {
            return Err(Error::InvalidData);
        };
        if read_record(&self.db, attempt.effect)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        let record = Record {
            effect: Effect {
                store: attempt.mount.store,
                effect: attempt.effect,
                parent: attempt.parent,
                ordinal: attempt.ordinal,
                remote: remote.clone(),
                display_name: select_name(&attempt.candidates, &names.unavailable)?,
                stage: Stage::Prepared,
                local: None,
                incarnation: None,
            },
            mount: attempt.mount.generation,
            security: attempt.mount.security,
            epoch: op.enrollment_epoch,
            reservation: Some(header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?),
            materialized: None,
        };
        self.commit_lifecycle(|db| record.write(db))?;
        Ok(record.effect)
    }
    /// Persist the one dispatch before returning. Pending is never reissued,
    /// including after a lost acknowledgement or a process restart.
    pub fn issue_pairing_profile_create(
        &mut self,
        token: MountToken,
        effect: EffectId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let mut record = read_record(&self.db, effect)?.ok_or(Error::RecoveryRequired)?;
        if record.effect.stage != Stage::Prepared {
            return Err(Error::RecoveryRequired);
        }
        self.native_parent(token, record.effect.parent, record.effect.ordinal)?;
        let authorization = self
            .pairing_session
            .lease
            .as_ref()
            .ok_or(Error::RecoveryRequired)?
            .guard
            .authorization()
            .clone();
        record.effect.stage = Stage::Pending;
        record.mount = token.generation;
        self.pairing_session.native_handles.remove(&effect);
        self.commit_lifecycle(|db| record.write(db))?;
        let nonce = Arc::new(());
        self.pairing_session
            .native_handles
            .insert(effect, nonce.clone());
        Ok(Attempt {
            mount: token,
            nonce,
            request: record.effect,
            authorization: Some(authorization),
        })
    }
    /// Reconciliation is allowed after cancellation/remount. It cannot create,
    /// rename or delete Profiles. The adapter may seal a never-created operation
    /// against delayed dispatch before returning terminal NotCreated.
    pub fn issue_pairing_profile_lookup(
        &mut self,
        token: MountToken,
        effect: EffectId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.review_owner(token)?;
        self.pairing_session.native_handles.remove(&effect);
        self.pairing_session.native_receipts.remove(&effect);
        self.ready(token)?;
        let record = read_record(&self.db, effect)?.ok_or(Error::RecoveryRequired)?;
        if record.effect.stage == Stage::Prepared {
            return Err(Error::RecoveryRequired);
        }
        let nonce = Arc::new(());
        self.pairing_session
            .native_handles
            .insert(effect, nonce.clone());
        Ok(Attempt {
            mount: token,
            nonce,
            request: record.effect,
            authorization: None,
        })
    }
    pub fn finish_pairing_profile_effect(
        &mut self,
        attempt: Attempt,
        outcome: Outcome,
    ) -> Result<Effect, Error> {
        self.take_native_handle(attempt.mount, attempt.request.effect, &attempt.nonce)?;
        if let Some(proof) = &attempt.authorization {
            self.key_authorization_context(attempt.mount, proof)?;
        }
        let mut record =
            read_record(&self.db, attempt.request.effect)?.ok_or(Error::RecoveryRequired)?;
        if record.effect != attempt.request {
            return Err(Error::StaleSession);
        }
        let (stage, local, incarnation) = match outcome {
            Outcome::CreatedIncarnation { local, incarnation } => {
                (Stage::Created, Some(local), Some(incarnation))
            }
            Outcome::Unresolved => return Ok(record.effect),
            Outcome::NotCreated => (Stage::NotCreated, None, None),
            Outcome::Created(local) => (Stage::Created, Some(local), None),
        };
        if record.effect.stage != Stage::Pending {
            return if record.effect.stage == stage
                && record.effect.local == local
                && record.effect.incarnation == incarnation
            {
                if stage == Stage::Created {
                    self.pairing_session
                        .native_receipts
                        .insert(record.effect.effect);
                }
                Ok(record.effect)
            } else {
                Err(Error::InvalidData)
            };
        }
        if let Some(local) = &local {
            check_reserved_identity(&self.db, &record, local, incarnation)?;
            let parent = read(&self.db, record.effect.parent)?
                .ok_or(Error::InvalidData)?
                .public;
            if local.as_str() == "Default"
                || parent.profiles.iter().any(|d| match d {
                    profiles::Decision::Adopt { local: id, .. }
                    | profiles::Decision::RegisterNew { local: id, .. } => {
                        phi_core::text::content_equal(id.as_str(), local.as_str())
                    }
                    _ => false,
                })
                || self
                    .db
                    .prepare("SELECT local_id FROM profiles")?
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?
                    .iter()
                    .any(|id| phi_core::text::content_equal(id, local.as_str()))
            {
                return Err(Error::InvalidData);
            }
            for other in all_records(&self.db)? {
                if other
                    .effect
                    .local
                    .as_ref()
                    .is_some_and(|id| phi_core::text::content_equal(id.as_str(), local.as_str()))
                    && (other.effect.local.as_ref() != Some(local)
                        || !proof::was_materialized(&self.db, &other)?)
                {
                    return Err(Error::InvalidData);
                }
            }
        }
        record.effect.stage = stage;
        record.effect.local = local;
        record.effect.incarnation = incarnation;
        self.commit_lifecycle_checked(|db| record.write(db), sync::profiles::claims::validate)?;
        if stage == Stage::Created {
            self.pairing_session
                .native_receipts
                .insert(record.effect.effect);
            // The answer to a dispatch, not to a lookup. A new review retires
            // the attempt, so the lease is the one that dispatched it.
            if attempt.authorization.is_some()
                && let Some(lease) = self
                    .pairing_session
                    .lease
                    .as_mut()
                    .filter(|lease| lease.parent == record.effect.parent)
            {
                lease.made.push(record.effect.clone());
            }
        }
        Ok(record.effect)
    }
    /// The native creations of this store's pairings that are still open:
    /// first those that were dispatched and have no answer, then those that
    /// made a Profile which the model does not hold yet. A creation of a
    /// cancelled pairing is among them, and one that ended without a Profile
    /// is not. A setup asks the host about the first kind before it reviews,
    /// and proves the second kind before it prepares keys. It reads durable
    /// state only and grants nothing.
    pub fn open_pairing_profiles(&self, token: MountToken) -> Result<Vec<Effect>, Error> {
        self.ready(token)?;
        let mut open: Vec<Effect> = all_records(&self.db)?
            .into_iter()
            .map(|record| record.effect)
            .filter(|effect| effect.stage == Stage::Pending)
            .collect();
        open.extend(unmaterialized(&self.db)?);
        Ok(open)
    }
    pub fn inspect_pairing_profile(
        &self,
        token: MountToken,
        effect: EffectId,
    ) -> Result<Option<Effect>, Error> {
        self.ready(token)?;
        Ok(read_record(&self.db, effect)?.map(|r| r.effect))
    }
    pub(in crate::data) fn validate_pairing_native_receipts(
        &self,
        token: MountToken,
        guard: &pairing_review::Guard,
    ) -> Result<(), Error> {
        self.ready(token)?;
        if unmaterialized(&self.db)? != guard.creations {
            return Err(Error::PairingReview(pairing_review::Refusal::Changed));
        }
        for creation in &guard.creations {
            if guard
                .native()
                .iter()
                .any(|p| Some(&p.id) == creation.local.as_ref())
                && !self
                    .pairing_session
                    .native_receipts
                    .contains(&creation.effect)
            {
                return Err(Error::RecoveryRequired);
            }
        }
        Ok(())
    }
}
/// Only owner-read, validated receipts can augment a native inventory before
/// final metadata insertion. Existing/unavailable stored rows are not bypassed.
/// Whether a creation of the pairing was dispatched and has no answer: the
/// native Profile that it made, if any, is not known yet
/// (`data_profile_reconcile.rs`).
pub(in crate::data) fn dispatch_unresolved(db: &Connection) -> Result<bool, Error> {
    Ok(all_records(db)?
        .iter()
        .any(|record| record.effect.stage == Stage::Pending))
}
pub(in crate::data) fn unmaterialized(db: &Connection) -> Result<Vec<Effect>, Error> {
    let mut out = Vec::new();
    let mut ids = BTreeSet::new();
    for record in all_records(db)? {
        if record.effect.stage != Stage::Created {
            continue;
        }
        if proof::was_materialized(db, &record)? {
            continue;
        }
        let id = record.effect.local.as_ref().ok_or(Error::InvalidData)?;
        if !ids.insert(id.clone()) {
            return Err(Error::InvalidData);
        }
        if !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=?)",
            [id.as_str()],
            |r| r.get::<_, bool>(0),
        )? {
            out.push(record.effect);
        }
    }
    Ok(out)
}
pub(super) fn read_record(db: &Connection, effect: EffectId) -> Result<Option<Record>, Error> {
    let mut stmt=db.prepare("SELECT operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response FROM host_effects WHERE effect_uuid=?")?;
    let mut rows = stmt.query([effect.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, i64>(1)? != 1 || row.get::<_, i64>(2)? != 1 || row.get::<_, i64>(11)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let parent: Vec<u8> = row.get(0)?;
    let parent = read(
        db,
        OperationId::from_bytes(parent.try_into().map_err(|_| Error::InvalidData)?),
    )?
    .ok_or(Error::InvalidData)?;
    if !matches!(
        parent.public.phase,
        Phase::KeysPrepared | Phase::KeysCancelled | Phase::Completed
    ) {
        return Err(Error::InvalidData);
    }
    let stage = match row.get::<_, i64>(9)? {
        1 => Stage::Prepared,
        2 => Stage::Pending,
        3 => Stage::Created,
        4 => Stage::NotCreated,
        _ => return Err(Error::UnsupportedState),
    };
    let request: Vec<u8> = row.get(10)?;
    if request.len() > MAX_BYTES || request.len() < 32 {
        return Err(Error::InvalidData);
    }
    let (body, digest) = request.split_at(request.len() - 32);
    let enriched = body.starts_with(IDENTITY_MAGIC);
    let mut bytes = body
        .strip_prefix(if enriched { IDENTITY_MAGIC } else { MAGIC })
        .ok_or(Error::InvalidData)?;
    let ordinal =
        usize::try_from(u64::from_be_bytes(take(&mut bytes)?)).map_err(|_| Error::InvalidData)?;
    let display_name = string(&mut bytes)?;
    let (reservation, materialized) = if enriched {
        let revision = i64::from_be_bytes(take(&mut bytes)?);
        if revision < 0 || revision > header(db)?.0 {
            return Err(Error::InvalidData);
        }
        (
            (revision != 0).then_some(revision),
            proof::decode(&mut bytes)?,
        )
    } else {
        (None, None)
    };
    let step = parent
        .public
        .profile_step(ordinal)
        .ok_or(Error::InvalidData)?;
    let response: Option<Vec<u8>> = row.get(13)?;
    let mut incarnation = None;
    let local = match (&stage, response.as_deref()) {
        (Stage::Created, Some(response)) if response.len() <= MAX_BYTES => {
            let tag = *response.first().ok_or(Error::InvalidData)?;
            if tag != 1 && !(enriched && tag == 2) {
                return Err(Error::InvalidData);
            }
            let mut b = &response[1..];
            let local = LocalProfileId::new(string(&mut b)?).map_err(|_| Error::InvalidData)?;
            if tag == 2 {
                incarnation = Some(take(&mut b)?);
            }
            if !b.is_empty() || local.as_str() == "Default" {
                return Err(Error::InvalidData);
            }
            Some(local)
        }
        (Stage::NotCreated, Some([0])) | (Stage::Prepared | Stage::Pending, None) => None,
        _ => return Err(Error::InvalidData),
    };
    let record = Record {
        effect: Effect {
            store: parent.public.store,
            effect,
            parent: parent.public.operation,
            ordinal,
            remote: step.remote,
            display_name,
            stage,
            local,
            incarnation,
        },
        mount: row.get(4)?,
        security: row.get(5)?,
        epoch: row.get(6)?,
        reservation,
        materialized,
    };
    if !bytes.is_empty()
        || step.native_effect != Some(effect)
        || record.effect.display_name.chars().all(whitespace)
        || row.get::<_, Vec<u8>>(3)? != record.effect.remote.as_bytes()
        || record.security != parent.security
        || record.epoch != parent.public.enrollment_epoch
        || record.mount < 0
        || row.get::<_, Option<i64>>(7)?.is_some()
        || row.get::<_, Option<i64>>(8)?.is_some()
        || row.get::<_, i64>(12)? != i64::from(stage != Stage::Prepared)
        || digest != record.digest(body, response.as_deref())
        || body != record.body()
    {
        return Err(Error::InvalidData);
    }
    proof::validate_materialization(db, &record)?;
    if record.effect.local.as_ref().is_some_and(|id| {
        parent.public.profiles.iter().any(|d| match d {
            profiles::Decision::Adopt { local, .. }
            | profiles::Decision::RegisterNew { local, .. } => local == id,
            _ => false,
        })
    }) {
        return Err(Error::InvalidData);
    }
    Ok(Some(record))
}
fn all_records(db: &Connection) -> Result<Vec<Record>, Error> {
    let mut stmt =
        db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=1 ORDER BY effect_uuid")?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    ids.into_iter()
        .map(|id| {
            read_record(
                db,
                EffectId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
            )?
            .ok_or(Error::InvalidData)
        })
        .collect()
}
pub(in crate::data) fn known_incarnations(
    db: &Connection,
) -> Result<Vec<(EffectId, LocalProfileId, [u8; 32])>, Error> {
    Ok(all_records(db)?
        .into_iter()
        .filter_map(|r| Some((r.effect.effect, r.effect.local?, r.effect.incarnation?)))
        .collect())
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let mut locals = Vec::new();
    let model_ids = db
        .prepare("SELECT local_id FROM profiles")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for record in all_records(db)? {
        if record.security != security {
            return Err(Error::RecoveryRequired);
        }
        if proof::was_materialized(db, &record)? {
            continue;
        }
        if let Some(local) = &record.effect.local {
            check_reserved_identity(db, &record, local, record.effect.incarnation)?;
            if model_ids
                .iter()
                .any(|id| phi_core::text::content_equal(id, local.as_str()))
            {
                return Err(Error::InvalidData);
            }
            locals.push(local.as_str().to_owned());
        }
    }
    locals.extend(
        crate::data::profile_creation::unmaterialized(db)?
            .into_iter()
            .map(|id| id.as_str().to_owned()),
    );
    locals.sort_by(|a, b| phi_core::text::source_order(a, b));
    if locals
        .windows(2)
        .any(|pair| phi_core::text::content_equal(&pair[0], &pair[1]))
    {
        return Err(Error::InvalidData);
    }
    sync::profiles::claims::native::validate_incarnations(db)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_reference_name_selection_and_restart_duplication_are_frozen() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../compatibility/profile-creation.json"))
                .unwrap();
        for row in fixture["cases"].as_array().unwrap() {
            if row["mode"] == "restart" {
                assert_eq!(row["creates"].as_array().unwrap().len(), 2);
            }
            if row["mode"] == "retry" {
                assert_eq!(row["creates"].as_array().unwrap().len(), 1);
            }
        }
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../compatibility/profile-names.json"))
                .unwrap();
        for row in fixture["names"].as_array().unwrap() {
            let candidates = name_candidates(
                row["raw"].as_str().unwrap(),
                "Profile",
                EffectId::from_bytes([0xAF; 16]),
            )
            .unwrap();
            // Original uniqueDisplayName queried and rejected every preceding
            // candidate before returning this exact selected value. No Rust
            // Unicode comparator supplies the native availability evidence.
            let selected = candidates
                .iter()
                .position(|n| n == row["selected"].as_str().unwrap())
                .unwrap();
            let mut unavailable = vec![true; candidates.len()];
            unavailable[selected] = false;
            assert_eq!(
                select_name(&candidates, &unavailable).unwrap(),
                row["created"].as_str().unwrap()
            );
        }
        let candidates =
            name_candidates("Account", "Profile", EffectId::from_bytes([0xAF; 16])).unwrap();
        let mut unavailable = vec![true; candidates.len()];
        assert!(matches!(
            select_name(&candidates, &unavailable),
            Err(Error::Busy)
        ));
        *unavailable.last_mut().unwrap() = false;
        assert_eq!(
            select_name(&candidates, &unavailable).unwrap(),
            "Account (AFAF)"
        );
        assert!(name_candidates("", " ", EffectId::from_bytes([1; 16])).is_err());
    }

    #[test]
    fn a_blank_name_is_one_that_the_candidates_replace_by_the_fallback() {
        let effect = EffectId::from_bytes([1; 16]);
        for (name, blank) in [
            ("", true),
            (" ", true),
            ("\t\u{3000}\u{a0}", true),
            // The creation trims a zero width space, which is no white space
            // of Unicode.
            ("\u{200b}", true),
            ("Work", false),
            (" Work ", false),
            // Neither of these is trimmed.
            ("\u{feff}", false),
            ("\u{180e}", false),
        ] {
            assert_eq!(blank_name(name), blank, "{name:?}");
            // A blank name is named by the fallback, and no blank name is a
            // fallback; any other name is its own first candidate.
            let candidates = name_candidates(name, "Profile", effect).unwrap();
            assert_eq!(candidates[0] == "Profile", blank, "{name:?}");
            assert_eq!(
                name_candidates("Work", name, effect).is_err(),
                blank,
                "{name:?}"
            );
        }
    }
}
