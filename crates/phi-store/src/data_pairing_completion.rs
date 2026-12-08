//! Final setup transaction. Completion is durable history, never live authority.
use super::*;
use phi_core::{ids::generate_local_profile_guid, keys::DevicePrivateKey};
use spaces::mappings::{Action, Binding, Provenance, State};
use std::collections::BTreeMap;

const TOKEN_MAGIC: &[u8] = b"phi-pairing-enrollment-v1\0";
const ADOPTED: i64 = 1;
const MINTED: i64 = 2;

/// A completed pairing, or an imported enrollment that is not inactive (kind
/// 41, M6-4: it stands in for the pairing, the coordinator's ruling R1),
/// that no completed local retirement superseded: setup, joining and
/// rotation are refused over it.
pub(in crate::data) fn require_unpaired(db: &Connection) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals p WHERE ((kind=7 AND stage=5) OR (kind=41 AND stage NOT IN (9,100))) AND NOT EXISTS(SELECT 1 FROM lifecycle_journals c WHERE c.kind=10 AND c.stage IN (7,8,9,10,11) AND c.enrollment_epoch>=p.enrollment_epoch))",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}

fn replay_token(db: &Connection, parent: &Operation) -> Result<Vec<u8>, Error> {
    let device: Vec<u8> = db.query_row(
        "SELECT public_key_identity FROM lifecycle_journals WHERE operation_uuid=? AND kind IN (2,4,8)",
        [parent.registration.as_bytes().as_slice()], |r| r.get(0),
    )?;
    if device.len() != 32 {
        return Err(Error::InvalidData);
    }
    let mut bytes = TOKEN_MAGIC.to_vec();
    bytes.extend_from_slice(parent.operation.as_bytes());
    bytes.extend(device);
    Ok(bytes)
}

fn local_id(db: &Connection, parent: &Operation, ordinal: usize) -> Result<LocalProfileId, Error> {
    match &parent.profiles[ordinal] {
        profiles::Decision::Adopt { local, .. } | profiles::Decision::RegisterNew { local, .. } => {
            Ok(local.clone())
        }
        profiles::Decision::CreateLocal { .. } => {
            let effect = parent
                .profile_step(ordinal)
                .and_then(|s| s.native_effect)
                .ok_or(Error::InvalidData)?;
            let record =
                native_profiles::read_record(db, effect)?.ok_or(Error::RecoveryRequired)?;
            if record.effect.stage != native_profiles::Stage::Created {
                return Err(Error::RecoveryRequired);
            }
            record.effect.local.ok_or(Error::InvalidData)
        }
    }
}

fn completed(db: &Connection) -> Result<Vec<Journal>, Error> {
    let mut stmt =
        db.prepare("SELECT operation_uuid FROM lifecycle_journals p WHERE kind=7 AND stage=5 AND NOT EXISTS(SELECT 1 FROM lifecycle_journals c WHERE c.kind=10 AND c.stage IN (7,8,9,10,11) AND c.enrollment_epoch>=p.enrollment_epoch)")?;
    stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|id| {
            let id = OperationId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?);
            read(db, id)?.ok_or(Error::InvalidData)
        })
        .collect()
}

/// Parse completed parent evidence once per validation pass, not once per Space.
pub(in crate::data) struct ReviewedSpaces {
    choices: BTreeMap<(OperationId, String), (SpaceUuid, StoreRevision)>,
}
impl ReviewedSpaces {
    pub(in crate::data) fn load(db: &Connection) -> Result<Self, Error> {
        let mut choices = BTreeMap::new();
        for parent in completed(db)? {
            let receipt = read_receipt(db, parent.public.operation)?.ok_or(Error::InvalidData)?;
            for decision in parent.public.spaces {
                if let (SpaceRef::Space(local), spaces::Assignment::Existing(remote)) =
                    (decision.local, decision.assignment)
                    && choices
                        .insert(
                            (parent.public.operation, local.as_str().into()),
                            (remote, receipt.1.revision()),
                        )
                        .is_some()
                {
                    return Err(Error::InvalidData);
                }
            }
        }
        Ok(Self { choices })
    }
    pub(in crate::data) fn validate(
        &self,
        db: &Connection,
        local: &str,
        reviewed: phi_core::metadata_intent::ReviewedFields,
    ) -> Result<(), Error> {
        let (target, revision) = self
            .choices
            .get(&(reviewed.operation(), local.into()))
            .ok_or(Error::InvalidData)?;
        if *revision != reviewed.revision() || !db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=? AND global_uuid=?)", params![local, target.as_bytes()], |r| r.get::<_,bool>(0))? { return Err(Error::InvalidData); }
        Ok(())
    }
}

fn profile_mapping_shape(db: &Connection, additional: &[ProfileUuid]) -> Result<(), Error> {
    let revision = header(db)?.0;
    let mut stmt = db
        .prepare("SELECT local_id,global_uuid,mapping_revision,provenance FROM profile_mappings")?;
    let mut rows = stmt.query([])?;
    let mut locals = Vec::new();
    let mut remotes: Vec<_> = additional.iter().map(|r| r.as_str().to_owned()).collect();
    let mut minted = BTreeSet::new();
    for parent in completed(db)? {
        let revision = read_receipt(db, parent.public.operation)?
            .ok_or(Error::InvalidData)?
            .1
            .revision()
            .get();
        for (ordinal, decision) in parent.public.profiles.iter().enumerate() {
            if let profiles::Decision::RegisterNew { local, .. } = decision {
                minted.insert((
                    local.clone(),
                    parent
                        .public
                        .profile_step(ordinal)
                        .ok_or(Error::InvalidData)?
                        .remote,
                    revision,
                ));
            }
        }
    }
    for r in sync::profiles::register::completed_mappings(db)? {
        minted.insert((r.local, r.remote, r.revision));
    }
    while let Some(row) = rows.next()? {
        let local = LocalProfileId::new(row.get(0)?).map_err(|_| Error::InvalidData)?;
        let remote =
            ProfileUuid::from_utf8(&row.get::<_, Vec<u8>>(1)?).map_err(|_| Error::InvalidData)?;
        let rev = row.get::<_, i64>(2)?;
        if rev > revision {
            return Err(Error::InvalidData);
        }
        match row.get::<_, i64>(3)? {
            0 | ADOPTED => {}
            MINTED if minted.contains(&(local.clone(), remote.clone(), rev)) => {}
            MINTED => return Err(Error::InvalidData),
            _ => return Err(Error::UnsupportedState),
        }
        locals.push(local.as_str().to_owned());
        remotes.push(remote.as_str().to_owned());
    }
    for values in [&mut locals, &mut remotes] {
        values.sort_by(|a, b| phi_core::text::source_order(a, b));
        if values
            .windows(2)
            .any(|v| v[0] != v[1] && phi_core::text::content_equal(&v[0], &v[1]))
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

pub(in crate::data) fn space_state(db: &Connection) -> Result<State, Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE provenance=3 AND (local_ref_kind<>1 OR mapping_revision<=0))",[],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData)}
    if db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings m WHERE m.local_ref_kind=1 AND NOT EXISTS(SELECT 1 FROM spaces s WHERE s.local_id=m.local_ref_id))",[],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData);}
    let revision = StoreRevision::new(header(db)?.0).map_err(|_| Error::InvalidData)?;
    let mut minted = BTreeMap::new();
    for parent in completed(db)? {
        let revision = read_receipt(db, parent.public.operation)?
            .ok_or(Error::InvalidData)?
            .1
            .revision()
            .get();
        for (ordinal, decision) in parent.public.spaces.iter().enumerate() {
            if decision.assignment == spaces::Assignment::AddAsNew {
                let SpaceRef::Space(local) = &decision.local else {
                    return Err(Error::InvalidData);
                };
                let target = parent
                    .public
                    .space_target(ordinal)
                    .ok_or(Error::InvalidData)?;
                if minted
                    .insert(
                        (local.clone(), target, revision),
                        Provenance::Minted {
                            operation: parent.public.operation,
                            ordinal: ordinal as u64,
                        },
                    )
                    .is_some()
                {
                    return Err(Error::InvalidData);
                }
            }
        }
    }
    let mut bindings = BTreeMap::new();
    let mut stmt = db.prepare("SELECT local_ref_id,global_uuid,mapping_revision,provenance FROM space_mappings WHERE local_ref_kind=1")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let local = LocalSpaceId::new(row.get(0)?).map_err(|_| Error::InvalidData)?;
        let remote =
            SpaceUuid::from_utf8(&row.get::<_, Vec<u8>>(1)?).map_err(|_| Error::InvalidData)?;
        let rev = row.get::<_, i64>(2)?;
        let provenance = match row.get::<_, i64>(3)? {
            0 | ADOPTED => Provenance::Adopted,
            MINTED => minted
                .get(&(local.clone(), remote.clone(), rev))
                .cloned()
                .ok_or(Error::InvalidData)?,
            3 if super::super::sync::metadata::initial_spaces::valid_mapping(
                db, &local, &remote,
            )? =>
            {
                Provenance::Runtime
            }
            3 => return Err(Error::InvalidData),
            _ => return Err(Error::UnsupportedState),
        };
        bindings.insert(
            local,
            Binding {
                remote,
                revision: StoreRevision::new(rev).map_err(|_| Error::InvalidData)?,
                provenance,
            },
        );
    }
    let state = State { revision, bindings };
    state.validate().map_err(Error::SpaceMapping)?;
    Ok(state)
}

struct ProfileWrite {
    local: LocalProfileId,
    remote: ProfileUuid,
    metadata: Option<(String, String)>,
    bind: bool,
    provenance: i64,
}

impl Store<'_, '_> {
    /// Commit exactly the retained setup intent. A retry recovers history before
    /// consulting volatile permissions; it cannot enable keys or publication.
    pub fn complete_pairing(
        &mut self,
        token: MountToken,
        operation: OperationId,
        private: &DevicePrivateKey,
    ) -> Result<Outcome, Error> {
        self.ready(token)?;
        let mut parent = read(&self.db, operation)?.ok_or(Error::RecoveryRequired)?;
        if parent.public.phase == Phase::Completed {
            validate_completed(&self.db)?;
            return Ok(read_receipt(&self.db, operation)?
                .ok_or(Error::InvalidData)?
                .1);
        }
        self.pairing_key_writable(token, operation)?;
        let lease = self
            .pairing_session
            .lease
            .as_ref()
            .ok_or(Error::RecoveryRequired)?
            .clone();
        self.validate_pairing_native_receipts(token, &lease.guard)?;
        if self.db.query_row("SELECT EXISTS(SELECT 1 FROM sync_state) OR EXISTS(SELECT 1 FROM host_effects WHERE stage=2)", [], |r| r.get::<_,bool>(0))? {
            return Err(Error::RecoveryRequired);
        }
        let view = lease.guard.view(&lease.remote)?;
        profile_mapping_shape(
            &self.db,
            &(0..parent.public.profiles.len())
                .map(|i| {
                    parent
                        .public
                        .profile_step(i)
                        .ok_or(Error::InvalidData)
                        .map(|s| s.remote)
                })
                .collect::<Result<Vec<_>, _>>()?,
        )?;
        let mut writes = Vec::new();
        let mut locals = BTreeSet::new();
        for (ordinal, decision) in parent.public.profiles.iter().enumerate() {
            let child = keys::required_child(&self.db, &parent.public, ordinal)?;
            let payload = self.open_key_payload(
                token,
                child.public.operation,
                lease.guard.authorization(),
                private,
            )?;
            let remote = parent
                .public
                .profile_step(ordinal)
                .ok_or(Error::InvalidData)?
                .remote;
            match decision {
                profiles::Decision::RegisterNew { local, name } => {
                    if payload.name() != name
                        || payload.is_default() != Some(local.as_str() == "Default")
                        || !lease.remote.registry().iter().any(|p| {
                            p.id == remote
                                && p.name.as_deref() == Some(name)
                                && p.is_default == payload.is_default()
                        })
                    {
                        return Err(Error::RecoveryRequired);
                    }
                }
                _ => {
                    let reviewed = lease
                        .remote
                        .registry()
                        .iter()
                        .find(|p| p.id == remote)
                        .ok_or(Error::RecoveryRequired)?;
                    if reviewed.name.as_deref() != Some(payload.name())
                        || reviewed.is_default != payload.is_default()
                    {
                        return Err(Error::RecoveryRequired);
                    }
                }
            }
            let local = local_id(&self.db, &parent.public, ordinal)?;
            if !locals.insert(local.clone()) {
                return Err(Error::InvalidData);
            }
            let native = lease
                .guard
                .native()
                .iter()
                .find(|p| p.id == local)
                .ok_or(Error::RecoveryRequired)?;
            let exists = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
                [local.as_str()],
                |r| r.get::<_, bool>(0),
            )?;
            let metadata = if exists {
                None
            } else {
                if !lease
                    .guard
                    .creations
                    .iter()
                    .any(|e| e.local.as_ref() == Some(&local))
                {
                    return Err(Error::RecoveryRequired);
                }
                let guid = generate_local_profile_guid(token.store, operation, ordinal as u64);
                if self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? OR guid=?)",
                    params![local.as_str(), guid],
                    |r| r.get::<_, bool>(0),
                )? {
                    return Err(Error::OperationIdConflict);
                }
                Some((guid, native.name.clone()))
            };
            let previous: Option<Vec<u8>> = self
                .db
                .query_row(
                    "SELECT global_uuid FROM profile_mappings WHERE local_id=?",
                    [local.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            if previous.as_deref().is_some_and(|p| p != remote.as_bytes()) || self.db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=? AND local_id<>?)", params![remote.as_bytes(),local.as_str()], |r|r.get::<_,bool>(0))? {
                return Err(Error::RecoveryRequired);
            }
            writes.push(ProfileWrite {
                local,
                remote,
                metadata,
                bind: previous.is_none(),
                provenance: if matches!(decision, profiles::Decision::RegisterNew { .. }) {
                    MINTED
                } else {
                    ADOPTED
                },
            });
        }
        if locals != lease.guard.native().iter().map(|p| p.id.clone()).collect() {
            return Err(Error::RecoveryRequired);
        }
        let choices = parent
            .public
            .spaces
            .iter()
            .map(|d| (d.local.clone(), d.assignment.clone()))
            .collect();
        let review = spaces::Model::new(view.spaces().clone(), choices)
            .map_err(Error::SpaceChoice)?
            .plan()
            .map_err(Error::SpaceChoice)?;
        if review.decisions() != parent.public.spaces {
            return Err(Error::OperationIdConflict);
        }
        let plan =
            spaces::mappings::prepare(&review, &space_state(&self.db)?, token.store, operation)
                .map_err(Error::SpaceMapping)?;
        // A Default mapping also claims an account identity. The ordinary-only
        // pure planner cannot silently overlook that unselected claim.
        for action in plan.actions() {
            let target = match action {
                Action::Keep { binding, .. } => &binding.remote,
                Action::Bind { remote, .. } => remote,
            };
            if self.db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=0 AND global_uuid=?)",[target.as_bytes()],|r|r.get::<_,bool>(0))? { return Err(Error::RecoveryRequired); }
            if matches!(
                action,
                Action::Bind {
                    provenance: Provenance::Minted { .. },
                    ..
                }
            ) && self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=?)",
                [target.as_bytes()],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(Error::OperationIdConflict);
            }
        }
        let mapping_changes = writes.iter().any(|p| p.bind)
            || plan
                .actions()
                .iter()
                .any(|a| matches!(a, Action::Bind { .. }));
        let reviews_existing = parent
            .public
            .spaces
            .iter()
            .any(|d| matches!(d.assignment, spaces::Assignment::Existing(_)));
        if (mapping_changes || reviews_existing)
            && crate::pin_repairs::has_pending_in_view(&self.db)
                .map_err(crate::data::repairs::error)?
        {
            return Err(Error::RecoveryRequired);
        }
        let (old_revision, old_sequence) = header(&self.db)?;
        let revision = old_revision.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = old_sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let outcome =
            Outcome::Changed(StoreRevision::new(revision).map_err(|_| Error::InvalidData)?);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(time.as_secs()).map_err(|_| Error::Clock)?,
            time.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        parent.public.phase = Phase::Completed;
        let evidence = parent.evidence();
        let digest = parent.digest(&evidence);
        let replay = replay_token(&self.db, &parent.public)?;
        // Retire permission before writes. Failed commits need renewed review,
        // while committed-result loss is recovered solely through the receipt.
        self.retire_pairing_confirmation(token)?;
        #[cfg(test)]
        let failure = self.failure;
        let security = self.token.security;
        self.commit_lifecycle_checked(|db| {
            if header(db)? != (old_revision,old_sequence) { return Err(Error::RecoveryRequired); }
            lease.guard.validate_in(db)?;
            for (ordinal,p) in writes.iter().enumerate() {
                if let Some((guid,name)) = &p.metadata {
                    db.execute("INSERT INTO profiles(local_id,guid,display_name,sync_uuid,created_at,availability,revision,scope) VALUES(?,?,?,NULL,?,0,?,0)",params![p.local.as_str(),guid,name,TimestampValue(date),revision])?;
                    let effect = lease.guard.creations.iter().find(|e|e.local.as_ref()==Some(&p.local)).ok_or(Error::InvalidData)?.effect;
                    native_profiles::bind_materialization(db,effect,operation,ordinal,revision,guid)?;
                }
                #[cfg(test)] tests::fail(failure,tests::Failure::PairingMetadata(ordinal))?;
                if p.bind { db.execute("INSERT INTO profile_mappings(local_id,global_uuid,mapping_revision,provenance) VALUES(?,?,?,?)",params![p.local.as_str(),p.remote.as_bytes(),revision,p.provenance])?; }
                #[cfg(test)] tests::fail(failure,tests::Failure::PairingMapping(ordinal))?;
                #[cfg(not(test))] let _ = ordinal;
            }
            for (ordinal,action) in plan.actions().iter().enumerate() {
                if let Action::Bind{local,remote,provenance,..}=action {
                    db.execute("INSERT INTO space_mappings(local_ref_kind,local_ref_id,global_uuid,mapping_revision,provenance) VALUES(1,?,?,?,?) ON CONFLICT(local_ref_kind,local_ref_id) DO UPDATE SET global_uuid=excluded.global_uuid,mapping_revision=excluded.mapping_revision,provenance=excluded.provenance",params![local.as_str(),remote.as_bytes(),revision,if matches!(provenance,Provenance::Minted{..}){MINTED}else{ADOPTED}])?;
                }
                #[cfg(test)] tests::fail(failure,tests::Failure::PairingMapping(writes.len()+ordinal))?;
                #[cfg(not(test))] let _ = ordinal;
            }
            for decision in &parent.public.spaces {
                if let (SpaceRef::Space(local), spaces::Assignment::Existing(_)) = (&decision.local, &decision.assignment) {
                    space_content::reviewed_existing(db, local.as_str(), operation, revision)?;
                }
            }
            // Mapping changes cannot silently move an established pin claim or
            // collide with a retained tombstone/reservation.
            pins::validate(db,revision)?;
            db.execute("UPDATE lifecycle_journals SET stage=5,outcome=2,decision_digest=? WHERE operation_uuid=?",params![digest.as_slice(),operation.as_bytes().as_slice()])?;
            // A fresh row starts at this build's inbound acceptance version: its
            // first pull is the full replay from a nil marker (sync design,
            // "Inbound acceptance version").
            db.execute("INSERT INTO sync_state(singleton,marker,birthday,reconfiguration_required,enrollment_epoch,enrollment_token,replay_in_progress,full_replay_complete,replay_generation,settings_heal_rounds,cursor_loss,imported_format_versions,inbound_acceptance_version) VALUES(1,NULL,NULL,0,?,?,1,0,1,0,0,NULL,?)",params![parent.public.enrollment_epoch,replay,phi_core::sync::INBOUND_ACCEPTANCE_VERSION])?;
            #[cfg(test)] tests::fail(failure,tests::Failure::PairingEnrollment)?;
            db.execute("INSERT INTO command_receipts(operation_uuid,command_digest,status,result_version,result,committed_revision,committed_sequence) VALUES(?,?,1,1,?,?,?)",params![operation.as_bytes().as_slice(),digest.as_slice(),outcome.encode(),revision,sequence])?;
            #[cfg(test)] tests::fail(failure,tests::Failure::Receipt)?;
            Ok(())
        }, |db| {
            native_profiles::validate(db, security)?;
            space_content::validate(db, revision)?;
            profile_deletion::validate(db, security)
        })?;
        Ok(outcome)
    }
}

/// Admit only the initial replay-armed completion shape, plus the earlier
/// unpaired reset latch. A later runtime must explicitly extend this validator.
pub(in crate::data) fn validate_sync_state(db: &Connection) -> Result<(), Error> {
    let mut stmt = db.prepare("SELECT marker,birthday,reconfiguration_required,enrollment_epoch,enrollment_token,replay_in_progress,full_replay_complete,replay_generation,settings_heal_rounds,cursor_loss,imported_format_versions FROM sync_state")?;
    let mut rows = stmt.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(());
    };
    let token: Option<Vec<u8>> = row.get(4)?;
    let epoch: i64 = row.get(3)?;
    let paired = token.is_some();
    if !paired
        && (row.get::<_, Option<Vec<u8>>>(0)?.is_some()
            || row.get::<_, Option<String>>(1)?.is_some()
            || (!paired && !row.get::<_, bool>(2)?)
            || row.get::<_, bool>(5)? != paired
            || row.get::<_, bool>(6)?
            || row.get::<_, i64>(7)? != i64::from(paired)
            || row.get::<_, i64>(8)? != 0
            || row.get::<_, bool>(9)?
            || row.get::<_, Option<Vec<u8>>>(10)?.is_some())
    {
        return Err(Error::UnsupportedState);
    }
    if let Some(token) = token {
        sync::validate_state(db)?;
        let parents = completed(db)?;
        // A store imported from a legacy client is paired by its imported
        // enrollment (kind 41) instead of a kind-7 pairing and a kind 2/4/8
        // registration (the coordinator's ruling R1): the token names that
        // record, and no completed pairing exists beside it.
        if parents.is_empty()
            && let Some((imported, at)) = registration::imported::paired_shape(db)?
        {
            if at != epoch || imported != token {
                return Err(Error::InvalidData);
            }
        } else if parents.len()!=1 || parents[0].public.enrollment_epoch!=epoch || replay_token(db,&parents[0].public)? != token { return Err(Error::InvalidData); }
    } else if !db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE (kind IN (2,4,8) OR (kind=41 AND stage<>9)) AND enrollment_epoch=?)",[epoch],|r|r.get::<_,bool>(0))? { return Err(Error::InvalidData); }
    Ok(())
}

pub(super) fn validate_completed(db: &Connection) -> Result<(), Error> {
    let dispositions = sync::profiles::claims::completion::Dispositions::load(db)?;
    let parents = completed(db)?;
    if parents.len() > 1 {
        return Err(Error::InvalidData);
    }
    // An imported enrollment that is not inactive stands in for a completed
    // pairing (M6-4): its adopted mappings take the same shape checks.
    let paired = !parents.is_empty() || registration::imported::paired_shape(db)?.is_some();
    if paired {
        profile_mapping_shape(db, &[])?;
    }
    if paired
        || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE provenance=3)",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        space_state(db)?;
    }
    for parent in parents {
        let op = &parent.public;
        let revision = read_receipt(db, op.operation)?
            .ok_or(Error::InvalidData)?
            .1
            .revision()
            .get();
        let expected = replay_token(db, op)?;
        let token: Option<Vec<u8>> = db
            .query_row(
                "SELECT enrollment_token FROM sync_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if token.as_deref() != Some(expected.as_slice()) {
            return Err(Error::InvalidData);
        }
        let mut locals = BTreeSet::new();
        for ordinal in 0..op.profiles.len() {
            let local = local_id(db, op, ordinal)?;
            let target = op.profile_step(ordinal).ok_or(Error::InvalidData)?.remote;
            if !locals.insert(local.clone())
                || !dispositions.matches_pairing(
                    db,
                    op.enrollment_epoch,
                    &local,
                    &target,
                    revision,
                    matches!(op.profiles[ordinal], profiles::Decision::RegisterNew { .. }),
                )?
            {
                return Err(Error::InvalidData);
            }
        }
        for (ordinal, decision) in op.spaces.iter().enumerate() {
            let SpaceRef::Space(local) = &decision.local else {
                return Err(Error::InvalidData);
            };
            let target = op.space_target(ordinal).ok_or(Error::InvalidData)?;
            if !db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=? AND global_uuid=?)",params![local.as_str(),target.as_bytes()],|r|r.get::<_,bool>(0))? { return Err(Error::InvalidData); }
            if decision.assignment==spaces::Assignment::AddAsNew && !db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=? AND mapping_revision=? AND provenance=2)",params![local.as_str(),revision],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData);}
        }
    }
    validate_sync_state(db)
}
