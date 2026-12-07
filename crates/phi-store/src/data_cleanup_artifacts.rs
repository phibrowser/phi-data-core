//! Account-bound host artifact cleanup; receipts require the durable old-epoch barrier.
use super::*;

/// Version-one logical host artifact manifest. Hosts map this allowlist to their
/// own storage; arbitrary paths, browsing rows, preferences and login are excluded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Artifact {
    Enrollment = 0,
    ResolvedKeys = 1,
    RegistrationEnvelopes = 2,
    Mappings = 3,
    OwnedCursors = 4,
    EngineState = 5,
    SettingSidecars = 6,
    DefaultSpaceMirror = 7,
    SpaceState = 8,
    ProfileDeletionIntents = 9,
    LegacyMarker = 10,
}
impl Artifact {
    pub const ALL: [Self; 11] = [
        Self::Enrollment,
        Self::ResolvedKeys,
        Self::RegistrationEnvelopes,
        Self::Mappings,
        Self::OwnedCursors,
        Self::EngineState,
        Self::SettingSidecars,
        Self::DefaultSpaceMirror,
        Self::SpaceState,
        Self::ProfileDeletionIntents,
        Self::LegacyMarker,
    ];
}
pub(super) const ALL_MASK: u16 = (1 << Artifact::ALL.len()) - 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactState {
    pub reference: String,
    pub enrollment_epoch: i64,
    pub retired_revision: i64,
    pub manifest_version: u16,
    /// Host has durably fenced/drained every old-epoch writer and secret effect.
    pub quiesced: bool,
    /// Durable completion receipt under this reference, not just observed absence.
    pub receipt: bool,
    pub removed: Vec<Artifact>,
}
pub enum ArtifactResult {
    State(ArtifactState),
    Unavailable,
}

impl Store<'_, '_> {
    /// Read-only exact-operation lookup is required before every removal attempt.
    pub fn issue_cleanup_artifact_lookup(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_cleanup_artifacts(token, operation, 4)
    }
    /// Host removal is idempotent within the captured epoch and reference. A late
    /// retry must never delete newer enrollment data or recreate removed state.
    pub fn issue_cleanup_artifact_removal(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_cleanup_artifacts(token, operation, 5)
    }
    fn issue_cleanup_artifacts(
        &mut self,
        token: MountToken,
        operation: OperationId,
        effect: u8,
    ) -> Result<Attempt, Error> {
        self.review_owner(token)?;
        let permit = self.cleanup_session.artifacts == Some(operation);
        self.cleanup_session.retire()?;
        self.ready(token)?;
        let mut next = required(&self.db, operation)?;
        if !matches!(
            next.public.phase,
            Phase::LocallyRetired | Phase::ArtifactsPending
        ) || (effect == 5 && !permit)
        {
            return Err(Error::RecoveryRequired);
        }
        next.public.phase = Phase::ArtifactsPending;
        next.effect = effect;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        if effect == 5 {
            next.clears = next.clears.checked_add(1).ok_or(Error::Exhausted)?;
        }
        self.save_cleanup(&next)?;
        Ok(Attempt {
            mount: token,
            serial: self.cleanup_session.serial,
            attempt: next.attempt,
            effect,
            cleanup: next.public,
        })
    }
    pub fn finish_cleanup_artifacts(
        &mut self,
        attempt: Attempt,
        result: ArtifactResult,
    ) -> Result<Cleanup, Error> {
        let effect = attempt.effect;
        let mut next = self.consume_cleanup(attempt, effect)?;
        if !matches!(effect, 4 | 5) || next.public.phase != Phase::ArtifactsPending {
            return Err(Error::RecoveryRequired);
        }
        let ArtifactResult::State(host) = result else {
            return Ok(next.public);
        };
        if Some(&host.reference) != next.public.host_reference.as_ref()
            || host.enrollment_epoch != next.public.enrollment_epoch
            || Some(host.retired_revision) != next.public.retired_revision
            || host.manifest_version != 1
            || !host.quiesced
        {
            return Err(Error::InvalidData);
        }
        let mut mask = 0_u16;
        for artifact in host.removed {
            let bit = 1_u16 << artifact as u8;
            if mask & bit != 0 {
                return Err(Error::InvalidData);
            }
            mask |= bit;
        }
        if mask & next.artifacts_mask != next.artifacts_mask
            || (host.receipt && (mask != ALL_MASK || next.clears == 0))
        {
            return Err(Error::RecoveryRequired);
        }
        next.artifacts_mask = mask;
        next.effect = 0;
        if host.receipt {
            next.public.phase = Phase::ArtifactsCleared;
        }
        self.save_cleanup(&next)?;
        if !host.receipt && effect == 4 {
            self.cleanup_session.artifacts = Some(next.public.operation);
        }
        Ok(next.public)
    }
}
