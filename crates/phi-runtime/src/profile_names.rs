//! The Profile names of a round, driven on the account worker. After the
//! Space hides and the deletions of native Profiles
//! (`profile_deletions.rs`), a round asks the host what the renames of earlier rounds
//! did that never had an answer, and then has it rename each native Profile
//! whose name another device changed in its Profile of the account. The
//! publication of the round can ask for two more things: the rename of a
//! native Profile (the Profile that loses when two Profiles of the account
//! have one name, or a Profile that gets back the name that it lost to a
//! suffix of the host), and before such a give-back, whether the host would
//! refuse that name.
//!
//! The Store owns every decision: which Profile is renamed, to which name,
//! and what an answer means. Its record of a rename says before the host is
//! asked that the rename may have run, so a rename without an answer is
//! asked about again as a lookup by a later round. The host may rename a
//! Profile to a name with a suffix of its own when its platform refuses the
//! name; the Store keeps that name for the native Profile and never
//! publishes it. Like every effect of a round, a rename and a check have the
//! round's deadline, and the round has one effect in flight.
use super::{Flight, Session};
use crate::{Effect, ProfileNames, ProfileRename};
use phi_core::{
    ids::{OperationId, ProfileUuid},
    keys::DevicePrivateKey,
};
use phi_store::data::{
    pairing::native_profiles,
    pairing_review,
    sync::metadata::names::{self, reclaim},
};

/// How many renames that a pull left one round asks the host for. What is
/// left waits for the next round.
const RENAMES_PER_ROUND: usize = 25;

/// One rename that a pull left for the host.
pub(super) enum Rename {
    /// A rename whose dispatch has no answer: the host is asked what it did.
    Lookup(OperationId),
    /// A Profile of this device whose account name another device changed.
    Follow(ProfileUuid),
}

/// Where a round goes on after the answer to a rename.
#[derive(Clone, Copy, Debug)]
pub(super) enum After {
    /// The next rename that the pull left, then the publication.
    Pull,
    /// The publication.
    Publication,
}

impl Session<'_, '_, '_> {
    /// What the pull left for the host about Profile names: the renames
    /// without an answer are asked about first, then the Profiles whose
    /// account names changed are renamed, before anything is published.
    pub(super) fn rename_profiles(&mut self, key: &DevicePrivateKey) {
        let renames = self
            .store
            .pending_sync_profile_names(self.token)
            .map(|pending| {
                pending
                    .unanswered
                    .into_iter()
                    .map(Rename::Lookup)
                    .chain(pending.profiles.into_iter().map(Rename::Follow))
                    .take(RENAMES_PER_ROUND)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(rounds) = self.rounds() {
            rounds.renames = renames;
        }
        self.next_rename(key);
    }

    /// Asks the host for the next rename that the pull left, or goes on to
    /// the publication when none is left. A rename that the Store does not
    /// admit now is left for a later round.
    fn next_rename(&mut self, key: &DevicePrivateKey) {
        loop {
            let Some(rename) = self.rounds().and_then(|rounds| rounds.renames.pop_front()) else {
                return self.publish(key);
            };
            let Some(handle) = self.round() else {
                return;
            };
            match rename {
                Rename::Lookup(operation) => {
                    if let Ok(attempt) = self.store.lookup_sync_profile_name(self.token, operation)
                    {
                        return self.ask_rename(attempt, After::Pull);
                    }
                }
                Rename::Follow(profile) => {
                    let mut operation = [0; 16];
                    if getrandom::fill(&mut operation).is_err() {
                        continue;
                    }
                    let operation = OperationId::from_bytes(operation);
                    if self
                        .store
                        .prepare_sync_profile_name(self.token, &handle, operation, profile)
                        .is_ok()
                        && let Ok(attempt) = self
                            .store
                            .issue_sync_profile_name(self.token, &handle, operation)
                    {
                        return self.ask_rename(attempt, After::Pull);
                    }
                }
            }
        }
    }

    /// Asks the host to rename the native Profile of this attempt, or what
    /// an earlier rename of its operation did.
    fn ask_rename(&mut self, attempt: names::Attempt, after: After) {
        let request = attempt.request();
        let effect = Effect::RenameProfile {
            operation: request.operation,
            profile: request.local.clone(),
            name: request.name.clone(),
            lookup: attempt.is_lookup(),
            // A rename of a round is not bound to a physical Profile.
            incarnation: None,
        };
        self.ask_round(effect, Flight::ProfileRename(attempt, after));
    }

    /// The publication stopped at the rename of a native Profile that the
    /// Store prepared: the Store records its dispatch and the host is asked.
    /// `false`: the Store does not let it go out now, and nothing was asked.
    pub(super) fn publish_rename(&mut self, effect: names::Effect) -> bool {
        let Some(handle) = self.round() else {
            return false;
        };
        match self
            .store
            .issue_sync_profile_name(self.token, &handle, effect.request.operation)
        {
            Ok(attempt) => {
                self.ask_rename(attempt, After::Publication);
                true
            }
            Err(_) => false,
        }
    }

    /// The host answered a rename. A rename that ran changes the Profiles,
    /// and the round announces it before it asks for anything else.
    pub(super) fn profile_renamed(
        &mut self,
        attempt: names::Attempt,
        answer: ProfileRename,
        after: After,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        let outcome = match answer {
            ProfileRename::Renamed { profile, name } => names::Outcome::Applied {
                local: profile,
                name,
            },
            ProfileRename::NotRenamed => names::Outcome::Refused,
            ProfileRename::Unresolved => names::Outcome::Unresolved,
        };
        // An answer that the Store does not take leaves its record as it
        // was: a rename without an answer is asked about by a later round.
        let _ = self.store.finish_sync_profile_name(attempt, outcome);
        self.announce_round();
        match after {
            After::Pull => self.next_rename(key),
            After::Publication => self.publish(key),
        }
    }

    /// The publication asks whether the host would refuse the name that a
    /// native Profile lost to a suffix, with the Profile's own name not
    /// taken.
    pub(super) fn check_name(&mut self, check: reclaim::Check) {
        let effect = Effect::CheckProfileNames {
            candidates: vec![check.name().to_owned()],
            reserved: Vec::new(),
            excluding: Some(check.excluding().clone()),
        };
        self.ask_round(effect, Flight::NameCheck(check));
    }

    /// The host said whether it would refuse the name. When it would not,
    /// the Store records the rename and the host is asked to do it;
    /// otherwise the publication goes on. The Store checks a Profile once in
    /// a round.
    pub(super) fn round_name_checked(
        &mut self,
        check: reclaim::Check,
        names: Option<ProfileNames>,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        let name = check.name().to_owned();
        // An answer that cannot be read is no free name.
        let result = names.map(|names| native_profiles::Names {
            native: names
                .native
                .into_iter()
                .map(|profile| pairing_review::NativeProfile {
                    id: profile.id,
                    name: profile.name,
                    device_only: profile.device_only,
                })
                .collect(),
            unavailable: vec![names.refused.contains(&name)],
        });
        match self.store.finish_sync_profile_reclaim_check(check, result) {
            Ok(reclaim::Preparation::Effect(effect)) => {
                if !self.publish_rename(effect) {
                    self.announce_round();
                    self.end_round();
                }
            }
            _ => self.publish(key),
        }
    }
}
