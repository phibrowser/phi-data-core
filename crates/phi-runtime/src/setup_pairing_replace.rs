//! "Use your account's data": the Phi data of the device is replaced by the
//! account's instead of merged with it.
//!
//! The Store owns the replace: what it purges, and what history it admits.
//! This module adds three rules that the reviewed Mac wizard keeps in the
//! host, so that every client has them: an account that holds nothing offers
//! no replace; an account without a default Profile that this device can read
//! offers none, because the emptied device would have no Profile to stand
//! for it; and the Profiles that the replace removes are those that would
//! become new Profiles of the account, never the default one and never one
//! that the account has a namesake for. All three are read from the review
//! that waits, so a replace follows a review.
//!
//! The host names the Profiles that it showed the user as removed, and the
//! replace runs only when those are the ones that the third rule gives: the
//! core decides what goes, and nothing goes that the user did not see.
//!
//! The replace runs between the join and the pairing. It removes the rows,
//! and then the native Profiles: for each one, the host observes it and
//! deletes the physical Profile of that incarnation through its executor of
//! `DeleteProfile` effects (ABI 1.44; the coordinator's choice of 2026-11-22,
//! not the owner's). The work answers after those deletions: `Replaced` when
//! every one is removed, `ProfilesRemain` with those that are not, and the
//! same work again resumes them. The Store keeps each step, so an answer that
//! was lost is asked about again as a lookup. Afterwards the host reviews
//! again.
use super::super::{Session, Step as SetupStep};
use super::Reviewed;
use crate::{
    Answer, Completion, Effect, EffectResult, LocalReplacement, ProfileObservation,
    ReplaceAccountCounts, ReplaceAdmission, ReplaceDeviceCounts, ReplaceItemCounts, ReplacePlan,
    ReplacePreview, Ticket,
};
use phi_core::{
    ids::{LocalProfileId, OperationId, StoreId},
    pairing::profiles,
};
use phi_store::data::{
    self,
    local_replace::{
        Inventory, LocalReplace, ReplaceRefusal,
        native::{RemovalObservation, RemovalStep},
    },
    pairing_preview::AccountCounts,
    pairing_review,
    profile_deletion::NativeResult,
    read::Family,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// What a refusal of the Store means for a host.
fn refused(refusal: &ReplaceRefusal) -> LocalReplacement {
    match refusal {
        ReplaceRefusal::LifecycleHistory | ReplaceRefusal::SyncHistory => LocalReplacement::History,
        ReplaceRefusal::PendingWork => LocalReplacement::PendingWork,
        ReplaceRefusal::ImportedLegacyData => LocalReplacement::ImportedData,
        ReplaceRefusal::ProfileNotDeletable(_) => LocalReplacement::ProfileNotDeletable,
    }
}

/// What the device holds, as the preview of a replace shows it.
fn device_counts(device: &Inventory) -> ReplaceDeviceCounts {
    ReplaceDeviceCounts {
        profiles: count(device.profiles),
        spaces: count(device.spaces),
        bookmarks: count(device.bookmarks),
        folders: count(device.folders),
        // Finding V10: the Pins that the user sees, not the backups that a
        // change of the Pin scope keeps. `holds_data` still reads every row.
        pins: count(device.visible_pins),
        rules: count(device.rules),
        holds_data: !device.is_empty(),
    }
}

/// What the account holds, as the preview of a replace shows it.
fn account_counts(account: AccountCounts) -> ReplaceAccountCounts {
    ReplaceAccountCounts {
        profiles: count(account.profiles),
        spaces: count(account.spaces),
        items: account.items.map(|items| ReplaceItemCounts {
            bookmarks: count(items.bookmarks),
            pins: count(items.pins),
            rules: count(items.rules),
        }),
    }
}

/// The removal of the native Profiles of one replace, from one effect to
/// the next. Each Profile is tried once in a work.
pub(in super::super) struct Removing {
    replace: OperationId,
    /// Every Profile that the replace removed.
    all: Vec<LocalProfileId>,
    /// The Profiles still to try in this work.
    queue: VecDeque<LocalProfileId>,
    /// The Profiles tried in this work that are not removed.
    remaining: BTreeSet<LocalProfileId>,
}

/// What the removal waits for.
enum Wait {
    Observe(LocalProfileId),
    Delete(LocalProfileId),
}

/// A step of the replace that waits for the host.
pub(in super::super) struct Step {
    removing: Removing,
    wait: Wait,
}
impl Step {
    /// How the work ends when the mount closes before the host answered:
    /// the data is replaced, and the Profiles not removed yet remain. The
    /// Store keeps each step, and the same work resumes them.
    pub(in super::super) fn closing(&self) -> Completion {
        let mut profiles = self.removing.remaining.clone();
        profiles.extend(self.removing.queue.iter().cloned());
        profiles.insert(match &self.wait {
            Wait::Observe(profile) | Wait::Delete(profile) => profile.clone(),
        });
        Completion::LocalReplacement(LocalReplacement::ProfilesRemain {
            profiles: profiles.into_iter().collect(),
        })
    }
}
impl From<Step> for SetupStep {
    fn from(step: Step) -> Self {
        Self::Replace(Box::new(step))
    }
}

impl Session<'_, '_, '_> {
    /// Whether the review that waits admits a replace, and the Profiles of
    /// the device that a replace removes.
    fn replace_admission(
        &self,
        reviewed: &Reviewed,
    ) -> Result<(ReplaceAdmission, BTreeSet<LocalProfileId>), data::Error> {
        let empty = self.nothing_to_choose(&reviewed.preview)?;
        let view = self.store.pairing_review(self.token, &reviewed.review)?;
        let held = view.profiles();
        let model = profiles::Model::new(held.clone(), BTreeMap::new(), BTreeMap::new())
            .map_err(data::Error::ProfileChoice)?;
        let proposed =
            profiles::Model::initial_selections(held).map_err(data::Error::ProfileChoice)?;
        let removed = held
            .locals
            .iter()
            .filter(|local| {
                !local.is_default && proposed.get(&local.id) == Some(&profiles::Choice::RegisterNew)
            })
            .map(|local| local.id.clone())
            .collect();
        let admission = if empty {
            ReplaceAdmission::AccountEmpty
        } else if !held.remotes.is_empty() && model.fixed_default().is_none() {
            ReplaceAdmission::DefaultUnavailable
        } else {
            ReplaceAdmission::Replaceable
        };
        Ok((admission, removed))
    }

    fn replace_plan(&self, reviewed: &Reviewed) -> Result<ReplacePlan, data::Error> {
        let (admission, removed) = self.replace_admission(reviewed)?;
        let device = self.store.local_replace_inventory(self.token)?;
        let account = self
            .store
            .pairing_preview(self.token, &reviewed.preview)?
            .counts();
        Ok(ReplacePlan {
            admission,
            removed_profiles: removed.into_iter().collect(),
            device: device_counts(&device),
            account: account_counts(account),
        })
    }

    /// Forgets the review that waits when the device is not as it showed it.
    fn review_outdated(&mut self, error: &data::Error) -> bool {
        let outdated = matches!(
            error,
            data::Error::PairingReview(pairing_review::Refusal::Changed)
        );
        if outdated && let Some(reviewed) = self.setup.reviewed.take() {
            self.drop_pairing(Some(&reviewed.preview));
        }
        outdated
    }

    /// Says what a replace would do, for the review that waits.
    pub(in super::super::super) fn preview_replace(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        let answer = |preview| Completion::ReplacePreview(preview);
        if self.setup.flow.is_some() {
            return self.mount.completed(ticket, answer(ReplacePreview::Busy));
        }
        let plan = match &self.setup.reviewed {
            Some(reviewed) => self.replace_plan(reviewed),
            None => {
                return self
                    .mount
                    .completed(ticket, answer(ReplacePreview::NothingReviewed));
            }
        };
        match plan {
            Ok(plan) => self
                .mount
                .completed(ticket, answer(ReplacePreview::Previewed(Box::new(plan)))),
            Err(error) if self.review_outdated(&error) => self
                .mount
                .completed(ticket, answer(ReplacePreview::NothingReviewed)),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Replaces the Phi data of the device by nothing, so that the pairing
    /// lands the account's.
    pub(in super::super::super) fn replace_local_data(
        &mut self,
        ticket: Ticket,
        store: StoreId,
        operation: OperationId,
        shown: &BTreeSet<LocalProfileId>,
    ) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        let answer = |replacement| Completion::LocalReplacement(replacement);
        if self.setup.flow.is_some() {
            return self.mount.completed(ticket, answer(LocalReplacement::Busy));
        }
        // A replace that this operation made is answered from its receipt:
        // the host asks again after it was interrupted.
        match self.store.inspect_local_replace(self.token, operation) {
            Ok(Some(done)) => return self.replaced(ticket, &done, shown),
            Ok(None) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        match self.store.unlockable_enrollment(self.token) {
            Ok(Some(_)) => {
                return self
                    .mount
                    .completed(ticket, answer(LocalReplacement::Paired));
            }
            Ok(None) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        let admitted = match &self.setup.reviewed {
            Some(reviewed) => self.replace_admission(reviewed),
            None => {
                return self
                    .mount
                    .completed(ticket, answer(LocalReplacement::NothingReviewed));
            }
        };
        let removed = match admitted {
            Ok((ReplaceAdmission::Replaceable, removed)) => removed,
            Ok((ReplaceAdmission::AccountEmpty, _)) => {
                return self
                    .mount
                    .completed(ticket, answer(LocalReplacement::AccountEmpty));
            }
            Ok((ReplaceAdmission::DefaultUnavailable, _)) => {
                return self
                    .mount
                    .completed(ticket, answer(LocalReplacement::DefaultUnavailable));
            }
            Err(error) if self.review_outdated(&error) => {
                return self
                    .mount
                    .completed(ticket, answer(LocalReplacement::NothingReviewed));
            }
            Err(error) => return self.setup_failed(ticket, error),
        };
        // Nothing goes that the user did not see.
        if &removed != shown {
            return self
                .mount
                .completed(ticket, answer(LocalReplacement::PlanChanged));
        }
        match self
            .store
            .replace_local_data(self.token, operation, &removed)
        {
            Ok(done) => {
                // The review showed the data that is gone now.
                if let Some(reviewed) = self.setup.reviewed.take() {
                    self.drop_pairing(Some(&reviewed.preview));
                }
                self.announce(&Family::ALL);
                self.replaced(ticket, &done, shown);
            }
            Err(data::Error::LocalReplaceRefused(refusal)) => {
                self.mount.completed(ticket, answer(refused(&refusal)));
            }
            Err(data::Error::OperationIdConflict) => self
                .mount
                .completed(ticket, answer(LocalReplacement::OperationReused)),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Removes the native Profiles of a replace, and then answers. A
    /// replace of other Profiles than the work names is another replace.
    fn replaced(&mut self, ticket: Ticket, done: &LocalReplace, shown: &BTreeSet<LocalProfileId>) {
        let profiles: Result<BTreeSet<_>, _> = done
            .purged
            .profiles
            .iter()
            .map(|id| LocalProfileId::new(id.clone()))
            .collect();
        match profiles {
            Ok(profiles) if &profiles == shown => {}
            Ok(_) => {
                return self.mount.completed(
                    ticket,
                    Completion::LocalReplacement(LocalReplacement::OperationReused),
                );
            }
            Err(_) => return self.setup_failed(ticket, data::Error::InvalidData),
        }
        let removals = match self
            .store
            .local_replace_removals(self.token, done.operation)
        {
            Ok(removals) => removals,
            Err(error) => return self.setup_failed(ticket, error),
        };
        let mut all: Vec<_> = removals
            .removed
            .iter()
            .chain(&removals.pending)
            .cloned()
            .collect();
        all.sort();
        self.next_removal(
            ticket,
            Removing {
                replace: done.operation,
                all,
                queue: removals.pending.into(),
                remaining: BTreeSet::new(),
            },
        );
    }

    /// Asks the host for the next step of the removal, or answers when no
    /// Profile is left to try in this work.
    fn next_removal(&mut self, ticket: Ticket, mut removing: Removing) {
        while let Some(profile) = removing.queue.pop_front() {
            let step =
                self.store
                    .next_local_replace_removal(self.token, removing.replace, &profile);
            match step {
                Ok(RemovalStep::Done) => {}
                Ok(RemovalStep::Observe) => {
                    let effect = Effect::ObserveProfile {
                        profile: profile.clone(),
                    };
                    let wait = Wait::Observe(profile);
                    return self.setup_wait(ticket, effect, Step { removing, wait }.into());
                }
                Ok(RemovalStep::Delete {
                    operation,
                    incarnation,
                    lookup,
                }) => {
                    // A new dispatch was recorded before the host is asked.
                    if !lookup {
                        self.announce(&Family::ALL);
                    }
                    let effect = Effect::DeleteProfile {
                        operation,
                        profile: profile.clone(),
                        incarnation,
                        lookup,
                    };
                    let wait = Wait::Delete(profile);
                    return self.setup_wait(ticket, effect, Step { removing, wait }.into());
                }
                Err(error) => return self.setup_failed(ticket, error),
            }
        }
        let replacement = if removing.remaining.is_empty() {
            LocalReplacement::Replaced {
                profiles: removing.all,
            }
        } else {
            LocalReplacement::ProfilesRemain {
                profiles: removing.remaining.into_iter().collect(),
            }
        };
        self.mount
            .completed(ticket, Completion::LocalReplacement(replacement));
    }

    /// The host answered a step of the removal.
    pub(in super::super) fn replace_answer(&mut self, ticket: Ticket, step: Step, answer: Answer) {
        let Step { mut removing, wait } = step;
        match (wait, answer) {
            (Wait::Observe(profile), Answer::Result(EffectResult::ProfileObserved(seen))) => {
                let observation = match seen {
                    ProfileObservation::Present {
                        profile: observed,
                        incarnation,
                        ..
                    } if observed == profile => RemovalObservation::Present { incarnation },
                    ProfileObservation::Absent {
                        profile: observed, ..
                    } if observed == profile => RemovalObservation::Absent,
                    ProfileObservation::Unavailable => RemovalObservation::Unavailable,
                    // An observation of another Profile proves nothing.
                    _ => return self.setup_failed(ticket, data::Error::InvalidData),
                };
                match self.store.observed_local_replace_removal(
                    self.token,
                    removing.replace,
                    &profile,
                    observation,
                ) {
                    Ok(changed) => {
                        if changed {
                            self.announce(&Family::ALL);
                        }
                        if observation == RemovalObservation::Unavailable {
                            removing.remaining.insert(profile);
                        } else {
                            // The next step for the same Profile.
                            removing.queue.push_front(profile);
                        }
                        self.next_removal(ticket, removing);
                    }
                    Err(error) => self.setup_failed(ticket, error),
                }
            }
            (Wait::Delete(profile), Answer::Result(EffectResult::ProfileDeleted(result))) => {
                match self.store.finish_local_replace_removal(
                    self.token,
                    removing.replace,
                    &profile,
                    result,
                ) {
                    Ok(changed) => {
                        if changed {
                            self.announce(&Family::ALL);
                        }
                        // A refusal, or an answer that says nothing, waits for
                        // the next work: it observes again, or asks about the
                        // deletion as a lookup.
                        if result != NativeResult::Deleted {
                            removing.remaining.insert(profile);
                        }
                        self.next_removal(ticket, removing);
                    }
                    Err(error) => self.setup_failed(ticket, error),
                }
            }
            // The registry admits only an answer of the effect's kind.
            _ => self.setup_failed(ticket, data::Error::InvalidData),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phi_core::pairing::preview_counts::ItemCounts;

    #[test]
    fn each_count_of_the_preview_is_the_stores_count_of_the_same_name() {
        let device = Inventory {
            profiles: 2,
            spaces: 3,
            non_default_spaces: 2,
            bookmarks: 5,
            folders: 7,
            pins: 11,
            visible_pins: 3,
            rules: 13,
            deleted_rules: 17,
        };
        // Finding V10: the Pins are those that the user sees; the backups of
        // another scope are in the Store's `pins` only.
        assert_eq!(
            device_counts(&device),
            ReplaceDeviceCounts {
                profiles: 2,
                spaces: 3,
                bookmarks: 5,
                folders: 7,
                pins: 3,
                rules: 13,
                holds_data: true,
            }
        );
        // A new installation holds its default Profile and at most its
        // default Space. Rules that were deleted are no data.
        let fresh = Inventory {
            profiles: 1,
            spaces: 1,
            deleted_rules: 4,
            ..Inventory::default()
        };
        assert!(!device_counts(&fresh).holds_data);
        assert_eq!(device_counts(&fresh).rules, 0);
        // Only backups of another Pin scope: none shown, still data.
        let backups = Inventory {
            pins: 2,
            ..fresh.clone()
        };
        assert_eq!(device_counts(&backups).pins, 0);
        assert!(device_counts(&backups).holds_data);

        let account = AccountCounts {
            profiles: 19,
            spaces: 23,
            items: Some(ItemCounts {
                bookmarks: 29,
                pins: 31,
                rules: 37,
            }),
        };
        assert_eq!(
            account_counts(account),
            ReplaceAccountCounts {
                profiles: 19,
                spaces: 23,
                items: Some(ReplaceItemCounts {
                    bookmarks: 29,
                    pins: 31,
                    rules: 37,
                }),
            }
        );
        // Items that are not known stay unknown.
        let unknown = AccountCounts {
            items: None,
            ..account
        };
        assert_eq!(account_counts(unknown).items, None);
    }

    #[test]
    fn each_refusal_of_the_store_has_an_answer_of_its_own_kind() {
        let profile = LocalProfileId::new("Profile 1".into()).unwrap();
        for (refusal, answer) in [
            (ReplaceRefusal::LifecycleHistory, LocalReplacement::History),
            (ReplaceRefusal::SyncHistory, LocalReplacement::History),
            (ReplaceRefusal::PendingWork, LocalReplacement::PendingWork),
            (
                ReplaceRefusal::ImportedLegacyData,
                LocalReplacement::ImportedData,
            ),
            (
                ReplaceRefusal::ProfileNotDeletable(profile),
                LocalReplacement::ProfileNotDeletable,
            ),
        ] {
            assert_eq!(refused(&refusal), answer, "{refusal:?}");
        }
    }
}
