//! The store follows the native Profiles of its device (owner decision of
//! 2026-11-19, `docs/m5-plan.md` open point 21), a lane of the mount.
//!
//! The Store's reconciliation owns every decision: which native Profile it
//! takes in as an ordinary row that is not mapped yet, which row it marks
//! absent, which absent row is available again, and what holds it. This
//! module carries the host's native list to it at every mount, for every
//! store alike (an account store, enrolled or not, and a guest's store), and
//! tells the host what changed.
//!
//! At the mount, once and before any other effect, the host is asked for its
//! native Profile list (`ObserveProfiles`). The mount does not wait for the
//! answer: `Ready`, reads and commands are served meanwhile. The core sets
//! no deadline for this list, as for the first list of the unlock: a host
//! whose list is not loaded yet answers when it is. An answer after the
//! mount closed names nothing.
//!
//! A reconciliation that changed rows is announced with the Profiles and the
//! Spaces, the families that it changes. One that the Store holds (a round
//! or a Profile pass of sync in progress, an open pairing, a creation whose
//! dispatch has no answer, a pending cleanup, an empty list, a store without
//! its first rows) writes nothing, and a list that the host cannot read
//! writes nothing either: the host is asked again after [`HELD_RETRY_MS`],
//! or as soon as a round ends, at most [`HELD_ASKS`] times in a mount. A
//! list is never kept for a later reconciliation: each try asks anew.
//!
//! A hold at a round's boundary is not retried here: the next round's
//! admission follows its own list.
//!
//! A host can have the store follow its list at once (ABI 1.36,
//! `FollowNativeProfiles`): when its list becomes ready and after a native
//! change that it knows of. The work asks the same question as the lane and
//! ends the lane's wait for a retry; it answers what the reconciliation of
//! its own list did. A rename of a Profile that the store does
//! not hold as available follows the list the same way before it begins.
//!
//! The Store also reconciles inside the steps that hold a complete native
//! list (the creation and the rename of a Profile, a round's admission, the
//! Profile maintenance). Their modules announce the Profiles and the Spaces
//! when such a step moved them, with [`Session::followed_natives`].
use super::Session;
use crate::{
    Answer, Completion, Effect, EffectResult, NativeProfileName, NativeProfilesFollowed, Ticket,
};
use phi_core::ids::{LocalProfileId, StoreId};
use phi_store::data::{
    self, pairing_review,
    profile_reconcile::Reconciliation,
    read::{Content, Family},
};
use std::collections::BTreeMap;

/// How long a reconciliation that the Store held waits before the host is
/// asked for its list again: about the length of a short round.
pub(super) const HELD_RETRY_MS: u64 = 10_000;

/// How often a mount asks again for a reconciliation that the Store held:
/// with [`HELD_RETRY_MS`], about five minutes. A later mount asks afresh.
pub(super) const HELD_ASKS: u32 = 30;

/// The families that a reconciliation changes: a row taken in, and the
/// availability of a Profile, which its Spaces show.
const FAMILIES: [Family; 2] = [Family::Profiles, Family::Spaces];

/// What the lane keeps between two turns of the worker.
#[derive(Default)]
pub(super) struct Natives {
    /// The list in flight.
    serial: Option<u64>,
    /// When a held reconciliation asks again.
    retry_at: Option<u64>,
    /// How often a held reconciliation asked again in this mount.
    asked_again: u32,
    /// Works of the host, by the list that each one asked for.
    waiting: BTreeMap<u64, Ticket>,
}

/// What one list did to the store: a reconciliation's result, or an error of
/// the Store for a list that is not valid.
pub(super) type Followed = Result<NativeProfilesFollowed, data::Error>;

/// The Profile rows of the read model, each with whether it is available,
/// device-only, in the account and leaving it (ABI 1.71: a follow can end
/// the leaving's wait, and a registration maps a row).
pub(super) type Marks = BTreeMap<LocalProfileId, (bool, bool, bool, bool)>;

fn natives(list: Vec<NativeProfileName>) -> Vec<pairing_review::NativeProfile> {
    list.into_iter()
        .map(|profile| pairing_review::NativeProfile {
            id: profile.id,
            name: profile.name,
            device_only: profile.device_only,
        })
        .collect()
}

impl Session<'_, '_, '_> {
    /// Asks the host for its native list: once at the mount, and again for
    /// a held reconciliation. One list is in flight at most.
    pub(super) fn ask_natives(&mut self) {
        if self.natives.serial.is_some() {
            return;
        }
        self.natives.retry_at = None;
        self.natives.serial = Some(self.mount.request(Effect::ObserveProfiles));
    }

    /// When the lane wants to be woken.
    pub(super) fn natives_wake(&self) -> Option<u64> {
        self.natives.retry_at
    }

    /// Asks again for a held reconciliation whose time came.
    pub(super) fn natives_tick(&mut self) {
        if self.natives.retry_at.is_some_and(|at| self.now() >= at) {
            self.ask_natives();
        }
    }

    /// A round ended: a reconciliation that waits asks again now, since a
    /// round is what most often holds it.
    pub(super) fn natives_after_round(&mut self) {
        if self.natives.retry_at.is_some() {
            self.natives.retry_at = Some(self.now());
        }
    }

    /// The Profile rows of the read model with their availability and their
    /// three flags, or none when they cannot be read.
    pub(super) fn profile_marks(&self) -> Option<Marks> {
        match self.store.read(self.token, Family::Profiles) {
            Ok(snapshot) => match snapshot.content {
                Content::Profiles(rows) => Some(
                    rows.into_iter()
                        .map(|row| {
                            (
                                row.id,
                                (
                                    row.available,
                                    row.device_only,
                                    row.in_account,
                                    row.leaving_account,
                                ),
                            )
                        })
                        .collect(),
                ),
                _ => None,
            },
            Err(_) => None,
        }
    }

    /// Announces the Profiles and the Spaces when a step of the Store that
    /// reconciles inside moved them: a row other than `own` came or went, or
    /// a row's availability or one of its flags changed. `own` is the row that the step itself
    /// writes, as a creation does. Another change of the step is announced
    /// by its module as before.
    pub(super) fn followed_natives(&mut self, before: Option<Marks>, own: Option<&LocalProfileId>) {
        let Some(before) = before else {
            return;
        };
        let Some(mut after) = self.profile_marks() else {
            return;
        };
        if let Some(own) = own
            && !before.contains_key(own)
        {
            after.remove(own);
        }
        if after != before {
            self.announce(&FAMILIES);
        }
    }

    /// Takes an answer when it is the lane's list or the list of a work of
    /// the host; otherwise hands it back. A work gets what its list did.
    pub(super) fn natives_answer(&mut self, serial: u64, answer: Answer) -> Option<Answer> {
        if self.natives.serial == Some(serial) {
            self.natives.serial = None;
            let _ = self.follow_answer(answer);
            return None;
        }
        let Some(ticket) = self.natives.waiting.remove(&serial) else {
            return Some(answer);
        };
        let completion = match self.follow_answer(answer) {
            Ok(done) => Completion::NativeProfilesFollowed(done),
            Err(error) => Completion::Failed(error),
        };
        self.mount.completed(ticket, completion);
        None
    }

    /// Reconciles the host's answer to `ObserveProfiles`, for the lane, a
    /// work of the host and a rename. A reconciliation that changed rows is
    /// announced; one that the Store holds, and a list that the host cannot
    /// read, are asked again by the lane later (at launch a host may not
    /// have its list loaded yet); a list that the rows follow ends the
    /// lane's wait.
    pub(super) fn follow_answer(&mut self, answer: Answer) -> Followed {
        // The registry admits only an answer of the effect's kind; anything
        // else proves nothing, as a list that the host cannot read.
        let list = match answer {
            Answer::Result(EffectResult::Profiles(Some(list))) => list,
            _ => {
                self.natives_later();
                return Ok(NativeProfilesFollowed::Unavailable);
            }
        };
        match self
            .store
            .reconcile_native_profiles(self.token, &natives(list))
        {
            Ok(Reconciliation::Changed { changed, .. }) => {
                self.natives.retry_at = None;
                self.announce(&FAMILIES);
                // A Profile taken in is no Profile of the account yet: the
                // Profile maintenance of a ready startup registers it without
                // waiting for a round, as for a new Profile.
                if !changed.taken_in.is_empty() {
                    self.pump_unlock();
                }
                Ok(NativeProfilesFollowed::Changed {
                    taken_in: changed.taken_in,
                    absent: changed.absent,
                    returned: changed.returned,
                })
            }
            Ok(Reconciliation::Unchanged) => {
                self.natives.retry_at = None;
                Ok(NativeProfilesFollowed::Unchanged)
            }
            Ok(Reconciliation::Held(hold)) => {
                self.natives_later();
                Ok(NativeProfilesFollowed::Held(hold))
            }
            // The list is invalid or the store refused it: nothing is
            // written, and the lane does not ask again in this mount.
            Err(error) => Err(error),
        }
    }

    /// The host asks the store to follow its native list now: the host is
    /// asked for its list at once, and the lane's wait for a retry ends. The
    /// list of each work is its own, so each work answers what its list did.
    pub(super) fn follow_natives_now(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self
                .mount
                .completed(ticket, Completion::Failed(data::Error::StaleSession));
        }
        self.natives.retry_at = None;
        self.mount.park(ticket);
        let serial = self.mount.request(Effect::ObserveProfiles);
        self.natives.waiting.insert(serial, ticket);
    }

    /// The mount closes: the works that wait for a list end. Nothing was
    /// written for them.
    pub(super) fn abandon_natives(&mut self) {
        for ticket in std::mem::take(&mut self.natives.waiting).into_values() {
            self.mount.completed(ticket, Completion::Cancelled);
        }
    }

    /// Asks again after [`HELD_RETRY_MS`], within [`HELD_ASKS`] in this
    /// mount.
    fn natives_later(&mut self) {
        if self.natives.asked_again < HELD_ASKS {
            self.natives.asked_again += 1;
            self.natives.retry_at = Some(self.now().saturating_add(HELD_RETRY_MS));
        }
    }
}
