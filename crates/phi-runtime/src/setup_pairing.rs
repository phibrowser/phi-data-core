//! The pairing of this device with the account: the last step of the
//! first-time setup. It makes the Profiles of the device Profiles of the
//! account, and after it the unlock of sync has something to unlock.
//!
//! The Store's pairing owns every decision: what the account holds, which
//! plan follows from the device's rows and the user's choices, which keys are
//! created, and when the device counts as paired. This module carries its
//! steps to the host as effects and its answers back.
//!
//! Two works. `ReviewPairing` reads what the account holds (its Profile
//! list, the keys of its Profiles, and the pages of its Spaces) and reviews
//! it against the device's rows and the host's native Profile list.
//! `ConfirmPairing` is the user's consent to what the review answered. It
//! reads the account again, because the Store takes a choice only with a
//! fresh confirmation, prepares one key for each Profile of the device,
//! creates those keys with the service, and completes the pairing. A Profile
//! that this work registered must be seen in a confirmed reading of the
//! account before the Store completes, so the work reviews and confirms a
//! second time by itself, with the same decisions.
//!
//! When the account holds no Profile and no Space but those that this
//! pairing itself made, nothing is to choose. Otherwise the review answers
//! with a view of what the account and the device hold, and the
//! confirmation takes the user's choices: which Profile of the account a
//! Profile of the device stands for, or that it becomes a new one, and the
//! same for each Space. The models of `phi_core::pairing` decide what a
//! choice may be. A Profile of the account that no Profile of the device
//! stands for can get a native Profile of its own on this device, which the
//! host makes (`setup_pairing_native.rs`).
//!
//! The pairing builds on the check of the device that `RegisterDevice` made
//! in this mount. A new check withdraws a review, as it does in the Store.
use super::{Session, Step as SetupStep, device::Enrolled};
use crate::{
    Answer, Completion, Effect, EffectResult, HttpAnswer, Pairing, PairingAccountProfile,
    PairingAccountSpace, PairingCancellation, PairingChoices, PairingLocalProfile,
    PairingLocalSpace, PairingReview, PairingView, Ticket,
};
use phi_core::{
    commands::{NativeProfileName, SpaceRef},
    ids::{EffectId, LocalProfileId, OperationId, ProfileUuid, StoreId},
    keys::{DevicePrivateKey, DevicePublicKey, http},
    pairing::{profiles, spaces},
    sync::http as transport,
};
use phi_store::data::{
    self, key_effects, pairing, pairing_preview, pairing_review, read::Family,
    registration::DeviceAuthorization,
};
use std::collections::{BTreeMap, BTreeSet};

#[path = "setup_pairing_native.rs"]
mod native;
#[path = "setup_pairing_options.rs"]
mod options;
#[path = "setup_pairing_replace.rs"]
mod replace;
use native::{Proven, Then};
pub(super) use replace::Step as ReplaceStep;

/// The rounds of review and confirmation that one `ConfirmPairing` runs at
/// most: the one that the user confirmed, the one that shows the Profiles
/// which the first registered with the service and made on the device, and
/// one more for a create that an earlier work left without an answer.
const ROUNDS: u8 = 3;
/// The creates of one Profile key that one work sends at most.
const KEY_CREATES: u8 = 2;

/// The review that waits for the user's confirmation.
pub(super) struct Reviewed {
    preview: pairing_preview::Handle,
    review: pairing_review::Handle,
}

/// What a work of the pairing was asked for.
pub(super) enum Asked {
    Review,
    /// With the user's choices, or with none for the proposal of the review.
    Confirm(Option<PairingChoices>),
}

pub(super) enum Step {
    /// The device key, for a review or for a confirmation.
    Key { asked: Asked },
    /// The account's Profile list.
    List {
        attempt: pairing_preview::ListAttempt,
        run: Run,
    },
    /// The key of one Profile of the account.
    ProfileKey {
        attempt: pairing_preview::ProfileAttempt,
        run: Run,
    },
    /// One page of the account's Spaces.
    Page {
        attempt: pairing_preview::PageAttempt,
        run: Run,
    },
    /// The native Profile list for a review.
    Inventory {
        attempt: pairing_review::InventoryAttempt,
        run: Run,
    },
    /// The native Profile list for a confirmation.
    Confirmation {
        attempt: pairing_review::ConfirmationAttempt,
        run: Run,
    },
    /// The read of the key of one Profile of this pairing.
    ChildRead {
        attempt: key_effects::ReadAttempt,
        run: Run,
        children: Children,
    },
    /// The create of the key of one Profile of this pairing.
    ChildWrite {
        attempt: key_effects::WriteAttempt,
        run: Run,
        children: Children,
    },
    /// The names that a new native Profile of this pairing can have.
    Names {
        attempt: pairing::native_profiles::NamesAttempt,
        run: Run,
        children: Children,
    },
    /// The making of a native Profile of this pairing, or the question what
    /// became of one.
    Native {
        attempt: pairing::native_profiles::Attempt,
        then: Then,
    },
}
impl Step {
    /// How the step ends when the mount closes before the host answered.
    pub(super) fn closing(&self) -> Completion {
        let confirming = match self {
            Self::Key { asked } => matches!(asked, Asked::Confirm(_)),
            Self::List { run, .. }
            | Self::ProfileKey { run, .. }
            | Self::Page { run, .. }
            | Self::Inventory { run, .. }
            | Self::Confirmation { run, .. }
            | Self::ChildRead { run, .. }
            | Self::ChildWrite { run, .. }
            | Self::Names { run, .. } => run.confirming(),
            Self::Native { then, .. } => then.confirming(),
        };
        match (self, confirming) {
            // Nothing was written yet.
            (Self::Key { .. }, _) => Completion::Cancelled,
            (_, true) => Completion::Pairing(Pairing::Unavailable),
            // A review writes nothing.
            (_, false) => Completion::Cancelled,
        }
    }
}

/// What a work of the pairing carries from one effect to the next.
pub(super) struct Run {
    key: DevicePrivateKey,
    proof: DeviceAuthorization,
    domain: OperationId,
    /// The reading of the account in progress.
    preview: pairing_preview::Handle,
    /// The index of the next Profile key to read.
    next_key: usize,
    stage: Stage,
    /// The rounds of review and confirmation that this work began.
    rounds: u8,
    /// The choices that the work confirms: those of the user, or the
    /// proposal of the review that the user confirmed. Every round of the
    /// work confirms the same ones.
    choices: Option<PairingChoices>,
    /// The native Profiles of the host's list that the confirmation of this
    /// round was made for.
    natives: BTreeSet<LocalProfileId>,
}
impl Run {
    fn confirming(&self) -> bool {
        !matches!(self.stage, Stage::Review)
    }
}

enum Stage {
    /// `ReviewPairing`: the reading and the review that the user is told.
    Review,
    /// `ConfirmPairing`: the reading that confirms a choice.
    Confirm(pairing_review::ChoiceHandle),
    /// `ConfirmPairing`: the reading and the review after Profiles were
    /// registered.
    Recheck,
}

/// The keys of the Profiles of one pairing, read and created one by one.
pub(super) struct Children {
    parent: pairing::Operation,
    ordinal: usize,
    pass: Pass,
    /// A create went out after the last confirmation.
    created: bool,
    /// The creates that went out for the Profile at `ordinal`.
    creates: u8,
    /// The native Profiles that are made when the pass ends: their keys are
    /// read and their names are chosen.
    natives: Vec<EffectId>,
    /// The settling pass: the confirmation under which the keys are prepared
    /// again when the pass ends. The reads of the pass do not consume it.
    confirmation: Option<pairing_review::Confirmation>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Pass {
    /// Before the keys are prepared again: the reads that settle what an
    /// earlier round created.
    Settle,
    /// After the keys are prepared: read each key, and create it when the
    /// account has none.
    Prepare,
}

fn inventory(list: Option<Vec<NativeProfileName>>) -> Option<pairing_review::InventoryResult> {
    Some(pairing_review::InventoryResult::Observed(
        list?
            .into_iter()
            .map(|profile| pairing_review::NativeProfile {
                id: profile.id,
                name: profile.name,
                device_only: profile.device_only,
            })
            .collect(),
    ))
}

fn response(answer: &HttpAnswer) -> Option<pairing_preview::HttpResponse<'_>> {
    match answer {
        HttpAnswer::Response { status, body, .. } => Some(pairing_preview::HttpResponse {
            status: *status,
            body,
        }),
        HttpAnswer::NoResponse => None,
    }
}

/// The Profiles that a pairing intent registers, each with the Profile of
/// the device that it stands for.
fn registered(parent: &pairing::Operation) -> Vec<(profiles::Decision, ProfileUuid)> {
    parent
        .profiles
        .iter()
        .enumerate()
        .filter(|(_, decision)| matches!(decision, profiles::Decision::RegisterNew { .. }))
        .filter_map(|(ordinal, decision)| {
            Some((decision.clone(), parent.profile_step(ordinal)?.remote))
        })
        .collect()
}

impl Session<'_, '_, '_> {
    /// Ends a work of the pairing with an outcome that both works have.
    fn pairing_ended(
        &mut self,
        ticket: Ticket,
        run: &Run,
        review: PairingReview,
        pairing: Pairing,
    ) {
        self.drop_pairing(Some(&run.preview));
        let completion = if run.confirming() {
            Completion::Pairing(pairing)
        } else {
            Completion::PairingReview(review)
        };
        self.mount.completed(ticket, completion);
    }

    fn pairing_unavailable(&mut self, ticket: Ticket, run: &Run) {
        self.pairing_ended(
            ticket,
            run,
            PairingReview::Unavailable,
            Pairing::Unavailable,
        );
    }

    fn pairing_failed(&mut self, ticket: Ticket, run: &Run, error: data::Error) {
        // What the review showed no longer holds: the user reviews again.
        if run.confirming()
            && matches!(
                error,
                data::Error::PairingReview(pairing_review::Refusal::Changed)
            )
        {
            return self.confirmation_ended(ticket, run, Pairing::ChoicesRequired);
        }
        self.drop_pairing(Some(&run.preview));
        self.setup_failed(ticket, error);
    }

    /// Forgets the review that waited, and withdraws the reading in
    /// progress in the Store.
    pub(super) fn drop_pairing(&mut self, preview: Option<&pairing_preview::Handle>) {
        self.setup.reviewed = None;
        if let Some(preview) = preview {
            let _ = self.store.cancel_pairing_preview(self.token, preview);
        }
    }

    /// The check of the device that this mount made, if it still stands.
    fn standing_check(&mut self) -> Option<(DeviceAuthorization, OperationId, DevicePublicKey)> {
        let Enrolled {
            proof,
            domain,
            device,
        } = self.setup.enrolled.as_ref()?;
        self.store
            .validate_device_authorization(self.token, proof)
            .ok()?;
        Some((proof.clone(), *domain, device.clone()))
    }

    /// Reads what the account holds and reviews it against this device.
    pub(in super::super) fn review_pairing(&mut self, ticket: Ticket, store: StoreId) {
        self.begin_pairing(ticket, store, Asked::Review);
    }

    /// Cancels the pairing that was staged, and forgets the review that
    /// waits. What the pairing made with the service and on the device
    /// stays.
    pub(in super::super) fn cancel_pairing(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        let answer = |cancellation| Completion::PairingCancellation(cancellation);
        if self.setup.flow.is_some() {
            return self
                .mount
                .completed(ticket, answer(PairingCancellation::Busy));
        }
        match self.store.unlockable_enrollment(self.token) {
            Ok(Some(_)) => {
                return self
                    .mount
                    .completed(ticket, answer(PairingCancellation::Paired));
            }
            Ok(None) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        // The review that waits is forgotten, and its reading is withdrawn
        // in the Store, which retires what was confirmed with it.
        if let Some(reviewed) = self.setup.reviewed.take() {
            self.drop_pairing(Some(&reviewed.preview));
        }
        let cancelled = self
            .store
            .current_pairing(self.token)
            .and_then(|staged| match staged {
                Some(parent) => self
                    .store
                    .cancel_pairing(self.token, parent.operation)
                    .map(|_| true),
                None => Ok(false),
            });
        match cancelled {
            Ok(true) => {
                self.announce_setup();
                self.mount
                    .completed(ticket, answer(PairingCancellation::Cancelled));
            }
            Ok(false) => self
                .mount
                .completed(ticket, answer(PairingCancellation::NothingStaged)),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Pairs the device as the last review answered, with the user's
    /// choices.
    pub(in super::super) fn confirm_pairing(
        &mut self,
        ticket: Ticket,
        store: StoreId,
        choices: Option<PairingChoices>,
    ) {
        self.begin_pairing(ticket, store, Asked::Confirm(choices));
    }

    fn begin_pairing(&mut self, ticket: Ticket, store: StoreId, asked: Asked) {
        let confirm = matches!(asked, Asked::Confirm(_));
        let answer = |review: PairingReview, pairing: Pairing| {
            if confirm {
                Completion::Pairing(pairing)
            } else {
                Completion::PairingReview(review)
            }
        };
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self
                .mount
                .completed(ticket, answer(PairingReview::Busy, Pairing::Busy));
        }
        match self.store.unlockable_enrollment(self.token) {
            Ok(Some(_)) => {
                return self
                    .mount
                    .completed(ticket, answer(PairingReview::Paired, Pairing::Paired));
            }
            Ok(None) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        if self.standing_check().is_none() {
            self.setup.enrolled = None;
            self.setup.reviewed = None;
            return self.mount.completed(
                ticket,
                answer(PairingReview::RegisterDevice, Pairing::RegisterDevice),
            );
        }
        if confirm && self.setup.reviewed.is_none() {
            return self
                .mount
                .completed(ticket, Completion::Pairing(Pairing::NothingReviewed));
        }
        self.setup_wait(
            ticket,
            Effect::ReadDeviceKey,
            SetupStep::from(Step::Key { asked }),
        );
    }

    /// Takes an answer of the host for a step of the pairing.
    pub(super) fn pairing_answer(&mut self, ticket: Ticket, step: Step, answer: Answer) {
        match (step, answer) {
            (Step::Key { asked }, Answer::DeviceKey(key)) => {
                self.pairing_with_key(ticket, asked, key);
            }
            (Step::Key { asked }, Answer::Result(EffectResult::DeviceKeyMissing)) => {
                let completion = if matches!(asked, Asked::Confirm(_)) {
                    Completion::Pairing(Pairing::DeviceKeyMissing)
                } else {
                    Completion::PairingReview(PairingReview::DeviceKeyMissing)
                };
                self.mount.completed(ticket, completion);
            }
            // The secret store cannot be read now (ABI 1.67): nothing is
            // read or written.
            (Step::Key { asked }, Answer::Result(EffectResult::DeviceKeyUnavailable)) => {
                let completion = if matches!(asked, Asked::Confirm(_)) {
                    Completion::Pairing(Pairing::DeviceKeyUnavailable)
                } else {
                    Completion::PairingReview(PairingReview::DeviceKeyUnavailable)
                };
                self.mount.completed(ticket, completion);
            }
            (Step::List { attempt, run }, Answer::Result(EffectResult::Http(answer))) => {
                self.account_listed(ticket, attempt, run, &answer);
            }
            (Step::ProfileKey { attempt, run }, Answer::Result(EffectResult::Http(answer))) => {
                self.account_key_read(ticket, attempt, run, &answer);
            }
            (Step::Page { attempt, run }, Answer::Result(EffectResult::Http(answer))) => {
                self.account_page_read(ticket, attempt, run, &answer);
            }
            (Step::Inventory { attempt, run }, Answer::Result(EffectResult::Profiles(list))) => {
                self.pairing_reviewed(ticket, attempt, run, list);
            }
            (Step::Confirmation { attempt, run }, Answer::Result(EffectResult::Profiles(list))) => {
                self.pairing_confirmed(ticket, attempt, run, list);
            }
            (
                Step::ChildRead {
                    attempt,
                    run,
                    children,
                },
                Answer::Result(EffectResult::Http(answer)),
            ) => self.child_read(ticket, attempt, run, children, &answer),
            (
                Step::ChildWrite {
                    attempt,
                    run,
                    children,
                },
                Answer::Result(EffectResult::Http(answer)),
            ) => self.child_written(ticket, attempt, run, children, &answer),
            (
                Step::Names {
                    attempt,
                    run,
                    children,
                },
                Answer::Result(EffectResult::ProfileNames(names)),
            ) => {
                self.names_answered(ticket, attempt, run, children, names);
            }
            (
                Step::Native { attempt, then },
                Answer::Result(EffectResult::ProfileCreation(creation)),
            ) => self.native_answered(ticket, attempt, then, creation),
            // The registry admits only an answer of the effect's kind.
            (step, _) => {
                match &step {
                    Step::List { run, .. }
                    | Step::ProfileKey { run, .. }
                    | Step::Page { run, .. }
                    | Step::Inventory { run, .. }
                    | Step::Confirmation { run, .. }
                    | Step::ChildRead { run, .. }
                    | Step::ChildWrite { run, .. }
                    | Step::Names { run, .. } => self.drop_pairing(Some(&run.preview)),
                    Step::Native { then, .. } => self.drop_pairing(then.preview()),
                    Step::Key { .. } => {}
                }
                self.setup_failed(ticket, data::Error::InvalidData);
            }
        }
    }

    /// The device key arrived: the work begins its first reading of the
    /// account.
    fn pairing_with_key(&mut self, ticket: Ticket, asked: Asked, key: DevicePrivateKey) {
        let confirm = matches!(asked, Asked::Confirm(_));
        let answer = |review: PairingReview, pairing: Pairing| {
            if confirm {
                Completion::Pairing(pairing)
            } else {
                Completion::PairingReview(review)
            }
        };
        let Some((proof, domain, checked)) = self.standing_check() else {
            self.setup.reviewed = None;
            return self.mount.completed(
                ticket,
                answer(PairingReview::RegisterDevice, Pairing::RegisterDevice),
            );
        };
        // The pairing goes on with the device key that was checked.
        if key.public_key().ok().as_ref() != Some(&checked) {
            self.setup.reviewed = None;
            return self.mount.completed(
                ticket,
                answer(PairingReview::DeviceKeyChanged, Pairing::DeviceKeyChanged),
            );
        }
        self.settle_creations(ticket, asked, key, proof, domain);
    }

    /// Begins what a work of the pairing was asked for, after the creations
    /// of an earlier work are settled.
    fn begin_work(
        &mut self,
        ticket: Ticket,
        asked: Asked,
        key: DevicePrivateKey,
        proof: DeviceAuthorization,
        domain: OperationId,
    ) {
        let choices = match asked {
            Asked::Review => {
                // A new review replaces the one that waited.
                self.setup.reviewed = None;
                return self.read_account(ticket, key, proof, domain, Stage::Review, 0, None);
            }
            Asked::Confirm(choices) => choices,
        };
        let Some(reviewed) = self.setup.reviewed.take() else {
            return self
                .mount
                .completed(ticket, Completion::Pairing(Pairing::NothingReviewed));
        };
        self.choose(ticket, key, proof, domain, reviewed, choices, 1);
    }

    /// Ends a confirmation with its answer.
    fn confirmation_ended(&mut self, ticket: Ticket, run: &Run, pairing: Pairing) {
        self.drop_pairing(Some(&run.preview));
        self.mount.completed(ticket, Completion::Pairing(pairing));
    }

    /// Records the choices for a review, and begins the reading that
    /// confirms them. They are the user's, or the proposal of the review
    /// when the user sent none, with each Profile that this pairing
    /// registered adopted onto the Profile of the device that it was
    /// registered for. The Store plans them and refuses what is no plan.
    #[allow(clippy::too_many_arguments)]
    fn choose(
        &mut self,
        ticket: Ticket,
        key: DevicePrivateKey,
        proof: DeviceAuthorization,
        domain: OperationId,
        reviewed: Reviewed,
        choices: Option<PairingChoices>,
        rounds: u8,
    ) {
        let now = self.now();
        // The choices that the user made are checked once, when the user
        // confirms them. The later rounds of the work confirm the same ones.
        let made = choices.is_some() && rounds == 1;
        let chosen = match choices {
            Some(choices) => Ok(choices),
            None => self.proposal(&reviewed),
        }
        .and_then(|choices| {
            let planned = self.store_choices(&reviewed.preview, &choices)?;
            if made {
                self.takes(&reviewed, &choices, &planned)?;
            }
            let choice = self
                .store
                .choose_pairing(self.token, &reviewed.review, planned, now)?;
            Ok((choice, choices))
        });
        let refused = match chosen {
            Ok((choice, choices)) => {
                return self.read_account(
                    ticket,
                    key,
                    proof,
                    domain,
                    Stage::Confirm(choice),
                    rounds,
                    Some(choices),
                );
            }
            Err(data::Error::ProfileChoice(profiles::Error::Undecided))
            | Err(data::Error::SpaceChoice(spaces::Error::Undecided)) => Pairing::ChoicesIncomplete,
            Err(data::Error::ProfileChoice(
                profiles::Error::InvalidSelection
                | profiles::Error::DuplicateClaim
                | profiles::Error::AmbiguousIdentity
                | profiles::Error::TooLarge,
            ))
            | Err(data::Error::SpaceChoice(
                spaces::Error::ReservedIdentity
                | spaces::Error::AmbiguousIdentity
                | spaces::Error::TooLarge,
            )) => Pairing::ChoicesRefused,
            // The device is not as the review showed it.
            Err(data::Error::PairingReview(pairing_review::Refusal::Changed)) => {
                self.drop_pairing(Some(&reviewed.preview));
                return self
                    .mount
                    .completed(ticket, Completion::Pairing(Pairing::ChoicesRequired));
            }
            Err(error) => {
                self.drop_pairing(Some(&reviewed.preview));
                return self.setup_failed(ticket, error);
            }
        };
        if rounds == 1 {
            // The user's choices are no plan. The review still stands, and
            // the user corrects them.
            self.setup.reviewed = Some(reviewed);
            self.mount.completed(ticket, Completion::Pairing(refused));
        } else {
            // The choices were a plan when the user confirmed them: the
            // account holds something that it did not hold then.
            self.drop_pairing(Some(&reviewed.preview));
            self.mount
                .completed(ticket, Completion::Pairing(Pairing::ChoicesRequired));
        }
    }

    /// The Profiles that the pairing intent of this store registered and
    /// that the account now lists, each with the Profile of the device that
    /// it was registered for. They keep the decisions of the intent.
    fn own_adoptions(
        &self,
        preview: &pairing_preview::Handle,
    ) -> Result<Vec<(LocalProfileId, ProfileUuid)>, data::Error> {
        let Some(parent) = self.store.current_pairing(self.token)? else {
            return Ok(Vec::new());
        };
        let listed: BTreeSet<&ProfileUuid> = self
            .store
            .pairing_preview(self.token, preview)?
            .registry()
            .iter()
            .map(|remote| &remote.id)
            .collect();
        Ok(registered(&parent)
            .into_iter()
            .filter_map(|(decision, remote)| match decision {
                profiles::Decision::RegisterNew { local, .. } if listed.contains(&remote) => {
                    Some((local, remote))
                }
                _ => None,
            })
            .collect())
    }

    /// The choices as the Store takes them, with the adoptions that keep the
    /// decisions of the pairing intent.
    fn store_choices(
        &self,
        preview: &pairing_preview::Handle,
        choices: &PairingChoices,
    ) -> Result<pairing_review::Choices, data::Error> {
        let mut planned = pairing_review::Choices {
            profiles: choices.profiles.clone(),
            remotes: choices
                .account_profiles
                .iter()
                .map(|(remote, local)| {
                    (remote.clone(), profiles::RemoteChoice::Adopt(local.clone()))
                })
                .collect(),
            spaces: choices
                .spaces
                .iter()
                .map(|(space, choice)| (SpaceRef::Space(space.clone()), choice.clone()))
                .collect(),
        };
        for remote in &choices.create {
            planned
                .remotes
                .insert(remote.clone(), profiles::RemoteChoice::CreateLocal);
        }
        for (local, remote) in self.own_adoptions(preview)? {
            planned
                .profiles
                .insert(local, profiles::Choice::Remote(remote));
        }
        // A Profile that the pairing made on this device adopts the Profile
        // of the account that it was made for.
        for (remote, local) in self.created_profiles()? {
            planned
                .remotes
                .insert(remote, profiles::RemoteChoice::Adopt(local));
        }
        Ok(planned)
    }

    /// Whether the pairing model takes each of the user's choices as the
    /// user made it. A choice that names a Profile or a Space which the
    /// view does not show, and one that the model would set aside (for the
    /// Profile whose proposal is fixed, for a Profile or a Space that
    /// cannot stand for the one that it names, or for a Space of the account
    /// that an earlier Space of the device already stands for), is refused:
    /// what the user chose is never replaced by something else in silence.
    /// So is a new native Profile for a Profile of the account that cannot
    /// have one, that another choice names too, or without a name to fall
    /// back on.
    fn takes(
        &self,
        reviewed: &Reviewed,
        choices: &PairingChoices,
        planned: &pairing_review::Choices,
    ) -> Result<(), data::Error> {
        let refused = || data::Error::ProfileChoice(profiles::Error::InvalidSelection);
        // A Profile that the staged pairing made stands for the Profile of
        // the account that it was made for.
        for (remote, local) in self.created_profiles()? {
            if choices
                .profiles
                .get(&local)
                .is_some_and(|choice| choice != &profiles::Choice::Remote(remote.clone()))
            {
                return Err(refused());
            }
        }
        let view = self.store.pairing_review(self.token, &reviewed.review)?;
        let held = view.profiles();
        let model = profiles::Model::new(
            held.clone(),
            planned.profiles.clone(),
            planned.remotes.clone(),
        )
        .map_err(data::Error::ProfileChoice)?;
        for (id, choice) in &choices.profiles {
            let local = held
                .locals
                .iter()
                .find(|local| &local.id == id)
                .ok_or_else(refused)?;
            let shown = match choice {
                profiles::Choice::Remote(remote) => held.remotes.iter().any(|r| &r.id == remote),
                profiles::Choice::RegisterNew => true,
            };
            if !shown || &model.selection(local) != choice {
                return Err(refused());
            }
        }
        for (id, local) in &choices.account_profiles {
            let remote = held
                .remotes
                .iter()
                .find(|remote| &remote.id == id)
                .ok_or_else(refused)?;
            if model.remote_choice(remote) != Some(&profiles::RemoteChoice::Adopt(local.clone())) {
                return Err(refused());
            }
        }
        if !choices.create.is_empty() && choices.new_profile_name.trim().is_empty() {
            return Err(refused());
        }
        for id in &choices.create {
            let remote = held
                .remotes
                .iter()
                .find(|remote| &remote.id == id)
                .ok_or_else(refused)?;
            // A Profile that another choice adopts is not made: the check of
            // the adoptions above refused that already.
            if model.remote_choice(remote) != Some(&profiles::RemoteChoice::CreateLocal) {
                return Err(refused());
            }
        }
        let model = spaces::Model::new(view.spaces().clone(), planned.spaces.clone())
            .map_err(data::Error::SpaceChoice)?;
        for (id, choice) in &choices.spaces {
            let space = SpaceRef::Space(id.clone());
            let row = model
                .rows()
                .into_iter()
                .find(|row| row.id == space)
                .ok_or_else(refused)?;
            if model.assignment(row) != Some(choice) {
                return Err(refused());
            }
        }
        Ok(())
    }

    /// What a review proposes, and what a confirmation without choices
    /// confirms. A Profile of the device stands for the Profile of the
    /// account that the pairing model matches it with at first: the default
    /// one for the default one, and one of the same name; otherwise it
    /// becomes a new Profile of the account. A Space of the device becomes a
    /// new Space of the account when the account holds no Space at all that
    /// it could stand for, and has no proposal otherwise.
    fn proposal(&self, reviewed: &Reviewed) -> Result<PairingChoices, data::Error> {
        let view = self.store.pairing_review(self.token, &reviewed.review)?;
        let profiles = profiles::Model::initial_selections(view.profiles())
            .map_err(data::Error::ProfileChoice)?;
        let held = view.spaces();
        // A reading that skipped entities does not prove that the account
        // holds no Space.
        let spaces = if held.remotes.is_empty() && held.skipped_entities == 0 {
            spaces::Model::new(held.clone(), BTreeMap::new())
                .map_err(data::Error::SpaceChoice)?
                .rows()
                .into_iter()
                .filter_map(|row| match &row.id {
                    SpaceRef::Space(id) => Some((id.clone(), spaces::Assignment::AddAsNew)),
                    SpaceRef::Default => None,
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        Ok(PairingChoices {
            profiles,
            spaces,
            ..PairingChoices::default()
        })
    }

    /// What the review shows the user: the Profiles and the Spaces of the
    /// device and of the account, with the proposal for each Profile of the
    /// device.
    fn pairing_view(&self, reviewed: &Reviewed) -> Result<PairingView, data::Error> {
        let mut proposed = self.proposal(reviewed)?.profiles;
        for (local, remote) in self.own_adoptions(&reviewed.preview)? {
            proposed.insert(local, profiles::Choice::Remote(remote));
        }
        for (remote, local) in self.created_profiles()? {
            proposed.insert(local, profiles::Choice::Remote(remote));
        }
        let view = self.store.pairing_review(self.token, &reviewed.review)?;
        let model = profiles::Model::new(view.profiles().clone(), proposed, BTreeMap::new())
            .map_err(data::Error::ProfileChoice)?;
        let fixed = model.fixed_default().is_some();
        let held = view.spaces();
        let rows =
            spaces::Model::new(held.clone(), BTreeMap::new()).map_err(data::Error::SpaceChoice)?;
        Ok(PairingView {
            profiles: view
                .profiles()
                .locals
                .iter()
                .map(|local| PairingLocalProfile {
                    id: local.id.clone(),
                    name: local.name.clone(),
                    is_default: local.is_default,
                    proposal: model.selection(local),
                    fixed: local.is_default && fixed,
                })
                .collect(),
            account_profiles: view
                .profiles()
                .remotes
                .iter()
                .map(|remote| PairingAccountProfile {
                    id: remote.id.clone(),
                    name: remote.name.clone(),
                    is_default: remote.is_default,
                    creatable: remote.name.is_some()
                        && model.authoritative_default() != Some(&remote.id),
                })
                .collect(),
            spaces: rows
                .rows()
                .into_iter()
                .filter_map(|row| match &row.id {
                    SpaceRef::Space(id) => Some(PairingLocalSpace {
                        id: id.clone(),
                        profile: row.profile.clone(),
                        name: row.name.clone(),
                        color_hex: row.color.clone(),
                        icon_name: row.icon.clone(),
                    }),
                    SpaceRef::Default => None,
                })
                .collect(),
            account_spaces: held
                .remotes
                .iter()
                .map(|remote| PairingAccountSpace {
                    id: remote.id.clone(),
                    profile: remote.profile.clone(),
                    profile_name: held.remote_profile_names.get(&remote.profile).cloned(),
                    name: remote.name.clone(),
                    color_hex: remote.color.clone(),
                    icon_name: remote.icon.clone(),
                    theme: remote.theme.clone(),
                    overlay_opacity_light: remote.light,
                    overlay_opacity_dark: remote.dark,
                })
                .collect(),
            skipped_entities: held.skipped_entities,
        })
    }

    /// Whether the account holds nothing but what this pairing itself made:
    /// no Space, and no Profile other than those that the pairing intent of
    /// this store registered. A reading that skipped entities proves
    /// neither.
    fn nothing_to_choose(&self, preview: &pairing_preview::Handle) -> Result<bool, data::Error> {
        let own: BTreeSet<ProfileUuid> = self
            .store
            .current_pairing(self.token)?
            .map(|parent| {
                registered(&parent)
                    .into_iter()
                    .map(|(_, remote)| remote)
                    .collect()
            })
            .unwrap_or_default();
        let account = self.store.pairing_preview(self.token, preview)?;
        Ok(account.spaces().spaces().is_empty()
            && account.spaces().skipped_entities() == 0
            && account
                .registry()
                .iter()
                .all(|remote| own.contains(&remote.id)))
    }

    /// Begins a reading of the account: its Profile list first.
    #[allow(clippy::too_many_arguments)]
    fn read_account(
        &mut self,
        ticket: Ticket,
        key: DevicePrivateKey,
        proof: DeviceAuthorization,
        domain: OperationId,
        stage: Stage,
        rounds: u8,
        choices: Option<PairingChoices>,
    ) {
        let now = self.now();
        let preview = match self
            .store
            .start_pairing_preview(self.token, domain, &proof, now)
        {
            Ok(preview) => preview,
            Err(error) => {
                self.drop_pairing(None);
                return self.setup_failed(ticket, error);
            }
        };
        let run = Run {
            key,
            proof,
            domain,
            preview,
            next_key: 0,
            stage,
            rounds,
            choices,
            natives: BTreeSet::new(),
        };
        match self
            .store
            .issue_pairing_profile_list(self.token, &run.preview, now)
        {
            Ok(attempt) => {
                let request = http::Request {
                    method: http::Method::Get,
                    path: attempt.path().into(),
                    body: None,
                };
                self.setup_wait(
                    ticket,
                    Effect::Http(request),
                    SetupStep::from(Step::List { attempt, run }),
                );
            }
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }

    /// Ends a work whose reading of the account got an answer that the
    /// Store refused: a refused token, an answer that is none, or one that
    /// the Store cannot read.
    fn reading_refused(&mut self, ticket: Ticket, run: &Run, status: u16, error: data::Error) {
        match status {
            // The Store withdrew the check of the device.
            401 | 403 => {
                self.setup.enrolled = None;
                self.pairing_ended(
                    ticket,
                    run,
                    PairingReview::NotSignedIn,
                    Pairing::NotSignedIn,
                );
            }
            200 => self.pairing_failed(ticket, run, error),
            _ => self.pairing_unavailable(ticket, run),
        }
    }

    /// The service answered the account's Profile list.
    fn account_listed(
        &mut self,
        ticket: Ticket,
        attempt: pairing_preview::ListAttempt,
        run: Run,
        answer: &HttpAnswer,
    ) {
        let Some(response) = response(answer) else {
            return self.pairing_unavailable(ticket, &run);
        };
        let status = response.status;
        let now = self.now();
        match self
            .store
            .finish_pairing_profile_list(attempt, response, now)
        {
            Ok(()) => self.next_account_read(ticket, run),
            Err(error) => self.reading_refused(ticket, &run, status, error),
        }
    }

    /// Reads the key of the next Profile that the account lists, and after
    /// the last one the pages of the account's Spaces.
    fn next_account_read(&mut self, ticket: Ticket, mut run: Run) {
        let now = self.now();
        let listed = match self.store.pairing_profile_ids(self.token, &run.preview) {
            Ok(ids) => ids.len(),
            Err(error) => return self.pairing_failed(ticket, &run, error),
        };
        if run.next_key < listed {
            let index = run.next_key;
            run.next_key += 1;
            return match self
                .store
                .issue_pairing_profile_key(self.token, &run.preview, index, now)
            {
                Ok(attempt) => {
                    let request = http::Request {
                        method: http::Method::Get,
                        path: attempt.path(),
                        body: None,
                    };
                    self.setup_wait(
                        ticket,
                        Effect::Http(request),
                        SetupStep::from(Step::ProfileKey { attempt, run }),
                    );
                }
                Err(error) => self.pairing_failed(ticket, &run, error),
            };
        }
        match self.store.issue_pairing_page(self.token, &run.preview, now) {
            Ok(attempt) => {
                let Some(request) = transport::command(attempt.device_id(), attempt.body()) else {
                    return self.pairing_failed(ticket, &run, data::Error::InvalidData);
                };
                self.setup_wait(
                    ticket,
                    Effect::Http(request),
                    SetupStep::from(Step::Page { attempt, run }),
                );
            }
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }

    /// The service answered the read of one Profile key of the account.
    fn account_key_read(
        &mut self,
        ticket: Ticket,
        attempt: pairing_preview::ProfileAttempt,
        run: Run,
        answer: &HttpAnswer,
    ) {
        let Some(response) = response(answer) else {
            return self.pairing_unavailable(ticket, &run);
        };
        let status = response.status;
        let now = self.now();
        match self
            .store
            .finish_pairing_profile_key(attempt, response, &run.key, now)
        {
            Ok(()) => self.next_account_read(ticket, run),
            Err(error) => self.reading_refused(ticket, &run, status, error),
        }
    }

    /// The service answered one page of the account's Spaces.
    fn account_page_read(
        &mut self,
        ticket: Ticket,
        attempt: pairing_preview::PageAttempt,
        run: Run,
        answer: &HttpAnswer,
    ) {
        let Some(response) = response(answer) else {
            return self.pairing_unavailable(ticket, &run);
        };
        let status = response.status;
        let now = self.now();
        match self
            .store
            .finish_pairing_page(attempt, response, &run.key, now)
        {
            // More pages follow.
            Ok(false) => self.next_account_read(ticket, run),
            Ok(true) => self.account_read(ticket, run),
            Err(error) => self.reading_refused(ticket, &run, status, error),
        }
    }

    /// The reading of the account is complete: the native Profile list is
    /// asked for, for a review or for the confirmation of a choice.
    fn account_read(&mut self, ticket: Ticket, run: Run) {
        let now = self.now();
        match &run.stage {
            Stage::Review | Stage::Recheck => {
                match self
                    .store
                    .issue_pairing_review(self.token, &run.preview, now)
                {
                    Ok(attempt) => self.setup_wait(
                        ticket,
                        Effect::ObserveProfiles,
                        SetupStep::from(Step::Inventory { attempt, run }),
                    ),
                    Err(error) => self.pairing_failed(ticket, &run, error),
                }
            }
            Stage::Confirm(choice) => {
                match self
                    .store
                    .issue_pairing_confirmation(self.token, choice, &run.preview, now)
                {
                    Ok(attempt) => self.setup_wait(
                        ticket,
                        Effect::ObserveProfiles,
                        SetupStep::from(Step::Confirmation { attempt, run }),
                    ),
                    Err(error) => self.pairing_failed(ticket, &run, error),
                }
            }
        }
    }

    /// The host answered the native Profile list of a review.
    fn pairing_reviewed(
        &mut self,
        ticket: Ticket,
        attempt: pairing_review::InventoryAttempt,
        run: Run,
        list: Option<Vec<NativeProfileName>>,
    ) {
        let now = self.now();
        let Some(observed) = inventory(list) else {
            // The Store ends the review that has no list.
            let _ = self.store.finish_pairing_review(
                attempt,
                pairing_review::InventoryResult::Unavailable,
                now,
            );
            return self.pairing_ended(
                ticket,
                &run,
                PairingReview::ProfilesUnavailable,
                Pairing::ProfilesUnavailable,
            );
        };
        let review = match self.store.finish_pairing_review(attempt, observed, now) {
            Ok(review) => review,
            Err(error) => return self.pairing_failed(ticket, &run, error),
        };
        let Run {
            key,
            proof,
            domain,
            preview,
            stage,
            rounds,
            choices,
            ..
        } = run;
        let reviewed = Reviewed { preview, review };
        match stage {
            // The user is told, and the review waits for the confirmation.
            Stage::Review => {
                let answer = self
                    .nothing_to_choose(&reviewed.preview)
                    .and_then(|nothing| {
                        if nothing {
                            Ok(PairingReview::NothingToChoose)
                        } else {
                            self.pairing_view(&reviewed)
                                .map(|view| PairingReview::ChoicesRequired(Box::new(view)))
                        }
                    });
                match answer {
                    Ok(answer) => {
                        self.setup.reviewed = Some(reviewed);
                        self.mount
                            .completed(ticket, Completion::PairingReview(answer));
                    }
                    Err(error) => {
                        self.drop_pairing(Some(&reviewed.preview));
                        self.setup_failed(ticket, error);
                    }
                }
            }
            // The choices are those that the user confirmed.
            _ => self.choose(ticket, key, proof, domain, reviewed, choices, rounds + 1),
        }
    }

    /// The host answered the native Profile list of a confirmation: the
    /// keys of the Profiles follow.
    fn pairing_confirmed(
        &mut self,
        ticket: Ticket,
        attempt: pairing_review::ConfirmationAttempt,
        mut run: Run,
        list: Option<Vec<NativeProfileName>>,
    ) {
        let now = self.now();
        run.natives = list
            .iter()
            .flatten()
            .map(|profile| profile.id.clone())
            .collect();
        let Some(observed) = inventory(list) else {
            let _ = self.store.finish_pairing_confirmation(
                attempt,
                pairing_review::InventoryResult::Unavailable,
                now,
            );
            return self.pairing_ended(
                ticket,
                &run,
                PairingReview::ProfilesUnavailable,
                Pairing::ProfilesUnavailable,
            );
        };
        let confirmation = match self
            .store
            .finish_pairing_confirmation(attempt, observed, now)
        {
            Ok(confirmation) => confirmation,
            Err(error) => return self.pairing_failed(ticket, &run, error),
        };
        // An intent that an earlier round or an earlier mount staged is
        // continued: its creates are settled before its keys are prepared
        // again.
        match self.store.current_pairing(self.token) {
            Ok(Some(parent)) => self.next_child(
                ticket,
                run,
                Children {
                    parent,
                    ordinal: 0,
                    pass: Pass::Settle,
                    created: false,
                    creates: 0,
                    natives: Vec::new(),
                    confirmation: Some(confirmation),
                },
            ),
            Ok(None) => {
                let mut id = [0; 16];
                if getrandom::fill(&mut id).is_err() {
                    return self.pairing_failed(
                        ticket,
                        &run,
                        data::Error::Key(phi_core::keys::Error::RandomUnavailable),
                    );
                }
                // A Profile that a cancelled pairing made can be part of
                // this one: the Store wants it proven first.
                self.prove_creations(
                    ticket,
                    run,
                    Proven::Prepare {
                        operation: OperationId::from_bytes(id),
                        confirmation,
                    },
                );
            }
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }

    /// Prepares the keys of the pairing's Profiles under a confirmation, and
    /// reads the first one.
    fn prepare_keys(
        &mut self,
        ticket: Ticket,
        run: Run,
        operation: OperationId,
        confirmation: &pairing_review::Confirmation,
    ) {
        let now = self.now();
        let prepared =
            self.store
                .begin_pairing_keys(self.token, operation, confirmation, &run.key, now);
        self.announce_setup();
        match prepared {
            Ok(parent) => self.next_child(
                ticket,
                run,
                Children {
                    parent,
                    ordinal: 0,
                    pass: Pass::Prepare,
                    created: false,
                    creates: 0,
                    natives: Vec::new(),
                    confirmation: None,
                },
            ),
            // The pairing that is staged holds other decisions than those
            // that were confirmed now.
            Err(data::Error::OperationIdConflict) => {
                self.confirmation_ended(ticket, &run, Pairing::ChoicesDiffer);
            }
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }

    /// Reads the key of the next Profile of the pairing. After the last one
    /// of the settling pass the keys are prepared again; after the last one
    /// of the preparing pass the native Profiles are made, and the pairing is
    /// completed, or reviewed once more when a Profile was made or a key was
    /// created since the confirmation.
    fn next_child(&mut self, ticket: Ticket, run: Run, mut children: Children) {
        let Some(step) = children.parent.profile_step(children.ordinal) else {
            return match (children.pass, children.confirmation.take()) {
                // The Store prepares the keys again only with a fresh proof
                // of every Profile that the pairing made.
                (Pass::Settle, Some(confirmation)) => {
                    let operation = children.parent.operation;
                    self.prove_creations(
                        ticket,
                        run,
                        Proven::Prepare {
                            operation,
                            confirmation,
                        },
                    );
                }
                (Pass::Settle, None) => self.pairing_failed(ticket, &run, data::Error::InvalidData),
                (Pass::Prepare, _) if !children.natives.is_empty() => {
                    children.natives.reverse();
                    self.create_natives(ticket, run, children.natives);
                }
                (Pass::Prepare, _) if children.created => self.recheck(ticket, run),
                // Every key is read. The Profiles that the pairing made are
                // proven once more, and the pairing is completed.
                (Pass::Prepare, _) => self.prove_creations(ticket, run, Proven::Complete(children)),
            };
        };
        match self
            .store
            .issue_key_read(self.token, step.key_operation, &run.proof)
        {
            Ok(attempt) => {
                self.announce_setup();
                self.setup_wait(
                    ticket,
                    Effect::Http(http::profile_key(&step.remote)),
                    SetupStep::from(Step::ChildRead {
                        attempt,
                        run,
                        children,
                    }),
                );
            }
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }

    /// The service answered the read of the key of one Profile of the
    /// pairing.
    fn child_read(
        &mut self,
        ticket: Ticket,
        attempt: key_effects::ReadAttempt,
        run: Run,
        mut children: Children,
        answer: &HttpAnswer,
    ) {
        let Some(step) = children.parent.profile_step(children.ordinal) else {
            return self.pairing_failed(ticket, &run, data::Error::InvalidData);
        };
        let read = http::read_profile_key(&step.remote, answer.as_answer());
        let result = match &read {
            http::Envelope::Found(bytes) => key_effects::ReadResult::Envelope(bytes),
            http::Envelope::Missing => key_effects::ReadResult::Missing,
            http::Envelope::Unauthorized => key_effects::ReadResult::Unauthorized,
            http::Envelope::Unavailable => key_effects::ReadResult::Unavailable,
        };
        let finished = self.store.finish_key_read(attempt, result, &run.key);
        self.announce_setup();
        let operation = match finished {
            Ok(operation) => operation,
            Err(error) => return self.pairing_failed(ticket, &run, error),
        };
        match (operation.phase, children.pass) {
            // A refused token withdrew the check of the device in the Store.
            (key_effects::Phase::NeedsRead, _) if read == http::Envelope::Unauthorized => {
                self.setup.enrolled = None;
                self.pairing_ended(
                    ticket,
                    &run,
                    PairingReview::NotSignedIn,
                    Pairing::NotSignedIn,
                );
            }
            (key_effects::Phase::NeedsRead, _) => self.pairing_unavailable(ticket, &run),
            // The settling pass only reads: what a key needs is done after
            // the keys are prepared again.
            // The key of a Profile that gets a native Profile on this
            // device is read: the name of the Profile is chosen next.
            (key_effects::Phase::Ready, Pass::Prepare) if step.native_effect.is_some() => {
                match step.native_effect {
                    Some(effect) => self.native_child(ticket, run, children, effect),
                    None => self.pairing_failed(ticket, &run, data::Error::InvalidData),
                }
            }
            (_, Pass::Settle) | (key_effects::Phase::Ready, Pass::Prepare) => {
                self.child_done(ticket, run, children);
            }
            // The account has no key for this Profile: the key that the
            // Store made for it is created.
            (key_effects::Phase::NeedsWrite, Pass::Prepare) if children.creates < KEY_CREATES => {
                let attempt =
                    match self
                        .store
                        .issue_key_write(self.token, step.key_operation, &run.proof)
                    {
                        Ok(attempt) => attempt,
                        Err(error) => return self.pairing_failed(ticket, &run, error),
                    };
                self.announce_setup();
                // A Profile key of a pairing is created, never replaced.
                if attempt.expected().is_some() {
                    return self.pairing_failed(ticket, &run, data::Error::InvalidData);
                }
                let request = http::put_profile_key(&step.remote, attempt.envelope());
                children.creates += 1;
                children.created = true;
                self.setup_wait(
                    ticket,
                    Effect::Http(request),
                    SetupStep::from(Step::ChildWrite {
                        attempt,
                        run,
                        children,
                    }),
                );
            }
            (key_effects::Phase::NeedsWrite, Pass::Prepare) => {
                self.pairing_unavailable(ticket, &run)
            }
            _ => self.pairing_failed(ticket, &run, data::Error::InvalidData),
        }
    }

    /// Goes on with the Profile after the one at `ordinal`.
    fn child_done(&mut self, ticket: Ticket, run: Run, mut children: Children) {
        children.ordinal += 1;
        children.creates = 0;
        self.next_child(ticket, run, children);
    }

    /// The service answered the create of the key of one Profile of the
    /// pairing.
    fn child_written(
        &mut self,
        ticket: Ticket,
        attempt: key_effects::WriteAttempt,
        run: Run,
        children: Children,
        answer: &HttpAnswer,
    ) {
        let read = http::read_put_profile_key(answer.as_answer());
        let result = match read {
            http::Written::Applied => key_effects::WriteResult::Applied,
            http::Written::Conflict => key_effects::WriteResult::Conflict,
            http::Written::Unauthorized => key_effects::WriteResult::Unauthorized,
            http::Written::Unavailable => key_effects::WriteResult::Unavailable,
        };
        let finished = self.store.finish_key_write(attempt, result);
        self.announce_setup();
        match finished {
            Err(error) => self.pairing_failed(ticket, &run, error),
            Ok(_) if read == http::Written::Unauthorized => {
                self.setup.enrolled = None;
                self.pairing_ended(
                    ticket,
                    &run,
                    PairingReview::NotSignedIn,
                    Pairing::NotSignedIn,
                );
            }
            // No answer to a create is a proof of the key: it is read again.
            Ok(_) => self.next_child(ticket, run, children),
        }
    }

    /// Keys were created or native Profiles were made since the
    /// confirmation. The Store completes only when a confirmed reading of
    /// the account shows the Profile, and a native Profile changes the list
    /// that the user confirmed, so the account is read and reviewed once
    /// more.
    fn recheck(&mut self, ticket: Ticket, run: Run) {
        if run.rounds >= ROUNDS {
            return self.pairing_unavailable(ticket, &run);
        }
        let Run {
            key,
            proof,
            domain,
            rounds,
            choices,
            ..
        } = run;
        self.read_account(ticket, key, proof, domain, Stage::Recheck, rounds, choices);
    }

    /// Every key of the pairing is read under the confirmation, and none was
    /// created since: the Store completes the pairing.
    fn complete(&mut self, ticket: Ticket, run: Run, children: &Children) {
        let completed =
            self.store
                .complete_pairing(self.token, children.parent.operation, &run.key);
        match completed {
            Ok(_) => {
                self.setup.reviewed = None;
                self.announce(&Family::ALL);
                self.mount
                    .completed(ticket, Completion::Pairing(Pairing::Paired));
            }
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }
}
