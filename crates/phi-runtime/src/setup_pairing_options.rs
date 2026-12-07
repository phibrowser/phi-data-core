//! What choices mean for the review of a pairing that waits: the read model
//! of a pairing wizard.
//!
//! The models of `phi_core::pairing` say what they take for each Profile and
//! each Space under the user's choices, what each row can be changed to, which
//! Space of the account they suggest for a Space of the device, and what a
//! chosen Space of the account overwrites. This module asks them and writes
//! the answers down. It decides nothing, asks nothing of the host and writes
//! nothing: the confirmation plans the same choices again.
use super::super::Session;
use super::Reviewed;
use crate::{
    AccountProfileChoice, Completion, PairingAccountProfileOptions, PairingChoices,
    PairingEvaluation, PairingOptions, PairingProfileOptions, PairingSpaceOptions,
    PairingSpaceOverwrite, Ticket,
};
use phi_core::{
    commands::SpaceRef,
    ids::{LocalProfileId, ProfileUuid, StoreId},
    pairing::{profiles, spaces},
};
use phi_store::data::{self, pairing_review};
use std::collections::{BTreeMap, BTreeSet};

impl Session<'_, '_, '_> {
    /// Says what the choices mean for the review that waits.
    pub(in super::super::super) fn evaluate_pairing(
        &mut self,
        ticket: Ticket,
        store: StoreId,
        choices: &PairingChoices,
    ) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        let answer = |evaluation| Completion::PairingEvaluation(evaluation);
        if self.setup.flow.is_some() {
            return self
                .mount
                .completed(ticket, answer(PairingEvaluation::Busy));
        }
        let options = match &self.setup.reviewed {
            Some(reviewed) => self.pairing_options(reviewed, choices),
            None => {
                return self
                    .mount
                    .completed(ticket, answer(PairingEvaluation::NothingReviewed));
            }
        };
        match options {
            Ok(options) => self.mount.completed(
                ticket,
                answer(PairingEvaluation::Evaluated(Box::new(options))),
            ),
            // The models take none of these choices: two spellings of one
            // Profile or Space, or more than they hold.
            Err(data::Error::ProfileChoice(_) | data::Error::SpaceChoice(_)) => self
                .mount
                .completed(ticket, answer(PairingEvaluation::ChoicesRefused)),
            // The device is not as the review showed it: that review is
            // forgotten.
            Err(data::Error::PairingReview(pairing_review::Refusal::Changed)) => {
                if let Some(reviewed) = self.setup.reviewed.take() {
                    self.drop_pairing(Some(&reviewed.preview));
                }
                self.mount
                    .completed(ticket, answer(PairingEvaluation::NothingReviewed));
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    fn pairing_options(
        &self,
        reviewed: &Reviewed,
        choices: &PairingChoices,
    ) -> Result<PairingOptions, data::Error> {
        let planned = self.store_choices(&reviewed.preview, choices)?;
        let view = self.store.pairing_review(self.token, &reviewed.review)?;
        let held = view.profiles();
        let model = profiles::Model::new(
            held.clone(),
            planned.profiles.clone(),
            planned.remotes.clone(),
        )
        .map_err(data::Error::ProfileChoice)?;
        let fixed = model.fixed_default().is_some();
        let profiles = held
            .locals
            .iter()
            .map(|local| PairingProfileOptions {
                id: local.id.clone(),
                selection: model.selection(local),
                fixed: local.is_default && fixed,
                options: model
                    .remote_options(local)
                    .into_iter()
                    .map(|remote| remote.id.clone())
                    .collect(),
            })
            .collect();
        // A Profile of the account that this device cannot read is no row:
        // nothing can be chosen for it.
        let account_profiles = model
            .unclaimed_remotes()
            .into_iter()
            .filter(|remote| remote.name.is_some())
            .map(|remote| PairingAccountProfileOptions {
                id: remote.id.clone(),
                choice: model.remote_choice(remote).map(|choice| match choice {
                    profiles::RemoteChoice::Adopt(local) => {
                        AccountProfileChoice::AdoptedBy(local.clone())
                    }
                    profiles::RemoteChoice::CreateLocal => AccountProfileChoice::Create,
                }),
                adopters: model
                    .assignable_locals(remote)
                    .into_iter()
                    .map(|local| local.id.clone())
                    .collect(),
                creatable: model.authoritative_default() != Some(&remote.id),
            })
            .collect();
        // The Spaces of the account are suggested by name inside the Profiles
        // that stand for each other under these choices.
        let adopted: BTreeMap<LocalProfileId, ProfileUuid> = model
            .decisions()
            .into_iter()
            .filter_map(|decision| match decision {
                profiles::Decision::Adopt { local, remote } => Some((local, remote)),
                _ => None,
            })
            .collect();
        let space_model = spaces::Model::new(view.spaces().clone(), planned.spaces.clone())
            .map_err(data::Error::SpaceChoice)?;
        let chosen: BTreeSet<SpaceRef> = planned.spaces.keys().cloned().collect();
        let suggested = space_model
            .suggesting_same_names(&adopted, &chosen)
            .map_err(data::Error::SpaceChoice)?;
        let spaces = space_model
            .rows()
            .into_iter()
            .filter_map(|row| {
                let SpaceRef::Space(id) = &row.id else {
                    return None;
                };
                let suggestion = match suggested.get(&row.id) {
                    Some(spaces::Assignment::Existing(account)) if !chosen.contains(&row.id) => {
                        Some(account.clone())
                    }
                    _ => None,
                };
                Some(PairingSpaceOptions {
                    id: id.clone(),
                    assignment: space_model.assignment(row).cloned(),
                    options: space_model
                        .assignable_remotes(row)
                        .into_iter()
                        .map(|remote| remote.id.clone())
                        .collect(),
                    suggestion,
                })
            })
            .collect();
        let overwrites = space_model
            .overwrite_diffs(|_| None)
            .map_err(data::Error::SpaceChoice)?
            .into_iter()
            .filter_map(|overwrite| match overwrite.local {
                SpaceRef::Space(space) => Some(PairingSpaceOverwrite {
                    space,
                    name: overwrite.name,
                    icon_name: overwrite.icon,
                    changes: overwrite.changes,
                }),
                SpaceRef::Default => None,
            })
            .collect();
        Ok(PairingOptions {
            profiles,
            account_profiles,
            spaces,
            unassigned_account_spaces: space_model
                .unassigned_remotes()
                .into_iter()
                .map(|remote| remote.id.clone())
                .collect(),
            overwrites,
            complete: model.plan().is_ok() && space_model.plan().is_ok(),
        })
    }
}
