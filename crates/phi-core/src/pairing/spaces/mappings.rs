//! Conditional mapping actions. A pure plan never authorizes a store write.
use super::*;
use crate::ids::{LocalSpaceId, OperationId, StoreId, StoreRevision, generate_space_uuid};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Provenance {
    Adopted,
    /// Validated by the Store against its active enrollment and local identity.
    Runtime,
    Minted {
        operation: OperationId,
        ordinal: u64,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub remote: SpaceUuid,
    pub revision: StoreRevision,
    pub provenance: Provenance,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub revision: StoreRevision,
    pub bindings: BTreeMap<LocalSpaceId, Binding>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Keep {
        local: LocalSpaceId,
        binding: Binding,
    },
    Bind {
        local: LocalSpaceId,
        expected: Option<Binding>,
        remote: SpaceUuid,
        provenance: Provenance,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Review(super::Error),
    InvalidState,
    DuplicateClaim,
    ConflictingMapping,
    IncompletePreview,
    AllocationCollision,
    StaleMapping,
}
impl From<InputError> for Error {
    fn from(value: InputError) -> Self {
        Self::Review(value.into())
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    review: super::Plan,
    before: State,
    actions: Vec<Action>,
    overwrites: Vec<Overwrite>,
}
impl Plan {
    pub fn actions(&self) -> &[Action] {
        &self.actions
    }
    pub fn overwrites(&self) -> &[Overwrite] {
        &self.overwrites
    }
    pub fn requires_confirmation(&self) -> bool {
        !self.overwrites.is_empty()
    }
    pub fn revalidate(&self, snapshot: &Snapshot, state: &State) -> Result<(), Error> {
        self.review.revalidate(snapshot).map_err(Error::Review)?;
        state.validate()?;
        if state != &self.before {
            return Err(Error::StaleMapping);
        }
        Ok(())
    }
}
pub fn prepare(
    review: &super::Plan,
    state: &State,
    store: StoreId,
    operation: OperationId,
) -> Result<Plan, Error> {
    state.validate()?;
    let snapshot = review.snapshot();
    check_size(
        snapshot.strings().chain(
            state
                .bindings
                .iter()
                .flat_map(|(id, b)| [id.as_str(), b.remote.as_str()]),
        ),
    )?;
    identities(
        snapshot
            .locals
            .iter()
            .map(|l| local_name(&l.id))
            .chain(state.bindings.keys().map(|id| id.as_str())),
    )?;
    identities(
        snapshot
            .remotes
            .iter()
            .map(|r| r.id.as_str())
            .chain(state.bindings.values().map(|b| b.remote.as_str())),
    )?;
    let mut claims: BTreeMap<_, _> = state
        .bindings
        .iter()
        .map(|(id, b)| (b.remote.clone(), id.clone()))
        .collect();
    let mut actions = Vec::new();
    for (ordinal, decision) in review.decisions().iter().enumerate() {
        let SpaceRef::Space(local) = &decision.local else {
            return Err(Error::InvalidState);
        };
        let current = state.bindings.get(local);
        let (remote, provenance) = match &decision.assignment {
            Assignment::Existing(remote) => {
                if let Some(current) = current.filter(|b| &b.remote == remote) {
                    actions.push(Action::Keep {
                        local: local.clone(),
                        binding: current.clone(),
                    });
                    continue;
                }
                if let Some(old) = current {
                    if snapshot.skipped_entities != 0 {
                        return Err(Error::IncompletePreview);
                    }
                    if snapshot.remotes.iter().any(|r| r.id == old.remote) {
                        return Err(Error::ConflictingMapping);
                    }
                }
                (remote.clone(), Provenance::Adopted)
            }
            Assignment::AddAsNew => {
                let ordinal = u64::try_from(ordinal).map_err(|_| Error::InvalidState)?;
                let remote = generate_space_uuid(store, operation, ordinal);
                let provenance = Provenance::Minted { operation, ordinal };
                if let Some(old) = current {
                    // A missing preview row alone never proves this operation
                    // minted the current binding. Require its retained origin.
                    if old.remote != remote
                        || old.provenance != provenance
                        || snapshot.remotes.iter().any(|r| r.id == old.remote)
                    {
                        return Err(Error::ConflictingMapping);
                    }
                    actions.push(Action::Keep {
                        local: local.clone(),
                        binding: old.clone(),
                    });
                    continue;
                }
                if snapshot.remotes.iter().any(|r| r.id == remote) || claims.contains_key(&remote) {
                    return Err(Error::AllocationCollision);
                }
                (remote, provenance)
            }
        };
        if claims.get(&remote).is_some_and(|id| id != local) {
            return Err(Error::DuplicateClaim);
        }
        if let Some(old) = current {
            claims.remove(&old.remote);
        }
        claims.insert(remote.clone(), local.clone());
        actions.push(Action::Bind {
            local: local.clone(),
            expected: current.cloned(),
            remote,
            provenance,
        });
    }
    let overwrites = review.overwrite_diffs(|_| None).map_err(Error::Review)?;
    Ok(Plan {
        review: review.clone(),
        before: state.clone(),
        actions,
        overwrites,
    })
}
impl State {
    /// Validate the complete persisted ordinary-Space mapping view, including
    /// unselected claims. This does not authorize a write or restore consent.
    pub fn validate(&self) -> Result<(), Error> {
        check_size(
            self.bindings
                .iter()
                .flat_map(|(id, b)| [id.as_str(), b.remote.as_str()]),
        )?;
        let mut targets = BTreeSet::new();
        for (id, binding) in &self.bindings {
            if reserved_local(id.as_str())
                || reserved_remote(binding.remote.as_str())
                || binding.revision > self.revision
            {
                return Err(Error::InvalidState);
            }
            if !targets.insert(&binding.remote) {
                return Err(Error::DuplicateClaim);
            }
        }
        identities(self.bindings.keys().map(|id| id.as_str()))?;
        identities(self.bindings.values().map(|b| b.remote.as_str()))?;
        Ok(())
    }
}
