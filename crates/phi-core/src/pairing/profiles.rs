//! Native-compatible Profile choices with a stricter complete-plan boundary.
use super::{InputError, check_size, identities};
use crate::{
    ids::{LocalProfileId, ProfileUuid},
    text::content_equal,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Local {
    pub id: LocalProfileId,
    pub name: String,
    pub is_default: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Remote {
    pub id: ProfileUuid,
    /// None means the envelope is unreadable; an empty readable name is distinct.
    pub name: Option<String>,
    pub is_default: Option<bool>,
}
impl Remote {
    fn may_pair(&self, local_default: bool, authoritative: Option<&ProfileUuid>) -> bool {
        if local_default {
            self.is_default != Some(false)
        } else {
            !(self.is_default == Some(true) && authoritative == Some(&self.id))
        }
    }
}
/// The order is significant: the first readable remote default is authoritative.
/// The caller must assemble this from fresh, account-bound enumeration and preview.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub locals: Vec<Local>,
    pub remotes: Vec<Remote>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Choice {
    Remote(ProfileUuid),
    RegisterNew,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemoteChoice {
    CreateLocal,
    Adopt(LocalProfileId),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    Adopt {
        local: LocalProfileId,
        remote: ProfileUuid,
    },
    RegisterNew {
        local: LocalProfileId,
        name: String,
    },
    CreateLocal {
        remote: ProfileUuid,
        name: String,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidSnapshot,
    AmbiguousIdentity,
    TooLarge,
    Undecided,
    InvalidSelection,
    DuplicateClaim,
    StaleReview,
}
impl From<InputError> for Error {
    fn from(value: InputError) -> Self {
        match value {
            InputError::TooLarge => Self::TooLarge,
            InputError::AmbiguousIdentity => Self::AmbiguousIdentity,
        }
    }
}

pub struct Model {
    snapshot: Snapshot,
    selections: BTreeMap<LocalProfileId, Choice>,
    remote_choices: BTreeMap<ProfileUuid, RemoteChoice>,
}
impl Model {
    pub fn new(
        snapshot: Snapshot,
        selections: BTreeMap<LocalProfileId, Choice>,
        remote_choices: BTreeMap<ProfileUuid, RemoteChoice>,
    ) -> Result<Self, Error> {
        check_size(
            snapshot
                .strings()
                .chain(selections.iter().flat_map(|(id, choice)| {
                    [
                        id.as_str(),
                        match choice {
                            Choice::Remote(remote) => remote.as_str(),
                            Choice::RegisterNew => "",
                        },
                    ]
                }))
                .chain(remote_choices.iter().flat_map(|(id, choice)| {
                    [
                        id.as_str(),
                        match choice {
                            RemoteChoice::Adopt(local) => local.as_str(),
                            RemoteChoice::CreateLocal => "",
                        },
                    ]
                })),
        )?;
        snapshot.validate()?;
        // Identity matching is exact. Reject aliases rather than silently using
        // Swift's canonical dictionary equality to redirect a retained identity.
        identities(
            snapshot
                .locals
                .iter()
                .map(|v| v.id.as_str())
                .chain(selections.keys().map(|v| v.as_str()))
                .chain(remote_choices.values().filter_map(|v| match v {
                    RemoteChoice::Adopt(id) => Some(id.as_str()),
                    _ => None,
                })),
        )?;
        identities(
            snapshot
                .remotes
                .iter()
                .map(|v| v.id.as_str())
                .chain(remote_choices.keys().map(|v| v.as_str()))
                .chain(selections.values().filter_map(|v| match v {
                    Choice::Remote(id) => Some(id.as_str()),
                    _ => None,
                })),
        )?;
        Ok(Self {
            snapshot,
            selections,
            remote_choices,
        })
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    pub fn initial_selections(
        snapshot: &Snapshot,
    ) -> Result<BTreeMap<LocalProfileId, Choice>, Error> {
        snapshot.validate()?;
        let mut selected = BTreeMap::new();
        let mut claimed = BTreeSet::new();
        let mut authoritative = None;
        for local in snapshot
            .locals
            .iter()
            .filter(|l| l.is_default)
            .chain(snapshot.locals.iter().filter(|l| !l.is_default))
        {
            let allowed: Vec<_> = snapshot
                .remotes
                .iter()
                .filter(|r| r.may_pair(local.is_default, authoritative) && !claimed.contains(&r.id))
                .collect();
            let account_default = if local.is_default {
                allowed.iter().copied().find(|r| r.is_default == Some(true))
            } else {
                None
            };
            let matched = account_default.or_else(|| {
                allowed.iter().copied().find(|r| {
                    r.name
                        .as_deref()
                        .is_some_and(|n| content_equal(n, &local.name))
                })
            });
            let choice = if let Some(remote) = matched {
                claimed.insert(remote.id.clone());
                if local.is_default && remote.is_default == Some(true) {
                    authoritative = Some(&remote.id);
                }
                Choice::Remote(remote.id.clone())
            } else {
                Choice::RegisterNew
            };
            selected.insert(local.id.clone(), choice);
        }
        Ok(selected)
    }
    pub fn fixed_default(&self) -> Option<&Remote> {
        if !self.snapshot.locals.iter().any(|l| l.is_default) {
            return None;
        }
        self.snapshot
            .remotes
            .iter()
            .find(|r| r.is_default == Some(true) && r.name.is_some())
    }
    pub fn authoritative_default(&self) -> Option<&ProfileUuid> {
        let local = self.snapshot.locals.iter().find(|l| l.is_default)?;
        if let Choice::Remote(id) = self.selection(local) {
            return self
                .snapshot
                .remotes
                .iter()
                .find(|r| r.id == id && r.is_default == Some(true))
                .map(|r| &r.id);
        }
        self.snapshot
            .remotes
            .iter()
            .find(|r| {
                r.is_default == Some(true)
                    && self.remote_choices.get(&r.id)
                        == Some(&RemoteChoice::Adopt(local.id.clone()))
            })
            .map(|r| &r.id)
    }
    fn may_pair(&self, local: &Local, remote: &Remote) -> bool {
        remote.may_pair(
            local.is_default,
            if local.is_default {
                None
            } else {
                self.authoritative_default()
            },
        )
    }
    pub fn selection(&self, local: &Local) -> Choice {
        if local.is_default
            && let Some(remote) = self.fixed_default()
        {
            return Choice::Remote(remote.id.clone());
        }
        let stored = self
            .selections
            .get(&local.id)
            .cloned()
            .unwrap_or(Choice::RegisterNew);
        if let Choice::Remote(id) = &stored
            && let Some(remote) = self.snapshot.remotes.iter().find(|r| &r.id == id)
            && !self.may_pair(local, remote)
        {
            return Choice::RegisterNew;
        }
        stored
    }
    fn claimed_by_locals(&self) -> BTreeSet<ProfileUuid> {
        self.snapshot
            .locals
            .iter()
            .filter_map(|l| match self.selection(l) {
                Choice::Remote(id) => Some(id),
                _ => None,
            })
            .collect()
    }
    pub fn remote_options(&self, local: &Local) -> Vec<&Remote> {
        let own = self.selection(local);
        let claimed: BTreeSet<_> = self
            .snapshot
            .locals
            .iter()
            .filter(|l| l.id != local.id)
            .filter_map(|l| match self.selection(l) {
                Choice::Remote(id) => Some(id),
                _ => None,
            })
            .collect();
        self.snapshot
            .remotes
            .iter()
            .filter(|r| {
                own == Choice::Remote(r.id.clone())
                    || (r.name.is_some() && self.may_pair(local, r) && !claimed.contains(&r.id))
            })
            .collect()
    }
    pub fn unclaimed_remotes(&self) -> Vec<&Remote> {
        let claimed = self.claimed_by_locals();
        self.snapshot
            .remotes
            .iter()
            .filter(|r| !claimed.contains(&r.id))
            .collect()
    }
    pub fn assignable_locals(&self, remote: &Remote) -> Vec<&Local> {
        let claimed: BTreeSet<_> = self
            .remote_choices
            .iter()
            .filter_map(|(id, c)| match c {
                RemoteChoice::Adopt(local) if id != &remote.id => Some(local),
                _ => None,
            })
            .collect();
        self.snapshot
            .locals
            .iter()
            .filter(|l| {
                self.may_pair(l, remote)
                    && self.selection(l) == Choice::RegisterNew
                    && !claimed.contains(&l.id)
            })
            .collect()
    }
    pub fn remote_choice(&self, remote: &Remote) -> Option<&RemoteChoice> {
        if remote.name.is_none() || self.claimed_by_locals().contains(&remote.id) {
            return None;
        }
        let choice = self.remote_choices.get(&remote.id)?;
        match choice {
            RemoteChoice::CreateLocal if Some(&remote.id) == self.authoritative_default() => None,
            RemoteChoice::Adopt(id)
                if !self.assignable_locals(remote).iter().any(|l| &l.id == id) =>
            {
                None
            }
            _ => Some(choice),
        }
    }
    pub fn claimed_remotes(&self) -> BTreeSet<ProfileUuid> {
        let mut result = self.claimed_by_locals();
        result.extend(
            self.snapshot
                .remotes
                .iter()
                .filter(|r| matches!(self.remote_choice(r), Some(RemoteChoice::Adopt(_))))
                .map(|r| r.id.clone()),
        );
        result
    }
    pub fn create_local_remotes(&self) -> BTreeSet<ProfileUuid> {
        self.snapshot
            .remotes
            .iter()
            .filter(|r| self.remote_choice(r) == Some(&RemoteChoice::CreateLocal))
            .map(|r| r.id.clone())
            .collect()
    }
    /// Native presentation predicate only. A complete plan additionally checks
    /// missing/unreadable selected identities and injectivity.
    pub fn all_rows_decided(&self) -> bool {
        let claimed = self.claimed_remotes();
        let create = self.create_local_remotes();
        self.snapshot
            .remotes
            .iter()
            .all(|r| r.name.is_none() || claimed.contains(&r.id) || create.contains(&r.id))
    }
    pub fn decisions(&self) -> Vec<Decision> {
        let live: Vec<_> = self
            .snapshot
            .remotes
            .iter()
            .filter_map(|r| self.remote_choice(r).map(|c| (r, c)))
            .collect();
        let adopted: BTreeSet<_> = live
            .iter()
            .filter_map(|(_, c)| match c {
                RemoteChoice::Adopt(id) => Some(id),
                _ => None,
            })
            .collect();
        let mut out = Vec::new();
        for local in &self.snapshot.locals {
            if adopted.contains(&local.id) {
                continue;
            }
            out.push(match self.selection(local) {
                Choice::Remote(remote) => Decision::Adopt {
                    local: local.id.clone(),
                    remote,
                },
                Choice::RegisterNew => Decision::RegisterNew {
                    local: local.id.clone(),
                    name: local.name.clone(),
                },
            });
        }
        for (remote, choice) in live {
            match choice {
                RemoteChoice::CreateLocal => out.push(Decision::CreateLocal {
                    remote: remote.id.clone(),
                    name: remote
                        .name
                        .clone()
                        .expect("live choice has a readable name"),
                }),
                RemoteChoice::Adopt(local) => out.push(Decision::Adopt {
                    local: local.clone(),
                    remote: remote.id.clone(),
                }),
            }
        }
        out
    }
    pub fn plan(&self) -> Result<Plan, Error> {
        if !self.all_rows_decided() {
            return Err(Error::Undecided);
        }
        let decisions = self.decisions();
        let mut local_ids = BTreeSet::new();
        let mut remote_ids = BTreeSet::new();
        for decision in &decisions {
            let (local, remote) = match decision {
                Decision::Adopt { local, remote } => {
                    let l = self
                        .snapshot
                        .locals
                        .iter()
                        .find(|l| &l.id == local)
                        .ok_or(Error::InvalidSelection)?;
                    let r = self
                        .snapshot
                        .remotes
                        .iter()
                        .find(|r| &r.id == remote)
                        .ok_or(Error::InvalidSelection)?;
                    if r.name.is_none() || !self.may_pair(l, r) {
                        return Err(Error::InvalidSelection);
                    }
                    (Some(local), Some(remote))
                }
                Decision::RegisterNew { local, .. } => (Some(local), None),
                Decision::CreateLocal { remote, .. } => (None, Some(remote)),
            };
            if local.is_some_and(|id| !local_ids.insert(id))
                || remote.is_some_and(|id| !remote_ids.insert(id))
            {
                return Err(Error::DuplicateClaim);
            }
        }
        if local_ids.len() != self.snapshot.locals.len()
            || self
                .snapshot
                .remotes
                .iter()
                .any(|r| r.name.is_some() && !remote_ids.contains(&r.id))
        {
            return Err(Error::Undecided);
        }
        Ok(Plan {
            snapshot: self.snapshot.clone(),
            decisions,
        })
    }
}

/// Review output only. Applying it still needs authenticated refreshed evidence,
/// expected mapping revisions, durable host effects and a final store transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    snapshot: Snapshot,
    decisions: Vec<Decision>,
}
impl Plan {
    pub fn decisions(&self) -> &[Decision] {
        &self.decisions
    }
    pub fn revalidate(&self, current: &Snapshot) -> Result<(), Error> {
        current.validate()?;
        if current != &self.snapshot {
            return Err(Error::StaleReview);
        }
        Ok(())
    }
}
impl Snapshot {
    fn strings(&self) -> impl Iterator<Item = &str> {
        self.locals
            .iter()
            .flat_map(|l| [l.id.as_str(), l.name.as_str()])
            .chain(
                self.remotes
                    .iter()
                    .flat_map(|r| [r.id.as_str(), r.name.as_deref().unwrap_or("")]),
            )
    }
    fn validate(&self) -> Result<(), Error> {
        check_size(self.strings())?;
        if self.locals.iter().filter(|l| l.is_default).count() > 1
            || self
                .locals
                .iter()
                .map(|l| &l.id)
                .collect::<BTreeSet<_>>()
                .len()
                != self.locals.len()
            || self
                .remotes
                .iter()
                .map(|r| &r.id)
                .collect::<BTreeSet<_>>()
                .len()
                != self.remotes.len()
        {
            return Err(Error::InvalidSnapshot);
        }
        identities(self.locals.iter().map(|l| l.id.as_str()))?;
        identities(self.remotes.iter().map(|r| r.id.as_str()))?;
        Ok(())
    }
}
