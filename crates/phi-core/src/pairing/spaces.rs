//! Explicit Space choices and six-field overwrite review; no mapping writes.
use super::{InputError, check_size, identities};
use crate::{
    commands::SpaceRef,
    ids::{LocalProfileId, ProfileUuid, SpaceUuid},
    legacy_metadata::raw_opacity_milli,
    numeric::RawNumber,
    text::content_equal,
    timestamp::LocalTimestamp,
};
use std::collections::{BTreeMap, BTreeSet};

pub mod mappings;
pub const DEFAULT_UUID: &str = "default-space";
pub const INCOGNITO_UUID: &str = "incognito-space";
pub(super) fn reserved_local(id: &str) -> bool {
    id == DEFAULT_UUID || id.starts_with("space.incognito")
}
pub(super) fn reserved_remote(id: &str) -> bool {
    matches!(id, DEFAULT_UUID | INCOGNITO_UUID)
}
pub(super) fn local_name(id: &SpaceRef) -> &str {
    match id {
        SpaceRef::Default => DEFAULT_UUID,
        SpaceRef::Space(id) => id.as_str(),
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Local {
    pub id: SpaceRef,
    pub profile: LocalProfileId,
    pub name: String,
    pub color: String,
    pub icon: String,
    pub sort_order: i64,
    pub created: LocalTimestamp,
    pub theme: Option<String>,
    pub light: Option<RawNumber>,
    pub dark: Option<RawNumber>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Remote {
    pub id: SpaceUuid,
    pub profile: ProfileUuid,
    pub is_default: bool,
    pub name: String,
    pub color: String,
    pub icon: String,
    pub theme: String,
    pub light: i64,
    pub dark: i64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub locals: Vec<Local>,
    pub remotes: Vec<Remote>,
    pub local_profile_names: BTreeMap<LocalProfileId, String>,
    pub remote_profile_names: BTreeMap<ProfileUuid, String>,
    /// Nonzero means missing rows in this preview are not proven absent.
    pub skipped_entities: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Assignment {
    Existing(SpaceUuid),
    AddAsNew,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decision {
    pub local: SpaceRef,
    pub assignment: Assignment,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidSnapshot,
    ReservedIdentity,
    AmbiguousIdentity,
    TooLarge,
    InvalidOpacity,
    Undecided,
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
    selections: BTreeMap<SpaceRef, Assignment>,
}
impl Model {
    pub fn new(
        snapshot: Snapshot,
        selections: BTreeMap<SpaceRef, Assignment>,
    ) -> Result<Self, Error> {
        check_size(
            snapshot
                .strings()
                .chain(selections.iter().flat_map(|(id, a)| {
                    [
                        local_name(id),
                        match a {
                            Assignment::Existing(id) => id.as_str(),
                            Assignment::AddAsNew => "",
                        },
                    ]
                })),
        )?;
        snapshot.validate()?;
        identities(
            snapshot
                .locals
                .iter()
                .map(|l| local_name(&l.id))
                .chain(selections.keys().map(local_name)),
        )?;
        identities(snapshot.remotes.iter().map(|r| r.id.as_str()).chain(
            selections.values().filter_map(|a| match a {
                Assignment::Existing(id) => Some(id.as_str()),
                _ => None,
            }),
        ))?;
        Ok(Self {
            snapshot,
            selections,
        })
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
    pub fn rows(&self) -> Vec<&Local> {
        self.snapshot
            .locals
            .iter()
            .filter(|l| l.id != SpaceRef::Default)
            .collect()
    }
    pub fn default_row(&self) -> Option<&Local> {
        self.snapshot
            .locals
            .iter()
            .find(|l| l.id == SpaceRef::Default)
    }
    pub fn assignable_remotes(&self, local: &Local) -> Vec<&Remote> {
        let own = self.selections.get(&local.id);
        let mut claimed = BTreeSet::new();
        let mut earlier = BTreeSet::new();
        let mut seen_self = false;
        for row in self.rows() {
            if row.id == local.id {
                seen_self = true;
                continue;
            }
            if let Some(Assignment::Existing(id)) = self.selections.get(&row.id) {
                claimed.insert(id);
                if !seen_self {
                    earlier.insert(id);
                }
            }
        }
        self.snapshot
            .remotes
            .iter()
            .filter(|r| {
                !earlier.contains(&r.id)
                    && (own == Some(&Assignment::Existing(r.id.clone()))
                        || !claimed.contains(&r.id))
            })
            .collect()
    }
    pub fn assignment(&self, local: &Local) -> Option<&Assignment> {
        let stored = self.selections.get(&local.id)?;
        if let Assignment::Existing(id) = stored
            && !self.assignable_remotes(local).iter().any(|r| &r.id == id)
        {
            return None;
        }
        Some(stored)
    }
    pub fn decisions(&self) -> Vec<Decision> {
        self.rows()
            .iter()
            .filter_map(|l| {
                self.assignment(l).map(|a| Decision {
                    local: l.id.clone(),
                    assignment: a.clone(),
                })
            })
            .collect()
    }
    pub fn all_rows_decided(&self) -> bool {
        self.rows().iter().all(|l| self.assignment(l).is_some())
    }
    pub fn unassigned_remotes(&self) -> Vec<&Remote> {
        let claimed: BTreeSet<_> = self
            .decisions()
            .into_iter()
            .filter_map(|d| match d.assignment {
                Assignment::Existing(id) => Some(id),
                _ => None,
            })
            .collect();
        self.snapshot
            .remotes
            .iter()
            .filter(|r| !claimed.contains(&r.id))
            .collect()
    }
    pub fn add_all_as_new(&self) -> BTreeMap<SpaceRef, Assignment> {
        let mut out = self.selections.clone();
        for local in self.rows() {
            if self.assignment(local).is_none() {
                out.insert(local.id.clone(), Assignment::AddAsNew);
            }
        }
        out
    }
    pub fn suggesting_same_names(
        &self,
        profiles: &BTreeMap<LocalProfileId, ProfileUuid>,
        explicit: &BTreeSet<SpaceRef>,
    ) -> Result<BTreeMap<SpaceRef, Assignment>, Error> {
        check_size(
            self.snapshot
                .strings()
                .chain(profiles.iter().flat_map(|(l, r)| [l.as_str(), r.as_str()]))
                .chain(explicit.iter().map(local_name)),
        )?;
        if profiles.values().collect::<BTreeSet<_>>().len() != profiles.len() {
            return Err(Error::InvalidSnapshot);
        }
        identities(
            self.snapshot
                .locals
                .iter()
                .map(|l| l.profile.as_str())
                .chain(profiles.keys().map(|id| id.as_str())),
        )?;
        identities(
            self.snapshot
                .remotes
                .iter()
                .map(|r| r.profile.as_str())
                .chain(profiles.values().map(|id| id.as_str())),
        )?;
        identities(
            self.snapshot
                .locals
                .iter()
                .map(|l| local_name(&l.id))
                .chain(explicit.iter().map(local_name)),
        )?;
        let mut out = self.selections.clone();
        let mut claimed: BTreeSet<_> = self
            .decisions()
            .into_iter()
            .filter_map(|d| match d.assignment {
                Assignment::Existing(id) => Some(id),
                _ => None,
            })
            .collect();
        for local in self.rows() {
            if explicit.contains(&local.id)
                || matches!(self.assignment(local), Some(Assignment::Existing(_)))
            {
                continue;
            }
            let Some(profile) = profiles.get(&local.profile) else {
                continue;
            };
            if self
                .rows()
                .iter()
                .filter(|l| l.profile == local.profile && content_equal(&l.name, &local.name))
                .count()
                != 1
            {
                continue;
            }
            let matches: Vec<_> = self
                .snapshot
                .remotes
                .iter()
                .filter(|r| {
                    &r.profile == profile
                        && content_equal(&r.name, &local.name)
                        && !claimed.contains(&r.id)
                })
                .collect();
            if let [remote] = matches.as_slice() {
                out.insert(local.id.clone(), Assignment::Existing(remote.id.clone()));
                claimed.insert(remote.id.clone());
            }
        }
        Ok(out)
    }
    pub fn plan(&self) -> Result<Plan, Error> {
        if !self.all_rows_decided() {
            return Err(Error::Undecided);
        }
        Ok(Plan {
            snapshot: self.snapshot.clone(),
            decisions: self.decisions(),
        })
    }
    pub fn overwrite_diffs(
        &self,
        theme_name: impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<Overwrite>, Error> {
        diffs(&self.snapshot, &self.decisions(), theme_name)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    snapshot: Snapshot,
    decisions: Vec<Decision>,
}
impl Plan {
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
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
    pub fn overwrite_diffs(
        &self,
        theme_name: impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<Overwrite>, Error> {
        diffs(&self.snapshot, &self.decisions, theme_name)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Field {
    Name,
    Icon,
    Color,
    Theme,
    OpacityLight,
    OpacityDark,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    Text(String),
    Icon(String),
    Default,
    Percent(i64),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    pub field: Field,
    pub local: Value,
    pub account: Value,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Overwrite {
    pub local: SpaceRef,
    pub name: String,
    pub icon: String,
    pub changes: Vec<Change>,
}
fn diffs(
    snapshot: &Snapshot,
    decisions: &[Decision],
    theme_name: impl Fn(&str) -> Option<String>,
) -> Result<Vec<Overwrite>, Error> {
    let mut out = Vec::new();
    for decision in decisions {
        let Assignment::Existing(remote) = &decision.assignment else {
            continue;
        };
        let Some(local) = snapshot.locals.iter().find(|l| l.id == decision.local) else {
            continue;
        };
        let Some(remote) = snapshot.remotes.iter().find(|r| &r.id == remote) else {
            continue;
        };
        let mut changes = Vec::new();
        for (field, left, right) in [
            (Field::Name, &local.name, &remote.name),
            (Field::Icon, &local.icon, &remote.icon),
            (Field::Color, &local.color, &remote.color),
        ] {
            if !content_equal(left, right) {
                let value = |s: &String| {
                    if field == Field::Icon {
                        Value::Icon(s.clone())
                    } else {
                        Value::Text(s.clone())
                    }
                };
                changes.push(Change {
                    field,
                    local: value(left),
                    account: value(right),
                });
            }
        }
        let normalize = |s: &str| {
            if s == "default" {
                String::new()
            } else {
                s.to_owned()
            }
        };
        let lt = normalize(local.theme.as_deref().unwrap_or(""));
        let rt = normalize(&remote.theme);
        if !content_equal(&lt, &rt) {
            let value = |s: &str| {
                if s.is_empty() {
                    Value::Default
                } else {
                    Value::Text(theme_name(s).unwrap_or_else(|| s.into()))
                }
            };
            changes.push(Change {
                field: Field::Theme,
                local: value(&lt),
                account: value(&rt),
            });
        }
        for (field, l, r) in [
            (Field::OpacityLight, opacity(local.light)?, remote.light),
            (Field::OpacityDark, opacity(local.dark)?, remote.dark),
        ] {
            if (l < 0 && r < 0) || l == r {
                continue;
            }
            let value = |v| {
                if v < 0 {
                    Value::Default
                } else {
                    Value::Percent(v)
                }
            };
            changes.push(Change {
                field,
                local: value(l),
                account: value(r),
            });
        }
        if !changes.is_empty() {
            out.push(Overwrite {
                local: local.id.clone(),
                name: local.name.clone(),
                icon: local.icon.clone(),
                changes,
            });
        }
    }
    Ok(out)
}
fn opacity(raw: Option<RawNumber>) -> Result<i64, Error> {
    raw_opacity_milli(raw).map_err(|_| Error::InvalidOpacity)
}
impl Snapshot {
    fn strings(&self) -> impl Iterator<Item = &str> {
        self.locals
            .iter()
            .flat_map(|l| {
                [
                    local_name(&l.id),
                    l.profile.as_str(),
                    &l.name,
                    &l.icon,
                    &l.color,
                    l.theme.as_deref().unwrap_or(""),
                ]
            })
            .chain(self.remotes.iter().flat_map(|r| {
                [
                    r.id.as_str(),
                    r.profile.as_str(),
                    &r.name,
                    &r.icon,
                    &r.color,
                    &r.theme,
                ]
            }))
            .chain(
                self.local_profile_names
                    .iter()
                    .flat_map(|(id, n)| [id.as_str(), n]),
            )
            .chain(
                self.remote_profile_names
                    .iter()
                    .flat_map(|(id, n)| [id.as_str(), n]),
            )
    }
    fn validate(&self) -> Result<(), Error> {
        check_size(self.strings())?;
        if self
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
        for local in &self.locals {
            if let SpaceRef::Space(id) = &local.id
                && reserved_local(id.as_str())
            {
                return Err(Error::ReservedIdentity);
            }
            opacity(local.light)?;
            opacity(local.dark)?;
        }
        if self
            .remotes
            .iter()
            .any(|r| r.is_default || reserved_remote(r.id.as_str()))
        {
            return Err(Error::ReservedIdentity);
        }
        identities(self.locals.iter().map(|l| local_name(&l.id)))?;
        identities(self.remotes.iter().map(|r| r.id.as_str()))?;
        identities(
            self.locals
                .iter()
                .map(|l| l.profile.as_str())
                .chain(self.local_profile_names.keys().map(|id| id.as_str())),
        )?;
        identities(
            self.remotes
                .iter()
                .map(|r| r.profile.as_str())
                .chain(self.remote_profile_names.keys().map(|id| id.as_str())),
        )?;
        Ok(())
    }
}
