//! Registration admission after measured local key reads and a complete remote
//! registry. The Store supplies current evidence; this result is not authority.
use super::profiles::{Error, Locals};
use crate::{
    ids::{LocalProfileId, ProfileUuid},
    pairing::{check_size, identities, profiles::Local, registry::MAX_PROFILES},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyState {
    Ready,
    Missing,
    Unknown,
}

/// `live` comes from the drained account view, or is empty during the explicit
/// initial-replay gate where discovery cannot claim anything yet. Registration
/// may remove that replay's local-mapping pause without publishing entities.
pub fn select(
    locals: &Locals,
    registry: &BTreeSet<ProfileUuid>,
    live: &BTreeSet<ProfileUuid>,
    unreadable: &BTreeSet<ProfileUuid>,
    states: &BTreeMap<LocalProfileId, KeyState>,
    creating: &BTreeSet<LocalProfileId>,
) -> Result<Vec<Local>, Error> {
    locals.validate()?;
    if registry
        .len()
        .max(live.len())
        .max(unreadable.len())
        .max(states.len())
        .max(creating.len())
        > MAX_PROFILES
    {
        return Err(Error::TooLarge);
    }
    check_size(
        registry
            .iter()
            .chain(live)
            .chain(unreadable)
            .map(ProfileUuid::as_str)
            .chain(states.keys().chain(creating).map(LocalProfileId::as_str)),
    )?;
    identities(
        registry
            .iter()
            .chain(live)
            .chain(unreadable)
            .chain(locals.mappings.values())
            .chain(locals.pending.keys())
            .map(ProfileUuid::as_str),
    )?;
    identities(
        states
            .keys()
            .chain(creating)
            .chain(locals.assignable.iter().map(|l| &l.id))
            .chain(locals.mappings.keys())
            .chain(locals.pending.values())
            .map(LocalProfileId::as_str),
    )?;
    let expected: BTreeSet<_> = locals
        .assignable
        .iter()
        .filter(|l| locals.mappings.contains_key(&l.id))
        .map(|l| l.id.clone())
        .collect();
    if states.keys().cloned().collect::<BTreeSet<_>>() != expected
        || !unreadable.is_subset(registry)
    {
        return Err(Error::InvalidEvidence);
    }
    let mapped: BTreeSet<_> = locals.mappings.values().collect();
    if states.values().any(|s| *s == KeyState::Unknown)
        || registry
            .iter()
            .any(|r| live.contains(r) && !unreadable.contains(r) && !mapped.contains(r))
    {
        return Ok(Vec::new());
    }
    let pending: BTreeSet<_> = locals.pending.values().collect();
    Ok(locals
        .assignable
        .iter()
        .filter(|l| {
            !creating.contains(&l.id)
                && !pending.contains(&l.id)
                && states.get(&l.id) != Some(&KeyState::Ready)
        })
        .cloned()
        .collect())
}
