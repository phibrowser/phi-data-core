//! Account-wide duplicate-name policy. Only completed live Profile baselines
//! belong in this input; the Store owns that admission and every native effect.
use crate::{
    ids::ProfileUuid,
    text,
    wire::{self, ProfileEntity},
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

pub const MAX_PROFILES: usize = 200_000;
pub const MAX_NAME_BYTES: usize = wire::MAX_MESSAGE_BYTES / 4;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidIdentity,
    DuplicateIdentity,
    CanonicalIdentityAlias,
    Limit,
}

/// Earliest name edit keeps the name; native canonical UUID order breaks ties.
/// Suffixes skip every live account name, including other duplicate groups.
/// Comparison keys never replace the original identity or name bytes.
pub fn converge(profiles: &[ProfileEntity]) -> Result<BTreeMap<ProfileUuid, String>, Error> {
    if profiles.len() > MAX_PROFILES {
        return Err(Error::Limit);
    }
    let mut identities = BTreeSet::new();
    let mut aliases = BTreeSet::new();
    let mut groups = BTreeMap::<String, Vec<&ProfileEntity>>::new();
    for profile in profiles {
        ProfileUuid::new(profile.profile_uuid.clone()).map_err(|_| Error::InvalidIdentity)?;
        if !identities.insert(&profile.profile_uuid) {
            return Err(Error::DuplicateIdentity);
        }
        if !aliases.insert(profile.profile_uuid.nfc().collect::<String>()) {
            return Err(Error::CanonicalIdentityAlias);
        }
        let name = wire::value(&profile.name).str();
        if name.len() > MAX_NAME_BYTES {
            return Err(Error::Limit);
        }
        if !name.is_empty() {
            groups
                .entry(name.nfc().collect())
                .or_default()
                .push(profile);
        }
    }
    let mut taken: BTreeSet<_> = groups.keys().cloned().collect();
    let mut out = BTreeMap::new();
    for group in groups.values_mut().filter(|g| g.len() > 1) {
        group.sort_by(|a, b| {
            wire::value(&a.name)
                .updated_at_ms
                .cmp(&wire::value(&b.name).updated_at_ms)
                .then_with(|| text::source_order(&a.profile_uuid, &b.profile_uuid))
        });
        // Native Set iteration can choose either UTF-8 spelling of a canonical
        // group prefix. Pick the winner's exact spelling for stable retries;
        // do not normalize user data or create a new spelling.
        let prefix = wire::value(&group[0].name).str();
        let mut suffix = 2usize;
        for loser in group.iter().skip(1) {
            loop {
                let candidate = format!("{prefix} ({suffix})");
                if candidate.len() > MAX_NAME_BYTES {
                    return Err(Error::Limit);
                }
                suffix = suffix.checked_add(1).ok_or(Error::Limit)?;
                if taken.insert(candidate.nfc().collect()) {
                    out.insert(
                        ProfileUuid::new(loser.profile_uuid.clone())
                            .map_err(|_| Error::InvalidIdentity)?,
                        candidate,
                    );
                    break;
                }
            }
        }
    }
    Ok(out)
}
