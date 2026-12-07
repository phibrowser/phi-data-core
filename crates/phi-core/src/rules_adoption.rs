//! URL-rule identity adoption before landing. This is a pure same-signature
//! election, not authority to retire a cursor or request. The account owner must
//! capture every row and request, and apply a chosen pair in the page transaction.
use super::{
    Content,
    convergence::{MAX_INPUT_BYTES, MAX_ROWS},
    partners::Signature,
};
use crate::{
    ids::{LocalRuleId, RuleUuid, SpaceUuid},
    merge, text,
    wire::{EntityKind, Message, PhiEntity, value},
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct History {
    pub server_identity: bool,
    /// Presence, including an empty baseline, is publication history.
    pub server: bool,
    pub reconciled: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Requests {
    None,
    /// Every reservation for this identity is proved never dispatched. Retire
    /// through the request owner, preserving other entries in a mixed batch.
    ProvablyUnsent,
    /// Includes any possibly dispatched request or incomplete recovery evidence.
    Uncertain,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Local {
    pub id: LocalRuleId,
    pub identity: Option<RuleUuid>,
    pub content: Content,
    /// Already passed both native owner gates. None is not a default owner.
    pub owner: Option<SpaceUuid>,
    pub deleted: bool,
    pub history: Option<History>,
    pub requests: Requests,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Remote {
    pub identity: RuleUuid,
    pub content: Content,
    pub owner: Option<SpaceUuid>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pair {
    pub local: LocalRuleId,
    pub previous: RuleUuid,
    pub identity: RuleUuid,
    pub retire_prepared: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    DuplicateIdentity,
    CanonicalIdentityAlias,
    InvalidProjection,
}
#[derive(Default)]
struct Validation<'a> {
    bytes: usize,
    aliases: BTreeMap<(u8, String), &'a str>,
}
impl<'a> Validation<'a> {
    fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.bytes = self.bytes.checked_add(bytes).ok_or(Error::Limit)?;
        if self.bytes > MAX_INPUT_BYTES {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn id(&mut self, kind: u8, id: &'a str) -> Result<(), Error> {
        self.charge(id.len())?;
        if self
            .aliases
            .insert((kind, id.nfc().collect()), id)
            .is_some_and(|old| old != id)
        {
            return Err(Error::CanonicalIdentityAlias);
        }
        Ok(())
    }
    fn signature(
        &mut self,
        content: &Content,
        owner: Option<&'a SpaceUuid>,
    ) -> Result<Option<Signature>, Error> {
        self.charge(content.host.len())?;
        self.charge(content.path.as_ref().map_or(0, String::len))?;
        let Some(owner) = owner else { return Ok(None) };
        self.id(2, owner.as_str())?;
        let key = Signature::new(content, owner).map_err(|_| Error::Limit)?;
        self.charge(key.bytes())?;
        Ok(Some(key))
    }
}

/// The caller retains undecodable/invalid parked evidence separately. Only
/// successfully decoded, identity-checked candidates enter this view. Arrivals
/// override parked values of the same exact identity. Deleted local identities
/// still prevent adoption, and even ineligible inbound identities exclude their
/// matching local row from being claimed under another name. No replay-drain
/// gate belongs here; that gate applies to M2 convergence, not M1 adoption.
pub fn pair(locals: &[Local], parked: &[Remote], arrivals: &[Remote]) -> Result<Vec<Pair>, Error> {
    if locals.len() > MAX_ROWS || parked.len() > MAX_ROWS || arrivals.len() > MAX_ROWS {
        return Err(Error::Limit);
    }
    let mut validation = Validation::default();
    let mut local_ids = BTreeSet::new();
    let mut identities = BTreeSet::new();
    let mut local_keys = Vec::new();
    for row in locals {
        validation.id(0, row.id.as_str())?;
        if !local_ids.insert(&row.id) {
            return Err(Error::DuplicateIdentity);
        }
        if let Some(id) = &row.identity {
            validation.id(1, id.as_str())?;
            if !identities.insert(id) {
                return Err(Error::DuplicateIdentity);
            }
        }
        local_keys.push(validation.signature(&row.content, row.owner.as_ref())?);
    }
    let mut candidates = BTreeMap::new();
    for rows in [parked, arrivals] {
        let mut seen = BTreeSet::new();
        for row in rows {
            validation.id(1, row.identity.as_str())?;
            if !seen.insert(&row.identity) {
                return Err(Error::DuplicateIdentity);
            }
            let key = validation.signature(&row.content, row.owner.as_ref())?;
            candidates.insert(&row.identity, (row, key));
        }
    }
    let mut local_groups = BTreeMap::<Signature, Vec<&Local>>::new();
    for (row, key) in locals.iter().zip(local_keys) {
        let Some(id) = &row.identity else { continue };
        if row.deleted
            || candidates.contains_key(id)
            || row.requests == Requests::Uncertain
            || row
                .history
                .is_some_and(|h| h.server_identity || h.server || h.reconciled)
        {
            continue;
        }
        if let Some(key) = key {
            local_groups.entry(key).or_default().push(row)
        }
    }
    let mut remote_groups = BTreeMap::<Signature, Vec<&Remote>>::new();
    for (id, (row, key)) in candidates {
        if !identities.contains(id)
            && let Some(key) = key
        {
            remote_groups.entry(key).or_default().push(row)
        }
    }
    let mut pairs = Vec::new();
    for (key, mut remotes) in remote_groups {
        let Some(locals) = local_groups.get_mut(&key) else {
            continue;
        };
        locals.sort_by(|a, b| {
            text::source_order(
                a.identity.as_ref().unwrap().as_str(),
                b.identity.as_ref().unwrap().as_str(),
            )
            .then_with(|| text::source_order(a.id.as_str(), b.id.as_str()))
        });
        remotes.sort_by(|a, b| text::source_order(a.identity.as_str(), b.identity.as_str()));
        for (local, remote) in locals.iter().zip(remotes) {
            pairs.push(Pair {
                local: local.id.clone(),
                previous: local.identity.as_ref().unwrap().clone(),
                identity: remote.identity.clone(),
                retire_prepared: local.requests == Requests::ProvablyUnsent,
            });
        }
    }
    pairs.sort_by(|a, b| text::source_order(a.identity.as_str(), b.identity.as_str()));
    Ok(pairs)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Merge {
    pub bytes: Vec<u8>,
    pub field_writes: bool,
    pub must_republish: bool,
}

/// Merge an already stamped local projection, still under its old identity,
/// with the selected arrival. No wall clock or HLC is read here. Attributable
/// legacy projections use the native no-baseline/zero-floor stamp rule and the
/// incoming rank; new core commands retain their accepted logical unit stamps
/// and authored rank intent. The owner must choose/prove that provenance before
/// calling, retain both original carriers and reserve any imported high water.
/// This result is not a write permit and does not retire anything by itself.
pub fn merge_claim(pair: &Pair, local: &[u8], remote: &[u8]) -> Result<Merge, Error> {
    if local
        .len()
        .checked_add(remote.len())
        .is_none_or(|n| n > MAX_INPUT_BYTES)
    {
        return Err(Error::Limit);
    }
    let mut local = PhiEntity::decode(local).map_err(|_| Error::InvalidProjection)?;
    let remote = PhiEntity::decode(remote).map_err(|_| Error::InvalidProjection)?;
    let (Some(EntityKind::UrlRule(l)), Some(EntityKind::UrlRule(r))) =
        (&mut local.kind, &remote.kind)
    else {
        return Err(Error::InvalidProjection);
    };
    if l.rule_uuid != pair.previous.as_str()
        || r.rule_uuid != pair.identity.as_str()
        || text::content_equal(pair.previous.as_str(), pair.identity.as_str())
    {
        return Err(Error::InvalidProjection);
    }
    let left_owner = value(&l.target_space_uuid).str();
    let right_owner = value(&r.target_space_uuid).str();
    if left_owner != right_owner && text::content_equal(left_owner, right_owner) {
        return Err(Error::CanonicalIdentityAlias);
    }
    fn signature(r: &crate::wire::UrlRuleEntity) -> Result<Signature, Error> {
        let owner = SpaceUuid::new(value(&r.target_space_uuid).str().into())
            .map_err(|_| Error::InvalidProjection)?;
        Signature::new(
            &Content {
                host: value(&r.host).str().into(),
                path: Some(value(&r.path_prefix).str().into()),
                ask: value(&r.ask).flag(),
            },
            &owner,
        )
        .map_err(|_| Error::Limit)
    }
    if signature(l)? != signature(r)? {
        return Err(Error::InvalidProjection);
    }
    l.rule_uuid = pair.identity.as_str().into();
    let merged = merge::envelope(&local, &remote)
        .map_err(|_| Error::InvalidProjection)?
        .encode();
    if merged.len() > MAX_INPUT_BYTES {
        return Err(Error::Limit);
    }
    Ok(Merge {
        field_writes: merged != local.encode(),
        must_republish: merged != remote.encode(),
        bytes: merged,
    })
}
