//! The two native merge-pointer passes. Run over the post-collapse live set,
//! including rows without a usable signature when checking pointer liveness.
//! These writes are metadata-only: they do not mint stamps or refresh routing.
use super::{
    Content,
    convergence::{Error, MAX_INPUT_BYTES, MAX_ROWS, Row, Validation},
};
use crate::{
    ids::{RuleUuid, SpaceUuid},
    text,
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

/// Canonical comparison key only. Never store its text as a replacement row or
/// use it to infer a mapping. Construction requires an already eligible owner.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Signature(String, Option<String>, String);
impl Signature {
    pub fn new(content: &Content, owner: &SpaceUuid) -> Result<Self, Error> {
        let input_bytes = content
            .host
            .len()
            .checked_add(content.path.as_ref().map_or(0, String::len))
            .and_then(|n| n.checked_add(owner.as_str().len()))
            .ok_or(Error::Limit)?;
        if input_bytes > MAX_INPUT_BYTES {
            return Err(Error::Limit);
        }
        let normalized = content.normalized();
        let key = Self(
            normalized.host.nfc().collect(),
            normalized.path.as_ref().map(|s| s.nfc().collect()),
            owner.as_str().nfc().collect(),
        );
        if key.bytes() > MAX_INPUT_BYTES {
            return Err(Error::Limit);
        }
        Ok(key)
    }
    pub(super) fn bytes(&self) -> usize {
        self.0.len() + self.1.as_ref().map_or(0, String::len) + self.2.len()
    }
}

fn signature(
    row: &Row,
    before: Option<&BTreeMap<RuleUuid, Signature>>,
) -> Result<Option<Signature>, Error> {
    if let Some(key) = row
        .identity
        .as_ref()
        .and_then(|id| before.and_then(|b| b.get(id)))
    {
        return Ok(Some(key.clone()));
    }
    row.owner
        .as_ref()
        .map(|owner| Signature::new(&row.content, owner))
        .transpose()
}

/// `anchors` is the live set immediately before convergence deletes its losers;
/// None uses `live`. Pass one counts those current-signature anchors. Pass two
/// uses pre-landing signatures (current signature only when absent) and counts
/// exclusively post-collapse live anchors. Publication/arrival evidence admits
/// anchors; it never proves at-rest membership or permits content deletion.
pub fn plan(
    live: &[Row],
    anchors: Option<&[Row]>,
    landed: &BTreeSet<RuleUuid>,
    published: &BTreeSet<RuleUuid>,
    before: &BTreeMap<RuleUuid, Signature>,
) -> Result<BTreeMap<RuleUuid, RuleUuid>, Error> {
    if landed.len() > MAX_ROWS || published.len() > MAX_ROWS || before.len() > MAX_ROWS {
        return Err(Error::Limit);
    }
    let mut validation = Validation::default();
    validation.rows(live)?;
    if let Some(anchors) = anchors {
        validation.rows(anchors)?;
    }
    for id in landed.iter().chain(published).chain(before.keys()) {
        validation.identity(id)?;
    }
    for key in before.values() {
        validation.charge(key.bytes())?;
    }
    let live_ids: BTreeSet<_> = live.iter().filter_map(|r| r.identity.as_ref()).collect();
    let mut pointers: BTreeMap<_, _> = live
        .iter()
        .filter_map(|row| {
            Some((
                row.identity.as_ref()?.clone(),
                row.merge_partner.as_ref()?.clone(),
            ))
        })
        .collect();
    let mut out = BTreeMap::new();
    for (anchor_rows, old) in [(anchors.unwrap_or(live), None), (live, Some(before))] {
        let mut groups = BTreeMap::<Signature, Vec<&RuleUuid>>::new();
        let mut anchor_groups = BTreeMap::<Signature, Vec<&RuleUuid>>::new();
        for row in live {
            if let Some(identity) = &row.identity
                && let Some(key) = signature(row, old)?
            {
                validation.charge(key.bytes())?;
                groups.entry(key).or_default().push(identity);
            }
        }
        for row in anchor_rows {
            if let Some(identity) = &row.identity
                && (published.contains(identity) || landed.contains(identity))
                && let Some(key) = signature(row, old)?
            {
                validation.charge(key.bytes())?;
                anchor_groups.entry(key).or_default().push(identity);
            }
        }
        for (key, members) in &mut groups {
            let Some(candidates) = anchor_groups.get_mut(key).filter(|v| v.len() >= 2) else {
                continue;
            };
            candidates.sort_by(|a, b| text::source_order(a.as_str(), b.as_str()));
            let anchor = candidates[0];
            members.sort_by(|a, b| text::source_order(a.as_str(), b.as_str()));
            for identity in members {
                if *identity == anchor {
                    continue;
                }
                if pointers
                    .get(*identity)
                    .is_some_and(|p| live_ids.contains(p) || p == anchor)
                {
                    continue;
                }
                out.insert((*identity).clone(), anchor.clone());
                pointers.insert((*identity).clone(), anchor.clone());
            }
        }
    }
    Ok(out)
}
