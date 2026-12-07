//! Fractional ranks and minimal reassignment, compatible with the client oracles.

use crate::wire::{self, Message, Scalar, SettingValue};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

/// Local rank intent retains its logical stamp and nested wire unknowns. Invalid
/// or future rank values can remain evidence without becoming valid edit input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredRank(SettingValue);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoredRankError {
    Version,
    Decode(wire::DecodeError),
    InvalidRank,
}
impl std::fmt::Display for StoredRankError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid stored rank: {self:?}")
    }
}
impl std::error::Error for StoredRankError {}
impl StoredRank {
    pub fn new(value: String, stamp: i64) -> Result<Self, StoredRankError> {
        if !is_legal(&value) {
            return Err(StoredRankError::InvalidRank);
        }
        Ok(Self(SettingValue::string(value, stamp)))
    }
    pub fn from_wire(value: SettingValue) -> Self {
        Self(value)
    }
    pub fn as_wire(&self) -> &SettingValue {
        &self.0
    }
    pub fn stamp(&self) -> i64 {
        self.0.updated_at_ms
    }
    pub fn legal_value(&self) -> Option<&str> {
        match &self.0.value {
            Some(Scalar::String(s)) if is_legal(s) => Some(s),
            _ => None,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![1];
        bytes.extend(self.0.encode());
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, StoredRankError> {
        if bytes.first() != Some(&1) {
            return Err(StoredRankError::Version);
        }
        SettingValue::decode(&bytes[1..])
            .map(Self)
            .map_err(StoredRankError::Decode)
    }
}

const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RankError {
    InvalidBounds,
    InvalidAlphabet,
    DuplicateIdentity,
}

pub fn is_legal(rank: &str) -> bool {
    !rank.is_empty() && !rank.ends_with('0') && rank.bytes().all(|c| ALPHABET.contains(&c))
}

/// Invalid requests return an error instead of the legacy implementation's abort.
/// A lower bound ending in zero is accepted, as it is in the legacy algorithm.
pub fn between(lower: Option<&str>, upper: Option<&str>) -> Result<String, RankError> {
    if lower.zip(upper).is_some_and(|(l, u)| l >= u)
        || upper.is_some_and(|u| u.is_empty() || u.ends_with('0'))
    {
        return Err(RankError::InvalidBounds);
    }
    let digits = |value: &str| {
        value
            .bytes()
            .map(|c| {
                ALPHABET
                    .iter()
                    .position(|a| *a == c)
                    .ok_or(RankError::InvalidAlphabet)
            })
            .collect::<Result<Vec<_>, _>>()
    };
    let low = digits(lower.unwrap_or_default())?;
    let high = upper.map(digits).transpose()?;
    let mut out = Vec::new();
    loop {
        let pos = out.len();
        let lo = low.get(pos).copied().unwrap_or(0);
        let hi = high
            .as_ref()
            .filter(|h| pos < h.len() && out == h[..pos])
            .map_or(62, |h| h[pos]);
        if hi > lo + 1 {
            out.push((lo + hi) / 2);
            break;
        }
        out.push(lo);
    }
    Ok(out.into_iter().map(|i| char::from(ALPHABET[i])).collect())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedItem {
    pub uuid: String,
    pub rank: Option<String>,
}

pub fn longest_increasing_kept_set(order: &[RankedItem]) -> BTreeSet<usize> {
    let mut tails: Vec<usize> = Vec::new();
    let mut previous = vec![None; order.len()];
    for (i, item) in order.iter().enumerate() {
        let Some(rank) = item.rank.as_deref() else {
            continue;
        };
        let at = tails.partition_point(|index| {
            let tail = &order[*index];
            (tail.rank.as_deref().unwrap_or_default(), tail.uuid.as_str())
                < (rank, item.uuid.as_str())
        });
        previous[i] = at.checked_sub(1).map(|p| tails[p]);
        if at == tails.len() {
            tails.push(i);
        } else {
            tails[at] = i;
        }
    }
    let mut kept = BTreeSet::new();
    let mut cursor = tails.last().copied();
    while let Some(i) = cursor {
        kept.insert(i);
        cursor = previous[i];
    }
    kept
}

/// Returns only changed ranks. Identity must be unique in the input collection.
pub fn assign(order: &[RankedItem]) -> Result<BTreeMap<String, String>, RankError> {
    let mut identities = BTreeSet::new();
    for item in order {
        if !identities.insert(&item.uuid) {
            return Err(RankError::DuplicateIdentity);
        }
        if item.rank.as_ref().is_some_and(|r| !is_legal(r)) {
            return Err(RankError::InvalidBounds);
        }
    }
    let mut kept = longest_increasing_kept_set(order);
    let mut assigned: BTreeMap<String, String> = BTreeMap::new();
    for (i, item) in order.iter().enumerate() {
        if kept.contains(&i) {
            continue;
        }
        // Every preceding item is either kept (and has an original rank) or
        // already assigned. Therefore the immediate predecessor is the bound.
        let left = i
            .checked_sub(1)
            .map(|p| &order[p])
            .and_then(|item| assigned.get(&item.uuid).or(item.rank.as_ref()))
            .cloned();
        let mut right = None;
        // Only kept indices can supply an upper bound. Searching every later
        // row makes an initially unranked strip quadratic even before emitting
        // its rank strings. Each invalidated upper bound is removed once.
        while let Some(k) = kept.range((Excluded(i), Unbounded)).next().copied() {
            let rank = order[k].rank.as_deref().ok_or(RankError::InvalidBounds)?;
            if left.as_ref().is_some_and(|l| l.as_str() >= rank) {
                kept.remove(&k);
                continue;
            }
            right = Some(rank);
            break;
        }
        assigned.insert(item.uuid.clone(), between(left.as_deref(), right)?);
    }
    Ok(assigned)
}
