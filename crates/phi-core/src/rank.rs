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

/// Ranks for a whole new sibling group of `count` rows at once, in order:
/// evenly spread over the alphabet and short, four characters at most up to
/// 238,000 rows, so that a row between any two of them needs at most one
/// character more. An append after an append ([`between`]) grows by one
/// character for every six rows instead, so it is no way to place a large
/// group. One row gets the rank that an append to an empty group gets.
pub fn spread(count: usize) -> Vec<String> {
    let base = ALPHABET.len() as u128;
    let slots = count as u128 + 1;
    let (mut width, mut size) = (1, base);
    while size < slots * base {
        size *= base;
        width += 1;
    }
    (1..slots)
        .map(|n| {
            let mut value = n * size / slots;
            let mut digits = vec![0; width];
            for digit in digits.iter_mut().rev() {
                *digit = ALPHABET[(value % base) as usize];
                value /= base;
            }
            // A legal rank has no zero at its end; the order does not change.
            while digits.last() == Some(&b'0') {
                digits.pop();
            }
            digits.into_iter().map(char::from).collect()
        })
        .collect()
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

#[cfg(test)]
mod spread_tests {
    use super::*;

    #[test]
    fn a_group_is_spread_in_order_with_short_legal_ranks_and_room_between() {
        assert_eq!(spread(0), Vec::<String>::new());
        assert_eq!(spread(1), [between(None, None).unwrap()]);
        // A group that fills its places exactly has the shortest ranks.
        for (count, longest) in [
            (1, 1),
            (2, 2),
            (61, 1),
            (62, 3),
            (3_843, 2),
            (3_844, 4),
            (50_000, 4),
            (238_327, 3),
        ] {
            let ranks = spread(count);
            assert_eq!(ranks.len(), count);
            assert!(ranks.iter().all(|rank| is_legal(rank)));
            assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!(
                ranks.iter().map(String::len).max(),
                Some(longest),
                "{count}"
            );
            for pair in ranks.windows(2) {
                let inner = between(Some(&pair[0]), Some(&pair[1])).unwrap();
                assert!(inner.len() <= longest + 1, "{count} {pair:?} {inner}");
            }
        }
    }
}
