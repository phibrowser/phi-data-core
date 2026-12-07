//! Whole-group reduction of published, quiescent URL rules. This pure planner
//! does not establish publication, owner eligibility or permission to mutate a
//! store. The serialized owner captures all ten at-rest predicates before page
//! landing, narrows that set after landing, and admits convergence only after
//! replay drains. Unknown wire fields remain in the source/winner baselines.
use super::Content;
use crate::{
    ids::{LocalSpaceId, RuleUuid, SpaceUuid},
    text,
    timestamp::{LocalTimestamp, NATIVE_DISTANT_PAST},
    wire,
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

pub const MAX_ROWS: usize = 200_000;
pub const MAX_INPUT_BYTES: usize = wire::MAX_MESSAGE_BYTES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub identity: Option<RuleUuid>,
    pub bucket: LocalSpaceId,
    /// Resolved account owner after both eligibility gates, including reserved
    /// owners. An unmapped/ineligible row has no signature, never a fallback ID.
    pub owner: Option<SpaceUuid>,
    pub content: Content,
    pub merge_partner: Option<RuleUuid>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentWrite {
    pub identity: RuleUuid,
    /// Provenance for the selected known content unit and its logical stamp.
    /// This does not authorize replacing the winner's per-identity unknown-field
    /// carrier or changing its target/rank. Retain both original baselines.
    pub source: RuleUuid,
    pub content: Content,
    /// Exact native Date mirror of the selected source, never a new edit stamp.
    /// The original logical wire stamp is read from `source`, not round-tripped
    /// through this floating-point presentation value.
    pub date: LocalTimestamp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SoftDelete {
    pub identity: RuleUuid,
    pub partner: RuleUuid,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub content: Vec<ContentWrite>,
    pub deletes: Vec<SoftDelete>,
    pub cleared: Vec<RuleUuid>,
    pub buckets: BTreeSet<LocalSpaceId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    DuplicateIdentity,
    CanonicalIdentityAlias,
    Limit,
}

fn account_date(stamps: &BTreeMap<RuleUuid, LocalTimestamp>, id: &RuleUuid) -> f64 {
    stamps
        .get(id)
        .map(|t| t.native_date())
        .unwrap_or(NATIVE_DISTANT_PAST)
}

fn alias<'a>(aliases: &mut BTreeMap<String, &'a str>, value: &'a str) -> Result<(), Error> {
    if let Some(previous) = aliases.insert(value.nfc().collect(), value)
        && previous != value
    {
        return Err(Error::CanonicalIdentityAlias);
    }
    Ok(())
}

fn size(total: &mut usize, bytes: usize) -> Result<(), Error> {
    *total = total.checked_add(bytes).ok_or(Error::Limit)?;
    if *total > MAX_INPUT_BYTES {
        return Err(Error::Limit);
    }
    Ok(())
}

/// Shared bounded input validation for the two independent merge phases.
/// Repeated exact IDs across snapshots are expected; duplicates within one
/// snapshot and canonical aliases anywhere in the evidence remain invalid.
#[derive(Default)]
pub(crate) struct Validation<'a> {
    total: usize,
    aliases: BTreeMap<String, &'a str>,
    owners: BTreeMap<String, &'a str>,
    buckets: BTreeMap<String, &'a str>,
}
impl<'a> Validation<'a> {
    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        size(&mut self.total, bytes)
    }
    pub(crate) fn identity(&mut self, id: &'a RuleUuid) -> Result<(), Error> {
        self.charge(id.as_str().len())?;
        alias(&mut self.aliases, id.as_str())
    }
    pub(crate) fn rows(&mut self, rows: &'a [Row]) -> Result<(), Error> {
        if rows.len() > MAX_ROWS {
            return Err(Error::Limit);
        }
        self.row_refs(rows.iter())
    }
    pub(crate) fn row_refs(&mut self, rows: impl Iterator<Item = &'a Row>) -> Result<(), Error> {
        let mut identities = BTreeSet::new();
        for (index, row) in rows.enumerate() {
            if index >= MAX_ROWS {
                return Err(Error::Limit);
            }
            self.charge(row.bucket.as_str().len())?;
            self.charge(row.content.host.len())?;
            self.charge(row.content.path.as_ref().map_or(0, String::len))?;
            alias(&mut self.buckets, row.bucket.as_str())?;
            if let Some(owner) = &row.owner {
                self.charge(owner.as_str().len())?;
                alias(&mut self.owners, owner.as_str())?;
            }
            if let Some(id) = &row.identity {
                if !identities.insert(id) {
                    return Err(Error::DuplicateIdentity);
                }
                self.identity(id)?;
            }
            if let Some(partner) = &row.merge_partner {
                self.identity(partner)?;
            }
        }
        Ok(())
    }
}

/// Input rows are the post-landing live set. `at_rest` is the captured predicate
/// set with any newly missing, deleted or locally edited rows removed. Unknown
/// IDs in the evidence maps are allowed, but canonical identity aliases are not.
/// Missing effective stamps participate as distantPast and cannot supply a
/// content write, even when their identity wins the source tie-break.
pub fn plan(
    rows: &[Row],
    at_rest: &BTreeSet<RuleUuid>,
    account_stamps: &BTreeMap<RuleUuid, LocalTimestamp>,
) -> Result<Plan, Error> {
    if rows.len() > MAX_ROWS || at_rest.len() > MAX_ROWS || account_stamps.len() > MAX_ROWS {
        return Err(Error::Limit);
    }
    let mut validation = Validation::default();
    validation.rows(rows)?;
    for id in at_rest.iter().chain(account_stamps.keys()) {
        validation.identity(id)?;
    }
    // Canonical comparison keys do not replace physical IDs or source strings.
    let mut groups =
        BTreeMap::<(String, Option<String>, String), Vec<(&Row, &RuleUuid, Content)>>::new();
    for row in rows {
        let (Some(identity), Some(owner)) = (&row.identity, &row.owner) else {
            continue;
        };
        let content = row.content.normalized();
        validation.charge(content.host.len())?;
        validation.charge(content.path.as_ref().map_or(0, String::len))?;
        let key = (
            content.host.nfc().collect(),
            content.path.as_ref().map(|s| s.nfc().collect()),
            owner.as_str().nfc().collect(),
        );
        groups
            .entry(key)
            .or_default()
            .push((row, identity, content));
    }
    let mut out = Plan::default();
    for members in groups.values_mut() {
        members.sort_by(|a, b| text::source_order(a.1.as_str(), b.1.as_str()));
        let settled: Vec<_> = members
            .iter()
            .filter(|(_, id, _)| at_rest.contains(*id))
            .collect();
        if settled.len() < 2 {
            if members.len() == 1
                && let Some(member) = settled.first()
                && member.0.merge_partner.is_some()
            {
                out.cleared.push(member.1.clone());
            }
            continue;
        }
        let winner = settled[0];
        let source = settled
            .iter()
            .max_by(|a, b| {
                account_date(account_stamps, a.1)
                    .partial_cmp(&account_date(account_stamps, b.1))
                    .expect("validated finite dates")
                    .then_with(|| text::source_order(a.1.as_str(), b.1.as_str()))
            })
            .expect("nonempty settled group");
        // Signature equality already establishes canonical host/path equality.
        if let Some(stamp) = account_stamps.get(source.1)
            && (source.2.ask != winner.2.ask
                || stamp.native_date() > account_date(account_stamps, winner.1))
        {
            out.content.push(ContentWrite {
                identity: winner.1.clone(),
                source: source.1.clone(),
                content: source.2.clone(),
                date: LocalTimestamp::from_apple_reference_bits(stamp.native_date().to_bits())
                    .expect("validated finite date"),
            });
        }
        for loser in settled.iter().skip(1) {
            out.deletes.push(SoftDelete {
                identity: loser.1.clone(),
                partner: winner.1.clone(),
            });
            out.buckets.insert(loser.0.bucket.clone());
        }
    }
    Ok(out)
}
