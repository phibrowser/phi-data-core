//! Read-only partner search over the captured pre-landing rule state.
use super::{
    convergence::{Error, MAX_ROWS, Row as Values, Validation},
    partners::Signature,
};
use crate::{ids::RuleUuid, text};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct Row {
    pub values: Values,
    pub deleted: bool,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Selection {
    pub partners: BTreeMap<RuleUuid, RuleUuid>,
    pub busy: BTreeSet<RuleUuid>,
}

/// `at_rest` is the owner's already captured ten-predicate set; baseline
/// signatures come from the exact reconciled envelopes and admitted mappings.
/// The source domain includes soft rows, while every target must be live.
/// A live but nonquiescent pointer does not suppress a quiescent fallback.
pub fn select(
    rows: &[Row],
    at_rest: &BTreeSet<RuleUuid>,
    baselines: &BTreeMap<RuleUuid, Signature>,
) -> Result<Selection, Error> {
    if rows.len() > MAX_ROWS || at_rest.len() > MAX_ROWS || baselines.len() > MAX_ROWS {
        return Err(Error::Limit);
    }
    let mut validation = Validation::default();
    validation.row_refs(rows.iter().map(|r| &r.values))?;
    for id in at_rest.iter().chain(baselines.keys()) {
        validation.identity(id)?;
    }
    for signature in baselines.values() {
        validation.charge(signature.bytes())?;
    }
    let mut live = BTreeSet::new();
    let mut resting = BTreeSet::new();
    let mut groups = BTreeMap::<Signature, Vec<&RuleUuid>>::new();
    let mut resting_groups = BTreeMap::<Signature, Vec<&RuleUuid>>::new();
    for row in rows.iter().filter(|r| !r.deleted) {
        let values = &row.values;
        let Some(id) = values.identity.as_ref() else {
            continue;
        };
        live.insert(id);
        let Some(owner) = values.owner.as_ref() else {
            continue;
        };
        let signature = Signature::new(&values.content, owner)?;
        validation.charge(signature.bytes())?;
        groups.entry(signature.clone()).or_default().push(id);
        if at_rest.contains(id) {
            resting.insert(id);
            resting_groups.entry(signature).or_default().push(id);
        }
    }
    for group in resting_groups.values_mut() {
        group.sort_by(|a, b| text::source_order(a.as_str(), b.as_str()));
    }
    let mut out = Selection::default();
    for row in rows {
        let Some(id) = row.values.identity.as_ref() else {
            continue;
        };
        let pointer = row.values.merge_partner.as_ref().filter(|p| *p != id);
        let fallback = baselines.get(id);
        let partner = pointer.filter(|p| resting.contains(p)).or_else(|| {
            fallback
                .and_then(|s| resting_groups.get(s))?
                .iter()
                .copied()
                .find(|candidate| *candidate != id)
        });
        if let Some(partner) = partner {
            out.partners.insert(id.clone(), partner.clone());
        } else if pointer.is_some_and(|p| live.contains(p))
            || fallback
                .and_then(|s| groups.get(s))
                .is_some_and(|g| g.iter().any(|p| *p != id))
        {
            out.busy.insert(id.clone());
        }
    }
    Ok(out)
}
