//! Pure selection over the complete immutable input snapshot. Selecting a
//! version grants no claim or disposition; the whole writer must prove both.
use super::*;
use phi_core::pin_identity::{Key, Seed};

pub(super) struct Input {
    pub incoming: wire::updates::Entity,
    pub seed: Seed,
    pub superseded: Vec<wire::updates::Entity>,
}

pub(super) fn read(plan: &Plan) -> Result<Vec<Input>, Error> {
    plan.inputs
        .sources(plan.request.store, plan.view, plan.sequence)?
        .into_iter()
        .map(|(incoming, raw)| {
            Ok(Input {
                incoming,
                seed: Seed::new(raw).map_err(invalid)?,
                superseded: vec![],
            })
        })
        .collect()
}

/// The owner chooses the exact-key groups it can consume. Other groups keep
/// every original version and position, preserving legacy disjoint-input proofs.
pub(super) fn latest(
    inputs: Vec<Input>,
    select: impl Fn(&Key) -> bool,
) -> Result<Vec<Input>, Error> {
    let mut groups: BTreeMap<Key, Vec<(usize, Input)>> = BTreeMap::new();
    let mut selected = Vec::new();
    for (position, input) in inputs.into_iter().enumerate() {
        if select(input.seed.key()) {
            groups
                .entry(input.seed.key().clone())
                .or_default()
                .push((position, input));
        } else {
            selected.push((position, input));
        }
    }
    for mut versions in groups.into_values() {
        versions.sort_by_key(|(_, input)| input.incoming.version);
        let (position, mut input) = versions.pop().ok_or(Error::InvalidData)?;
        if versions.iter().any(|(_, old)| {
            old.incoming.id != input.incoming.id
                || old.incoming.tag != input.incoming.tag
                || old.incoming.version >= input.incoming.version
        }) {
            return Err(blocked());
        }
        input.superseded = versions.into_iter().map(|(_, old)| old.incoming).collect();
        selected.push((position, input));
    }
    // Source positions, rather than key/version ordering, preserve every
    // previously successful unique-input materialization and history.
    selected.sort_by_key(|(position, _)| *position);
    Ok(selected.into_iter().map(|(_, input)| input).collect())
}
