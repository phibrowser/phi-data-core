//! Version-8 noncolliding held input. Collisions and incomplete reference
//! components require a coupled P4/repair owner, never a later blind merge.
use super::*;
use phi_core::pin_identity::{ConflictIndex, Key};
pub(super) fn check(plan: &Plan, images: &[Vec<u8>]) -> Result<(), Error> {
    if plan.version < 8 {
        if !plan.inputs.records.is_empty() {
            return Err(Error::InvalidData);
        }
        return Ok(());
    }
    if plan.inputs.records.is_empty() {
        return Err(Error::InvalidData);
    }
    let inputs = plan
        .inputs
        .pins(plan.request.store, plan.view, plan.sequence)?;
    check_pins(plan, images, &inputs)
}
/// The caller owns complete input/version selection. This only checks occupancy.
pub(super) fn check_pins(
    plan: &Plan,
    images: &[Vec<u8>],
    inputs: &[wire::PinTabEntity],
) -> Result<(), Error> {
    check_pins_with_claimed_references(plan, images, inputs, false)
}
/// Exact claimed references still require the caller's whole-result coherence
/// proof. This does not permit an arriving key to collide with any existing row.
pub(super) fn check_pins_with_claimed_references(
    plan: &Plan,
    images: &[Vec<u8>],
    inputs: &[wire::PinTabEntity],
    claimed_references: bool,
) -> Result<(), Error> {
    if inputs.is_empty() {
        return Err(Error::InvalidData);
    }
    let account = plan.inputs.account()?.ok_or(Error::InvalidData)?;
    let mut claims = BTreeMap::new();
    for raw in &plan.runtime.cursors {
        let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        if cursor.context != account || claims.insert(cursor.claim, cursor.key).is_some() {
            return Err(Error::InvalidData);
        }
    }
    let mut occupied = ConflictIndex::default();
    let mut references = ConflictIndex::default();
    for pin in inputs {
        occupied.insert(&Key::from_entity(pin).map_err(invalid)?);
        let partner = wire::value(&pin.split_partner_uuid).str();
        if !partner.is_empty() {
            references.insert(&Key::new(partner.into(), pin.owner.clone()).map_err(invalid)?);
        }
    }
    for raw in &plan.runtime.retained {
        let terminal = pins::retained::inspect(raw, plan.request.store, plan.view)?;
        if terminal.context != account {
            return Err(Error::InvalidData);
        }
        // Review R-g2-16: a split reference to a dead key (a terminal with no
        // physical row that keeps a bound remote death) occupies nothing; it is
        // the dead-partner state of a surviving copy, which lands after Apply
        // as a single Pin whose wait death-matches. The input's own identity
        // must still be disjoint from every retained obligation.
        let dead = terminal.physical.is_none()
            && terminal.version > 0
            && pins::retained::death_bound(raw)?.is_some();
        if occupied.conflicts(&terminal.key) || (references.conflicts(&terminal.key) && !dead) {
            return Err(blocked());
        }
    }
    let bindings = plan
        .runtime
        .bindings
        .iter()
        .map(|(owner, wire)| (owner.canonical_key(), wire))
        .collect::<BTreeMap<_, _>>();
    for raw in images {
        let row = scope_row(raw, plan.version)?.row;
        let binding = bindings
            .get(&row.owner.canonical_key())
            .ok_or(Error::InvalidData)?;
        let Some(owner) = binding else {
            // Without an exact binding, absence of a tag/tuple collision cannot
            // be proved for this input-bearing conversion. Offline conversions
            // without held input retain their earlier admission.
            return Err(blocked());
        };
        // Native local lookup can normalize a legacy lineage while its actual
        // wire claim retains another spelling. Only the exact claimed tuple
        // preserves cross-owner/delimiter tag aliases during occupancy checks.
        let key = match claims.get(&row.id) {
            Some(key) => key.clone(),
            None => Key::new(runtime_lineage(raw, &row)?, owner.clone()).map_err(invalid)?,
        };
        let exact_peer = claimed_references
            && claims.get(&row.id) == Some(&key)
            && inputs.iter().any(|pin| {
                Key::new(
                    wire::value(&pin.split_partner_uuid).str().into(),
                    pin.owner.clone(),
                )
                .ok()
                .as_ref()
                    == Some(&key)
            });
        if occupied.conflicts(&key) || (references.conflicts(&key) && !exact_peer) {
            return Err(blocked());
        }
    }
    Ok(())
}
