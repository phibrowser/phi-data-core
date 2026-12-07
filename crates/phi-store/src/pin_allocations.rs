//! Immutable lossless allocation evidence for the future page/scope transaction.
//!
//! Encoding a plan does not commit it, reserve an identity or grant a server
//! claim. The account owner must validate the complete live view and atomically
//! persist this evidence with its rows, cursors, intent and completion receipt.
use crate::pin_repairs::{self, Evidence, EvidenceKind, RecordError};
use phi_core::{
    ids::{OperationId, StoreId, StoreRevision},
    pin_identity::{self, allocation, components},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    plan: pin_repairs::Record,
}

impl Record {
    pub(crate) fn plan(&self) -> &pin_repairs::Record {
        &self.plan
    }
    pub fn new(
        store: StoreId,
        id: OperationId,
        view: StoreRevision,
        component: components::Component,
        evidence: Vec<Evidence>,
    ) -> Result<Self, RecordError> {
        let plan = pin_repairs::Record::allocation_evidence(store, id, view, component, evidence)?;
        validate(&plan)?;
        Ok(Self { plan })
    }
    pub fn store(&self) -> StoreId {
        self.plan.store()
    }
    pub fn id(&self) -> OperationId {
        self.plan.case()
    }
    pub fn view(&self) -> StoreRevision {
        self.plan.view()
    }
    pub fn context(&self) -> &allocation::Context {
        self.plan.context()
    }
    pub fn component(&self) -> &components::Component {
        self.plan.component()
    }
    pub fn evidence(&self) -> &[Evidence] {
        self.plan.evidence()
    }
    pub fn encode(&self) -> Vec<u8> {
        pin_repairs::codec::encode_allocation(&self.plan)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        pin_repairs::codec::decode_allocation(bytes)
    }
    pub fn digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(self.encode()).into()
    }
    pub fn high_water(&self) -> Result<i64, RecordError> {
        pin_repairs::record_high_water(&self.plan)
    }
}

fn validate(plan: &pin_repairs::Record) -> Result<(), RecordError> {
    validate_materialized(plan, &BTreeSet::new())
}

fn validate_materialized(
    plan: &pin_repairs::Record,
    materialized: &BTreeSet<phi_core::ids::LocalTabId>,
) -> Result<(), RecordError> {
    validate_materialized_with(plan, materialized, allocation::OrdinalZero::Refuse)
}

/// `policy` is `SoleCandidate` for a named ordinal-zero page match of kind-32
/// plan v2 and `PageFanIn` for plan v3; the match record checks each named
/// entry's rule, signature and disclosure proof.
pub(crate) fn validate_materialized_with(
    plan: &pin_repairs::Record,
    materialized: &BTreeSet<phi_core::ids::LocalTabId>,
    policy: allocation::OrdinalZero,
) -> Result<(), RecordError> {
    validate_awaiting(plan, materialized, policy, &BTreeMap::new())
}

/// [`validate_materialized_with`] for kind-32 plan v4 (P4 dead-partner
/// equality, review R-g2-1b): a cursor may carry a partner wait only when its
/// claim is a source of `awaiting`, and the component recomputes with that
/// map. An empty map is exactly the v1-v3 rule.
pub(crate) fn validate_awaiting(
    plan: &pin_repairs::Record,
    materialized: &BTreeSet<phi_core::ids::LocalTabId>,
    policy: allocation::OrdinalZero,
    awaiting: &BTreeMap<phi_core::ids::LocalTabId, String>,
) -> Result<(), RecordError> {
    let bad = RecordError::InvalidPlan;
    let component = plan.component();
    if !component.external.is_empty() {
        return Err(bad);
    }
    let mut cursors = Vec::new();
    let incoming: BTreeSet<_> = component
        .pins
        .iter()
        .flat_map(|p| p.arrivals.iter().map(pin_repairs::arrival_key))
        .collect();
    for evidence in plan.evidence() {
        match evidence.kind {
            EvidenceKind::Cursor => {
                let cursor = pin_repairs::cursor::decode_bound(plan, evidence)?;
                if cursor.has_partner_wait && !awaiting.contains_key(&cursor.claim) {
                    return Err(bad);
                }
                cursors.push(cursor);
            }
            EvidenceKind::IncomingPayload | EvidenceKind::IncomingEnvelope => {
                if !incoming.contains(&evidence.key) {
                    return Err(RecordError::MissingEvidence);
                }
                if evidence.kind == EvidenceKind::IncomingPayload {
                    let seed = pin_identity::Seed::new(evidence.bytes.clone())
                        .map_err(|_| RecordError::InvalidImage)?;
                    phi_core::projection::validate_known_scalars(seed.entity())
                        .map_err(|_| RecordError::InvalidImage)?;
                    let Some(phi_core::wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                        return Err(RecordError::InvalidImage);
                    };
                    if !phi_core::url_input::is_serialized(phi_core::wire::value(&pin.url).str())
                        || !phi_core::rank::is_legal(phi_core::wire::value(&pin.rank).str())
                    {
                        return Err(RecordError::InvalidImage);
                    }
                }
            }
            _ => return Err(RecordError::MissingEvidence),
        }
    }
    let mut proposals = Vec::new();
    let mut rows = BTreeSet::new();
    for source in &component.sources {
        let partner = source
            .partner
            .as_ref()
            .map(|id| component.sources.iter().find(|s| &s.row == id).ok_or(bad))
            .transpose()?;
        if !source.signature.equivalent(
            &source
                .signature
                .with_partner(partner.map(|s| s.identity.lineage())),
        ) {
            return Err(bad);
        }
    }
    for (index, pin) in component.pins.iter().enumerate() {
        let a = &pin.allocation;
        if a.members.iter().any(|m| {
            !pin_identity::accepts_lineage(m.base.lineage())
                || !pin_identity::accepts_lineage(m.source_identity.lineage())
                || !phi_core::url_input::is_serialized(m.signature.parts().1)
                || !m.signature.equivalent(&a.members[0].signature)
                || !rows.insert(m.row.clone())
        }) || component.pins[..index]
            .iter()
            .any(|p| pin_identity::conflicts(&p.allocation.target, &a.target))
            || (a.ordinal > 0
                && component.sources.iter().any(|s| {
                    pin_identity::conflicts(&s.identity, &a.target)
                        && !(materialized.contains(&a.row)
                            && s.row == a.row
                            && s.identity == a.target)
                }))
            || cursors.iter().any(|c| {
                if c.claim == a.row {
                    c.key != a.target
                } else {
                    pin_identity::conflicts(&c.key, &a.target)
                }
            })
        {
            return Err(bad);
        }
        let established = cursors
            .iter()
            .find(|c| c.key == a.target && c.claim == a.row);
        if pin.arrivals.iter().any(|arrival| {
            arrival.key != a.target || established.is_some_and(|c| c.server != arrival.server_id)
        }) {
            return Err(bad);
        }
        proposals.push(allocation::Proposal {
            allocation: a.clone(),
            arrivals: pin.arrivals.clone(),
            disposition: if established.is_some() {
                allocation::Disposition::Established
            } else {
                allocation::Disposition::Unclaimed
            },
        });
    }
    // Re-run complete-component reasoning from retained sources and immutable
    // allocations. An empty reason set or supplied match is not a proof.
    let expected = components::plan_awaiting(
        policy,
        &proposals,
        &component.bindings,
        &component.sources,
        &component.external,
        awaiting,
    )
    .map_err(|_| bad)?;
    if expected.as_slice() != std::slice::from_ref(component)
        || pin_repairs::codec::encode_allocation(plan).len() > phi_core::wire::MAX_MESSAGE_BYTES
    {
        return Err(bad);
    }
    pin_repairs::record_high_water(plan)?;
    Ok(())
}
